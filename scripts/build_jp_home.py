#!/usr/bin/env python3
"""Build a Japan-only, residential-ISP-filtered VPN Gate Mihomo subscription.

Requires IPWHO_API_KEY. Unknown, failed, corporate, mobile, VPN/Tor/threat,
non-JP, or non-whitelisted ISP results are rejected (fail closed).
"""
import argparse
import base64
import csv
import hashlib
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

VPNGATE_URL = "https://www.vpngate.net/api/iphone/"
IPWHO_URL = "https://api.ipwho.org/ip/"
CACHE_TTL = 86400
CACHE_PATH = os.environ.get("VPNGATE_JP_CACHE", ".cache/ipwho_jp.json")
ISP_ALLOW = (
    "ntt east", "ntt west", "flets", "ocn", "biglobe", "so-net",
    "softbank", "yahoo bb", "kddi", "au hikari", "j:com", "jcom",
    "nuro", "asahi net", "gmo", "@nifty", "nifty", "iij", "dti",
    "rakuten hikari", "commufa", "eo hikari", "eo光", "bbiq", "qtnet",
    "pik ara", "tokai", "t-com", "catv", "cable television",
    "japan cable", "itscom", "ケーブル", "フレッツ", "ソフトバンク",
    "ビッグローブ", "ソネット", "ニフティ", "オプテージ", "中部テレ",
)
MAX_CANDIDATES = 80
TOP_N = 8


def fetch(url, headers=None, timeout=20):
    req = urllib.request.Request(url, headers=headers or {"User-Agent": "vpngate-jp-home/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def load_cache():
    try:
        with open(CACHE_PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cache(cache):
    os.makedirs(os.path.dirname(CACHE_PATH) or ".", exist_ok=True)
    tmp = CACHE_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False)
    os.replace(tmp, CACHE_PATH)


def lookup_ip(ip, api_key, cache):
    now = int(time.time())
    old = cache.get(ip)
    if old and now - old.get("ts", 0) < CACHE_TTL:
        return old["data"]
    url = IPWHO_URL + urllib.parse.quote(ip) + "?get=location,connection,security"
    raw = fetch(url, {"Authorization": "Bearer " + api_key, "User-Agent": "vpngate-jp-home/1.0"})
    payload = json.loads(raw.decode("utf-8"))
    if payload.get("success") is not True or not isinstance(payload.get("data"), dict):
        raise RuntimeError("IPWho lookup failed")
    data = payload["data"]
    cache[ip] = {"ts": now, "data": data}
    return data


def residential_jp(data):
    loc = data.get("location") or {}
    conn = data.get("connection") or {}
    sec = data.get("security") or {}
    if str(loc.get("country_code", "")).upper() != "JP":
        return False, "not-jp"
    if str(conn.get("connection_type", "")).lower() != "cable/dsl":
        return False, "not-fixed-broadband"
    if not isinstance(conn.get("asn_number"), int) or conn["asn_number"] <= 0:
        return False, "asn-missing"
    if sec.get("isVpn") is not False or sec.get("isTor") is not False:
        return False, "vpn-tor-unknown-or-flagged"
    threat = str(sec.get("isThreat", "")).lower()
    if threat != "low":
        return False, "threat-" + (threat or "unknown")
    isp = str(conn.get("isp") or "").lower()
    asn_org = str(conn.get("asn_org") or "").lower()
    if not isp or not asn_org:
        return False, "isp-or-asn-org-missing"
    isp_ok = any(term in isp for term in ISP_ALLOW)
    asn_ok = any(term in asn_org for term in ISP_ALLOW)
    if not (isp_ok and asn_ok):
        return False, "isp-or-asn-not-whitelisted"
    return True, "residential-isp"


def parse_rows(raw):
    lines = [line for line in raw.splitlines() if line and not line.startswith("*")]
    lines = [line[1:] if line.startswith("#") else line for line in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows, seen = [], set()
    for row in reader:
        if row.get("CountryShort") != "JP":
            continue
        host = str(row.get("HostName") or "")
        if host.lower().startswith("public-vpn"):
            continue
        ip = str(row.get("IP") or "")
        try:
            ipaddress.ip_address(ip)
            score = int(row.get("Score") or 0)
            speed = int(row.get("Speed") or 0)
            sessions = int(row.get("NumVpnSessions") or 0)
        except Exception:
            continue
        if ip in seen:
            continue
        seen.add(ip)
        rows.append((score, speed, sessions, row))
    rows.sort(key=lambda item: (-item[0], -item[1]))
    return rows[:MAX_CANDIDATES]


def parse_ovpn(encoded):
    cfg = base64.b64decode(encoded).decode("utf-8", errors="replace")
    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None
    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    proto = re.search(r"^proto\s+(\w+)", cfg, re.M)
    cipher = re.search(r"^cipher\s+(\S+)", cfg, re.M)
    auth = re.search(r"^auth\s+(\S+)", cfg, re.M)
    return {
        "server": remote.group(1) if remote else None,
        "port": int(remote.group(2)) if remote else 1194,
        "proto": proto.group(1).lower() if proto else "tcp",
        "cipher": cipher.group(1) if cipher else "AES-128-CBC",
        "auth": auth.group(1).upper() if auth else "SHA1",
        "ca": block("ca"), "cert": block("cert"), "key": block("key"),
    }


def safe_token(value):
    return bool(value) and bool(re.fullmatch(r"[A-Za-z0-9._:-]+", str(value)))


def clean_name(value):
    value = re.sub(r"[^A-Za-z0-9._-]", "-", str(value or "node"))
    return re.sub(r"-{2,}", "-", value).strip("-._")[:24] or "node"


def yaml_block(name, ovpn):
    lines = [
        '  - name: "' + name + '"',
        "    type: openvpn",
        "    server: " + ovpn["server"],
        "    port: " + str(ovpn["port"]),
        "    proto: " + ovpn["proto"],
        "    udp: " + ("true" if ovpn["proto"] == "udp" else "false"),
        '    username: "vpn"',
        '    password: "vpn"',
        "    cipher: " + ovpn["cipher"],
        "    data-ciphers: [" + ovpn["cipher"] + "]",
        "    data-ciphers-fallback: " + ovpn["cipher"],
        "    auth: " + ovpn["auth"],
        '    comp-lzo: "no"',
        "    ca: |",
    ]
    lines.extend("      " + line for line in ovpn["ca"].splitlines())
    if ovpn["cert"]:
        lines.append("    cert: |")
        lines.extend("      " + line for line in ovpn["cert"].splitlines())
    if ovpn["key"]:
        lines.append("    key: |")
        lines.extend("      " + line for line in ovpn["key"].splitlines())
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="site/vpngate-jp.yaml")
    parser.add_argument("--top-n", type=int, default=TOP_N)
    args = parser.parse_args()
    api_key = os.environ.get("IPWHO_API_KEY", "").strip()
    if not api_key:
        print("ERROR: IPWHO_API_KEY is required; refusing unverified nodes", file=sys.stderr)
        return 2
    raw = fetch(VPNGATE_URL).decode("utf-8", errors="replace")
    candidates = parse_rows(raw)
    if not candidates:
        print("ERROR: VPN Gate returned no JP candidates", file=sys.stderr)
        return 1
    cache = load_cache()
    accepted = []
    rejected = {}
    for score, speed, sessions, row in candidates:
        ip = row["IP"]
        try:
            data = lookup_ip(ip, api_key, cache)
            ok, reason = residential_jp(data)
            if not ok:
                rejected[reason] = rejected.get(reason, 0) + 1
                continue
            ovpn = parse_ovpn(row["OpenVPN_ConfigData_Base64"])
            if not ovpn["server"] or not ovpn["ca"]:
                rejected["invalid-openvpn"] = rejected.get("invalid-openvpn", 0) + 1
                continue
            if not all(safe_token(ovpn[k]) for k in ("server", "cipher", "auth")):
                rejected["unsafe-openvpn-field"] = rejected.get("unsafe-openvpn-field", 0) + 1
                continue
            accepted.append((score, speed, sessions, row, ovpn, data))
        except Exception as exc:
            print("WARN: reject %s: lookup/parse failed (%s)" % (ip, type(exc).__name__), file=sys.stderr)
            rejected["lookup-failed"] = rejected.get("lookup-failed", 0) + 1
    save_cache(cache)
    accepted.sort(key=lambda item: (-item[0], -item[1]))
    accepted = accepted[:args.top_n]
    if not accepted:
        print("ERROR: no verified Japanese residential ISP nodes; keeping old subscription", file=sys.stderr)
        print(json.dumps({"candidates": len(candidates), "accepted": 0, "rejected": rejected}, ensure_ascii=False))
        return 1

    proxies, names = [], []
    for index, item in enumerate(accepted, 1):
        score, speed, sessions, row, ovpn, data = item
        digest = hashlib.sha1((row["IP"] + row.get("HostName", "")).encode()).hexdigest()[:4]
        name = "JP-%02d-%s-%s" % (index, clean_name(row.get("HostName")), digest)
        names.append(name)
        proxies.append(yaml_block(name, ovpn))

    quoted = "\n".join('      - "' + name + '"' for name in names)
    yaml = """mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: redir-host
  nameserver:
    - https://1.1.1.1/dns-query#日本家宽
    - https://8.8.8.8/dns-query#日本家宽
proxies:
%s
proxy-groups:
  - name: "日本家宽"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    tolerance: 80
    lazy: false
    proxies:
%s
  - name: "节点选择"
    type: select
    proxies:
      - "日本家宽"
%s
rules:
  - MATCH,节点选择
""" % ("\n".join(proxies), quoted, quoted)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    tmp = args.out + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(yaml)
    os.replace(tmp, args.out)
    print(json.dumps({
        "country": "JP", "candidates": len(candidates), "accepted": len(names),
        "rejected": rejected, "out": args.out,
        "nodes": [{"name": item[3].get("HostName"), "ip": item[3]["IP"],
                   "isp": (item[5].get("connection") or {}).get("isp"),
                   "asn_org": (item[5].get("connection") or {}).get("asn_org")}
                  for item in accepted]
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
