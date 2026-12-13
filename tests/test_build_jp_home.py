import importlib.util
import unittest

SPEC = importlib.util.spec_from_file_location(
    "build_jp_home", "scripts/build_jp_home.py"
)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def record(**overrides):
    value = {
        "location": {"country_code": "JP"},
        "connection": {
            "connection_type": "Cable/DSL",
            "asn_number": 2516,
            "isp": "NTT East",
            "asn_org": "NTT EAST",
        },
        "security": {"isVpn": False, "isTor": False, "isThreat": "low"},
    }
    for section, fields in overrides.items():
        value[section].update(fields)
    return value


class ResidentialFilterTests(unittest.TestCase):
    def test_accepts_whitelisted_japanese_fixed_broadband(self):
        self.assertEqual(MODULE.residential_jp(record()), (True, "residential-isp"))

    def test_rejects_non_japanese_ip(self):
        self.assertFalse(MODULE.residential_jp(record(location={"country_code": "US"}))[0])

    def test_rejects_mobile_network(self):
        self.assertFalse(MODULE.residential_jp(record(
            connection={"connection_type": "Cellular"}
        ))[0])

    def test_rejects_unknown_security_fields(self):
        self.assertFalse(MODULE.residential_jp(record(
            security={"isVpn": None}
        ))[0])

    def test_rejects_vpn_or_tor(self):
        self.assertFalse(MODULE.residential_jp(record(
            security={"isVpn": True}
        ))[0])
        self.assertFalse(MODULE.residential_jp(record(
            security={"isTor": True}
        ))[0])

    def test_rejects_non_low_threat(self):
        self.assertFalse(MODULE.residential_jp(record(
            security={"isThreat": "medium"}
        ))[0])

    def test_requires_isp_and_asn_allowlist(self):
        self.assertFalse(MODULE.residential_jp(record(
            connection={"isp": "Unknown ISP"}
        ))[0])
        self.assertFalse(MODULE.residential_jp(record(
            connection={"asn_org": "Unknown Network"}
        ))[0])

    def test_requires_asn_number(self):
        self.assertFalse(MODULE.residential_jp(record(
            connection={"asn_number": None}
        ))[0])


if __name__ == "__main__":
    unittest.main()
