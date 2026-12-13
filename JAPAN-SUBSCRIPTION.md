# 日本住宅宽带订阅

本方案只生成日本（JP）节点，不包含韩国、URnetwork、public-vpn 公共中继或机房补位。

## 筛选规则

- VPN Gate 国家字段必须为 JP，排除 public-vpn 公共中继。
- IPWho 查询必须成功；查询超时、额度耗尽、字段缺失或 API 异常均拒绝该节点。
- IP 地理位置必须为 JP，连接类型必须为 Cable/DSL。
- ISP / ASN 组织名称必须命中脚本内的日本固定宽带运营商白名单。
- VPN、Tor 或中高风险 IP 拒绝；OpenVPN 配置不完整或字段不安全也拒绝。
- 没有合格节点时任务失败，不覆盖上一次已发布的订阅。

ISP 白名单是基于第三方数据库的运营商识别，不等于对物理地址或实际家庭用户身份的证明。运营商可能同时承载企业线路；数据库也可能误分类。因此订阅只能称为“日本住宅 ISP 候选”，不能保证每个 IP 都是某户家庭独享线路。

## 一次性设置

1. 在 IPWho 注册免费 API Key（免费额度当前为每日 2,000 次查询）。
2. 打开仓库 Settings → Secrets and variables → Actions → New repository secret。
3. 名称填写 `IPWHO_API_KEY`，值填写刚获取的 API Key。
4. 打开 Settings → Pages，将 Build and deployment 的 Source 设为 GitHub Actions。
5. 将 `dev` 测试通过并合并到 `main` 后，在 Actions 中手动运行 **Refresh Japan residential VPN Gate subscription**。

API Key 只作为 GitHub Actions Secret 使用，不写入仓库、不输出到日志。

## 订阅地址

部署成功后固定地址为：

`https://zeroedx.github.io/vpngate-auto-sub/vpngate-jp.yaml`

GitHub Pages 首次启用并成功部署前，此地址不会可用。定时任务每 3 小时刷新一次；构建失败时不会发布空订阅，上一份已部署文件保持不变。
