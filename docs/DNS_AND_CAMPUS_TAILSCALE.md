# 防泄漏 DNS、校园网与 Tailscale 调优手册

## 1. 为什么采用三级 DNS 分流？

| 流量类别 | 解析通道 | 设计目的 |
| :--- | :--- | :--- |
| **局域网 / Tailscale / 校园网** | 本机 `system` / `local` DNS + `always-real-ip` + TUN 旁路 | 确保校园网认证门户、内网教务系统与 Tailscale MagicDNS (`*.ts.net`) 返回真实内网 IP，杜绝 FakeIP 劫持失联。 |
| **中国大陆与国内直连服务** | 阿里 DoH (`dns.alidns.com`) / 腾讯 DoH (`doh.pub`)，引导 IP `223.5.5.5` / `119.29.29.29` | 获得精准国内 CDN 调度（B站、游戏下载 CDN、电商、国内银行不绕远路）。 |
| **海外与代理命中域名** | 经代理出站走 Cloudflare (`1.1.1.1`) / Google (`8.8.8.8`) DoH | 彻底消除本地 DNS 污染与 DNS 泄漏。 |

## 2. `no-resolve` 原则

所有 `IP-CIDR`、`IP-CIDR6` 与 `GEOIP,CN` 规则均强制附加 `no-resolve`：客户端优先完成域名规则匹配，仅当连接本身是纯 IP 或域名规则未命中进入兜底阶段时才评估 IP 规则，避免海外域名在本地提前触发明文 DNS 解析。

## 3. Tailscale 控制面策略切换

- **数据面（始终 `DIRECT`）**：`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net` 始终直连并加入 `skip-proxy` / `tun-excluded-routes`。
- **控制面与 DERP 中继（可切换）**：默认 `DIRECT`（`login.tailscale.com`、`controlplane.tailscale.com`、`log.tailscale.io` 等）。如果所在校园网阻断 UDP 或海外 DERP 中继握手缓慢，可在：
  - `ab-rules` 的 `config/sources.yaml` 中将 `tailscale_control_policy` 设为 `PROXY` 重新构建，或
  - 直接在 **AB 数字空间 (`/nexus/`) → 分流规则 → 私有分流策略** 中一键切换为 `PROXY` 并刷新私有订阅。

## 4. 校园网排障清单

1. **校园网认证弹窗打不开**：确认认证页域名已加入 AB Nexus 私有「校园网域名」与「额外 `always-real-ip`」列表，且内网网段（如 `10.x.0.0/16`）在 `tun-excluded-routes` 中。
2. **访问校内资源走了代理**：使用 **AB 数字空间 → 规则命中模拟器**（或未来启用丛雨 Bot 后的 `/rules diag <域名>`）检查命中层级，若未命中 `campus_cn_edu` 则添加至私有校园网域名列表即可。
