# AB-Rules · 智能网络分流系统

> 面向 **Shadowrocket** 与 **v2rayN（Xray 26.x / sing-box 1.14+）** 的精细化网络分流规则引擎，与 **AB Space**、**AB 数字空间（AB Nexus）**、**ABMail**、**丛雨 Bot** 低耦合整合。

## 核心特性

- **16 类精细场景与防风控稳定出口**：
  - Tailscale 内网（`100.64.0.0/10`、`fd7a:115c:a1e0::/48`、`*.ts.net`）与控制面/DERP 独立策略开关；
  - 通用校园网（`*.edu.cn`、知网/万方/高校镜像站直连），本校精确域名留在 AB 数字空间私有层动态叠加；
  - 轻量防误杀广告拦截（内置微信、支付宝、银行与 SSO 登录白名单保护）；
  - 国内金融直连 vs 海外金融固定稳定出口（`Finance-Stable`，禁 `url-test` 自动频切）；
  - 国际 AI 固定稳定出口（`AI-Stable`）vs 国内大模型直连例外（DeepSeek/Kimi/通义/智谱等）；
  - 开发工具与云平台（`DevTools`）、游戏商店代理 + 大文件下载 CDN 直连、国际/国内流媒体隔离。
- **多上游择优整合 + 安全去重与冲突审计**：
  - 择优整合 `blackmatrix7/ios_rule_script`、`Loyalsoldier/v2ray-rules-dat`、`SagerNet/sing-geosite & sing-geoip`，并融合 `n0de-sudo/Perfect-Rules` 的防 DNS 泄漏与同源编译理念；
  - 仅在同策略组内做父子域名去重与 CIDR 合并，严格保护跨策略高优例外不被吞并，每次构建产出 `dist/conflict_audit.json`。
- **严格防 DNS 泄漏**：
  - 国内阿里/腾讯 DoH、海外经代理走 Cloudflare/Google DoH；Tailscale 与校园网强制系统 DNS + `always-real-ip` + TUN 旁路；所有 IP/GeoIP 默认附加 `no-resolve`。
- **双核零弃用产物**：
  - **Shadowrocket**：多策略组稳定出口版 & 精简三出口版（白名单 / 黑名单，内联与远程 `RULE-SET`）+ 模块化 `.list`；
  - **v2rayN (Xray)**：原生可导入路由集 JSON（白/黑名单）、进阶多稳定出口模板与防泄漏 Xray DNS 模板；
  - **v2rayN (sing-box 1.14)**：headless v3 规则集 JSON、真实 `sing-box rule-set compile` 二进制 `.srs` 与经 `sing-box check` 零警告校验的现代配置模板。
- **GitHub Actions 五重门禁与异常回滚**：
  - 每日定时构建并通过五重门禁（零凭据扫描、全量 Schema/SHA-256 复验、>30% 规则数骤降熔断、零异常冲突、48 条黄金用例 + 真实 `sing-box` 校验）；
  - 任一门禁失败立即中止发布、保持上一健康 `stable` 指针不动，并回调 AB Nexus 触发 Bark / 可选 ABMail / 丛雨告警；支持 `rollback.yml` 与 AB Nexus（TOTP 确认）一键回滚。

## 快速开始（本地构建与验证）

```powershell
# 1. 离线确定性构建（传入本机 sing-box.exe 自动编译 .srs）
python -m ab_rules build --version v1.0.0 --singbox-bin "E:\v2rayN-windows-64-desktop\v2rayN-windows-64\bin\sing_box\sing-box.exe"

# 2. 运行五重门禁校验（含 48 条黄金回归用例与 sing-box check）
python -m ab_rules validate --dist-dir dist --baseline-manifest dist/manifest.json --singbox-bin "E:\v2rayN-windows-64-desktop\v2rayN-windows-64\bin\sing_box\sing-box.exe"

# 3. 命令行模拟诊断任意域名或 IP 的命中规则
python -m ab_rules match api.openai.com
python -m ab_rules match 100.64.0.5

# 4. 运行全量自动化测试
pytest -q tests
```

## 文档导航

- [系统架构与生态整合规范](docs/ARCHITECTURE.md)
- [Shadowrocket 导入与稳定出口配置指南](docs/SHADOWROCKET_GUIDE.md)
- [v2rayN（Xray 26.x / sing-box 1.14）导入指南](docs/V2RAYN_GUIDE.md)
- [防泄漏 DNS、校园网与 Tailscale 调优手册](docs/DNS_AND_CAMPUS_TAILSCALE.md)
- [CI 自动更新、门禁熔断与应急回滚运维手册](docs/ROLLBACK_AND_OPS.md)
- [AB Space 公开展示下载页集成包](integrations/ab-space/INSTALL.md)
