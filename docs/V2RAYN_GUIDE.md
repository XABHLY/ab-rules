# v2rayN（Xray 26.x / sing-box 1.14+）导入指南

AB-Rules 针对本机 Windows **v2rayN** 同时内置的 **Xray** 与 **sing-box 1.14** 双内核提供原生产物。

## 1. Xray 核心（开箱即用路由导入）

产物位置：`dist/v2rayn/xray/`

1. 打开 **v2rayN** → 顶部 **设置** → **路由设置**。
2. 点击 **新增规则集**（或 **导入规则集**），选择以下文件之一导入：
   - `ab-rules-v2rayn-whitelist.json`（推荐：白名单优先，直接映射到 v2rayN 内建 `direct` / `proxy` / `block`）
   - `ab-rules-v2rayn-blacklist.json`（黑名单兜底直连）
   - 仅需粘贴纯规则数组时，可使用 `ab-rules-v2rayn-whitelist-rules.json`。
3. 保存并勾选启用该路由集。
4. **防泄漏 DNS 配置**：打开 v2rayN → **设置** → **DNS 设置** → 参考 `ab-rules-xray-dns.json` 配置国内阿里/腾讯加密 DNS 与海外 `1.1.1.1` DoH，并确保 `*.ts.net`、`*.edu.cn` 与 `localhost` 走本机系统 DNS。
5. **进阶多出口用户**：若你在 v2rayN 配置了多个落地出站，可参考 `ab-rules-v2rayn-multi-egress.json` 与 `MULTI-EGRESS.txt` 将 `ai-stable`、`finance-stable`、`devtools`、`gaming`、`streaming` 绑定至不同固定节点。

## 2. sing-box 1.14+ 核心（现代 `.srs` 规则集）

产物位置：`dist/v2rayn/sing-box/`

> sing-box 1.12+ 已废弃旧版 `geosite`/`geoip` 路由字段与旧 `block`/`dns` 出站，sing-box 1.14+ 亦已废弃 `independent_cache`。AB-Rules 产物经本机真实 `sing-box 1.14.6 check` 校验 **0 警告通过**。

1. **使用二进制 `.srs` 规则集**：
   - 将 `dist/v2rayn/sing-box/srs/*.srs` 复制到 v2rayN 的 `bin\srss\` 目录（或通过 `v2rayn-singbox-ruleset-manifest.json` 在 v2rayN 自定义 sing-box rule-set 面板导入）。
2. **完整 sing-box 1.14 配置参考**：
   - `ab-rules-singbox-1.14-whitelist.json` / `blacklist.json` 展示了完整的 `action: sniff / hijack-dns / route / reject`、`rule_set` v3 与现代分流 DNS 结构。
   - 其中的 `proxy` 出站为本机回环占位符（`127.0.0.1:10808`），**不含任何真实节点凭据**；实际使用时请由 v2rayN 接管出站或替换为你本机受保护的出站块。
