# Shadowrocket 导入与稳定出口配置指南

## 1. 选择适合你的配置文件

`dist/shadowrocket/` 提供四类核心配置（均附带 `-remote.conf` 远程 `RULE-SET` 变体，全部不含任何节点凭据）：

| 文件名 | 适用场景 |
| :--- | :--- |
| `ab-rules-sr-grouped-whitelist.conf`（推荐） | **白名单优先 + 精细稳定出口**：AI、海外金融、开发、游戏、流媒体独立策略组，国内/校园/Tailscale 直连，其余兜底代理。 |
| `ab-rules-sr-lite-whitelist.conf` | **极简三出口 + 白名单**：仅有 `PROXY` / `DIRECT` / `REJECT`，适合单台自建 VPS 或习惯主页手动选单一节点。 |
| `ab-rules-sr-grouped-blacklist.conf` | **黑名单兜底直连 + 精细策略组**：仅明确命中的海外/AI/开发/流媒体规则走代理，其余默认直连。 |
| `ab-rules-sr-lite-blacklist.conf` | **极简三出口 + 黑名单**：最轻量，仅代理明确海外规则。 |

## 2. 一键导入步骤

1. 打开 **AB Space `/rules/`** 公开页（或私有合并订阅链接来自 **AB 数字空间 `/nexus/` → 分流规则**），复制目标 `.conf` 链接。
2. 在 iOS 打开 **Shadowrocket** → 底部 **配置** → 右上角 **+** → 粘贴 URL → 点击 **下载**。
3. 在「远程文件」中点选刚下载的配置 → 点击 **使用配置**。
4. 若使用 `grouped` 多策略组版，请进入策略组完成首次出口绑定：
   - **🤖 AI-Stable**：手动固定选择一个纯净低风控地区节点（如美国/日本/新加坡住宅或高质量 VPS），**不要改为 `url-test` 自动测速切换**。
   - **💳 Finance-Stable**：手动固定选择常用地区节点（或按需直连），避免 PayPal / Stripe / 银行因 IP 频切触发风控。
   - **🛠️ DevTools / 🎮 Gaming / 🎬 Streaming / 🚀 Proxy-Default**：按个人节点带宽与解锁情况自由指定。

## 3. 叠加个人校园网与自定义规则

公开 `.conf` 不含真实校名或个人私有服务域名。如需在 Shadowrocket 中自动叠加本校教务/图书馆直连域或个人覆写规则：
1. 登录 **AB 数字空间 (`/nexus/`)** → **分流规则**，填写本校精确域名、CIDR 与自定义规则；
2. 经 TOTP 确认生成/轮换独立只读订阅 Token (`RULES_SUB_TOKEN`)；
3. 复制 `sr-grouped-whitelist` 私有订阅地址并导入 Shadowrocket（仅合并规则，绝不含任何节点信息）。
