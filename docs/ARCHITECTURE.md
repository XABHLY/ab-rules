# AB-Rules 系统架构与 AB 数字生态整合规范

## 1. 设计目标与隔离边界

AB-Rules 采用 **“公开通用基线（`ab-rules` + AB Space）与私有个人叠加层（AB 数字空间）物理分离”** 架构：

| 组件 | 职责边界 | 公开/私有属性 | 零节点凭据红线 |
| :--- | :--- | :--- | :--- |
| **AB-Rules (`ab-rules`)** | 上游规则采集、归一化、安全去重、冲突审计、Shadowrocket / v2rayN / sing-box 产物编译、五重门禁与自动回滚 CI | 完全公开 | 扫描器强制阻断任何 `vless://`/`vmess://`/`trojan://`/`hy2://`、私钥与订阅 URL |
| **AB Space (`/rules/`)** | 浅色和风项目展示页、一键复制/下载、使用文档与 Caddy `/rules/dist/*` 只读静态镜像 | 对外公开只读 | 仅托管公开通用规则，无管理写接口 |
| **AB 数字空间 (`ab-nexus`)** | 版本台账、CI 门禁状态监控、TOTP 一键回滚、私有校园网/Tailscale/自定义规则叠加、实时诊断台与私有合并订阅 | 私有控制面 | 三权隔离 Token（管理 JWT+TOTP / CI `RULES_SYNC_TOKEN` / 订阅 `RULES_SUB_TOKEN`），模型层拒绝节点凭据入库 |
| **ABMail (`AB-Mail`)** | 可选告警邮件归档与转发，支持 `alerts:ingest` 独立权限内部入箱 API 或标准 SMTP/Resend 收信 | 私有邮箱 | 仅接受最小权限 `alerts:ingest` Token，复用既有 D1 事务去重与 XSS 净化 |
| **丛雨 Bot (`congyu-bot-b1`)** | 预留默认关闭（`RULES_API_ENABLED=0`）的主人私聊只读命令 `/rules status|check|diag`；更新/异常通知复用 Nexus 既有 `congyu-outbox` | 私有（当前停用） | 零新增常驻服务，绝不回显 Token 或内网凭据 |

## 2. 规则优先级与安全去重算法

1. **确定性 16 组顺序（priority 8 → 95）**：`tailscale_direct (8)` → `lan_private (10)` → `tailscale_control (16)` → `campus_cn_edu (20)` → `reject_lite (30)` → `finance_cn (40)` → `finance_global (45)` → `ai_cn_direct (50)` → `ai_services (55)` → `dev_tools (60)` → `gaming_direct (65)` → `gaming_proxy (70)` → `streaming_cn (75)` → `streaming_global (80)` → `cn_direct (90)` → `gfw_proxy (95, 黑名单专用)` → `FINAL`。
2. **组内安全去重 (`ab_rules/dedup.py`)**：
   - 同组内存在 `DOMAIN-SUFFIX,example.com` 时，自动消除同组冗余 `DOMAIN,sub.example.com` 与 `DOMAIN-SUFFIX,a.example.com`；
   - 同组内 IPv4/IPv6 CIDR 经 `ipaddress.collapse_addresses` 自动归并相邻和包含网段；
   - **跨组例外严格保留**：绝不因低优先级父域存在而删除高优先级组的例外规则（如 `copilot.microsoft.com` 归 `AI-Stable`、`steamcontent.com` 归 `DIRECT`、`api.deepseek.com` 归 `DIRECT`）。
3. **跨组冲突审计 (`ab_rules/conflict.py`)**：
   - 区分 `expected_override`（高优覆盖低优子集或显式声明覆盖）与 `unexpected_conflict`（同优先级策略冲突或未声明的同值跨策略覆盖）；
   - 任何 `unexpected_conflict > 0` 在构建与五重门禁阶段直接阻断发布。

## 3. 上游开源源择优策略 (`config/sources.yaml`)

- **blackmatrix7/ios_rule_script**：提供细粒度业务域（OpenAI、Claude、GitHub、PayPal、Netflix、Steam 等），合入前自动过滤与高优先级自维护规则冲突的条目。
- **Loyalsoldier/v2ray-rules-dat**：提供中国大陆直连域名列表；广告列表仅作人工评审参考，不盲目全量导入以防误杀支付/登录。
- **SagerNet/sing-geosite & sing-geoip**：提供权威 CN IPv4/IPv6 网段与 sing-box 规则集底座（离线构建使用锁定快照 `rules/vendor/cn_ip.list`）。
- **n0de-sudo/Perfect-Rules**：借鉴其多客户端同源生成、高优例外置顶与防 DNS 泄漏设计原则。
