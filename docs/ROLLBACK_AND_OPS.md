# CI 自动更新、五重门禁熔断与应急回滚手册

## 1. GitHub Actions 工作流总览

| 工作流 | 触发方式 | 最小权限 | 核心职责 |
| :--- | :--- | :--- | :--- |
| `.github/workflows/ci.yml` | PR / Push `main` | `contents: read` | 运行全量 `pytest`、离线构建、真实 `sing-box` 编译与五重门禁 |
| `.github/workflows/update-rules.yml` | 每日 `20:00 UTC`（北京时间 `04:00`）+ 手动 | `contents: write` | 拉取上游、对比上一 `stable` 基线执行五重门禁；全通则发版并原子更新 `stable` + 回调 AB Nexus；失败则中止发布、保护原 `stable` 并发 `P1_HIGH` 告警 |
| `.github/workflows/rollback.yml` | 手动 `workflow_dispatch` | `contents: write` | 下载历史版本、核验 `SHA256SUMS.txt` 与五重门禁、原子切换 `stable` 指针并回调 AB Nexus |

### 所需仓库变量与密钥（可选，均不暴露在代码库）
- Repository Variable `NEXUS_CI_REPORT_URL`：例如 `https://ab.080618.xyz/api/v1/rules/ci-report`
- Repository Variable `RULES_PUBLIC_LIST_BASE_URL`：例如 `https://ab.080618.xyz/rules/dist/shadowrocket/lists`
- Repository Secret `RULES_SYNC_TOKEN`：与 AB Nexus `.env` 中 `RULES_SYNC_TOKEN` 一致的独立高熵密钥（≥24 字符，严禁与其它 Token 复用）

## 2. 五重发布门禁

1. **零凭据扫描 (`secrets`)**：递归扫描全部文本、文件名与 `.srs` 二进制头，阻断任何节点 URI、私钥、Token 与符号链接。
2. **Schema 与重放一致性 (`schema`)**：重放类型化渲染器核验所有客户端产物字节哈希与 `manifest.json` / `SHA256SUMS.txt` 完全一致。
3. **条目波动熔断 (`fluctuation`)**：对比上一 `stable` 的 `manifest.json`，任一核心组条目数为空或单次跌幅超过 `30%` 立即熔断中止发布。
4. **跨组冲突审计 (`conflicts`)**：确认 `unexpected_conflicts == 0` 且 `conflict_audit.json` 与 IR 一致。
5. **黄金回归与真机核心校验 (`goldens` + `singbox`)**：通过全部 48 条黄金路由断言，并用真实 `sing-box 1.14` 校验全部 `.srs` 反编译一致性及 `sing-box check` 零警告通过。

## 3. 应急回滚操作

### 方式 A：GitHub Actions 公开稳定版回滚
1. 打开 GitHub 仓库 → **Actions** → **Rollback Stable Release** → **Run workflow**。
2. 填入待恢复的历史版本 Tag（如 `v2026.12.01-12`）与回滚原因。
3. 工作流自动验证该历史包的 `SHA256SUMS.txt` 与五重门禁，通过后原子覆写 `stable` Release，并上报 AB Nexus 记录审计事件。

### 方式 B：AB 数字空间控制面回滚（强制 TOTP 二次确认）
1. 登录 **AB 数字空间 (`/nexus/`)** → **分流规则** → **发布版本台账**。
2. 选择目标健康历史版本，点击 **回滚至此版**，输入 6 位 TOTP 动态码确认。
3. 如使用大阪融合栈 Caddy 本地镜像，在 Dagu 执行 `sync_ab_rules_mirror` 传入 `RELEASE_TAG=<target_version>` 即可原子同步静态镜像。
