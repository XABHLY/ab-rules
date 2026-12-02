# AB Space `/rules/` 展示与下载页集成指南

本目录提供与 **AB Space (`XABHLY/abspace`)** 浅色和风 + 日夜切换风格完全统一的静态页面包，零后端依赖、零节点凭据、移动端 390px 与桌面端自适应。

## 包含文件

- `public/rules/index.html`：AB-Rules 项目展示、实时版本徽章、客户端下载/复制卡片、10 级分流矩阵、快速导入教程与 FAQ。
- `public/assets/css/rules.css`：严格复用 `visitor.css` 颜色变量 (`--ux-surface`, `--ux-ink`, `--ux-muted`, `--ux-border`, `--ux-wash`, `--ux-accent`) 与日夜主题。
- `public/assets/js/rules.js`：优先探测同域 `/rules/dist/manifest.json`（Caddy 静态镜像），无镜像时自动优雅回退至 `https://github.com/XABHLY/ab-rules/releases/download/stable/`。

## 合入 `XABHLY/abspace` 步骤

1. 将本目录下 `public/` 内的 3 个文件复制到 `abspace/public/` 对应路径。
2. 在 `abspace/public/index.html`（及需要展示主导航的固定页）导航栏加入：
   ```html
   <a href="/rules/">规则</a>
   ```
3. 在 `abspace/backend/seo-pages.json` 中追加 `/rules/` 页面条目，然后运行：
   ```bash
   python3 scripts/build_seo.py
   python3 scripts/check.py
   ```
4. 如部署在大阪融合栈（`ab-nexus/ops/osaka-fusion/`），`Caddyfile.osaka` 已配置 `/rules/dist/*` 静态镜像托管，配合 Dagu `sync_ab_rules_mirror` 剧本每日校验 SHA-256 原子同步，无需额外常驻服务。
