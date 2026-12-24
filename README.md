# Gemini 分流规则集 · Surge RULE-SET

Google Gemini / AI Studio / NotebookLM / Labs / Code Assist / Gemini CLI 全量域名分流规则集，按 Surge `RULE-SET` 文本格式编写，可直接被 Surge Mac / iOS 远程引用。

每日通过 GitHub Actions 从 [`v2fly/domain-list-community`](https://github.com/v2fly/domain-list-community)（`data/google-deepmind`）自动同步，并与 [`custom/extra-rules.list`](custom/extra-rules.list) 合并、去重、校验，仅在规则实际变更时提交更新。

## 覆盖范围

- **Gemini Web / App**：`gemini.google.com`、`gemini.google`、`gemini.gstatic.com`、`bard.google.com`、`geminiweb-pa.*`、`robinfrontend-pa.googleapis.com`
- **Google AI Studio / API**：`aistudio.google.com`、`ai.studio`、`makersuite.google.com`、`ai.google.dev`、`generativeai.google`、`generativelanguage.googleapis.com`、`alkali*-pa.clients*.google.com`
- **DeepMind / Labs / Flow / Gemma**：`deepmind.com`、`deepmind.google`、`labs.google`、`flow.google`、`aisandbox-pa.googleapis.com`、`gemma.ai`
- **NotebookLM / Jules / Opal / Stitch**：`notebooklm.google*`、`notebook.google*`、`jules.google*`、`opal.google*`、`stitch.withgoogle.com`
- **Gemini Code Assist / CLI**：`cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.googleapis.com`、`daily-cloudcode-pa.sandbox.googleapis.com`、`cloudaicompanion.googleapis.com`、`aicode.*`、`aida.googleapis.com`
- **Workspace AI 侧边栏与关联服务**：`appsgenaiserver-pa.*`、`antigravity*`、`g.ai`

> 内置宽泛域名安全拦截（黑名单），禁止 `google.com`、`googleapis.com`、`gstatic.com`、`youtube.com`、`gmail.com` 等通用域名混入，避免误伤普通 Google 服务。

## 用法

### 1. 策略组示例

```ini
[Proxy Group]
✨ Gemini = select, "🇺🇸 美国节点", "🇯🇵 日本节点", "🇨🇳 台湾节点", "🇸🇬 新加坡节点", "🇰🇷 韩国节点", no-alert=0, hidden=0
```

> 请勿选择中国大陆或香港节点（Gemini 地区限制会导致不可用）。

### 2. 远程引用（推荐）

在 Surge 配置 `[Rule]` **最前面**（必须置于 `YouTube`、`GlobalMedia`、`Proxy`、`ChinaMax` 之前）加入：

```ini
# Surge Mac（可选，按需保留；iOS 会自动忽略 PROCESS-NAME）
PROCESS-NAME,/Applications/Gemini.app/,"✨ Gemini"

# Mac / iOS 通用远程规则集（默认每日自动更新）
RULE-SET,https://raw.githubusercontent.com/jun9100/gemini-surge-rules/main/Gemini.list,"✨ Gemini"
```

如需在国内网络下走 CDN 镜像：

```ini
RULE-SET,https://cdn.jsdelivr.net/gh/jun9100/gemini-surge-rules@main/Gemini.list,"✨ Gemini"
```

## 自动同步与本地校验

GitHub Actions 工作流 `.github/workflows/sync-rules.yml` 每天 UTC `03:17` 自动运行：

1. 拉取上游 `data/google-deepmind` 并转换为 Surge `RULE-SET` 语法；
2. 过滤 `@cn`、`regexp:`、宽泛域名及未在白名单内的 `include:`；
3. 合并 `custom/extra-rules.list`，执行规范化、去重、后缀覆盖裁剪与稳定排序；
4. 运行离线单元测试与 `Gemini.list` 校验，仅在内容有变化时提交到 `main`。

本地命令：

```bash
# 从上游重新生成 Gemini.list
python3 scripts/sync_gemini_rules.py

# 离线校验 Gemini.list 格式与安全规则
python3 scripts/sync_gemini_rules.py --check

# 运行单元测试
python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
