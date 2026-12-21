# `codex账号` 状态卡与热切映射（按需加载）

> 触发时机：**仅**当用户发送 `codex账号` / `codex号` / `切codex账号` / `账号模式` 时加载；与通用新手引导和菜单热路径彻底隔离。
> **安全铁律**：零多余开场白；严禁展示明文 Token 或完整邮箱（脱敏标签如 `a***e@example.org`）；账号池配置独立存储，不写入技能偏好文件。

---

## 一、状态卡模板（触发后立即调用 `codex_accounts(action="status")` 并输出；直接按正常 Markdown 渲染输出下方正文，严禁外层再套 `markdown`/`text` 等任何代码块）

```markdown
# 🔑 Codex 无头账号管理

🎯 **当前使用模式**：**<模式 1（AiMaMi 账号池联动） / 模式 2（自建无头独立池）>** ｜ 5h 切号阈值：`<threshold_5h_percent>%`（默认 `5%`）

📊 **当前模式账号摘要**
- **活跃账号**：`<脱敏标签，如别名或 a***e@example.org>`
- **账号健康度**：`<可用数> / <总账号数>` 可用
- **剩余额度**：5h 剩余 `<XX%>` ｜ 周剩余 `<XX%>`
<仅模式 1 展示此 1 行：- **多开隔离槽位**：策略 `<auto / 锁定 slot-N / main>` ｜ 空闲 `<free_slots>/<total_slots>`；无有效隔离槽标明 `main 回退`，未知额度显示 `--`>
<仅模式 2 展示此 1 行：- **热投放目录**：`~/.gemini/codex-bridge-pool/imports/`（丢入凭证 JSON 自动导入）>

⚡ **一键操作（直接回复即可生效）**
- 回复 `1` → 热切到 **模式 1（AiMaMi 账号池联动）**
- 回复 `2` → 热切到 **模式 2（自建无头独立池）**
- 回复 `槽位 auto`（或 `槽位 slot-1` / `槽位 main`）→ 热切多开隔离槽位策略（仅模式 1 生效）
- 回复 `刷新` → 立即实时探测全部账号 5h / 周剩余额度
- 回复 `导入 <凭证路径>` → 导入单号 `auth.json` 或多号导出 JSON 到自建池
```

## 二、后续指令精确映射（执行后直接回显上方最新状态卡）

| 用户回复 | 调用 |
| :--- | :--- |
| `1` | `codex_accounts(action="set_mode", mode="1")` |
| `2` | `codex_accounts(action="set_mode", mode="2")` |
| `槽位 <auto|slot-N|main>` | `codex_accounts(action="configure", slot="<值>")` |
| `刷新` | `codex_accounts(action="probe")` |
| `导入 <凭证路径>` | `codex_accounts(action="import", path="<凭证路径>")` |