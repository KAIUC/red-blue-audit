# 本机异构 CLI 隔离只读中继（按需加载）

> 触发时机：**仅**当用户显式提出「帮我自动用本机 Codex / Claude CLI 跑 Agent B」且检测到对应异构 CLI 可用时加载。超时、非零退出或未登录一律立即中止并无缝回退默认手动中继模式。

---

## 一、必须同时满足的 4 条安全前置

1. **严格异构**：不得用与当前 Agent A 同家族的 CLI 冒充异构对端（例如 Gemini 主窗优先调用 `codex` 或 `claude`）。
2. **上下文物理隔离**：无历史会话单次非交互（one-shot）调用，工作目录限定 `<TARGET_PROJECT>`；R1 阶段临时提示词 `<PROMPT_TMP_FILE>` 必须位于 `<EXCHANGE_DIR>` 之外，严禁将 `<EXCHANGE_DIR>` 内容传入子进程。
3. **只读沙盒约束**：必须显式限定只读工具权限，绝不允许外部 CLI 改写 `<TARGET_PROJECT>`。
4. **超时与退出码硬门禁**：明确超时（`180–300s`），超时即杀进程树并 `throw`，**仅 `ExitCode -eq 0` 才读取 stdout**。

---

## 二、统一受控 PowerShell 包装骨架与参数表

```powershell
# <PROMPT_TMP_FILE> 位于 <EXCHANGE_DIR> 之外（防 R1 泄题）；超时 180–300s
$p = Start-Process -FilePath "<CLI_EXE>" -ArgumentList @(<该 CLI 只读参数表>) `
  -WorkingDirectory "<TARGET_PROJECT>" `
  -RedirectStandardInput "<PROMPT_TMP_FILE>" `
  -RedirectStandardOutput "<STDOUT_TMP>" -RedirectStandardError "<STDERR_TMP>" `
  -PassThru -NoNewWindow
if (-not $p.WaitForExit(300000)) {
  if ($PSVersionTable.PSVersion.Major -ge 7) { $p.Kill($true) }
  else { taskkill /PID $p.Id /T /F | Out-Null }
  throw "CLI timeout after 300s, process tree killed"
}
$p.WaitForExit()
if ($p.ExitCode -ne 0) {
  throw "CLI exited with code $($p.ExitCode); fallback to manual relay"
}
Get-Content -Raw -Encoding UTF8 "<STDOUT_TMP>"
```

- **OpenAI Codex CLI（当 Agent A 为 Gemini / Claude 时）**：`<CLI_EXE>`=`codex`，参数表 `@("exec","-s","read-only","--skip-git-repo-check")`。
- **Claude Code CLI（当 Agent A 为 Gemini / Codex 时）**：`<CLI_EXE>`=`claude`，参数表 `@("-p","--allowedTools","Read,Grep,Glob")`。
- **Gemini CLI（当 Agent A 为 Claude / Codex 时）**：**默认不使用**；若本机版本经 `--help` 核对确无硬只读参数，严禁用于审查，直接回退手动中继。

## 三、独占落盘纪律（Python 3.9 兼容）

捕获退出码为 0 的 stdout 后，使用 Python 独占创建写入 `<EXCHANGE_DIR>/r{k}-agent-b.md`（拒覆盖既有文件；禁用需 Python 3.10+ 的 `Path.write_text(..., newline=...)`）：

```python
with open(dest, "x", encoding="utf-8", newline="\n") as fh:
    fh.write(content.replace("\r\n", "\n").replace("\r", "\n"))
```

落盘后立即删除 `<PROMPT_TMP_FILE>`、`<STDOUT_TMP>` 与 `<STDERR_TMP>`。
