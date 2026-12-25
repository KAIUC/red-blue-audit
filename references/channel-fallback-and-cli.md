# 低频通道、冷写码备选、定时器兜底与本机 CLI 中继（冷分片 · 按需加载）

> 触发时机：**仅**在需选用正交审查视角（第一节）、启用多目录并发或冷备选写码端（第二节）、走通道 A 半自动 MCP 审（第三节）、无信号文件需定时器穿插或桌面版权限心跳治理（第四节），或用户显式要求本机异构 CLI 隔离只读中继（第五节）时按需加载。全自动带任务直跑热路径严禁预读本文件；通用 2 秒探活、`executor.fallback_order` 与写入受理未知红线以 [`channel-mcp.md`](./channel-mcp.md) 文首为唯一权威。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

| 类别 | 红方重点深挖 | E1 只读验证 |
| :--- | :--- | :--- |
| **通用代码与后端** | 边界/空值/类型错配、并发竞态、状态机死锁/漏状态、事务一致性、资源泄漏、错误吞没 | 既有单测、静态检查、纯内存边界复现 |
| **安全、运维与配置** | 鉴权绕过、提示注入/信任边界、密钥/IP 脱敏漏报、路径穿越/外链逃逸、退出码语义漂移、超时风暴 | 脱敏门禁回归集、只读配置校验 |
| **前端与交互体验** | 状态不同步/竞态覆写、事件/定时器泄漏、表单/模态边界、XSS/HTML 注入、可访问性、重渲染瓶颈 | 组件单测、`tsc --noEmit`、构建静态分析 |
| **Agent Skill 与提示词工程** | 上下文过载、违背 SSOT、假渐进披露、防谄媚/回声室退化、确定性校验缺失、跨 Agent 提示注入 | 文本体积度量、边界走查、内置脚本单测 |

---

## 二、多目录并发写码与冷备选写码端细则（接 `channel-mcp.md` §2.3 第 2 项）

- **多目录并发写码**：针对默认 `2–3` 个无依赖独立 `WORKSPACE` 工作根，各起 1 个单根绑定任务（禁借 `add_dirs` 跨根合写或混入 `PUBLISH`），以 `wait_seconds=0` 并行异步派发并各自绑定独占回执（如 `<EXCHANGE_DIR>/exec-01-reply.md`、`exec-02-reply.md`）；任一批次失败严禁盲杀正常推进的兄弟批次，全部收卷后统一汇总处置；每次子批次派单/单批次收卷/异常排查必重打 4 行战况卡。
- **无头本地模型（如 35B 档）防 177K 高上下文发懵纪律**：① `task` 严禁复抄 `final-plan.md` 全文，仅传 `<=15` 行核心纪律与路径，要求写码端直接分段读 `final-plan.md`；② `>400` 行大文件严禁整读，按精确 `文件:行号` 切片读并优先 `apply_edits` 合批修改 + 精简单测输出；③ 涉及 `>=3` 个大文件时由总控按模块拆成 **2 次独立空白无头会话**依次改码后统一全量验证；④ 返工复用原会话若心跳 `token_usage >= 80K` 或出现 `raw_tool_text_warning`，**强制省略 `session_id` 新开空白会话定点修复**。
- **桌面版（降级/指定）**：省略 `session_id` 调 `oc_dispatch(directory, agent="build", task=..., wait_seconds=75)`；权限审批仅对 `<TARGET_PROJECT>` 内合法编辑与本地测试调 `oc_approve(..., decision="once")`，项目外写盘/破坏性删除/强推/不明外联一律 `reject` 并暂停报备。
- **`codexBridge` 写码端（指定）**：省略 `session_id` 调 `codex_dispatch(directory, sandbox="workspace-write", reasoning_effort="<按 2.2 配速表解析，必填禁省略>", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<精简指令 + 路径 + 硬红线自检表>", wait_seconds=75)`，未完用 `codex_status(job_id, wait_seconds=75)` 收卷；定点返工复用写码 `session_id`（若同时任审查 B，阶段 4 必省略 `session_id` 重开新只读会话并切槽隔离）。
- **`cli` / `manual` 写码端路由**：`cli` 仅在获授权限定目标项目范围时按本文件第五节边界隔离执行；`manual`（及 `main_window`）转 [`templates-manual-handoff.md`](./templates-manual-handoff.md) 输出主窗/外部改码提示词，绝不自动写盘。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码

- **选用 `codexBridge` 只读 B**：复用 `channel-mcp.md` 2.2 分层与 2.3 并行，落盘 `final-plan.md` 后转 [`templates-manual-handoff.md`](./templates-manual-handoff.md) 输出主窗口提示词（「只审不改」直接结案）。
- **选用 OpenCode 只读 `plan` B（无头优先，`wait_seconds=0` 真并行）**：优先 `och_info(check_backend=True)`/`och_dispatch(directory, agent="plan", variant="<按 2.2 解析档，必填禁省略>", wait_seconds=0)` + `och_status(job_id, wait_seconds=75)`；无头不可用时降级 `oc_list_models(directory)`+`oc_list_agents()`+`oc_dispatch(directory, agent="plan", variant="<按 2.2 解析档，遇 max 静态折返 xhigh>", wait_seconds=0)`+`oc_status(session_id, wait_seconds=75)`，严禁退回 `build` 代理做审查。R1 与每次 `verify-v{V}` 省略 `session_id`，同阶段 R2+ 复用 `session_id`；审查期遇任何写文件或高危命令权限请求一律拒绝。
- **选用 `dshHeadlessBridge` 只读 B（无头 DeepSeek Harness，`wait_seconds=0` 真并行）**：`dsh_info(check_backend=True)`/`dsh_dispatch(directory, permission_mode="read-only", reasoning_effort="<按 2.2 解析档，必填禁省略；传入 medium 实际映射 high>", reply_file=..., wait_seconds=0)` + `dsh_status(job_id, wait_seconds=75)`；严禁在审查期改用 `workspace-write`。R1 与每次 `verify-v{V}` 省略 `session_id`，同阶段 R2+ 复用 `session_id`。

### 3.1 四桥能力对照表（推理档 / 只读沙盒 / 信号文件 / 字段能力）

| 桥接通道 | 探活与派单/收卷工具 | 推理档传参与 `max` 支持 | 只读沙盒 / 写码模式 | 信号文件与 `wait_signals.py` 兼容 | 关键字段与回执能力 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`codexBridge`** | `codex_info(check_backend=True)`（首派只读 B 免单独 2 秒探活）；`codex_dispatch` / `codex_status(job_id)` | 必传 `reasoning_effort`（`low`/`medium`/`high`/`xhigh`/`max`，禁省防回退 `ultra`）；原生放行 `max` | 只读：`sandbox="read-only"`；写码：`sandbox="workspace-write"` | `cdx-<job_id>.signal.json`（支持大小写字母与连字符 `job_id` 及 UTF-8 BOM），原生支持 `wait_signals.py` 秒级唤醒 | `job_id`、`session_id`、`reply_file` 完成态原子落盘、`signal_file`、`backend_probe` |
| **`dshHeadlessBridge`** | `dsh_info(check_backend=True)`（2 秒纯只读探活）；`dsh_dispatch` / `dsh_status(job_id)` | 必传 `reasoning_effort`（`low`/`medium`/`high`/`xhigh`/`max`，禁省防回退 `ultra`）；原生放行 `max`；外部传入 `medium` 实际映射 `high`（须明示双档） | 只读：`permission_mode="read-only"`；写码：`permission_mode="workspace-write"` | `dsh-<job_id>.signal.json`（支持大小写字母与连字符 `job_id` 及 UTF-8 BOM），原生支持 `wait_signals.py` 秒级唤醒 | `job_id`、`session_id`、`reply_file` 完成态原子落盘、`signal_file`、`backend_probe`、`event_count` / `tool_call_count` |
| **`opencodeHeadlessBridge`** | `och_info(check_backend=True)`（2 秒纯只读探活）；`och_dispatch` / `och_status(job_id)` | 必传 `variant`（`low`/`medium`/`high`/`xhigh`/`max`，禁省防回退 `ultra`）；原生放行 `max` | 只读：`agent="plan"`（必传 `directory`）；写码：`agent="build"` | `och-<job_id>.signal.json`（支持大小写字母与连字符 `job_id` 及 UTF-8 BOM），原生支持 `wait_signals.py` 秒级唤醒 | `job_id`、`session_id`、`signal_file`、`backend_probe`、`token_usage`、`raw_tool_text_warning`（未提供 `reply_file` 时由 A 独占落盘） |
| **`opencodeBridge`**（桌面版） | `oc_list_models(directory)` + `oc_list_agents()`；`oc_dispatch` / `oc_status(session_id)` / `oc_permissions` / `oc_approve` | `variant`（未确认支持 `max`，派单前第 1 层静态折返 `xhigh`） | 只读：`agent="plan"`（写盘/高危权限一律 `reject`）；写码：`agent="build"`（仅项目内合法编辑 `once` 放行） | 无标准信号文件，走本文件第四节低频 `wait_seconds=75` + `120–180s` 定时器穿插兜底 | 以 `session_id` 跟踪，含 `pendingPermissions` 权限审批流；不支持自动回调与直写 `reply_file` |

---

## 四、低频等待定时器兜底与桌面版审批心跳（接 `channel-mcp.md` 第四节）

1. **低频等待与定时器穿插（无信号文件/旧桥/无后台唤醒兜底）**：保持两桥 `MAX_WAIT_SECONDS=75` 上限不变；R1、`verify-v{V}` 与多目录并发写码首派统一用 `wait_seconds=0`，禁高频轮询；首次 `*_status(wait_seconds=75)` 探明正常推进（事件/工具数递增且无待审批权限）后，穿插 `120–180s` 定时器（如 `schedule`）唤醒再查，唤醒后优先 `*_status(wait_seconds=0)` 快照不叠加 75s（无定时器回退低频 `wait_seconds=75`；桌面版待审批或零进展告警时不拉长；每阶段仅保留 1 个有效唤醒，收卷即取消）；回复为空属思考中，严禁仅因空误调 `interrupt`。
2. **进展心跳与权限优先**：每次检查优先处置 `pendingPermissions`（桌面版 `oc_permissions`）；跟踪 `event_count`/`tool_call_count`/最近进展时间，连续 180–240s 零进展先查终态/错误/权限再决策不盲杀；设计期单轮 `>12` 分钟或复验单轮 `>8` 分钟主动同步进展与 `/compact` 水位；写入受理状态未知禁重派。

---

## 五、通道 B：本机异构 CLI 隔离只读中继

> 触发时机：**仅**当用户显式提出「帮我自动用本机 Codex / Claude CLI 跑 Agent B」且检测到对应异构 CLI 可用时启用。超时、非零退出或未登录一律立即中止并无缝回退默认手动中继模式。

### 5.1 必须同时满足的 4 条安全前置

1. **严格异构**：不得用与当前 Agent A 同家族的 CLI 冒充异构对端（例如 Gemini 主窗优先调用 `codex` 或 `claude`）。
2. **上下文物理隔离**：无历史会话单次非交互（one-shot）调用，工作目录限定 `<TARGET_PROJECT>`；R1 阶段临时提示词 `<PROMPT_TMP_FILE>` 必须位于 `<EXCHANGE_DIR>` 之外，严禁将 `<EXCHANGE_DIR>` 内容传入子进程。
3. **只读沙盒约束**：必须显式限定只读工具权限，绝不允许外部 CLI 改写 `<TARGET_PROJECT>`。
4. **超时与退出码硬门禁**：明确超时（`180–300s`），超时即杀进程树并 `throw`，**仅 `ExitCode -eq 0` 才读取 stdout**。

### 5.2 统一受控 PowerShell 包装骨架与参数表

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
- **PowerShell/POSIX 说明**：进程树强杀按 PS 版本分流（7+ 用 `$p.Kill($true)`，5.1 用 `taskkill /T /F`）；POSIX shell 下同样须满足 4 项安全前置（one-shot、超时杀进程、只读参数表、仅退出码 0 读 stdout）；PowerShell 5.1 禁 `>`/`Set-Content -Encoding UTF8` 写文件。

### 5.3 独占落盘纪律（Python 3.9 兼容）

捕获退出码为 0 的 stdout 后，使用 Python 独占创建写入 `<EXCHANGE_DIR>/r{k}-agent-b.md`（拒覆盖既有文件；禁用需 Python 3.10+ 的 `Path.write_text(..., newline=...)`）：

```python
with open(dest, "x", encoding="utf-8", newline="\n") as fh:
    fh.write(content.replace("\r\n", "\n").replace("\r", "\n"))
```

落盘后立即删除 `<PROMPT_TMP_FILE>`、`<STDOUT_TMP>` 与 `<STDERR_TMP>`。
