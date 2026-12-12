# 正交审查视角库与可选自动化中继（按需加载）

> 触发时机：① 审查垂直领域项目需要针对性红方维度时；② 启动时检测到 `codexBridge` 与/或 `opencodeBridge` MCP 工具时；③ 用户**显式要求**用本机异构 CLI 自动运行 Agent B 时。
> **默认与降级红线**：本技能对未安装 Codex / 未安装 OpenCode / 未配 MCP 的用户 100% 开箱即用；任意自动化通道未检测到、服务未启动或调用失败时，均**零报错无缝回退至默认手动复制三端模式**。
> **重试与降级例外（写入状态未知）**：仅当**确认请求未被受理**（如本地连接被拒、参数预检失败等请求明确未发出的情形）才允许重试或降级；凡请求已发出而未获确认、或连接中途断开的，一律按**受理状态未知**处理，**严禁自动重试或并发写入**（防重复写入冲突），须先核查终态，确认不了即暂停并向用户报备。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

阶段 1 可将对应类别名写入 `00-task.md` 的「正交视角标签」，使双端盲审在同一坐标系下发力（严禁写入具体源码线索）：

| 类别标签 | 红方重点深挖维度 | 典型 E1 只读验证方式 |
| :--- | :--- | :--- |
| **通用代码与后端** | 边界输入、空值/类型错配、并发竞态、状态机死锁/漏状态、事务一致性、资源/连接泄漏、错误吞没、性能复杂度退化 | 既有单测、静态类型检查、纯内存边界复现脚本 |
| **安全、运维与配置** | 鉴权绕过、提示注入/信任边界、密钥与 IP 脱敏漏报、路径穿越/符号链接越界、退出码语义漂移、超时/重试风暴、配置漂移 | 脱敏门禁回归集、只读语法/配置校验（如 `nginx -t` / `python -B` 纯内存探针） |
| **前端与交互体验** | 状态不同步/竞态覆写、事件与定时器内存泄漏、表单/模态框边界交互、XSS/HTML 注入、可访问性（a11y）、首屏/重渲染瓶颈 | 组件单测、`tsc --noEmit`、构建静态分析 |
| **Agent Skill 与提示词工程** | 上下文加载过载、规则重复漂移（违背 SSOT）、渐进披露黑洞、防谄媚/防幻觉退化、确定性校验缺失、跨 Agent 提示注入、退出/停止条件漏洞 | 文本体积与结构脚本度量、边界用例走查、内置脚本单测 |

---

## 二、通道 0（自动探测优先）：三端全自动 MCP 铁三角（反重力 A + `codexBridge` B + `opencodeBridge` 执行）

> **适用条件**：反重力同时挂载 `codexBridge`（`codex_info`/`codex_dispatch`/`codex_status`）与 `opencodeBridge`（`oc_list_models`/`oc_list_agents`/`oc_dispatch`/`oc_status`），且启动只读探针 `codex_info()` 与 `oc_list_models()` 均返回成功（**OpenCode 服务可达性仅以 `oc_list_models()` 判定**；`oc_list_agents()` 仅作显式只读 Agent 核对，其返回空数组不得误判为服务离线）。若任一服务离线或调用异常，自动降级至第三节或默认手动复制模式。

### 2.1 三端职责分工矩阵（严格隔离，绝不自写自审）

| 角色 | 载体 / MCP 工具 | 权限模式 | 核心职责 |
| :--- | :--- | :---: | :--- |
| **总控 & Agent A** | 反重力（Gemini） | **全程只读** | 建仓外任务单、独立盲审、去偏见交叉对抗、落盘终审方案、调度 OpenCode 执行、改后复审与最终结案 |
| **异构专家 Agent B** | 本机 Codex（`codexBridge`） | **强锁 `sandbox="read-only"`**（默认设计期 `xhigh` / 复验 `high`） | 设计期独立盲审与对抗、改后独立盲验与再对抗（全程零写码） |
| **代码执行端** | OpenCode 桌面端（`opencodeBridge`） | **`agent="build"`**（沿用默认 `variant="high"`） | 仅在 A+B 零纷争落盘 `final-plan.md` 后接单改代码、跑本地验证，以及按改后复验修正方案返工 |

### 2.2 全程无人值守直通 4 步状态机

> **分层推理强度默认锁定（防回退，严禁修改本机全局配置）**：Codex 设计期（R1 盲审 / R2+ 对抗）默认显式传 `reasoning_effort="xhigh"`（高危安全/逆向专项可由用户口头覆写 `"max"` 或 `"ultra"`）；Codex 改后复验（`verify-v{V}` 盲验与返工对抗）默认显式传 `reasoning_effort="high"`；OpenCode 改码（`agent="build"`）默认沿用本机 `variant="high"`（超大复杂重构按需口头覆写 `"xhigh"`）。

1. **阶段 1–2｜设计期双巨头真并行盲审与对抗（A ↔ `codexBridge` B）**：
   - **真异步并行 R1 盲审**：Agent A 探测基线、建好零泄题 `<EXCHANGE_DIR>/00-task.md` 后，**先调用** `codex_dispatch(directory="<TARGET_PROJECT>", sandbox="read-only", reasoning_effort="xhigh", task="<填实后的 R1 盲审提示词，要求直接返回完整 Markdown 正文>", wait_seconds=0)`（**必须省略 `session_id`** 强开新会话，后台立刻起跑并返回 `job_id`；默认锁定 `xhigh`，高危安全/逆向专项可由用户口头覆写 `"max"` 或 `"ultra"`）；
   - **同一时间**反重力 A 独立只读深审并落盘 `r1-agent-a.md`（物理上不可能泄题）；
   - A 落盘 `r1-agent-a.md` 后，再调用 `codex_status(job_id, wait_seconds=45)` 低频收卷至 `complete`，记录返回的 `session_id` 并由 A 检查防覆盖后以 UTF-8 无 BOM + LF 落盘为 `r1-agent-b.md`；
   - **去偏见核验与快速收敛**：Agent A 执行「先 B 后 A 去偏见核验 + 信任边界 + 防谄媚 + E1 铁证优先」。**仅当高/中危（或核心接口/架构项）存在单方独有、拟驳回或方案分歧时，才串行进入 R2+ 交叉对抗**（若双端对全部高/中危结论已一致且仅剩零星低优单方建议，直接带原编号归入 `final-plan.md` 非阻断备忘/不做项，**跳过 R2 直接定稿**）；需进 R2+ 时写 `r2-agent-a.md` 并复用同阶段 `session_id` 调用 `codex_dispatch(..., session_id="<codex_r1_session_id>", sandbox="read-only", reasoning_effort="xhigh", wait_seconds=45)` 循环收敛（默认 2 轮收口、遵循 R3 熔断），落盘 `<EXCHANGE_DIR>/final-plan.md`。
   - **跨账号 / 会话失效无缝续跑兜底**：R2+ 复用 `session_id` 时若因切换 Codex 账号或会话过期/被拒而报错失败，自动**省略 `session_id`** 新开只读会话，将 `00-task.md`（目标锚点）与本轮 `r{k}-agent-a.md`（已冻结索引 + 剩余争议项与源码定位）完整内联传入继续对抗，严禁中断或从 R1 重跑。
2. **阶段 3｜无人值守直通派单 OpenCode 改码（`opencodeBridge` `build`）**：
   - **「只审不改」快捷口令分流**：若用户当次口令含「只出结论 / 只审不改 / 仅审查不改码」等明确要求，`final-plan.md` 落盘后直接交付结论收口，**严禁调用 `opencodeBridge` 派单改码**；
   - 否则 `final-plan.md` 落盘且零纷争后，**无需等待人工中转**，Agent A 直接新开独立 OpenCode 会话（**省略 `session_id`**）派发实施任务（默认沿用本机 `build` 配置的 `variant="high"`，仅超大复杂重构由用户口头覆写 `"xhigh"`）：
     `oc_dispatch(directory="<TARGET_PROJECT>", agent="build", task="<实施指令：仅含 final-plan.md 路径、基线、审查范围、外科手术式约束、必跑验证清单、自测全绿硬门禁与结构化回执要求；自动派单不复用人工一键复制的套娃提示词区块>", wait_seconds=45)`；
   - **自测全绿硬门禁（防改坏源头止血）**：实施/修正指令必须硬性要求 OpenCode 在交卷前跑完约定的全部单测/语法/门禁并确保全绿；若因自身改动导致原有测试/检查失败，必须在同一次会话内当场修绿或回滚该项后再回执，严禁把挂测试的半成品丢进双端复验。
   - 记录返回的 OpenCode `exec_session_id`；如仍在运行则用 `oc_status(session_id="<exec_session_id>", wait_seconds=45)` 低频等待至终态（`lastAssistantReply` 为空属思考中，**严禁误调 `oc_interrupt`**）。
   - **派单失败与状态未知的区分**：仅当**确认请求未被受理**（如本地连接被拒、参数预检失败等 `oc_dispatch` 明确未发出请求的情形）才允许重试或降级手动模式；凡请求已发出而未返回 `exec_session_id`、或已返回后连接中断/状态查询不可用，均属**受理状态未知**——**严禁重复派发写入任务**（防并发写冲突），须先经 `oc_status` 确认终态，确认不了即暂停并向用户报备。
   - **OpenCode 干活期权限审批红线**：若 `oc_status`/`oc_permissions` 出现待批请求，**仅**对目标 `<TARGET_PROJECT>` 内的合法文件编辑与本地只读/测试命令调用 `oc_approve(..., decision="once")`；凡涉及目标项目外路径修改、破坏性删除、生产服务器/数据库操作、强制推送或不明外联命令，一律 `oc_approve(..., decision="reject")` 并立即暂停向用户报备。
3. **阶段 4｜改后双巨头真并行盲验与最多返工 1 次闭环（`<EXCHANGE_DIR>/verify-v{V}/`，`verify-v2` 封顶）**：
   - OpenCode 完成实施与自测后，Agent A 在 `<EXCHANGE_DIR>/verify-v{V}/` 写入 `00-task.md`（原样记入 OpenCode 改动文件清单、验证结果与改后最新 `audit_state.py baseline`）；
   - **先异步派 Codex（B）后台起跑**：必须**省略 `session_id` 强开全新只读会话**（严禁复用设计期会话防止脑补），先调用 `codex_dispatch(directory="<TARGET_PROJECT>", sandbox="read-only", reasoning_effort="high", task="<按模板第九节填实的改后盲验提示词：附改动文件清单，仅核验方案落地与新回归、仅聚焦改动文件及直接调用链、严禁全仓扩面与夹带 A 线索>", wait_seconds=0)`（改后复验默认锁定 `high`），立刻返回 `job_id` 后台开跑；
   - **同一时间反重力（A）独立只读盲验**：对照最新真实源码与终审方案聚焦验改（仅查方案落地与新回归，禁全仓扩面），落盘 `verify-v{V}/r1-agent-a.md`；
   - **低频收卷落盘 B**：A 落盘后再调用 `codex_status(job_id, wait_seconds=45)` 低频等至 `complete`，落盘为 `verify-v{V}/r1-agent-b.md` 并记录新的 `verify_codex_session_id`；
   - **双巨头汇总裁决（90 分务实放行 + 最多自动返工 1 次）**：
     - **P0 阻断定义（存在任意 1 项即不通过）**：核心合议方案漏改/阳奉阴违、真实主流程 Bug/崩溃、高危安全/脱敏漏报、既有单测/构建/核心保护点回归失败；
     - **0 P0 阻断 + 必跑验证全通过 + 综合 ≥ 90 分（含双端零问题）** → 落盘 `verify-v{V}/final-plan.md`（剩余非阻断低优/极罕见边角统一记入「剩余风险备忘」，不再返工），向用户交付最终逐项核销表与验证实证，**在整条回复最末尾单独一行强制输出 `✅✅✅已完成修改✅✅✅`**，正式结束！
     - **`verify-v1` 查出 P0 阻断项** → A 与 Codex(B) 在 `verify-v1/` 内复用 `verify_codex_session_id`（`reasoning_effort="high"`，跨账号/会话失效按步骤 1 兜底新开会话续跑）再次红蓝对抗收敛出修正方案 `verify-v1/final-plan.md` → 自动复用 OpenCode 的 `exec_session_id` 调用 `oc_dispatch(directory="<TARGET_PROJECT>", session_id="<exec_session_id>", agent="build", task="<按模板第七节填实的修正指令：仅含修正方案路径、基线、外科手术式约束、必跑验证清单、自测全绿硬门禁与结构化回执要求；自动派单不复用人工一键复制的套娃提示词区块>", wait_seconds=45)` 打回返工 → 改完进入 `verify-v2/` 终验；
     - **最多自动返工 1 次熔断（`verify-v2` 封顶）**：若 `verify-v2` 仍查出未解或新增 P0 阻断项（含改出更严重 Bug/新回归）或触发高危权限阻塞，**严格拦截不结案、严禁输出 `✅✅✅已完成修改✅✅✅`**，立刻停止自动派单，输出双边未决 P0 清单、当前变更快照与「继续补修 / 换思路 / 回滚」建议交用户人工拍板（仅在用户明确回复「再修一轮」等放行指令后才手动进入 `verify-v3`）。

### 2.3 低频等待与额度保护纪律
- **仅**在「设计期 R1 盲审」与「改后 `verify-v{V}` 盲验」并行起跑的首次 `codex_dispatch` 传 `wait_seconds=0` 放后台与反重力 A 同步并行；其余全部收卷（`codex_status`）、R2+ 交叉对抗（`codex_dispatch`）及 OpenCode 派单/等待（`oc_dispatch` / `oc_status`）均保持 `wait_seconds=45`（单次上限），单次未完成时放缓节奏复查，严禁 1–5 秒高频轮询消耗反重力预检额度。
- 不向 `oc_dispatch` 传 `origin_conversation_id` / `acceptance`（以桥接工具允许省略这两参数为前提），目的是保持对抗状态机完全由 Agent A 统一掌控。
- **互斥交付规则（与 `prompt-templates.md` 各模板一致）**：经 MCP 派发的 B 会话（`codex_dispatch`/`oc_dispatch` 只读任务）运行于只读/无写盘路径环境，必须在回复中直接返回完整 Markdown 正文，由 A 作为唯一写盘方检查防覆盖后落盘；「完成后仅回复一句」仅适用于 B 本地写盘成功的情形（手动通道），只读沙盒/MCP 中继模式的 B 严禁尝试写盘、也不得只回一句确认。

---

## 三、可选通道 A：半自动 MCP 审 + 主窗口改码（`codexBridge` 只读 B 或 `opencodeBridge` 只读 `plan` B）

> 适用条件：用户启动选单选择了**模式 2（半自动 MCP 审 + 主窗口改码）**，或环境仅挂载了 `codexBridge` 与 `opencodeBridge` 之一。
> - **若选 `codexBridge` 做只读 B**：设计期 R1 与改后 `verify-v{V}` 盲验同样采用**真异步并行**——A 建好 `00-task.md` 后先调用 `codex_dispatch(directory="<TARGET_PROJECT>", sandbox="read-only", reasoning_effort="<设计期 xhigh / 复验 high>", ..., wait_seconds=0)`（省略 `session_id` 强开新会话，后台起跑），**同一时间**反重力 A 独立只读落盘 `r1-agent-a.md`，再用 `codex_status(job_id, wait_seconds=45)` 低频收卷落盘 `r1-agent-b.md`；R2+ 交叉对抗复用同阶段 `session_id` 并传 `wait_seconds=45`（跨账号/会话失效按 2.2 节兜底新开会话续跑；推理强度锁定设计期 `xhigh`、改后复验 `high`，高危专项可由用户口头覆写 `"max"`/`"ultra"`）；遵循 2.2 节低优免打 R2、90 分务实放行及 R3 / 最多返工 1 次护栏；收敛落盘 `final-plan.md` 后**不派 OpenCode 改码**，直接按 `prompt-templates.md` 第六节在最下面吐出「**主窗口实施提示词**」由反重力主窗口改码（若用户口令含「只出结论 / 只审不改」则直接交付方案收口），改完再并行调 Codex 新开只读会话做双端复验；
> - **若选 `opencodeBridge` 做只读 B**：需本机 OpenCode 桌面端运行中；若未挂载或返回连接失败（如 `fetch failed`），立即提示 1 句并**无缝回退默认手动复制模式**。

### 3.1 必须同时满足的 5 条安全与防退化铁律

1. **强制只读 Agent，严禁默认 `build` 写代码**：`oc_dispatch` 默认 `agent="build"`（具备写权限）；单边模式下把 OpenCode 用作只读 Agent B 时，必须先用 `oc_list_agents()`（无参查全局完整列表，避免未在 OpenCode 打开过的目录返回空数组）核对只读主 Agent（通常为 `plan` 或自定义只读审校员），并在每次 `oc_dispatch` 中**显式传入 `agent: "<readonly_agent>"`**。若 `oc_list_agents()` 返回空数组，仅代表当前目录上下文暂无可选 Agent，不得据此误判服务离线（可达性以 `oc_list_models()` 为准）；单边只读 B 模式下更不得退回默认 `build` 写 Agent，应改走 `codexBridge` 或降级手动模式。
2. **禁止盲开写权限自动审批**：若 `oc_status` / `oc_permissions` 出现写文件或高危命令权限请求，一律使用 `oc_approve(session_id, request_id, decision="reject")` 拒绝，严禁在只读审查期放行改写 `<TARGET_PROJECT>`。
3. **跨阶段换会话 + 同阶段复会话（防锚定与脑补）**：
   - **R1 盲审**与**每次改后复验新轮次（`verify-v{V}`）**必须**省略 `session_id`**，强制创建全新独立 `[agy]` 会话；任务正文严格沿用 `prompt-templates.md` 零泄题模板。
   - **同阶段 R2/R3 交叉对抗**复用上一轮返回的 `session_id`；必要时先调 `oc_list_models()` 确认异构模型家族。
4. **不传 `origin_conversation_id` 与低频等待**：`oc_dispatch` 与 `oc_status` 均传 `wait_seconds: 45`；模型深度思考期间 `lastAssistantReply` 为空属正常，**严禁仅因回复为空调用 `oc_interrupt`**。
5. **原子落盘与防覆盖**：检查防覆盖护栏后以 UTF-8 无 BOM + LF 写入 `<EXCHANGE_DIR>/r{k}-agent-b.md`；收敛后默认在最下面吐出「**主窗口实施提示词**」由反重力主窗口改码。

### 3.2 标准调用顺序（单边只读 B 模式）

1. 探测与选型：先以 `oc_list_models()` 判定 OpenCode 服务可达并选定异构模型，再以 `oc_list_agents()`（无参确认全局完整列表）显式核对只读 Agent（如 `plan`）；`oc_list_agents()` 返回空数组不得误判为服务离线。
2. 派发 R1 或 `verify-v{V}` 盲验（**不传 `session_id`**）：`oc_dispatch(directory="<TARGET_PROJECT>", agent="plan", task="<填实后的盲审提示词>", wait_seconds=45)`。
3. 未完成时低频等待：`oc_status(session_id="<sessionId>", wait_seconds=45)`。
4. 同阶段 R2+ 交叉对抗（**复用同阶段 `session_id`**）：`oc_dispatch(directory="<TARGET_PROJECT>", session_id="<sessionId>", agent="plan", task="<填实后的 R2+ 对抗提示词>", wait_seconds=45)`。

---

## 四、可选通道 B：本机异构 CLI 隔离只读中继

仅当用户明确提出「帮我自动用本机 Codex / Claude / Gemini CLI 跑 Agent B」且检测到对应异构 CLI 可用时启用：

### 4.1 必须同时满足的 4 条安全前置

1. **严格异构**：不得用与当前 Agent A 同家族的 CLI 冒充异构对端（例如 Gemini 主窗优先调用 `claude` 或 `codex`）。
2. **上下文物理隔离**：以无历史会话、单次非交互模式（one-shot）调用，且工作目录仅指向 `<TARGET_PROJECT>`；R1 阶段**严禁**将 `<EXCHANGE_DIR>` 权限或已有文件内容传入子进程上下文（由子进程把 Markdown 正文输出到 stdout，再由主控脚本 UTF-8 无 BOM + LF 原子写盘为 `r1-agent-b.md`）。
3. **只读沙盒约束**：CLI 必须显式限定只读工具权限，绝不允许外部 CLI 在审查期直接改写 `<TARGET_PROJECT>`。
4. **超时与成本可控**：设置明确超时（如 `180–300s`），失败或未登录时立即告知用户并无缝回退至默认「跨窗口手动中继模式」。

### 4.2 参考调用骨架（统一受控 PowerShell 包装，stdout 捕获后由 Python 落盘）

> **统一受控 PowerShell 包装骨架（唯一入口）**：所有 CLI 调用一律套用以下包装——stdin 重定向填实提示词、工作目录显式限定 `<TARGET_PROJECT>`、超时立即 `throw` 中止（严禁超时后继续读输出）、按 PowerShell 版本区分杀进程树方式、**强制校验退出码为 0**（非零立即报错中止并回退手动中继，仅退出码 0 才读取输出）：
>
> ```powershell
> # <PROMPT_TMP_FILE> 位于 <EXCHANGE_DIR> 之外（防 R1 泄题）；超时建议 180–300s
> $p = Start-Process -FilePath "<CLI_EXE>" -ArgumentList @(<该 CLI 的只读参数表>) `
>   -WorkingDirectory "<TARGET_PROJECT>" `
>   -RedirectStandardInput "<PROMPT_TMP_FILE>" `
>   -RedirectStandardOutput "<STDOUT_TMP>" -RedirectStandardError "<STDERR_TMP>" `
>   -PassThru -NoNewWindow
> if (-not $p.WaitForExit(300000)) {
>   # 超时：立即强杀进程树并 throw 中止（PS7+ 用 $true 杀子进程树；PS5.1 无参 Kill 不保证杀树）
>   if ($PSVersionTable.PSVersion.Major -ge 7) { $p.Kill($true) }
>   else { taskkill /PID $p.Id /T /F | Out-Null }
>   throw "CLI timeout after 300s, process tree killed"
> }
> $p.WaitForExit()  # 确保 ExitCode 已落定
> if ($p.ExitCode -ne 0) {
>   # 非零退出：立即报错中止，回退「跨窗口手动中继模式」，严禁读取半截输出
>   throw "CLI exited with code $($p.ExitCode); fallback to manual relay"
> }
> # 仅退出码 0 才读取 stdout 并交由 Python 落盘
> Get-Content -Raw -Encoding UTF8 "<STDOUT_TMP>"
> ```

- **OpenAI Codex CLI（当 Agent A 为 Gemini / Claude 时）**：将填实的 R1/R2 提示词写入临时纯文本文件（位于 `<EXCHANGE_DIR>` 之外，避免 R1 泄题），包装参数表填入 `<CLI_EXE>`=`codex`、`<该 CLI 的只读参数表>`=`exec -s read-only --skip-git-repo-check`（新版 0.154+ 兼容；stdin 由包装的 `-RedirectStandardInput` 提供，无需管道）：
  ```powershell
  # 套用上方统一包装：Start-Process -FilePath "codex" -ArgumentList @("exec","-s","read-only","--skip-git-repo-check") ...
  ```
- **Claude Code CLI（当 Agent A 为 Gemini / Codex 时）**：包装参数表填入 `<CLI_EXE>`=`claude`、`<该 CLI 的只读参数表>`=`-p --allowedTools "Read,Grep,Glob"`（仅开放只读工具集；工作目录已由包装的 `-WorkingDirectory` 限定，无需 `--cwd`）：
  ```powershell
  # 套用上方统一包装：Start-Process -FilePath "claude" -ArgumentList @("-p","--allowedTools","Read,Grep,Glob") ...
  ```
- **Gemini CLI（当 Agent A 为 Claude / Codex 时）**：**默认不使用**——其无硬只读参数（已移除 `gemini -p ""` 裸命令示例）；若本机 gemini 版本经 `--help` 核对后确无硬只读参数（如 `--allowed-tools` 只读集），**严禁强行用于审查**，直接回退「跨窗口手动中继模式」。

> **只读 / 工作目录 / 超时前置**：三者均须显式将工作目录限定为 `<TARGET_PROJECT>` 且仅开放只读工具集（codex 用 `-s read-only`，claude 用 `--allowedTools` 只读集）；每次调用均须套用上方统一包装骨架（`-RedirectStandardInput` + `-WorkingDirectory` + `WaitForExit(timeout)` + 超时杀树 `throw` + `ExitCode -eq 0` 强校验），超时/失败/非零退出/未登录一律立即中止并降级手动中继。**gemini CLI 无硬只读能力时严禁调用其做审查，直接回退手动中继。**

> **落盘纪律**：捕获外部 CLI 的 stdout 后，使用 Python 3.9 兼容的独占创建写入 `<EXCHANGE_DIR>/r{k}-agent-b.md`：`with open(dest, "x", encoding="utf-8", newline="\n") as fh: fh.write(content)`（`"x"` 模式拒绝覆盖已存在文件，天然满足防覆盖护栏；禁用 `Path.write_text` 的 `newline` 关键字参数，该参数需 Python 3.10+）。如需原子可见发布：先写同目录临时文件并关闭，再以拒绝覆盖方式发布到目标名（严禁 `os.replace` 静默覆盖）；读取前须确认生产者已写完关闭。落盘后立刻删除 `<PROMPT_TMP_FILE>`。
