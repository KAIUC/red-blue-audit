# MCP 自动化通道协议与正交审查视角库（按需加载）

> 触发时机：选定模式 1/2，或需为 `00-task.md` 标注正交视角标签，或用户显式要求本机异构 CLI 隔离只读中继（见第五节）。
> **默认降级、2 秒探活与写入状态未知红线**：切换或降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`；超时或 `reachable=false` 直接跳过，探活全程纯只读、零账号刷新副作用，严禁把「已安装」当「可用」；缺少 `backend_probe` 返回时不得认定后端已可用）；严格按 `executor.fallback_order` 顺序执行（默认空数组 `[]` 才沿用默认降级链：无头写码 → 桌面版写码 → 模式 2 主窗口改码 → 纯手动），遇 `pause` 或备胎耗尽立即暂停报备请用户拍板，**严禁静默切到列表外工具/模型，严禁自动解锁模式 4 `current_window`**。任意 MCP/后端离线或请求**明确未被受理**（连接被拒、参数预检失败未建会话）时才允许按上述顺序降级并明确提示；凡**写入请求已发出但未获确认、超时、中途断连或回执失败**，一律按受理状态未知处理，**严禁自动重试、严禁切换备胎重派**，须先查状态确认终态，确认不了即暂停报备。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

| 类别 | 红方重点深挖 | E1 只读验证 |
| :--- | :--- | :--- |
| **通用代码与后端** | 边界/空值/类型错配、并发竞态、状态机死锁/漏状态、事务一致性、资源泄漏、错误吞没 | 既有单测、静态检查、纯内存边界复现 |
| **安全、运维与配置** | 鉴权绕过、提示注入/信任边界、密钥/IP 脱敏漏报、路径穿越/外链逃逸、退出码语义漂移、超时风暴 | 脱敏门禁回归集、只读配置校验 |
| **前端与交互体验** | 状态不同步/竞态覆写、事件/定时器泄漏、表单/模态边界、XSS/HTML 注入、可访问性、重渲染瓶颈 | 组件单测、`tsc --noEmit`、构建静态分析 |
| **Agent Skill 与提示词工程** | 上下文过载、违背 SSOT、假渐进披露、防谄媚/回声室退化、确定性校验缺失、跨 Agent 提示注入 | 文本体积度量、边界走查、内置脚本单测 |

---

## 二、通道 0：三端全自动 MCP 铁三角（A 只读 + 异构 B 只读 + 无头优先写码端）

### 2.1 探测优先级与三角色自由搭配防呆（不强拦、只提醒 + 强隔离）
- **只读审查 B 探测**：`codex_info(check_backend=True)` 判 `codexBridge` 在线；无 Codex 或偏好指定时可选 `dshHeadlessBridge`（`dsh_info(check_backend=True)` + `permission_mode="read-only"`）或 `opencodeHeadlessBridge`/`opencodeBridge`（`och_info(check_backend=True)`/`oc_list_models(directory)` + `agent="plan"`，务必传 `directory`）。缺少 `backend_probe` 返回时不得认定后端已可用。**「只审不改」且审查 B 在线时跳过写码端探测。**
- **写码执行端探测（9 项全开放、无头优先、受控备胎）**：首选无头 `opencodeHeadlessBridge`（`och_info(check_backend=True)` 探可达）或无头 `dshHeadlessBridge`（`dsh_info(check_backend=True)` 探可达），次选桌面 `opencodeBridge`（`oc_list_models(directory)`），亦可偏好指定 `codexBridge`（写码沙盒）、`cli`、`main_window`、`self_subagent`、`current_window` 或 `manual`。切换/降级前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`，超时或 `reachable=false` 直接跳过，零账号刷新副作用；缺少 `backend_probe` 返回时不得认定后端已可用）；配置了非空 `executor.fallback_order` 时严格按列表顺序依次探活执行，遇 `pause` 或耗尽即暂停报备，严禁静默切出列表或自动解锁模式 4（`current_window` 须当次批准）；未配置（空数组 `[]`）才沿用默认降级链（无头 → 桌面 → 主窗口提示词），且同样受 2 秒探活门禁约束。写码端仅正向绑定 `<TARGET_PROJECT>` 单项目根，严禁借扩大 `add_dirs` 把仓外发布目录并入沙箱；多目录并发写码仅限 §2.3 第 2 项的无依赖独立 `WORKSPACE` 工作根，每根各起 1 个单根绑定任务，严禁借 `add_dirs` 跨根合写或混入 `PUBLISH`。
- **三角色防呆（规则以 `SKILL.md` 红线 2 为唯一权威，此处只列 MCP 侧执行细节）**：外派 A 必须带硬只读锁（`sandbox="read-only"`/`agent="plan"`/只读工具集）；无硬只读锁工具拦阻提醒；同源组合温和提醒不强拦，但强制阶段 4 省略 `session_id` 重开全新只读会话兜底；预设 `reviewer_a.model` 与当前窗口不一致时开审前提醒 1 句。
- **后台子代理 Agent A 兼顾主窗协议（`reviewer_a.tool="subagent"`）**：① **前情客观透传**：建单时主窗将本窗已与用户拍板的业务约束、边界与忌讳项提炼为 3–6 条客观要点写入 `00-task.md`「用户已确认背景与硬约束」（仅记用户硬要求、严禁夹带主窗诊断猜测，同步透传 A 与 B 防审偏）；② **继承强模型只读并行**：调用后台只读子代理（默认 `Model="inherit"` 继承主窗同级强模型、禁降弱模型、严守只读），与 B 同步起跑并在 `r1-agent-a.md` 落盘前绝不互读；③ **带证交卷免重读**：A 对每条高/中危须附精确 `文件:行号` 及 3–8 行关键源码或实测摘录；阶段 2 合议时双端一致免重读直采，仅真硬红线分歧由主窗按精确行号点读裁决。
- **配置继承与按任务自动升降**：`user.json` 中 `reviewer_b.r1_effort`/`r2_effort` **留空（`source="default"`）时默认按下方 2.2 分档表随任务轻重自动升降**（无高危风险的小改/文档/单模块/常规提示词或前端调整落 `medium`、跨模块核心业务逻辑用 `high`、仅涉及安全/凭据/并发锁/复杂架构或二轮硬红线实质分歧升 `xhigh`）；仅显式锁定非空档位（`source="user-pref:..."`）时才固定透传；**自动升降解析出目标档位后，调 `codex_dispatch` 必须显式传入 `reasoning_effort`，严禁省略导致静默回退本机全局默认 `ultra`**；其余字段空值继承工具默认、非空值原样透传，勿回写工具默认。
- **工具状态与热路径**：区分「已安装 / 后端已验可用 / 后端未测 / 忙碌 / 离线」；`重新检测` 与切换/降级前分别传 `dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)` 做 2 秒纯只读后端探活（超时或 `reachable=false` 直接跳过；缺少 `backend_probe` 返回时不得认定后端已可用），勿把「已安装」误判为「可用」，且探活零账号刷新/零写盘副作用；固定模式热路径仅在已有可靠缓存时跳过重复前置探测。

### 2.2 分层推理强度锁定（严禁全局盲降或修改本机全局配置）

> **自动升降与显式传参防回退**：保持按任务轻重自动升降不锁档；自动升降解析出目标档位后，每次调用 `codex_dispatch` **必须显式传入 `reasoning_effort`**，严禁省略该字段（防漏传静默回退本机全局默认 `ultra` 拖慢数倍）。

| 阶段 / 争议烈度 | Codex `reasoning_effort` |
| :--- | :--- |
| R1 独立聚焦盲审 | 无高危风险的小改/文档/单模块/常规提示词或前端调整自动落 `medium`；跨模块核心业务逻辑用 `high`；仅涉及安全、凭据、并发锁或复杂架构（或偏好显式 `xhigh`）升 `xhigh` |
| R2+ 高危安全 / 凭据 / 并发锁 / 复杂架构 / 二轮硬红线实质分歧 | `xhigh`（不降深度） |
| R2+ 跨模块核心业务普通中危收敛 | `high` |
| R2+ 无高危常规收敛 / 少量低优签收 / 纯修订确认 | `medium` |
| 阶段 4 首次盲验（`verify-v1`） | 无高危风险的小改/文档/单模块/常规提示词或前端调整落 `medium`；跨模块核心业务逻辑用 `high`；涉及安全、凭据、并发锁或复杂架构升 `xhigh` |
| 阶段 4 回归收口（`verify-v2`） | 按裁决顺序：用户显式锁档 > 高危安全/权限保高档 > `diff_complete=false` 禁局部放行 > 纯回归或总 diff `<200` 行（按实际净增删行数统计，严格界定 199/200/201 边界：199 行命中、200/201 行不因行数降档）强制内联脱敏精简 diff 并默认自动降 `medium`；DSH 将外部传入的 `medium` 映射为实际 `high`，须明示请求档与实际生效档 |

**写码端自动配速映射表（`executor.variant`）**：`""`/`auto` **严禁直传桥接**，由派单层解析——当前 `fast` 闪电档 / 小修 / 文档 / 单测→`low`；`standard` 标准档 / 常规→`medium`（DSH 映射实际 `high` 并明示请求档/实际档）；`heavy` 重装甲档 / 高危安全、并发、凭据→`high`；用户显式锁定 `low`/`medium`/`high`/`xhigh` 时原样透传。三档变速箱与运行模式 `0–4` 正交，全档位一律守本窗只读锁、写前 `diff-baseline` 零漂移与脱敏门禁。

| 审查档位 / 任务类型 | 写码端请求推理档 | 说明 |
| :--- | :--- | :--- |
| `""` / `auto` | 禁止直传桥接 | 由派单层按下方行解析后再派发 |
| `fast` / 小修 / 文档 / 单测 | `low` | 闪电档轻量写码 |
| `standard` / 常规 | `medium` | DSH 映射实际 `high` 并明示请求档/实际档 |
| `heavy` / 高危安全、并发、凭据 | `high` | 重装甲档 |
| 显式锁定 `low`/`medium`/`high`/`xhigh` | 原样透传 | 显式锁档优先，不自动升降 |

### 2.3 全程无人值守 MCP 派单调用速查（阶段流程、三门禁与收敛封顶以 `SKILL.md` 四阶段协议为唯一权威）

1. **R1/R2 盲审与增量对抗**：
   - **显式传档防回退 `ultra`**：自动升降按 2.2 表解析出目标档位后，每次调用 `codex_dispatch` **必须显式传入 `reasoning_effort`**，严禁省略该字段（防漏传静默回退本机全局默认 `ultra` 拖慢数倍）。
   - **派单与收卷**：R1 派单 `codex_dispatch(directory, sandbox="read-only", reasoning_effort="<2.2 表解析档位，必填禁省略>", reply_file="<EXCHANGE_DIR>/r1-agent-b.md", task="<R1 提示词 + 基线摘要 + 本次任务相关文件及直接上下游白名单（禁扔全仓无关清单，零泄题防盲扫）>", wait_seconds=0)`（**省略 `session_id`** 强开新会话）；A 独立落盘 `r1-agent-a.md` 后 `codex_status(job_id, wait_seconds=75)` 收卷（未用 `reply_file` 时手动落盘 `r1-agent-b.md`）。R2+ 落盘 `r2-agent-a.md` 跑 `check-round`（内置账本校验）后，复用 `session_id` 调 `codex_dispatch(..., reasoning_effort="<2.2 表解析档位，必填禁省略>", reply_file="<EXCHANGE_DIR>/r2-agent-b.md", task="<ID 锚点 + 1 行冻结索引 + 争议卡 + <=30 行切片>", wait_seconds=75)` 收敛（会话失效则省略 `session_id` 内联续跑）。`reply_file` 必须绑定 `<EXCHANGE_DIR>` 本轮回执文件名（如 `r1-agent-b.md` / `r2-agent-b.md`），严禁指向或覆盖 `baseline.json`、`00-task.md` 与既有轮次文件。
   - **R1/R2 热路径 B 端提示词直写硬约束**：首段「铁律红线」第 1 条及交付结论处均必须直写「**无真实可触发阻塞 Bug 即放行**」与三类强制降级非阻断「剩余风险备忘」（(a) 须靠人工硬拼矛盾入参或真实外部接口/上游数据根本不存在的内部哨兵字段组合才能复现的极端理论边界；(b) 需 `>=3` 个独立事件微秒级同刻交错的纯静态脑补并发竞态；(c) 纯代码风格、命名偏好、未要求的额外测试覆盖挑刺）；无真实阻塞 **5 行内签过**（必留首行 `盲审自证`，R2 必留首行 `[ID-ANCHOR]` + 前 3 行无反引号纯文本总表态 + **绝不可省略的 4 列签收表**；备忘禁 `A-/B-` ID 与 `[P0]`），真阻塞每条 **3–4 行**写清位置、触发路径与最小改法。
   - **保留 E1 内存实测 + 强制合批与软上限**：明文保留 B 用隔离只读内存脚本对核心可疑 Bug 跑真实函数验证（E1）的权限；强制按白名单用 **1–2 条命令/脚本**批量读码（禁每读 1 文件单启壳进程），将多个可疑点内存验证断言合并进 **1–2 个统一只读脚本**一次跑完；单轮命令/工具调用软上限 **R1 `<=12` 次（推荐 `6–10` 次）、R2 `<=6` 次（推荐 `3–5` 次）**。
2. **写码端派单（无头优先，仅非「只审不改」）**：
   - **仅派 2.1 仓内清单（`WORKSPACE`）**：只下发 `final-plan.md` 第 2.1 节仓内改码与单测项，严禁把第 2.2 节仓外发布/迁移（`PUBLISH`）派给写码端；写码端工作目录正向绑定 `<TARGET_PROJECT>` 单项目根，严禁借扩大 `add_dirs` 把仓外发布目录并入沙箱；切换/降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`，超时或 `reachable=false` 直接跳过，零账号刷新副作用；缺少 `backend_probe` 返回时不得认定后端已可用）并严格按 `executor.fallback_order` 执行，遇 `pause` 或耗尽暂停报备，禁静默切出列表或自动解锁模式 4；`reply_file` 必须绑定 `<EXCHANGE_DIR>` 本轮回执文件名（如 `exec-reply.md`），禁止覆盖 `baseline.json`、`00-task.md` 与既有轮次文件；写入受理未知/超时/断连/回执失败严禁切备胎重派。含未完成 2.2 仓外发布项时，不得在仓内盲验后提前输出 `✅✅✅已完成修改✅✅✅`（2.2 留最后一步由主窗征得确认执行或给出单条命令）。
   - **精准派单要素**：每次写码派单必须附精确目标文件路径、关键行号范围/符号双锚点、目标验证命令与本批次独占 `reply_file`；严禁仅给模块名让写码端盲搜或反复试错测试命令。
   - **施工图纸预打包硬纪律**：在 `精准派单要素` 基础上，每次派单必须预打包紧凑施工图纸——本批根（`WORKSPACE` 单项目根）/ 采纳 ID / 目标文件 / 行号+符号双锚点 / 改动要点 / 禁动保护点 / 生效推理档（按上方自动配速映射解析，禁止把 `""`/`auto` 直传桥接）/ 唯一 1 条聚合最终验证命令 / 本批次独占 `reply_file`；写码端按图施工，严禁临场扩面改保护点或反复试错命令。
   - **多目录并发写码**：针对默认 `2–3` 个无依赖独立 `WORKSPACE` 工作根，各起 1 个单根绑定任务（禁借 `add_dirs` 跨根合写或混入 `PUBLISH`），以 `wait_seconds=0` 并行异步派发并各自绑定独占回执（如 `<EXCHANGE_DIR>/exec-01-reply.md`、`exec-02-reply.md`）；任一批次失败严禁盲杀正常推进的兄弟批次，全部收卷后统一汇总处置；每次子批次派单/单批次收卷/异常排查必重打 4 行战况卡。
   - **无头版（首选）**：省略 `session_id` 调 `och_dispatch(directory, agent="build", task="<精简指令 <=15 行纪律 + final-plan.md/baseline.json 路径，严禁复抄全文>", wait_seconds=75)`，后台未完用 `och_status(job_id, wait_seconds=75)` 收卷；
   - **无头本地模型（如 35B 档）防 177K 高上下文发懵纪律**：① `task` 严禁复抄 `final-plan.md` 全文，仅传 `<=15` 行核心纪律与路径，要求写码端直接分段读 `final-plan.md`；② `>400` 行大文件严禁整读，按精确 `文件:行号` 切片读并优先 `apply_edits` 合批修改 + 精简单测输出；③ 涉及 `>=3` 个大文件时由总控按模块拆成 **2 次独立空白无头会话**依次改码后统一全量验证；④ 返工复用原会话若心跳 `token_usage >= 80K` 或出现 `raw_tool_text_warning`，**强制省略 `session_id` 新开空白会话定点修复**；
   - **桌面版（降级/指定）**：省略 `session_id` 调 `oc_dispatch(directory, agent="build", task=..., wait_seconds=75)`；权限审批仅对 `<TARGET_PROJECT>` 内合法编辑与本地测试调 `oc_approve(..., decision="once")`，项目外写盘/破坏性删除/强推/不明外联一律 `reject` 并暂停报备；
   - **`dshHeadlessBridge` 写码端（无头 DeepSeek Harness，指定）**：省略 `session_id` 调 `dsh_dispatch(directory, permission_mode="workspace-write", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<精简指令 <=15 行纪律 + final-plan.md/baseline.json 路径 + 硬红线自检表>", wait_seconds=75)`，未完用 `dsh_status(job_id, wait_seconds=75)` 收卷；定点返工复用写码 `session_id`（若同时任审查 B，阶段 4 必省略 `session_id` 重开新只读会话隔离）；
   - **`codexBridge` 写码端（指定）**：省略 `session_id` 调 `codex_dispatch(directory, sandbox="workspace-write", reasoning_effort="<按 2.2 配速表解析，必填禁省略>", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<精简指令 + 路径 + 硬红线自检表>", wait_seconds=75)`，未完用 `codex_status(job_id, wait_seconds=75)` 收卷；定点返工复用写码 `session_id`（若同时任审查 B，阶段 4 必省略 `session_id` 重开新只读会话并切槽隔离）；
   - **`cli` / `manual` 写码端路由**：`cli` 仅在获授权限定目标项目范围时按本文件第五节边界隔离执行；`manual`（及 `main_window`）转 `templates-manual-handoff.md` 输出主窗/外部改码提示词，绝不自动写盘。
3. **阶段 4 改后独立盲验**：跑 `diff-baseline` 得 `changed_files`/`diff_complete`，写 `verify-v{V}/00-task.md`；`verify-v1` 与 `verify-v2` 均**省略 `session_id` 强开全新只读会话**，按 2.2 表解析出目标档位并**必须显式传入 `reasoning_effort`**（严禁省略防静默回退本机全局默认 `ultra`），`reply_file` 直落盘，`wait_seconds=0` 起跑 / `75` 收卷：`verify-v1` 完整聚焦核验全部真实改动文件及直接调用链；定点修复后 `verify-v2` 仅按本次修复涉及文件与行号切片核验修复点与红线（纯回归范围锁，严禁对同一修复点继续构造新的矛盾假样本二次狙击、严禁翻扫已核销模块，只要原定 P0 真实触发路径已闭合、无新回归且主机离线测试全绿，必须直接签出通过放行）；`verify-v2` 按 2.2 表裁决顺序（用户显式锁档 > 高危安全/权限保高档 > `diff_complete=false` 禁局部放行 > 纯回归或总 diff `<200` 行）强制内联脱敏精简 diff 并默认自动降 `medium`（DSH 将外部 `medium` 映射为实际 `high`，须明示请求档/实际档；仅缺上下文时再扩读）。
   - **体检单内联与零重扫**：改后优先跑 `diff-baseline --preflight --block-user-paths` 得结构化体检单（增删行统计、编码/换行、`__pycache__`/`.pyc` 缓存扫描、脱敏汇总与 `<200` 行内联 diff）；审查端直接消费体检单及主机已通过测试结果，**无需重复敲命令核查编码/换行/文件清单与缓存扫描**。若二次脱敏扫描命中，`inline_diff` 强制置空并标 `suppressed_due_to_sanitize_findings`。
   - **闪电档、放行导向与合批软上限（热路径直写）**：`review_tier=fast` 复验期允许单端 B 直判（`fast_single_b_verify`，仍保留 `[REVIEW-INCOMPLETE]` 与盲审自证拦截）；`verify-v3+` 立即触发脚本硬封顶 `VERIFY_BUDGET_EXHAUSTED`（交用户裁决）。`verify-v1`/`verify-v2` 给 B 的提示词首段「铁律红线」第 1 条及交付结论处均必须直写「**无真实可触发阻塞 Bug 即放行**」与「**无真实触发路径不认 P0**」：禁止把人工硬拼矛盾入参/上游不存在的内部哨兵字段组合、需 `>=3` 个独立事件微秒级同刻交错的纯静态脑补并发竞态、或纯风格/命名/额外测试挑刺标为 P0，其余非阻断项强制入「剩余风险备忘」（禁写 `[P0]` 与 `A-/B-` ID）；无真实阻塞 **5 行内签过**（必留首行 `盲审自证` 与前 3 行无反引号纯文本标准结论句 `改后复验通过（0 阻断，XX/100）`），真阻塞每条 **3–4 行**；明文保留 B 用隔离只读内存脚本对核心可疑 Bug 跑真实函数验证（E1）的权限，强制 **1–2 条命令/脚本**批量读码（禁每读 1 文件单启壳进程）+ **1–2 个统一只读脚本**一次跑完多点内存实测，单轮命令软上限 **`verify-v1` `<=12` 次（推荐 `6–10` 次）、`verify-v2` `<=6` 次（推荐 `3–5` 次）**。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码

- **选用 `codexBridge` 只读 B**：复用 2.2 分层与 2.3 并行，落盘 `final-plan.md` 后转 `templates-manual-handoff.md` 输出主窗口提示词（「只审不改」直接结案）。
- **选用 OpenCode 只读 `plan` B（无头优先，`wait_seconds=0` 真并行）**：优先 `och_info(check_backend=True)`/`och_dispatch(directory, agent="plan", wait_seconds=0)` + `och_status(job_id, wait_seconds=75)`；无头不可用时降级 `oc_list_models(directory)`+`oc_list_agents()`+`oc_dispatch(directory, agent="plan", wait_seconds=0)`+`oc_status(session_id, wait_seconds=75)`，严禁退回 `build` 代理做审查。R1 与每次 `verify-v{V}` 省略 `session_id`，同阶段 R2+ 复用 `session_id`；审查期遇任何写文件或高危命令权限请求一律拒绝。
- **选用 `dshHeadlessBridge` 只读 B（无头 DeepSeek Harness，`wait_seconds=0` 真并行）**：`dsh_info(check_backend=True)`/`dsh_dispatch(directory, permission_mode="read-only", reply_file=..., wait_seconds=0)` + `dsh_status(job_id, wait_seconds=75)`；严禁在审查期改用 `workspace-write`。R1 与每次 `verify-v{V}` 省略 `session_id`，同阶段 R2+ 复用 `session_id`。

---

## 四、MCP 进展心跳治理、权限优先与额度保护

1. **信号文件秒级自动唤醒（长作业首选）**：长作业优先以 `wait_seconds=0` 拿到 `signal_file`（如 `dsh-<id>.signal.json`）→ 后台挂起只读 `python -B scripts/wait_signals.py --interval 0.5 --timeout 900 <SIGNAL_FILE>`（纯只读零落盘，终态退出 `0/1/124/2`）→ 完工后秒级唤醒主窗 → 立即 `*_status(wait_seconds=0)` 收卷并核对终态。
   **低频等待与定时器穿插（无信号文件/旧桥/无后台唤醒兜底）**：保持两桥 `MAX_WAIT_SECONDS=75` 上限不变；R1、`verify-v{V}` 与多目录并发写码首派统一用 `wait_seconds=0`，禁高频轮询；首次 `*_status(wait_seconds=75)` 探明正常推进（事件/工具数递增且无待审批权限）后，穿插 `120–180s` 定时器（如 `schedule`）唤醒再查，唤醒后优先 `*_status(wait_seconds=0)` 快照不叠加 75s（无定时器回退低频 `wait_seconds=75`；桌面版待审批或零进展告警时不拉长；每阶段仅保留 1 个有效唤醒，收卷即取消）；回复为空属思考中，严禁仅因空误调 `interrupt`。
2. **进展心跳与权限优先**：每次检查优先处置 `pendingPermissions`（桌面版 `oc_permissions`）；跟踪 `event_count`/`tool_call_count`/最近进展时间，连续 180–240s 零进展先查终态/错误/权限再决策不盲杀；设计期单轮 `>12` 分钟或复验单轮 `>8` 分钟主动同步进展与 `/compact` 水位；写入受理状态未知禁重派。
3. **互斥交付**：传 `reply_file` 时由桥接层完成态原子直落盘（A 落盘完成前仍绝不读 B），未传时由 A 独占防覆盖落盘；暂不启用桌面桥接自动回调。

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
