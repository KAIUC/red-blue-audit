# MCP 自动化通道协议与正交审查视角库（按需加载）

> 触发时机：全自动带任务直跑热路径按需加载（免预读 `ux-menu-and-config.md`、`templates-manual-handoff.md` 与 `channel-fallback-and-cli.md`）；选定模式 1/2，或需为 `00-task.md` 标注正交视角标签，或用户显式要求本机异构 CLI 隔离只读中继（见第五节）。
> **默认降级、2 秒探活与写入状态未知红线**：切换或降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`；超时或 `reachable=false` 直接跳过，探活全程纯只读、零账号刷新副作用，严禁把「已安装」当「可用」；缺少 `backend_probe` 返回时不得认定后端已可用）；严格按 `executor.fallback_order` 顺序执行（默认空数组 `[]` 才沿用默认降级链：无头写码 → 桌面版写码 → 模式 2 主窗口改码 → 纯手动），遇 `pause` 或备胎耗尽立即暂停报备请用户拍板，**严禁静默切到列表外工具/模型，严禁自动解锁模式 4 `current_window`**。任意 MCP/后端离线或请求**明确未被受理**（连接被拒、参数预检失败未建会话）时才允许按上述顺序降级并明确提示；凡**写入请求已发出但未获确认、超时、中途断连或回执失败**，一律按受理状态未知处理，**严禁自动重试、严禁切换备胎重派**，须先查状态确认终态，确认不了即暂停报备。

---

## 一、4 类正交审查视角清单（Orthogonal Lenses）

> 通用代码/安全运维/前端交互/Skill 提示词 4 类正交视角与 E1 映射见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第一节（仅需为 `00-task.md` 选视角时按需加载）。

---

## 二、通道 0：三端全自动 MCP 铁三角（A 只读 + 异构 B 只读 + 无头优先写码端）

### 2.1 探测优先级与三角色自由搭配防呆（不强拦、只提醒 + 强隔离）
- **只读审查 B 探测**：`codex_info(check_backend=True)` 判 `codexBridge` 在线；无 Codex 或偏好指定时可选 `dshHeadlessBridge`（`dsh_info(check_backend=True)` + `permission_mode="read-only"`）或 `opencodeHeadlessBridge`/`opencodeBridge`（`och_info(check_backend=True)`/`oc_list_models(directory)` + `agent="plan"`，必传 `directory`）。**「只审不改」且 B 在线时跳过写码端探测。**
- **写码执行端探测（9 项全开放、无头优先、受控备胎）**：首选无头 `opencodeHeadlessBridge`（`och_info(check_backend=True)`）或 `dshHeadlessBridge`（`dsh_info(check_backend=True)`），次选桌面 `opencodeBridge`（`oc_list_models(directory)`），亦可指定 `codexBridge`/`cli`/`main_window`/`self_subagent`/`current_window`/`manual`。切换/降级按文首 2 秒探活、`executor.fallback_order` 与写入未知禁重派红线执行；单项目根正向绑定 `<TARGET_PROJECT>`，禁借 `add_dirs` 并入仓外目录（多目录并发与冷备选见 `channel-fallback-and-cli.md` 第二节）。
- **三角色防呆（以 `SKILL.md` 红线 2 为权威）**：外派 A 须带硬只读锁（`sandbox="read-only"`/`agent="plan"`/只读工具集），无硬锁拦阻提醒；同源温和提醒并强制阶段 4 省略 `session_id` 新开只读会话；预设 `reviewer_a.model` 与当前窗口不一致时开审前提醒 1 句。
- **后台子代理 Agent A 兼顾主窗协议（`reviewer_a.tool="subagent"`）**：① **前情客观透传**：建单时主窗将已拍板业务约束提炼 3–6 条客观要点写 `00-task.md`「用户已确认背景与硬约束」（禁夹带主窗诊断，A/B 同步透传）；② **双族 6 档只读并行（主窗解耦）**：`reviewer_a.tool="subagent"` 用 `reviewer_a.model`（常规标准高档只读模型）与 `reviewer_a.heavy_model` 分档（仅菜单展示，不额外弹窗/打断提醒，禁降弱）：常规轻（小修/文档/单测）→`Medium`、中（单模块/修 Bug）→`High`、重（跨模块非高危）→`XHigh` 映 `<reviewer_a.model> (Medium/High/XHigh)`；高危安全/凭据/并发锁/核心架构或 `review_tier=heavy` 走 `<reviewer_a.heavy_model> (Medium/High/XHigh)`（轻单点安全复核→`Medium`、高危中默认主力→`High`、重大重构/死锁/R2 硬红线分歧→`XHigh`）。优先级：槽位含完整档位名直传 `Model="<reviewer_a.model>"`（或 `heavy_model`）>`reviewer_a.effort` 显式锁档>自动 2×3 映射；未配 `heavy_model` 或枚举不可用回退同族可用档或 `Model="inherit"`，只读并行、落盘前不互读；③ **带证交卷免重读**：高/中危附精确 `文件:行号` 与 3–8 行摘录，阶段 2 双端一致免重读直采，仅真分歧按行号点读；④ **A/B 对称瘦身**：同 §2.3 第 1 项执行无真阻塞 5 行签过/真阻塞 3–4 行、三类降级、1–2 步读码与 E1 合批及 R1 `<=12`（推 `6–10`）/ R2 `<=6`（推 `3–5`）软上限。
- **配置继承与自动升降**：`reviewer_b.r1_effort`/`r2_effort` 留空（`source="default"`）按 2.2 表**随任务轻重自动升降**（无高危风险的小改/文档/单模块/常规提示词或前端调整→`medium`、跨模块核心业务逻辑→`high`、安全/凭据/并发锁/复杂架构或二轮硬红线分歧→`xhigh`）；显式非空才锁档；解析后调 `codex_dispatch` **必须显式传入 `reasoning_effort`**，禁省略回退默认 `ultra`；其余空值继承工具默认、勿回写。
- **工具状态与热路径**：区分「已安装 / 后端已验可用 / 未测 / 忙碌 / 离线」；探活按文首红线；开局直出 `init-info` 返回的 6 行引用块 `startup_menu`（可选 `--whitelist-files` 获白名单行号/字节摘要），免预读 `ux-menu-and-config.md`，有可靠缓存跳过重复探测。三关直采 `init-info` 的 `routing_advice`、`check-round` 的 `stage_routing_advice` 与 `diff-baseline --preflight` 的 `verify_routing_advice` 并按 `summary_line` 透明展示选档；高危池余量 `<10%` 时仅 `heavy_light` 平滑让渡常规族 `XHigh`，死保高危中/重且尊重用户锁档。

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

**写码端自动配速映射（`executor.variant`）**：`""`/`auto` **严禁直传桥接**，由派单层按三档变速箱解析——`fast` 闪电档 / 小修 / 文档 / 单测→`low`；`standard` 标准档 / 常规→`medium`（DSH 映射实际 `high` 并明示请求档/实际档）；`heavy` 重装甲档 / 高危安全、并发、凭据→`high`；显式锁定 `low`/`medium`/`high`/`xhigh` 时原样透传（全档位均守只读锁、写前 `diff-baseline` 与脱敏门禁）。

### 2.3 全程无人值守 MCP 派单速查（阶段流程以 `SKILL.md` 为权威）

1. **R1/R2 盲审与增量对抗**：
   - **显式传档与派单收卷**：按 2.2 表解析档位，每次 `codex_dispatch` **必须显式传入 `reasoning_effort`**（严禁省略防回退默认 `ultra`）。R1：`codex_dispatch(directory, sandbox="read-only", reasoning_effort="<解析档>", reply_file="<EXCHANGE_DIR>/r1-agent-b.md", task="<R1 提示词 + 基线摘要 + 相关文件及直接上下游白名单，零泄题>", wait_seconds=0)`（省略 `session_id` 新开会话）；A 独立落盘 `r1-agent-a.md` 后 `codex_status(job_id, wait_seconds=75)` 收卷。R2+：落盘 `r2-agent-a.md` 跑 `check-round` 后复用 `session_id` 派 `r2-agent-b.md`（传锚点 + 1 行冻结索引 + 争议卡 + `<=30` 行切片，`wait_seconds=75`，失效则新开内联）。`reply_file` 严禁指向或覆盖 `baseline.json`/`00-task.md`/既有轮次文件。
   - **R1/R2 热路径 A/B 双端对称硬约束**：给 A（含后台子代理 A）与 B 首段「铁律红线」第 1 条及结论处对称直写「**无真实可触发阻塞 Bug 即放行**」与三类强制降级非阻断「剩余风险备忘」：(a) 人工硬拼矛盾入参或上游不存在的内部哨兵字段组合；(b) 需 `>=3` 个独立事件微秒级同刻交错纯静态脑补竞态；(c) 纯代码风格、命名偏好、未要求的额外测试覆盖挑刺。无真实阻塞 **5 行内签过**（B 留首行 `盲审自证`，A 省略 B 自证行、保精确位置与 3–8 行摘录；R2 留 `[ID-ANCHOR]` + 前 3 行纯文本总表态 + **绝不可省略的 4 列签收表**；备忘禁 `A-/B-` ID 与 `[P0]`）；真阻塞每条 **3–4 行**（位置、触发路径、最小摘录与改法）。
   - **保留 E1 实测 + A/B 合批与软上限**：明文保留 A/B 用隔离只读内存脚本跑核心可疑 Bug 真实函数验证（E1）权限；按白名单用 **1–2 条命令/脚本**批量读码，多可疑点合批进 **1–2 个统一只读脚本**一次跑完；单轮软上限 **R1 `<=12`（推 `6–10`）、R2 `<=6`（推 `3–5`）**。
2. **写码端派单（无头优先，仅非「只审不改」）**：
   - **仅派 2.1 仓内清单（`WORKSPACE`）**：禁派 2.2 `PUBLISH` 给写码端；单项目根正向绑定 `<TARGET_PROJECT>`，禁借 `add_dirs` 并入仓外目录；切换/降级按文首 2 秒探活与 `executor.fallback_order` 执行，写入未知禁重派；`reply_file` 绑独占回执（如 `exec-reply.md`）禁覆基线/任务单；含未完成 2.2 项时仓内盲验后禁提前输出 `✅✅✅已完成修改✅✅✅`。
   - **精准派单要素与施工图纸预打包硬纪律**：必附精确目标文件路径、关键行号范围/符号双锚点、目标验证命令、本批次独占 `reply_file`，并预打包施工图纸（本批根 `WORKSPACE` / 采纳 ID / 目标文件 / 双锚点 / 改动要点 / 禁动保护点 / 生效推理档（禁传 `""`/`auto`）/ 唯一 1 条聚合最终验证命令 / 独占回执），按图施工禁扩面试错。
   - **无头主力**：`och_dispatch(directory, agent="build", task="<精简指令 <=15 行 + final-plan/baseline 路径>", wait_seconds=75)` 或 `dsh_dispatch(directory, permission_mode="workspace-write", reply_file="<EXCHANGE_DIR>/exec-reply.md", task="<同上 + 硬红线自检表>", wait_seconds=75)`（均省略 `session_id`，未完 `*_status(job_id, wait_seconds=75)`；返工复用写码 `session_id`，若兼任 B 则阶段 4 必省略 `session_id` 隔离）。多目录并发与冷备选写码端（35B/桌面/Codex 写码/`cli`/`manual`）见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第二节。
   - **`self_subagent` 后台分身热路径**：`executor.tool="self_subagent"` 不改 §2.2 映射——同主审 A 支持常规 `<executor.model> (Medium/High/XHigh)`（轻小修/文档/单测→`Medium`、中常规→`High`、重跨模块非高危→`XHigh`）与高危/核心重构 `<executor.heavy_model> (Medium/High/XHigh)`（轻→`Medium`、中默认主力→`High`、重→`XHigh`）双族 6 档；优先级：含完整档位名原样采用>`executor.variant` 显式锁 `low/medium/high/xhigh`>`auto`/空自动映射；未配 `executor.heavy_model` 时高危回退 `<executor.model> (XHigh)`，枚举不可用回退同族可用档或走受控备胎。**软隔离红线**：分身继承主窗写工具无进程沙盒，`prompt` 必嵌施工图纸并强声明仅限 `<TARGET_PROJECT>` 内 `2.1 WORKSPACE`（禁碰仓外 `PUBLISH`/无关路径、禁多路并发改同文件），跑完唯一聚合验证命令后回传精简摘要与结果（必要时主窗落盘独占回执）；阶段 4 仍强由新只读会话异构 B 盲验，保「写码 ≠ 盲验」。**受控备胎**：仅派单前配额受限、模型不可用或明确未被受理时，按 `executor.fallback_order` 做 2 秒纯只读探活降级；写入已启动且状态未知严禁自动重试或切备胎重派。
3. **阶段 4 改后独立盲验**：
   - **一键装包与会话隔离**：优先跑 `diff-baseline --preflight --block-user-paths --write-verify-task "<EXCHANGE_DIR>/verify-v{V}"`（`<1s` 原子写 `verify-v{V}/00-task.md`，内含体检单、脱敏白名单、`<200` 行内联 diff 与元数据头；二次脱敏命中强抑 `inline_diff` 标 `suppressed_due_to_sanitize_findings`；`heavy`/`diff_complete=false` 自动覆写 `verify_mode=dual`）。`verify-v1` 与 `verify-v2` 均**省略 `session_id` 强开全新只读会话**，按 2.2 表**必须显式传入 `reasoning_effort`**（严禁省略防回退 `ultra`），`wait_seconds=0` 起跑 / `75` 收卷；`verify-v2` 仅按修复文件行号切片核验（严禁对同一修复点继续构造新的矛盾假样本二次狙击、严禁翻扫已核销模块，纯回归或 `<200` 行默认降 `medium`）。审查端直采体检单与主机单测，**无需重复敲命令核查编码/换行/文件清单与缓存扫描**。
   - **改后智能分流与脚本硬锁**：设计期 R1 死守 A + B 双盲；改后 `standard`（及 `fast`）默认走主机全量单测 + 体检单 + 单 B 盲验（`verify_mode=single_b`、`fast_single_b_verify`，强拦 `[REVIEW-INCOMPLETE]` 与盲审自证；A 仅在 B 报真阻塞或门禁异常时点读复核，存真实 `r1-agent-a.md` 自动恢复双端裁决）。命中 3 条红线必升 `verify_mode=dual`：① 高危安全/鉴权/凭据/并发锁/资金或数据迁移或 `review_tier=heavy`；② 缺离线单测基线或无单测证据；③ `diff_complete=false`。①（`heavy`）与 ③（`diff_complete=false`，联合任务单与同级/父级 `baseline.json`）受脚本硬锁 `SINGLE_B_VERIFY_DENIED`；`verify-v3+` 触发 `VERIFY_BUDGET_EXHAUSTED`。
   - **放行与合批直写**：首段与结论直写「**无真实可触发阻塞 Bug 即放行**」与「**无真实触发路径不认 P0**」（同第 1 项三类降级入「剩余风险备忘」，禁 `[P0]`/`A-/B-` ID），无真阻塞 **5 行内签过**（首行 `盲审自证` + 前 3 行纯文本 `改后复验通过（0 阻断，XX/100）`），真阻塞每条 **3–4 行**；同第 1 项保留 E1 实测与合批，软上限 `verify-v1 <=12`（推 `6–10`）/ `verify-v2 <=6`（推 `3–5`）。

---

## 三、通道 A：半自动 MCP 审 + 主窗口改码

> `codexBridge` / OpenCode `plan` / `dshHeadlessBridge` 只读 B 通道 A 细则见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第三节（仅半自动模式 2 按需加载）。

---

## 四、MCP 进展心跳治理、权限优先与额度保护

1. **信号文件秒级自动唤醒（长作业首选）**：长作业优先以 `wait_seconds=0` 拿到 `signal_file`（如 `dsh-<id>.signal.json`）→ 后台挂起只读 `python -B scripts/wait_signals.py --interval 0.5 --timeout 900 <SIGNAL_FILE>`（纯只读零落盘，终态退出 `0/1/124/2`）→ 完工后秒级唤醒主窗 → 立即 `*_status(wait_seconds=0)` 收卷并核对终态。
2. **无信号文件兜底与桌面审批心跳**：低频等待与定时器穿插、桌面版 `pendingPermissions` 与长超时心跳治理见 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第四节。
3. **互斥交付**：传 `reply_file` 时由桥接层完成态原子直落盘（A 落盘完成前仍绝不读 B），未传时由 A 独占防覆盖落盘；暂不启用桌面桥接自动回调。

---

## 五、通道 B：本机异构 CLI 隔离只读中继

> 仅用户显式要求本机 Codex / Claude CLI 隔离只读中继时按需加载 [`channel-fallback-and-cli.md`](./channel-fallback-and-cli.md) 第五节（含 4 条安全前置、PowerShell 包装骨架与 Python 3.9 独占落盘）。
