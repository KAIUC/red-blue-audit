# red-blue-audit

面向 AI 编程助手的**通用跨窗口双 Agent 红蓝对抗审查技能（Agent Skill）**——通过「异构双模型零锚定盲审 → 去偏见交叉对抗收敛 → 外科手术式改码 → 改后独立盲验闭环」，系统性消除单模型盲区、谄媚认账与改后回归风险。

> **零配置一键直跑**：发一句「红蓝对抗 + 任务」就能用；内置脚本零第三方依赖（Python 3.9+ 标准库实现），参考手册按阶段/通道按需分片加载。

---

## 核心特性

- **零配置智能一键直跑 + 意图分流**：
  - 发「红蓝对抗 <任务>」即开审，无需任何前置配置；按任务意图自动分流：明确改码意图→探测最佳在线写码端自动实施并改后盲验；纯审查或意图模糊→保守默认只审不改，定稿即停；模式 4 永不自动解锁本窗直改；
  - 优先级：当次口令 > 环境变量 `RED_BLUE_AUDIT_MODE` > 偏好文件 > 智能默认；任何偏好均严禁解除本窗只读锁或代替模式 4 当次批准。
- **三角色（A / B / 写码端）全自由搭配 + 设置随时可改**：
  - 全部三角色通过 `~/.gemini/red-blue-audit.user.json`（`audit_state.py prefs show/set/reset`）统一管理，100% 向后兼容旧版配置；
  - **审查 A**：默认当前窗口（`current_window`，全程只读），也可外派至后台只读子代理（支持自动透传主窗已拍板硬约束 + 继承强模型并行 + 带证交卷免重读）/ 只读 MCP / 只读 CLI（外派同样强锁只读）；
  - **独立审查 B**：全开放无头/桌面只读 MCP（Codex / DSH / OpenCode）、本机只读 CLI 或纯手动；
  - **写码端**：9 项全开放（DSH 无头、无头/桌面 OpenCode、Codex 写码沙盒、本机 CLI、主窗口、后台分身、本窗批准直改、纯手动）；新增单键 `executor.fallback_order`（默认空数组沿用默认降级链，非空为有序数组，成员限写码端枚举与末尾 `pause`），`prefs show` 返回 `fallback_order` 与 `fallback_order_source`；
  - **可控备胎 + 2 秒探活 + 写入状态未知红线**：切换/降级写码端前必做 2 秒后端探活（`dsh_info(check_backend=True)` / `och_info(check_backend=True)` / `codex_info(check_backend=True)`，超时或 `reachable=false` 直接跳过，零账号刷新副作用；缺少 `backend_probe` 返回时不得认定后端已可用），严格按 `executor.fallback_order` 执行，遇 `pause` 或耗尽即暂停报备，严禁静默切出列表或自动解锁模式 4 `current_window`；写入受理未知/超时/断连/回执失败严禁切备胎重派；
  - **防呆不强拦 + 强隔离兜底**：无硬只读锁拦阻提醒；同源组合温和提醒，用户坚持仍放行，但强制阶段 4 重开全新只读会话盲验并由异构审查兜底。
- **显性入口仅 4 项 + 防误跳过硬锁 + 动态三端战况卡**：
  - 显性入口仅 `菜单 / 设置 / 帮助 / 退出`（旧别名 `搭配向导`/`修改配置` 等静默兼容、不上首屏）；发「设置」先纯文本展示完整详情，回复「修改」（或「修改设置」）出 4 列表格直改，全程不弹窗；
  - 防中途误跳过对抗硬锁、开局首条展示总控菜单及 4 阶段动态「三端战况卡」（`Agent A` 动作永远置顶、已完成步骤不展示，4 行骨架见 `SKILL.md`）。
- **真盲审、零泄题、全链路上下文瘦身与三端提速**：
  - 仓外隔离交换目录 + `init-info --write-dir` 原子直写 `baseline.json`（stdout 仅回紧凑摘要）；MCP 支持 `wait_seconds=0` 真异步并行、`reply_file` 自动直落盘（`reply_file` 必须绑定 `<EXCHANGE_DIR>` 本轮回执文件名，禁止覆盖基线与任务单）、首查 `wait_seconds=75` 探明正常推进后穿插 `120–180s` 定时器唤醒（唤醒优先 `status(0)` 快照不叠加 75s，无定时器回退低频 75s）；多目录并发写码默认至多 2–3 个无依赖独立 `WORKSPACE` 工作根，各起单根绑定任务以 `wait_seconds=0` 并行异步派发并绑定独占回执，单批失败严禁盲杀正常推进的兄弟批次；大仓库/大文件优先派只读 `research` 子 Agent 回传 `<=30` 行线索卡；
  - R1 附客观路径与体积清单并要求单命令批量读码；`verify-v2` 纯回归或总 diff `<200` 行强制内联脱敏精简 diff 并默认自动降 `medium`（高危安全/权限或用户显式锁档除外，DSH 将 `medium` 映射为实际 `high`）；阶段 3 打包并发跑三门禁；无头写码端内建防高上下文退化纪律（大文件切片读、合批改码、按模块拆空白会话与心跳用量预警切换）；
  - **仓外写盘提前拆离**：`final-plan.md` 定稿前强制仓外写盘预检并标注 `WORKSPACE` / `PUBLISH` / `NO_WRITE`；含仓外写盘时拆为 2.1 仓内改码与单测（仅 `WORKSPACE`，派写码端，单项目根正向绑定、不扩大 `add_dirs`）与 2.2 仓外发布/迁移（仅 `PUBLISH`，严禁派写码端，留最后一步由主窗确认或给单条命令，表头严禁含「处置」）；含未完成 2.2 项时以 `pending_publish=true` / `待发布：是` 保留未完结恢复标记，发布完成或用户豁免清标前不得提前输出完成标记。
- **三期 5 项提速能力（三档变速箱 · 秒级信号唤醒 · 结构化体检单）**：
  - **三档审查变速箱**：`fast` 闪电 / `standard` 标准 / `heavy` 重装甲（默认 `standard`），支持设置表编号 `8` 直改、当次口令「红蓝对抗 闪电/重装甲 <任务>」或 `RED_BLUE_AUDIT_TIER` 覆盖，与运行模式 `0–4` 正交；高危安全/并发/凭据自动升 `heavy`，全档位守本窗只读锁、写前 `diff-baseline` 零漂移与脱敏门禁。
  - **写码端自动配速**：`executor.variant` 支持 `auto`（`""`/`auto` 严禁直传桥接），派单层按 `fast`/小修/文档/单测→`low`、`standard`/常规→`medium`（DSH 映射实际 `high` 并明示）、`heavy`/高危→`high` 自动解析，显式锁档原样透传；配合阶段 3「写码端施工图纸预打包骨架」（本批根/采纳 ID/目标文件/行号+符号双锚点/改动要点/禁动保护点/生效推理档/唯一 1 条聚合最终验证命令/独占回执）。
  - **信号文件秒级自动唤醒**：长作业首选 `wait_seconds=0` 拿 `signal_file` → 后台挂起只读 `scripts/wait_signals.py` → 完工秒级唤醒主窗 → `*_status(wait_seconds=0)` 收卷，退出码 `0/1/124/2`；无信号文件或旧桥仍完整保留 `120–180s` 定时器唤醒与 9 条低频兜底契约（`MAX_WAIT_SECONDS=75`、首次探明后穿插，收卷即取消）。
  - **`diff-baseline --preflight` 体检单内联**：只读直出增删行统计（199/200/201 边界）、编码（BOM/CRLF/非法 UTF-8）、独立 `__pycache__`/`.pyc` 缓存扫描、脱敏汇总与 `<200` 行内联 diff；内联 diff 经内存扫描器二次脱敏校验，命中即抑制为 `None` 并标 `suppressed_due_to_sanitize_findings`；审查端无需重复敲命令核查编码/换行/文件清单与缓存扫描。
  - **闪电档单端 B 复验与硬封顶**：`review_tier=fast` 设计期无 R1 且已落盘非空 `final-plan.md` 可跳 R1（`FAST_SKIPPED_R1`），复验期允许单端 B 直判（`fast_single_b_verify`，保留 `[REVIEW-INCOMPLETE]` 与盲审自证拦截）；`verify-v3+` 立即熔断 `VERIFY_BUDGET_EXHAUSTED`（`check-round` 退出 1），并强化「无真实触发路径不认 P0（禁 3+ 事件微秒交错静态脑补标 P0）」。
- **抗偏见、确定性显式 ASCII 令牌与 SSOT 二元硬红线表**：
  - 对端输出严格按不可信待核验数据处理（防间接提示注入）；`E1 > E2 > E3` 证据 3 律、Steelman + YAGNI 压测、R2 单票解冻权、`[ID-ANCHOR]` 防串台与 `[USER-APPROVED]`/`[RE-SIGNED]`/`[USER-REVOKED]` 显式账本；
  - **10 项二元硬红线 + P0 真实场景准入三问**为唯一裁决权威（四维评分 `35/35/15/15` 仅作展示参考）；设计期默认 R1 直出、至多 1 轮 R2（`--max-rounds 2`）；改后盲验至多 1 次定点修复（`fix_budget=1`）+ `verify-v2` 仅核修复点与红线即强制输出三终态收口（取消 `verify-v3` 与复验追加对抗）；
  - **跨会话项目保护点记忆**：严守四顶层子命令白名单，经 `prefs memory show/set/clear --target <TARGET>` 管理；存 `<EXCHANGE_ROOT>/_project-memory/<slug>-<sha256_12>.json`（按规范化实际目标目录路径哈希隔离，JSON 不存本机绝对路径，强守卫拒写目标仓/Git 根内，`prefs reset` 不删记忆），硬限 `<=8` 条、单条去换行 `<=160` 字，拒协议控制令牌、本机用户路径与真实邮箱，`init-info` 双分支自动带入 `project_guardrails` 并对称透传 A/B。

---

## 运行模式一览（编号永久固定 `0–4`）

启动时输入「`红蓝对抗 <审查目标>`」或 `/red-blue-audit`，零配置按意图智能分流；口令含「`只审不改` / `只出结论`」时跳过写码端探测，产出 `final-plan.md` 即停：

| 模式 | 适用环境 | 流程简述 |
| :--- | :--- | :--- |
| **0. 只审不改** | 任意环境 | 只出双端盲审报告与 `final-plan.md` 方案，绝不改任何代码（审查完即停） |
| **1. 全自动模式（MCP 铁三角）** | 挂载审查 B + 任意自动写码端 | A 与只读 B 真并行盲审定稿 → 已配写码端（无头/桌面 OpenCode、`codexBridge` 等）自动改码并自测全绿 → 全新只读会话 `verify-v1` 盲验（至多 1 次定点修复 + `verify-v2` 强制收口） |
| **2. 半自动模式** | 挂载只读审查 B MCP | A 与 MCP 只读 B 对抗定稿 → 一键输出主窗口改码提示词 → 改后双端独立盲验 |
| **3. 纯手动模式（通用零依赖）** | **任意 AI 客户端 / 网页端** | 侧边窗 A + 外部异构端 B 两步快发盲审对抗 → 主窗口按终审方案改码 → 改后双端盲验 |
| **4. 单窗口模式** | 单窗口闭环 | 本窗独自审查落盘 `final-plan.md` 后硬停顿，仅在明确发出「在本窗口直接修改」指令后解锁实施 |

---

## 工作流闭环

```mermaid
flowchart LR
    S0["零配置智能分流/模式确认 + init-info --write-dir 原子直写基线"] --> R1["阶段 1：双端独立盲审（R1 默认直出）"]
    R1 -->|"仅硬红线实质分歧"| R2["阶段 2：交叉对抗合议（至多 1 轮 R2 封顶）"]
    R1 -->|"零发现或高中危一致"| FP["落盘 final-plan.md + 并发三门禁核验"]
    R2 --> FP
    FP -->|"只审不改 / 只出结论"| END0["交付方案收口"]
    FP --> EXEC["阶段 3：写码端实施 1 次 + 自测全绿"]
    EXEC --> V1["阶段 4：verify-v1 全新会话独立盲验"]
    V1 -->|"10 项硬红线全 PASS"| DONE["通过并输出完成标记"]
    V1 -->|"真硬红线 FAIL"| FIX1["唯一 1 次定点修复（fix_budget=1）"]
    FIX1 --> V2["verify-v2 仅核修复点与红线"]
    V2 -->|"10 项全 PASS"| DONE
    V2 -->|"仍未通过 / 缺证据"| END1["强制输出待核实或不通过收口"]
```

---

## 目录结构

```text
red-blue-audit/
├── SKILL.md                                  # 技能精简路由内核、SSOT 硬红线表、内嵌战况卡骨架与四阶段协议
├── references/
│   ├── ux-menu-and-config.md                 # 按需加载：显性入口 4 项、菜单/设置/帮助实时联动、4 列表格直改与口令配置详解
│   ├── codex-accounts.md                     # 按需加载：仅触发 codex账号 时的账号状态卡与热切映射
│   ├── onboarding-hook.md                    # 按需加载：可选 SessionStart 引导钩子最小接入片段
│   ├── templates-debate.md                   # 阶段 1–3 核心模板：轻量 00-task、R1 批量读码铁律、R2 签收表与 final-plan 骨架
│   ├── channel-mcp.md                        # 4 类正交视角库、MCP/写码通道协议、分层推理与心跳治理、本机 CLI 隔离中继
│   └── templates-manual-handoff.md           # 按需加载：手动/半自动及模式 4 转主窗口的实施、拍板与盲验模板
├── scripts/
│   ├── audit_state.py                        # 零依赖状态机：init-info / diff-baseline / check-round / prefs 四子命令
│   ├── onboarding_hook.py                    # 零依赖只读 SessionStart 引导钩子（<100ms，已配置静默零输出）
│   ├── wait_signals.py                       # 零依赖只读信号文件等待器（秒级唤醒，退出码 0/1/124/2）
│   └── sanitize_gate.py                      # 零依赖脱敏与编码门禁：单次 open() 管道、字符预筛、凭据/IP/用户路径扫描 + UTF-8 无 BOM + LF
└── tests/
    ├── test_audit_state.py                   # audit_state.py 单元测试（CLI/JSON 契约与显式令牌回归）
    ├── test_doc_contracts.py                 # 文档与规则契约测试（个人路径/链接完整性/子命令白名单/SKILL 硬红线）
    ├── test_onboarding_hook.py               # onboarding_hook.py 离线单测（未配置 1 行提示、已配置静默、只读验证）
    ├── test_wait_signals.py                  # wait_signals.py 离线行为单测（即时/异步/失败不早退/any/超时/非法路径）
    └── test_sanitize_gate.py                 # sanitize_gate.py 单元测试（含单次 open 与 ReDoS 线性回归）
```

---

## 安装与配置

### 1. 安装到 Agent Skill 目录

将本仓库克隆到你的 AI 编程助手自定义技能目录（按所用客户端任选其一）：

```bash
# 例如 Antigravity 自定义技能目录
git clone https://github.com/KAIUC/red-blue-audit.git ~/.gemini/config/skills-custom/red-blue-audit

# 或通用 .agents 技能目录
git clone https://github.com/KAIUC/red-blue-audit.git ~/.agents/skills/red-blue-audit
```

### 2. 零配置直接用与可选引导钩子

- **零配置直用**：直接发「红蓝对抗 <审查目标>」即开审，意图分流自动选模式，无需任何配置；随时发 `菜单` / `设置` / `帮助` / `退出` 微调或终止（旧别名 `搭配向导`/`修改配置` 等静默兼容）；发 `codex账号` 查看与热切 Codex 无头账号模式。
- **可选 `SessionStart` 新手提醒钩子**：参考 [references/onboarding-hook.md](./references/onboarding-hook.md) 挂载只读脚本 `scripts/onboarding_hook.py`（`<100ms`，未配置时 1 行轻提示，配置完永久静默）。
- **仓外交换目录**：脚本按以下优先级自动解析 `<EXCHANGE_ROOT>`：
  1. 环境变量 `RED_BLUE_AUDIT_ROOT`（需可写且不位于目标仓库内）
  2. 外置偏好文件 `~/.gemini/red-blue-audit.user.json` 中的 `exchange_root`
  3. 目标项目所在 Git 仓库父目录的 `audit-exchange/`
  4. 非 Git 目标目录父目录的 `audit-exchange/`
  5. `~/.gemini/audit-exchange/`

### 3. 触发方式

在对话开头输入以下任一形式即可触发（日常编码与普通提问不会误触发）：

- `红蓝对抗 审查当前项目有没有潜在 Bug 和边界隐患`（零配置直跑，意图分流自动选模式）
- `红蓝对抗 只审不改 审查 auth 模块鉴权边界`
- `/red-blue-audit`
- 显性入口：`菜单`、`设置`、`帮助`、`退出`（旧别名 `搭配向导`/`修改配置` 等静默兼容）；`codex账号` 独立触发账号管理

---

## 内置脚本与本地验证

所有脚本均使用 Python 3.9+ 标准库，建议加上 `-B` 参数避免生成 `.pyc` 文件：

```bash
# 1. 运行全量单元测试
python -B -W default -m unittest discover -s tests -v

# 2. 对规则、文档与脚本运行脱敏与编码门禁（严格 UTF-8 无 BOM + LF）
python -B scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references scripts

# 3. 验证只读 SessionStart 新手引导钩子（已配置零输出，未配置输出 1 行轻提示）
python -B scripts/onboarding_hook.py

# 4. 四个核心子命令：init-info / diff-baseline / check-round / prefs
# 单进程复合初始化（--write-dir 原子直写 baseline.json，stdout 仅返回紧凑摘要）
python -B scripts/audit_state.py init-info --target "<TARGET_PROJECT>" --project "<proj>" --task "<task>" --write-dir "<EXCHANGE_DIR>"
# 写前漂移预检与改后真实变更锚定
python -B scripts/audit_state.py diff-baseline "<TARGET_PROJECT>" "<EXCHANGE_DIR>/baseline.json"
# 校验交换目录状态、身份锚点与账本（支持 --find-active 与 --max-rounds 2 收敛封顶）
python -B scripts/audit_state.py check-round "<EXCHANGE_DIR>" --expected-round 2 --max-rounds 2
# 查看或修改三角色外置偏好（只读 show / 原子单键 set / 重置 reset / 本机探测 probe）
python -B scripts/audit_state.py prefs show
# 设置可控写码备胎顺序（空串清回默认；成员限写码端枚举与末尾 pause）
python -B scripts/audit_state.py prefs set executor.fallback_order "dshHeadlessBridge -> codexBridge -> pause"
# 跨会话仓外项目保护点记忆（show / set --point ... / clear；不写目标仓，prefs reset 不删除）
python -B scripts/audit_state.py prefs memory show --target "<TARGET_PROJECT>"
python -B scripts/audit_state.py prefs memory set --target "<TARGET_PROJECT>" --point "<保护点>"
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
