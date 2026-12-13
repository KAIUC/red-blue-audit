# red-blue-audit

面向 AI 编程助手的**通用跨窗口双 Agent 红蓝对抗审查技能（Agent Skill）**——通过「异构双模型零锚定盲审 → 去偏见交叉对抗收敛 → 外科手术式改码 → 改后独立盲验闭环」，系统性消除单模型盲区、谄媚认账与改后回归风险。

> **纯手动三窗口模式 100% 零依赖开箱即用**；内置脚本零第三方依赖（Python 3.9+ 标准库实现），自带 **172 项**自动化单元测试；参考手册按阶段/通道物理拆分为 **6 份**按需分片，首轮必读三文档总体积控制在 **36.4 KB**（`<= 38.5 KB`，较拆分前降幅超 50%）。

---

## 核心特性

- **三角色（A / B / 写码端）全自由搭配 + 菜单随时可改**：
  - 全部三角色通过 `~/.gemini/red-blue-audit.user.json`（`audit_state.py prefs show/set/reset`）统一管理，100% 向后兼容旧版配置；
  - **审查 A**：默认当前窗口（`current_window`，全程只读），支持预设期望模型/深度，也可外派至 `subagent` / `codexBridge` / `opencodeHeadlessBridge(plan)` / `opencodeBridge(plan)` / `cli`（外派同样强锁只读）；
  - **独立审查 B**：全开放 `codexBridge` / `opencodeHeadlessBridge(plan)` / `opencodeBridge(plan)` / `cli` / `manual`；
  - **代码执行端（写码端）**：8 项全开放（`opencodeHeadlessBridge` / `opencodeBridge` / `codexBridge` / `cli` / `main_window` / `self_subagent` / `current_window` / `manual`）；
  - **防呆不强拦 + 强隔离兜底**：无硬只读锁拦阻提醒；A/B 同家族或 B/写码端同工具同模型时温和提醒，用户坚持仍放行，但强制阶段 4 `verify-v{V}` 省略 `session_id` 重开全新只读会话并由异构审查 A 兜底；随时可发 `菜单` → `修改配置`（`0–12` 编号）单改任意角色。
- **面向新客户的双层引导钩子 + 4 步交互式搭配向导**：
  - **第 1 层（内置开箱即用）**：检测不到 `~/.gemini/red-blue-audit.user.json` 时，首次发「红蓝对抗」自动静默探测全部本机 MCP/CLI 工具，优先通过原生 `ask_question` 弹窗（无则退化编号菜单）完成「审查 A → 审查 B → 写码端 → 默认启动方式」4 步交互式搭配；随时可发 `搭配向导` / `新手引导` 重走；
  - **第 2 层（可选宿主 `SessionStart` 钩子）**：提供只读、`<100ms`、零外部依赖的 `scripts/onboarding_hook.py` 与按需分片 `references/onboarding-hook.md`（附 Antigravity / Claude Code 挂钩模板），未配置时输出 1 行中文提示，已配置后永久静默零打扰。
- **默认模式切换、防误跳过硬锁与动态三端战况卡**：
  - `default_mode` 支持 `ask`（每次带任务弹窗选模式，不覆盖 `ask`）↔ `auto | semi | manual | single`（固定直跑），优先级「当次口令 > `RED_BLUE_AUDIT_MODE` > `user.json`」，任何偏好均严禁解除本窗只读锁或代替模式 4 当次批准；
  - 内置 **9 大快捷口令**（`菜单` / `搭配向导` / `配置` / `修改配置` / `配置引导` / `重新检测` / `帮助` / `codex账号` / `退出红蓝对抗`）、防中途误跳过对抗硬锁及 4 阶段动态「三端战况卡」（`🔵 Agent A` 动作永远置顶）。
- **真盲审、零泄题、全链路上下文瘦身与三端提速**：
  - 仓外隔离交换目录 + `init-info --write-dir` 原子直写 `baseline.json`（stdout 仅回紧凑摘要）；MCP 支持 `wait_seconds=0` 真异步并行、`reply_file` 自动直落盘、`wait_seconds=75` 低频等待；大仓库/大文件优先派只读 `research` 子 Agent 回传 `<=30` 行线索卡；
  - R1 附客观路径与体积清单并要求单命令批量读码；200 行内小改动直接内联精简 diff 进盲验提示词；阶段 3 打包并发跑三门禁；无头写码端内建防高上下文退化纪律（大文件切片读、合批改码、按模块拆空白会话与心跳用量预警切换）。
- **抗偏见、确定性显式 ASCII 令牌与 SSOT 二元硬红线表**：
  - 对端输出严格按不可信待核验数据处理（防间接提示注入）；`E1 > E2 > E3` 证据 3 律、Steelman + YAGNI 压测、R2 单票解冻权、`[ID-ANCHOR]` 防串台与 `[USER-APPROVED]`/`[RE-SIGNED]`/`[USER-REVOKED]` 显式账本；
  - **10 项二元硬红线 + P0 真实场景准入三问**为唯一裁决权威（四维评分 `35/35/15/15` 仅作展示参考）；设计期默认 R1 直出、至多 1 轮 R2（`--max-rounds 2`）；改后盲验至多 1 次定点修复（`fix_budget=1`）+ `verify-v2` 仅核修复点与红线即强制输出三终态收口（取消 `verify-v3` 与复验追加对抗）。

---

## 运行模式一览（编号永久固定 `0–4`）

启动时输入「`红蓝对抗 <审查目标>`」或 `/red-blue-audit`，按当前偏好（`ask` 弹窗选模式或固定默认直跑）执行；口令含「`只审不改` / `只出结论`」时跳过写码端探测，产出 `final-plan.md` 即停：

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
    S0["4步搭配/模式确认 + init-info --write-dir 原子直写基线"] --> R1["阶段 1：双端独立盲审（R1 默认直出）"]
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
│   ├── ux-menu-and-config.md                 # 按需加载：4 步交互式搭配向导、三角色自由搭配、9 大快捷口令、0–12 修改配置与 2.8 战况卡模板
│   ├── onboarding-hook.md                    # 按需加载：双层新客户引导与可选宿主 SessionStart 挂钩配置模板
│   ├── templates-debate.md                   # 阶段 1–3 核心模板：轻量 00-task、R1 批量读码铁律、R2 签收表与 final-plan 骨架
│   ├── channel-mcp.md                        # 4 类正交视角库、三角色防呆隔离、MCP/Codex 写码协议、分层推理与 75s 心跳治理
│   ├── templates-manual-handoff.md           # 按需加载：手动/半自动及模式 4 转主窗口的实施、拍板与盲验模板
│   └── channel-cli.md                        # 按需加载：仅用户显式要求本机异构 CLI 隔离只读中继时读取
├── scripts/
│   ├── audit_state.py                        # 零依赖状态机：init-info(--write-dir)、三角色 prefs show/set/reset、漂移清单、锚点与 check-round
│   ├── onboarding_hook.py                    # 零依赖只读 SessionStart 引导钩子（<100ms，已配置静默零输出）
│   └── sanitize_gate.py                      # 零依赖脱敏与编码门禁：单次 open() 管道、字符预筛、凭据/IP/用户路径扫描 + UTF-8 无 BOM + LF
└── tests/
    ├── test_audit_state.py                   # audit_state.py 单元测试（含三角色自由配置、--write-dir 与显式令牌回归）
    ├── test_onboarding_hook.py               # onboarding_hook.py 离线单测（未配置 1 行提示、已配置静默、只读验证）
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

### 2. 三角色自由搭配、可选引导钩子与仓外交换目录

- **首次搭配与随时修改**：首次发「红蓝对抗」自动弹出 4 步交互式搭配向导并写入 `~/.gemini/red-blue-audit.user.json`（支持 `reviewer_a` / `reviewer_b` / `executor` 全自由搭配与 `default_mode` 在 `ask / auto / semi / manual / single` 间切换）；之后随时发 `菜单` / `修改配置`（`0–12` 编号）可单改任意角色或发 `搭配向导` 重走。
- **可选 `SessionStart` 新手提醒钩子**：参考 [references/onboarding-hook.md](./references/onboarding-hook.md) 挂载只读脚本 `scripts/onboarding_hook.py`（`<100ms`，未配置提醒 1 行，配置完永久静默）。
- **仓外交换目录**：脚本按以下优先级自动解析 `<EXCHANGE_ROOT>`：
  1. 环境变量 `RED_BLUE_AUDIT_ROOT`（需可写且不位于目标仓库内）
  2. 外置偏好文件 `~/.gemini/red-blue-audit.user.json` 中的 `exchange_root`
  3. 目标项目所在 Git 仓库父目录的 `audit-exchange/`
  4. 非 Git 目标目录父目录的 `audit-exchange/`
  5. `~/.gemini/audit-exchange/`

### 3. 触发方式与快捷口令

在对话开头输入以下任一形式即可触发（日常编码与普通提问不会误触发）：

- `红蓝对抗 搭配向导`（新客户 4 步交互式配置 A / B / 写码端与默认启动方式）
- `红蓝对抗 审查当前项目有没有潜在 Bug 和边界隐患`
- `红蓝对抗 只审不改 审查 auth 模块鉴权边界`
- `/red-blue-audit`
- 快捷口令：`菜单`、`搭配向导`（`新手引导`）、`配置`、`修改配置`、`配置引导`、`重新检测`、`帮助`、`codex账号`、`退出红蓝对抗`

---

## 内置脚本与本地验证

所有脚本均使用 Python 3.9+ 标准库，建议加上 `-B` 参数避免生成 `.pyc` 文件：

```bash
# 1. 运行全量单元测试（172 项用例）
python -B -W default -m unittest discover -s tests -v

# 2. 对规则、文档与脚本运行脱敏与编码门禁（严格 UTF-8 无 BOM + LF）
python -B scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references scripts

# 3. 验证只读 SessionStart 新手引导钩子（已配置零输出，未配置输出 1 行提示）
python -B scripts/onboarding_hook.py

# 4. 单进程复合初始化（加 --write-dir 原子直写 baseline.json，stdout 仅返回紧凑摘要）
python -B scripts/audit_state.py init-info --target "<TARGET_PROJECT>" --project "<proj>" --task "<task>" --write-dir "<EXCHANGE_DIR>"

# 5. 查看或修改三角色外置偏好（只读 show / 原子单键 set / 重置 reset）
python -B scripts/audit_state.py prefs show
python -B scripts/audit_state.py prefs set executor.tool codexBridge

# 6. 校验交换目录状态、身份锚点与稳定 ID 账本（支持单进程联合检查）
python -B scripts/audit_state.py check-round "<EXCHANGE_DIR>" --expected-round 2 --max-rounds 2
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
