# red-blue-audit

面向 AI 编程助手的**通用跨窗口双 Agent 红蓝对抗审查技能（Agent Skill）**——通过「异构双模型零锚定盲审 → 去偏见交叉对抗收敛 → 外科手术式改码 → 改后独立盲验闭环」，系统性消除单模型盲区、谄媚认账与改后回归风险。

> **纯手动三窗口模式 100% 零依赖开箱即用**；内置脚本零第三方依赖（Python 3.9+ 标准库实现），自带 **168 项**自动化单元测试；参考手册按阶段/通道物理拆分为 **5 份**按需分片，首轮必读三文档总体积控制在 **34.6 KB**（`<= 38.5 KB`，较拆分前降幅超 50%）。

---

## 核心特性

- **真盲审、零泄题与真异步并行**：Agent A 与异构 Agent B 在首轮独立只读审查目标源码，仓外隔离交换目录确保目标项目零污染；MCP 通道（`codexBridge` / 无头或桌面 `opencode` 只读 `plan`）支持 `wait_seconds=0` 后台即刻起跑 B + A 同步只读预检与独立盲审（大仓库/大文件优先派只读 `research` 子 Agent 回传 `<=30` 行线索卡），纯手动模式支持两步快发并行。
- **全链路上下文瘦身与三端提速**：
  - `init-info --write-dir` 原子直写 `baseline.json`，stdout 仅返回紧凑摘要与路径，不把全量文件字典喷入对话；
  - 支持 `reply_file` 自动直落盘（主会话仅收顶部预览）与 `wait_seconds=75` 低频等待；R1 附客观路径与体积清单并要求单命令批量读码；
  - 200 行内小改动直接内联精简 diff 进盲验提示词；阶段 3 优先将 `check-round` + `sanitize_gate` + 写前 `diff-baseline` 打包并发执行；无头写码端内建防高上下文退化纪律（大文件切片读、合批改码、按模块拆空白会话与心跳用量预警切换）。
- **外置偏好、弹窗/固定模式自由切换与防误跳过硬锁**：
  - 偏好仅读写 `~/.gemini/red-blue-audit.user.json`（绝不污染技能目录或目标仓库），统一走 `audit_state.py prefs show/set/reset`；
  - `default_mode` 支持 `ask`（每次带任务先弹窗选模式，不覆盖 `ask`）↔ `auto | semi | manual | single`（固定零弹窗直跑），优先级「当次口令 > `RED_BLUE_AUDIT_MODE` > `user.json`」，任何偏好均严禁解除只读锁或代替模式 4 当次批准；
  - 内置 **8 大快捷口令**（`菜单` / `配置` / `修改配置` / `配置引导` / `重新检测` / `帮助` / `codex账号` / `退出红蓝对抗`）、**防中途误跳过对抗硬锁**（未结案且未收到退出口令前拒擅自切任务）以及 **4 阶段动态「三端战况卡」**（`🔵 Agent A` 动作永远置顶）。
- **抗偏见、防谄媚与单票解冻权**：
  - 严格将对端输出视为不可信待核验数据（防御间接提示注入）；
  - `E1（实证/复现） > E2（精确源码链路） > E3（推断）` 证据适用范围 3 律与 YAGNI/ROI 反方压测；否定原设计前先 1 句 Steelman 还原作者意图；
  - R2 中 A 对拟合并冻结项须附「1 句合并方案摘要」并显式赋予 B **单票解冻权**，讨论状态（`FROZEN`）与实际处置（`采纳 / 驳回 / 暂缓 / 待拍板`）严格分离。
- **确定性显式 ASCII 令牌协议（零中文自然语言黑名单）**：
  - 确定性脚本只校验显式结构与 ASCII 令牌，语义真实性由异构双模型对抗核验；
  - **高/中危签收依据门槛**：仅认精确源码/符号定位（`file.py:12`、`L12`、`第12行`、`func()`）或以 `[E1-OBS]` 开头且后附 `>=6` 非空白实质实测字符；
  - **终稿变更显式授权与强制吊销**：终稿处置较最近有效双签发生变动时，仅认核对表显式依据列或 `## 用户终审修订` 非缩进具名行的 `[USER-APPROVED]` / `[RE-SIGNED]`；关联行任意位置出现 `[USER-REVOKED]` 立即强制吊销（`revoked_ids` 压倒 `override_ids`）；
  - **单行身份锚点**：R2+ 绑定 `[ID-ANCHOR] task=<slug> | stage=<stage> | round=R<k> | digest=<8位短指纹>`，彻底杜绝跨任务、跨阶段、跨轮串台。
- **SSOT 二元硬红线表、分层推理与防死循环**：
  - **10 项二元硬红线 + P0 真实场景准入三问**：全部 PASS 即通过，三终态统一（通过 / 待核实 / 不通过）；四维评分 `35/35/15/15` 仅作展示参考，严禁仅因非红线主观扣分打回，E3 推断严禁单独作 P0；
  - **推理强度按任务与争议烈度分层**：常规 R1 与改后盲验默认 `high`，轻量小改（`<=2` 个文档/配置或指定快审）与少量低优签收可降 `medium`，高危安全/复杂架构及 R2 关键分歧守 `xhigh`；
  - **收敛与修复预算封顶**：设计期默认 R1 直出，仅硬红线实质分歧至多 1 轮 R2（`--max-rounds 2` 熔断 `USER_DECIDE`）；改后盲验仅真硬红线 FAIL 时允许至多 **1 次定点修复（`fix_budget=1`）** + `verify-v2` 仅核修复点与红线即强制输出三终态收口（取消 `verify-v3` 与复验追加对抗）。
- **零依赖高性能工具链**：内置 `audit_state.py`（`init-info --write-dir` 原子直写基线、`prefs show/set/reset`、Git 与非 Git 漂移清单、状态机收敛与 `check-round` 联合校验）与 `sanitize_gate.py`（单次受控 `open()` 管道、无损字符预筛与零切片 CIDR、密钥/凭据/IP/用户路径脱敏与 UTF-8 无 BOM + strict LF 门禁）。

---

## 运行模式一览（编号永久固定 `0–4`）

启动时输入「`红蓝对抗 <审查目标>`」或 `/red-blue-audit`，按当前偏好（`ask` 弹窗选模式或固定默认直跑）执行；口令含「`只审不改` / `只出结论`」时跳过写码端探测，产出 `final-plan.md` 即停：

| 模式 | 适用环境 | 流程简述 |
| :--- | :--- | :--- |
| **0. 只审不改** | 任意环境 | 只出双端盲审报告与 `final-plan.md` 方案，绝不改任何代码（审查完即停） |
| **1. 全自动模式（MCP 铁三角）** | 挂载审查 B + 无头/桌面写码 MCP | A 与只读 B 真并行盲审定稿 → 无头优先写码端（`opencodeHeadlessBridge` → `opencodeBridge`）自动改码并自测全绿 → 全新只读会话 `verify-v1` 盲验（至多 1 次定点修复 + `verify-v2` 强制收口） |
| **2. 半自动模式** | 挂载只读审查 B MCP | A 与 MCP 只读 B 对抗定稿 → 一键输出主窗口改码提示词 → 改后双端独立盲验 |
| **3. 纯手动模式（通用零依赖）** | **任意 AI 客户端 / 网页端** | 侧边窗 A + 外部异构端 B 两步快发盲审对抗 → 主窗口按终审方案改码 → 改后双端盲验 |
| **4. 单窗口模式** | 单窗口闭环 | 本窗独自审查落盘 `final-plan.md` 后硬停顿，仅在明确发出「在本窗口直接修改」指令后解锁实施 |

---

## 工作流闭环

```mermaid
flowchart LR
    S0["偏好/模式确认 + init-info --write-dir 原子直写基线"] --> R1["阶段 1：双端独立盲审（R1 默认直出）"]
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
│   ├── ux-menu-and-config.md                 # 按需加载：首次引导、三角色解耦、8 大快捷口令与 2.8 动态战况卡完整模板
│   ├── templates-debate.md                   # 阶段 1–3 核心模板：轻量 00-task、R1 批量读码铁律、R2 签收表与 final-plan 骨架
│   ├── channel-mcp.md                        # 4 类正交视角库、MCP 铁三角/半自动协议、分层推理、75s 心跳与无头写码防退化纪律
│   ├── templates-manual-handoff.md           # 按需加载：手动/半自动及模式 4 转主窗口的实施、拍板与盲验模板
│   └── channel-cli.md                        # 按需加载：仅用户显式要求本机异构 CLI 隔离只读中继时读取
├── scripts/
│   ├── audit_state.py                        # 零依赖状态机：init-info(--write-dir)、prefs show/set/reset、漂移清单、锚点与 check-round
│   └── sanitize_gate.py                      # 零依赖脱敏与编码门禁：单次 open() 管道、字符预筛、凭据/IP/用户路径扫描 + UTF-8 无 BOM + LF
└── tests/
    ├── test_audit_state.py                   # audit_state.py 单元测试（含 --write-dir、prefs 与显式令牌契约回归）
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

### 2. 外置用户偏好与仓外交换目录（可选）

- **用户偏好**：首次启动自动引导并写入 `~/.gemini/red-blue-audit.user.json`（支持 `default_mode` 在 `ask / auto / semi / manual / single` 间切换以及三角色工具、模型与推理档位配置），随时可发 `配置` / `修改配置` 查看或热改。
- **仓外交换目录**：为保证审查产物与目标项目物理隔离，脚本按以下优先级自动解析 `<EXCHANGE_ROOT>`：
  1. 环境变量 `RED_BLUE_AUDIT_ROOT`（需可写且不位于目标仓库内）
  2. 外置偏好文件 `~/.gemini/red-blue-audit.user.json` 中的 `exchange_root`
  3. 目标项目所在 Git 仓库父目录的 `audit-exchange/`
  4. 非 Git 目标目录父目录的 `audit-exchange/`
  5. `~/.gemini/audit-exchange/`

### 3. 触发方式与快捷口令

在对话开头输入以下任一形式即可触发（日常编码与普通提问不会误触发）：

- `红蓝对抗 审查当前项目有没有潜在 Bug 和边界隐患`
- `红蓝对抗 只审不改 审查 auth 模块鉴权边界`
- `/red-blue-audit`
- 快捷口令：`菜单`、`配置`、`修改配置`、`配置引导`、`重新检测`、`帮助`、`codex账号`、`退出红蓝对抗`

---

## 内置脚本与本地验证

所有脚本均使用 Python 3.9+ 标准库，建议加上 `-B` 参数避免生成 `.pyc` 文件：

```bash
# 1. 运行全量单元测试（168 项用例）
python -B -W default -m unittest discover -s tests -v

# 2. 对规则与文档运行脱敏与编码门禁（严格 UTF-8 无 BOM + LF）
python -B scripts/sanitize_gate.py --block-user-paths SKILL.md README.md references scripts/audit_state.py

# 3. 单进程复合初始化（加 --write-dir 原子直写 baseline.json，stdout 仅返回紧凑摘要）
python -B scripts/audit_state.py init-info --target "<TARGET_PROJECT>" --project "<proj>" --task "<task>" --write-dir "<EXCHANGE_DIR>"

# 4. 查看或修改外置偏好（只读 show / 原子单键 set / 重置 reset）
python -B scripts/audit_state.py prefs show

# 5. 校验交换目录状态、身份锚点与稳定 ID 账本（支持单进程联合检查）
python -B scripts/audit_state.py check-round "<EXCHANGE_DIR>" --expected-round 2 --max-rounds 2
python -B scripts/audit_state.py ledger-check "<EXCHANGE_DIR>"
```

---

## 开源协议

本项目基于 [MIT License](./LICENSE) 开源。
