# 新客户双层引导钩子与可选 `SessionStart` 接入指南（按需加载）

> 触发时机：**仅**当用户询问如何为新环境/新客户配置会话开场自动提醒钩子，或排查首次引导接入时读取；日常审查热路径不加载本文件。

---

## 一、双层引导设计（零打扰原则）

| 层级 | 触发方式 | 适用范围 | 静默机制 |
| :--- | :--- | :--- | :--- |
| **第 1 层：内置首启钩子（默认开箱即用）** | 首次发送「红蓝对抗」且本机不存在 `~/.gemini/red-blue-audit.user.json` 时，自动启动 4 步交互式搭配向导；随时发 `搭配向导` / `新手引导` 可重走 | 所有 AI 编程客户端（无需任何宿主配置） | 完成一次搭配写入偏好文件后，后续不再弹出首启引导 |
| **第 2 层：可选宿主 `SessionStart` 钩子** | 新开会话时宿主运行只读脚本 `scripts/onboarding_hook.py`（仅 1 次文件存在性检查，耗时 `<100ms`，零外部依赖） | 支持 `SessionStart` Hook 的宿主（如 Antigravity / Claude Code） | **已存在偏好文件时零输出、零打扰**；仅未配置时输出 1 行中文提示，引导发送「红蓝对抗 搭配向导」 |

---

## 二、本地自检（只读、零副作用）

在终端运行以下命令即可验证钩子脚本工作正常（加 `-B` 避免生成 `.pyc`）：

```bash
python -B "<SKILL_DIR>/scripts/onboarding_hook.py"
```

- 若本机**未配置** `~/.gemini/red-blue-audit.user.json`：输出 1 行中文提示，退出码 `0`。
- 若本机**已配置** `~/.gemini/red-blue-audit.user.json`：无任何输出，退出码 `0`。
- 离线验证未配置态（不改动真实偏好）：

```bash
python -B "<SKILL_DIR>/scripts/onboarding_hook.py" --prefs-path "/tmp/nonexistent-rba-prefs.json"
```

---

## 三、宿主 `SessionStart` 挂钩模板（按需选用）

> 请将下方 `<SKILL_DIR>` 替换为你的 `red-blue-audit` 技能安装目录（如 `~/.gemini/config/skills-custom/red-blue-audit` 或 `~/.agents/skills/red-blue-audit`）。

### 1. Antigravity（`~/.gemini/config/hooks.json` 或自定义插件 `hooks/hooks.json`）

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python -B \"~/.gemini/config/skills-custom/red-blue-audit/scripts/onboarding_hook.py\"",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

### 2. Claude Code（`~/.claude/settings.json`）

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "python -B \"~/.agents/skills/red-blue-audit/scripts/onboarding_hook.py\"",
            "timeout": 5
          }
        ]
      }
    ]
  }
}
```

### 3. 其他支持 Shell Hook 的客户端

在会话初始化钩子中注册单条只读命令 `python -B "<SKILL_DIR>/scripts/onboarding_hook.py"` 即可；脚本严格只读、不写任何文件、不联网、不读取业务代码与凭证，任何异常均安全降级静默返回 `0`，绝不阻塞会话启动。

---

## 四、取消或重置提醒

- **日常静默**：走完一次「红蓝对抗 搭配向导」生成 `~/.gemini/red-blue-audit.user.json` 后即自动永久静默，无需卸载钩子。
- **彻底卸载**：从宿主配置文件中删除上述 `SessionStart` 条目即可（不影响第 1 层内置首启与 `搭配向导` 口令）。
- **重新体验首次引导**：发送 `修改配置` → `0`（仅重置技能偏好文件，不动任何 MCP 或账号池配置）。
