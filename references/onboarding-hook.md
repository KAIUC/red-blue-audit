# 新客户引导钩子（可选兼容项，按需加载）

> 触发时机：**仅**当用户询问如何为新环境配置会话开场自动提醒钩子，或排查首次引导接入时读取；日常审查热路径不加载本文件。
> **定位**：零配置智能一键直跑下，本钩子为**可选兼容项**——不挂载也不影响任何功能；挂载后仅在未配置偏好时输出 1 行轻提示，已配置永久静默零打扰。

---

## 一、行为契约（与 `scripts/onboarding_hook.py` 一致）

- 严格只读、零第三方依赖、单次文件存在性检查（耗时 `<100ms`），任何异常均安全降级静默返回 `0`，绝不阻塞会话启动。
- 本机**未配置** `~/.gemini/red-blue-audit.user.json`（或 `RED_BLUE_AUDIT_PREFS_PATH` 指定路径）：输出 1 行中文轻提示「零配置一键直跑：直接发送『红蓝对抗 <你的任务>』即可开审；随时发送『菜单』或『设置』进行微调」，退出码 `0`。
- 本机**已配置**：无任何输出，退出码 `0`。

## 二、本地自检（只读、零副作用）

```bash
# 未配置态：输出 1 行轻提示；已配置态：零输出
python -B "<SKILL_DIR>/scripts/onboarding_hook.py"
# 离线验证未配置态
python -B "<SKILL_DIR>/scripts/onboarding_hook.py" --prefs-path "/tmp/nonexistent-rba-prefs.json"
```

## 三、最小接入片段（宿主 `SessionStart` 挂钩，按需选用）

> 将 `<SKILL_DIR>` 替换为你的技能安装目录（如 `~/.gemini/config/skills-custom/red-blue-audit`）。支持 Shell Hook 的宿主（Antigravity / Claude Code 等）在会话初始化钩子中注册单条只读命令即可：

```json
{"hooks": {"SessionStart": [{"hooks": [{"type": "command", "command": "python -B \"<SKILL_DIR>/scripts/onboarding_hook.py\"", "timeout": 5}]}]}}
```

## 四、取消或重置

完成一次偏好写入生成配置文件后即自动永久静默，无需卸载钩子；彻底卸载从宿主配置删除上述 `SessionStart` 条目即可；重新体验首次引导发 `设置` 重置偏好（仅重置偏好文件，不动 MCP 或账号池）。
