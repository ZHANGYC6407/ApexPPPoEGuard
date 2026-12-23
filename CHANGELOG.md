# 更新日志

## v1.0.1 — 2026-12-23

开源源码并启用 GitHub Actions 全自动测试、打包与 Release 发布流程。

### 变更
- **完整源码开源**：模块化整理为 `src/apex_pppoe_guard/`（`win_net.py`、`config.py`、`monitor.py`、`app.py`），并附带 `tests/test_core.py` 单元测试与 `build.spec`。
- **GitHub Actions CI/CD**：新增 `.github/workflows/build-release.yml`：
  - 每次 `push` / `PR` 到 `main` 自动执行语法检查、单元测试、PyInstaller 构建与隔离环境 `--self-test`。
  - 每次推送 `v*` 标签自动同步版本号、校验 `SHA256SUMS.txt` 并发布 GitHub Release 附件。
- **原创开源图标**：新增自绘多分辨率 `assets/app_icon.ico`（16～256px），不含任何第三方受版权保护的图标素材；用户在本地创建桌面快捷方式时仍会自动读取本机 Apex 图标。
- **自检兼容性优化**：`--self-test` 在无 PPPoE 设备的 CI Runner 上亦可完整验证冻结环境、Tkinter/Pillow 渲染及配置文件落盘路径。

## v1.0.0 — 2026-12-22

首个正式发布的单文件绿色 `.exe` 版本。

### 新增功能
- **一键启动 Apex + 自动重拨守护**：自动检测 Steam 版 Apex（`steam://rungameid/1172470`），支持启动前确保宽带就绪、最小化到托盘、游戏与反作弊全部退出 20 秒后自动关闭助手、创建桌面快捷方式以及“双击主程序直接启动 Apex”。
- **3 层断线 / 假在线极速检测**：
  - 物理网卡状态与 PPPoE `LUID` 接口状态检测（1ms 内）。
  - `Microsoft-Windows-NetworkProfile/Operational` Event `10001` 实时订阅（无需管理员权限，比 `RasMan` 超时报错提前约 1 分钟以上）。
  - 绑定宽带本地 IP 与 `IP_UNICAST_IF` 的主动断流探测（AliDNS / 114DNS TCP `53`，绝不走 Wi-Fi 误判），连续 3 次无响应即刻挂断假在线会话并重拨，含防误杀与 `30s` 上游故障冷却机制。
- **内核事件秒级响应**：接入 `RasConnectionNotificationW` 实时监听，默认稳定等待 `0` 秒、兜底检测间隔 `0.5` 秒、链路断开恢复检测 `0.2` 秒。
- **校园网账号保护**：支持指数退避重试；连续 `3` 次错误 `691` 自动暂停并提醒，防止锁号；自动识别睡眠/休眠唤醒。
- **安全凭据调用**：直接读取 Windows 系统已保存的宽带凭据并在内存中立即清零，不落盘、不记录日志。
