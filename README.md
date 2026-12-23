# ApexPPPoEGuard — Apex 宽带自动重拨助手

> 专为 **校园网 PPPoE 拨号 + 玩 Apex Legends / EA 反作弊掉线** 场景打造的 Windows 一体化启动与秒级自动重拨工具（开源源码 + GitHub Actions 自动构建单文件绿色 `.exe`）。

[![Build & Release](https://github.com/ZHANGYC6407/ApexPPPoEGuard/actions/workflows/build-release.yml/badge.svg)](https://github.com/ZHANGYC6407/ApexPPPoEGuard/actions/workflows/build-release.yml)
![Windows](https://img.shields.io/badge/Platform-Windows%2010%2F11%20x64-0078D4?logo=windows&logoColor=white)
[![Release](https://img.shields.io/github/v/release/ZHANGYC6407/ApexPPPoEGuard?color=16A34A)](https://github.com/ZHANGYC6407/ApexPPPoEGuard/releases/latest)
![License](https://img.shields.io/badge/License-MIT-blue)
![No%20Password%20Stored](https://img.shields.io/badge/Privacy-不存储明文密码-0F172A)

<p align="center">
  <img src="docs/preview.png" alt="Apex 宽带自动重拨助手主界面" width="660" />
</p>

## 解决什么痛点？

校园网使用有线 PPPoE 拨号时，启动 Apex Legends 或加载 EA 反作弊（`EAAntiCheat`）后，经常出现以下情况：

1. **普通断线**：有线连接直接掉线或以太网网卡被禁用，需要切出去手动重拨。
2. **“假在线 / 静默断流”（最坑）**：直播/游戏已经断网，但 Windows 右下角仍显示以太网已连接——实际观测中，`Microsoft-Windows-NetworkProfile` 往往比 `RasMan` 超时报错（错误码 `829`）**提前 1 分钟以上**才感知断开。

本工具直接结合 **Windows 内核断线事件** + **绑定宽带通道的主动探测** + **Apex 一键启动守护**，将传统 1～2 分钟的断网等待压缩到 **约 2 秒内判定并立即重拨**（拨号握手通常仅 1～6 秒）。

## 核心特性

- **3 层断线 / 假在线极速检测**
  ```mermaid
  flowchart LR
      A["宽带连接运行中"] --> B["层1: 物理网卡与 PPPoE LUID 状态 (1ms 内)"]
      A --> C["层2: NetworkProfile Event 10001 实时订阅"]
      A --> D["层3: IP_UNICAST_IF 绑定探测 (223.5.5.5 / 114 / 223.6.6.6 :53)"]
      B -->|异常| E["RasHangUpW 挂断假在线会话"]
      C -->|比 RasMan 提前 ~1 分钟| E
      D -->|连续 3 次无响应 ≈2s| E
      E --> F["立即调用 RasDialW 自动重拨"]
  ```
  - 主动探测同时绑定宽带本地 IP 与 `IP_UNICAST_IF`，**严格走 PPPoE 通道，绝不串流到 Wi-Fi 误判**。
  - **防误杀保护**：当前会话至少成功探测 1 次后才启用主动断流挂断；连续 3 次重拨后公网仍无响应时自动冷却 `30s`，避免上游故障期间反复重拨。
- **智能退避 & 校园网防锁号**
  - 默认 `0` 秒稳定等待，断线即拨；遇到网卡重置期（`651` / `678` / `829`）按指数退避快速重试；遇到端口忙碌（`756` / `633`）自动等待重检。
  - 连续 `3` 次返回错误 `691`（密码错误或旧会话尚未在 BRAS 释放）自动暂停重试并弹窗提醒，防止校园网账号被锁。
  - 自动识别系统从睡眠/休眠唤醒，额外等待网络稳定。
- **可选自动启用被禁用网卡**
  - 若反作弊或驱动异常将有线网卡设为“已禁用”，可勾选 **“网卡被禁用时自动重新启用（需管理员权限）”** 并点击 **“以管理员重启”**。平时切换 Wi-Fi 手动禁用以太网时请保持该选项关闭。
- **Apex 一体化启动与生命周期守护**
  - 自动识别 Steam 版 Apex（`steam://rungameid/1172470`），也支持自定义选择启动程序。
  - 支持：**启动前自动确保宽带已连接**、**一键启动最小化到托盘**、**Apex 与反作弊全部退出 20 秒后自动退出助手**（留出缓冲期避免反作弊交接或闪退重启误退）。
  - 支持 **“创建桌面快捷方式”**（自动优先使用本机 Apex 图标，找不到则回退为自绘内嵌图标），也可勾选 **“双击主程序直接启动 Apex”**。
  - 若通过管理员模式运行助手，会经由 `explorer.exe` 拉起 `steam://`，避免连带提权 Steam。
- **零侵入、隐私友好**
  - **不注入、不挂钩、不修改**任何游戏或反作弊进程（游戏检测仅做只读进程名快照）。
  - 账号密码直接从 Windows 系统已保存的拨号凭据（`rasapi32.dll`）在内存中读取，拨号完成后立即 `memset` 清零，**绝不写入配置文件或日志**。
  - 所有 Release 均由 **GitHub Actions** 从公开源码自动测试、打包并生成 `SHA256SUMS.txt`，透明可审计。

## 快速开始

1. 前往 [Releases](https://github.com/ZHANGYC6407/ApexPPPoEGuard/releases/latest) 下载最新的 `ApexPPPoEGuard-v*-win64.exe`（可核对同页的 `SHA256SUMS.txt`，下载后可随意重命名）。
2. 确保你已在 Windows 系统的宽带连接中勾选 **“记住密码”** 并成功手动连接过一次。
3. 将 `.exe` 放到任意固定文件夹并双击运行：
   - 界面会自动识别你的宽带连接、物理以太网网卡及 Steam 版 Apex 启动项。
   - **日常开黑**：点击红色 **“启动 Apex”** 按钮，或点击 **“创建桌面快捷方式”**；也可以勾选 **“双击主程序直接启动 Apex”**，以后双击单个 `.exe` 即可一键开玩。
   - 若想在设置界面被跳过后重新打开，右键右下角托盘图标选择 **“显示主界面”**，或使用 `--show-ui` 参数启动。

### 命令行参数（可选）

| 参数 | 作用 |
| --- | --- |
| `--launch-apex` | 自动开启监控、确保宽带就绪并启动 Apex Legends |
| `--minimized` | 启动时直接最小化到系统托盘 |
| `--show-ui` | 强制显示主界面（覆盖“双击主程序直接启动 Apex”） |

## 从源码运行与构建

要求：Windows 10/11（64 位）+ Python 3.11+。

```powershell
# 1. 克隆仓库并安装依赖
git clone https://github.com/ZHANGYC6407/ApexPPPoEGuard.git
cd ApexPPPoEGuard
python -m pip install -r requirements-dev.txt

# 2. 运行单元测试
python -m unittest discover -s tests -v

# 3. 直接从源码运行
python main.py

# 4. 打包为单文件 EXE（输出至 dist/ApexPPPoEGuard-win64.exe）
pyinstaller --noconfirm --clean build.spec
```

### 自动化发布（GitHub Actions）

工作流文件位于 `.github/workflows/build-release.yml`：
- 推送或提 PR 到 `main` 时，自动执行语法检查、单元测试、PyInstaller 构建与隔离目录 `--self-test`，并上传构建产物。
- 推送 `v*` 标签（例如 `git tag v1.0.2 && git push origin v1.0.2`）时，自动同步版本号、计算并校验 `SHA256SUMS.txt`，随后发布对应的 GitHub Release。

## 目录结构

```text
ApexPPPoEGuard/
├── .github/workflows/build-release.yml  # CI 测试、打包与自动 Release
├── assets/app_icon.ico                  # 原创自绘多分辨率图标 (16-256px)
├── docs/preview.png                     # 主界面预览图
├── src/apex_pppoe_guard/
│   ├── __init__.py                      # 版本号
│   ├── config.py                        # 配置读写 (UTF-8/BOM)、日志轮转、开机自启
│   ├── win_net.py                       # Win32 RAS/iphlpapi、事件订阅、绑定探测、Apex 启动
│   ├── monitor.py                       # 3 层断线/假在线检测与退避状态机
│   └── app.py                           # 高 DPI Tkinter GUI、托盘、双事件 IPC、会话管理
├── tests/test_core.py                   # 单元测试（兼容无 PPPoE 的 CI 环境）
├── main.py                              # 程序入口
├── build.spec                           # PyInstaller 单文件打包配置
├── version_info.txt                     # Windows PE 版本信息
├── requirements.txt                     # 运行时依赖
└── requirements-dev.txt                 # 构建依赖
```

## 常见问题（FAQ）

<details>
<summary><b>Q1：为什么提示“Windows 尚未保存该宽带连接的账号或密码”？</b></summary>

本工具出于安全考虑不自带密码输入框、也不明文存储密码。请先在 Windows 设置 / `rasphone` 拨号对话框里勾选 **“记住密码”** 并成功连接一次，之后助手即可直接从系统凭据库在内存中读取并拨号。
</details>

<details>
<summary><b>Q2：为什么打开后提示“以太网网卡已禁用”？</b></summary>

如果当前你正在使用 Wi-Fi 而手动禁用了有线网卡，这是正常提示，工具不会擅自重新启用它。如果是玩 Apex 时被反作弊或驱动禁用，可以点击 **“启用网卡”**，或勾选 **“网卡被禁用时自动重新启用”** 并点击 **“以管理员重启”**。
</details>

<details>
<summary><b>Q3：Windows Defender 或杀软误报怎么办？</b></summary>

本程序使用 PyInstaller 打包为单文件 `.exe` 且未购买商用代码签名证书，部分安全软件可能对无签名的 PyInstaller 单文件程序提示“未知发布者”或误报。本项目已完全开源并由 GitHub Actions 自动构建，请仅从本仓库 [Releases](https://github.com/ZHANGYC6407/ApexPPPoEGuard/releases) 下载并核对 `SHA256SUMS.txt`，也可按上方步骤自行从源码构建。
</details>

<details>
<summary><b>Q4：还有哪些减少掉线的系统设置建议？</b></summary>

部分 Realtek 有线网卡在启用节能特性时更容易出现硬件重置掉线：可打开 `ncpa.cpl` → 右键有线网卡 → **属性 → 配置 → 电源管理**，取消勾选“允许计算机关闭此设备以节约电源”；并在 **高级** 中尝试关闭 `Energy-Efficient Ethernet`、`Green Ethernet`、`Power Saving Mode`，或更新网卡驱动至较新版本。
</details>

## 运行环境与安全说明

- **系统要求**：Windows 10 / 11（64 位），已创建至少一个 PPPoE 宽带连接并记住密码。
- **反作弊兼容性**：本工具仅调用 Windows 官方网络与事件 API（`rasapi32.dll`、`iphlpapi.dll`、`Microsoft-Windows-NetworkProfile/Operational`）以及只读进程名快照，不与游戏内存、驱动或网络封包做任何注入/篡改。
- **免责声明**：本工具为个人自用的辅助工具，按“原样”提供，不对任何网络环境差异、运营商策略限制或账号异常承担责任。是否使用请结合所在校园网与平台规范自行评估。

## 更新日志

详见 [CHANGELOG.md](CHANGELOG.md)。

## 许可

本项目采用 [MIT License](LICENSE)。
