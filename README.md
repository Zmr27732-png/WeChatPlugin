# WeChatPlugin (macOS Intel x86_64 微信 4.x 增强插件)

专为 **Intel（`x86_64`）Mac + 高版本 macOS（如 macOS 26 Tahoe）+ 微信 4.x** 设计的极简轻量插件，提供 **微信多开** 与 **静默防撤回** 功能。

## 为什么做这个项目？

在 Intel（`x86_64`）芯片运行高版本 macOS（15 / 26）时，现有多数微信 4.x 开源插件存在两个常见痛点：
1. 新版插件仅编译了 Apple Silicon（`arm64`）架构，Intel Mac 安装 `.pkg` 直接提示「不能安装在这台电脑上」；
2. 含 `x86_64` 架构的旧版插件内置老版 **Dobby Hook** 框架，在初始化调用 `mmap(..., MAP_FIXED)` 申请近距离跳板内存时会触发内核 `EXC_GUARD / GUARD_TYPE_VIRT_MEMORY (DEALLOC_GAP)`，导致微信启动即闪退。

本项目 **完全不依赖 Dobby**，也不包含任何闭源预编译二进制文件，全部源码本地编译、动态扫描定位并自动完成签名校验。

## 功能特性

- **微信多开**
  - 绕过微信 4.x 全局文件锁 `lock/lock.ini` 与 `NSRunningApplication` 单实例检查；
  - 保留单账号目录级锁，防止同一账号被误登两次损坏聊天数据库；
  - 拦截 `NSWorkspace openApplicationAtURL:` 激活调用，修复点击多开窗口/状态栏图标时连带把主窗口一起弹出的问题，各实例窗口独立唤起；
  - **多开通知独立分流**：给每个实例发出的系统通知自动附加发送进程 `PID` 标签，点击通知横幅时通过跨进程广播精准接力唤醒对应实例，并自动抑制 macOS `usernoted` 对主进程的误唤醒，实现「点哪个号的通知，只弹哪个号的窗口」；
  - 微信顶部菜单栏新增 **「微信增强」 → 「登录新微信（多开）」**（快捷键 `⇧⌘N`），也支持终端直接执行 `open -n /Applications/WeChat.app`。
- **静默防撤回**
  - 仅拦截收到的对方 `<sysmsg type="revokemsg">` 撤回指令，原消息完整保留；
  - 不影响你自己主动撤回自己发送的消息；
  - `4.1.7 / 4.1.8` 自动通过微信内置可写 `__DATA` 分发槽实现（可在菜单栏随时开关）；`4.2.x` 自动通过 3 字节静态补丁（`mov al, 1; ret`）实现。
- **一键无损还原**
  - 安装前自动将原版文件与原始 `_CodeSignature` / `entitlements` 完整备份至 `~/.wechat_plugin_backup/`，随时可一键恢复腾讯原版签名状态。

## 已验证环境

- **硬件 / 系统**：Intel `x86_64` + macOS 26.7.4
- **微信版本**：官网独立版 `4.1.7`、`4.1.8`、`4.2.1 (270692)`（`4.2.1.100`）
- **依赖环境**：系统自带 `python3` 与 Xcode Command Line Tools（`clang++`）

## 使用方法

### 1. 安装

先按 **`⌘Q` 完全退出微信**，然后在终端执行：

```bash
git clone https://github.com/Zmr27732-png/WeChatPlugin.git
cd WeChatPlugin
bash install.sh
```

安装完成后直接打开微信：
- 顶部菜单栏会出现 **「微信增强」**；
- 点击 **「登录新微信（多开）」** 或按 `⇧⌘N` 即可多开；
- 菜单内可查看防撤回生效状态。

### 2. 卸载 / 一键还原

完全退出微信后执行：

```bash
bash uninstall.sh
```

### 3. 仅检测不修改（Dry-Run）

```bash
python3 scripts/patch_wechat.py /Applications/WeChat.app/Contents/Resources/wechat.dylib --patch-core --check
```

## 目录结构

```text
WeChatPlugin/
├── src/
│   └── WeChatHelper.mm       # 纯 Objective-C++ 插件（多开菜单 + 运行时状态/槽位挂钩）
├── scripts/
│   └── patch_wechat.py       # 纯 Python Mach-O LC_LOAD_DYLIB 注入器与动态特征补丁脚本
├── install.sh                # 一键备份、编译、打补丁、注入与重签脚本
├── uninstall.sh              # 一键无损还原脚本
├── LICENSE
└── README.md
```

## 免责声明

- 本项目仅供个人学习与 macOS 逆向技术研究使用，完全开源免费；
- 修改第三方客户端二进制文件可能违反软件许可协议，请自行评估风险并妥善备份聊天记录；
- 每次官方微信升级后会覆盖应用包内文件，升级后重新运行 `bash install.sh` 即可重新适配。
