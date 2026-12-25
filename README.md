# 密盾 (OfflinePassGen)

一款专注离线安全与隐私保护的跨平台强密码生成器 + 加密保险箱 + 局域网 P2P 端到端自动同步工具（**Android + Windows**）。

## 核心特性

- **强密码生成**：基于加密安全随机数（Android `SecureRandom` / Go `crypto/rand`），支持 8–64 位、大写/小写/数字/符号自由组合、排除易混淆字符 (`0, O, o, 1, l, I`) 与实时熵值评估。
- **默认保存 · 可选临时不保存**：生成密码时默认加密写入本机保险箱，也可在生成前一键关闭开关进入「临时模式（不保存）」。
- **防第三方软件长期留存**：
  - **Android**：`ClipDescription.EXTRA_IS_SENSITIVE` 敏感剪贴板标记 + 前台保活服务 [`ClipboardGuardService`](android/app/src/main/java/com/offline/passgen/security/ClipboardGuardService.kt) 支持后台倒计时自动清空剪贴板；可选防截屏/录屏 (`FLAG_SECURE`)；禁用自动填充与云备份 (`allowBackup="false"`)。
  - **Windows**：通过 Win32 API 设置 `CanIncludeInClipboardHistory = 0`、`CanUploadClipboardData = 0`、`ExcludeClipboardContentFromMonitorProcessing`，阻止 Win+V 剪贴板历史与云同步留存，并后台定时清空。
- **加密保险箱（密码 + 文件）**：
  - 统一管理生成的密码、手动录入/编辑的密码，以及任意文件（单文件 ≤ 25 MB，支持图片与文本内存直解预览、导出、重命名、删除）。
  - Android 端使用 **Android Keystore AES-256-GCM**，Windows 端使用 **Windows DPAPI + AES-256-GCM** 本地私有加密存储。
- **局域网 P2P 端到端自动同步（零云盘）**：
  - 仅在私网 LAN IP 间直连通信（代码层拦截公网 IP），不经过任何第三方服务器或云盘。
  - 同局域网设备填写相同同步口令（PBKDF2-HMAC-SHA256 100,000 轮派生 256 位密钥，TCP 全帧 AES-256-GCM 认证加密）后，UDP `45821` 自动发现、TCP `45822` 自动双向同步密码、文件与删除墓碑。

## 目录结构

```text
OfflinePassGen/
├── android/   # Android 原生应用（Kotlin + Jetpack Compose + Material 3）
└── windows/   # Windows 桌面端单文件应用（纯 Go 1.24 标准库 + 嵌入 UI）
```

## 快速下载

前往本仓库的 **[Releases](https://github.com/fyjq00/OfflinePassGen/releases)** 页面即可直接下载已编译好的安装包：
- Android：`OfflinePassGen-v2.1.0.apk`
- Windows：`OfflinePassGen-Windows.exe`（免安装，双击即用）

## 本地编译

### Android
```bash
cd android
./gradlew testDebugUnitTest assembleRelease
```

### Windows（支持 Linux/macOS/Windows 交叉编译）
```bash
cd windows
go test -v ./...
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -ldflags="-s -w -H=windowsgui" -o OfflinePassGen-Windows.exe .
```
