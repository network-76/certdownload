# CIS 证书助手 iOS 版（`clients/cert_download/ui_ios/`）

本工程基于纯 C11 SDK 与唯一前端真源 `ui_shared/` 构建，采用 **Swift 原生薄壳 + WKWebView（自定义 Scheme `cis-local://cis-demo.local/`）+ URLSession 私有根 CA 信任库 + Keychain AES-GCM 归档加密 + AVFoundation 离线扫码 + PKCS#12 导出** 架构，功能与 Android 版完全对齐。

## 目录结构

| 路径 | 说明 |
|---|---|
| `project.yml` | XcodeGen 声明文件，避免在 Windows 下手写 `.xcodeproj/project.pbxproj` |
| `scripts/build_tongsuo_ios.sh` | 在 macOS / GitHub Actions 上交叉编译 `Tongsuo-8.5.0` iOS `libcrypto.a`（真机 `arm64` + 模拟器 `arm64`） |
| `scripts/sync_ui.sh` | 将 `../ui_shared/` 同步至 `Resources/ui/` |
| `Sources/Bridge/` | C/C++ 桥接层（`cis_http_ios.c`、`cis_ios_bridge.cpp`、`cis_p12_export.c`） |
| `Sources/App/` | Swift 原生薄壳（WKWebView、URLSession、Keychain、二维码扫描、导出） |
| `Resources/Info.plist` | iOS 权限声明（相机、局域网、文件共享、本地网络 ATS） |
| `deps/tongsuo/` | 存放 GitHub Actions 编译回传的 iOS 版 Tongsuo `libcrypto.a` 与头文件 |

## GitHub Actions 编译与真机安装

本工程通过公开仓库 [network-76/certdownload](https://github.com/network-76/certdownload) 的 `.github/workflows/build-ios.yml` 自动完成编译，产出 3 个 Artifacts：

1. **`tongsuo-ios-libcrypto`**：Tongsuo-8.5.0 iOS `device-arm64` 与 `sim-arm64` 静态库及头文件（可解压回放至本地 `ui_ios/deps/tongsuo/`）。
2. **`CisCertApp-unsigned-ipa`**：未签名真机包 `CisCertApp-unsigned.ipa`。
   - **Windows 安装到 iPhone（无需付费开发者账号）**：下载 `.ipa` 后使用 **Sideloadly** 或 **AltStore** 配合免费 Apple ID 自签安装（7 天续签）；若后续购买 Apple 开发者账号（\$99/年），可将证书/描述文件放入 GitHub Secrets 由 CI 直接签名。
3. **`CisCertApp-simulator-app`**：iOS 模拟器包 `CisCertApp.app`（供有 macOS 环境时直接拖入 Simulator 验证）。

## 导出文件查看位置

iOS 沙盒默认启用了 `UIFileSharingEnabled` 与 `LSSupportsOpeningDocumentsInPlace`，导出的 `.p12` / `.cer` 文件可在 iPhone 自带的 **「文件 → 我的 iPhone → CIS 证书助手 → CIS_Certs」** 中直接查看、复制或通过隔空投送/分享发出。

