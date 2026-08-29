# 川大网络认证 (scu-auth)

基于对锐捷 Supplicant 6.82 (8021x.exe) 逆向分析实现的四川大学校园网认证客户端。
Tauri 2 + 纯 Rust 协议栈，支持 Windows 10/11 与 Ubuntu/Debian 桌面 Linux。

## 特性

- **标准 + 锐捷私有协议全兼容**(逆向还原):
  - 标准与锐捷私有 EAPOL-Start，按请求响应 Identity
  - EAP-MD5 挑战响应: `MD5(id ‖ 密码 ‖ 完整挑战区)`
  - 锐捷私有封帧: `Value-Size=16 + 16B 摘要 + 身份串附加在声明长度之后`
  - 动态生成 570B 锐捷私有客户端区(MAC / IPv4 / IPv6 / 出口 / 密码保护块)
  - 客户端检查字段使用服务器已验证接受的随机值, 不嵌入或依赖官方 `8021x.exe`
  - 0x1311 私有 TLV 解析(服务器提示 / 账户信息 / RC4 凭据)
  - 0xBF USERINFO XML 帧(挑战种子 MD5 校验)
  - 0xC0 私有通道帧(三段 MD5 校验: 帧体 ‖ 身份@前段 ‖ 常量)
- **出口选择**: 电信出口 / 移动出口 / 联通出口 / Internet(锐捷私有服务字段)
- **网卡智能选择**: 物理有线优先, 自动排除无线/虚拟/蓝牙(修复官方客户端选错网卡的 bug)
- **账号与密码安全存储**: Windows DPAPI；Linux Secret Service(GNOME Keyring/KWallet)
- **抓包后端**: Windows 内嵌 Npcap；Linux 使用系统 libpcap
- **单实例运行**: 重复启动会唤醒托盘中的已有窗口，不创建第二个进程实例
- Windows 认证成功后在后台执行 `ipconfig /renew`

## Windows 运行方式

- **Npcap 组件全内嵌**:wpcap.dll / Packet.dll / npcap.sys / NPFInstall.exe / npcap.inf
  (x64, Npcap 1.88 官方文件)以 `include_bytes!` 编进 exe;
  启动时幂等释放到 `%ProgramData%\scu-auth\npcap\`,DLL 从该目录绝对路径动态加载——
  **无需联网下载、无需预先安装 Npcap/Wireshark**;
- 内核驱动:检测 `npcap`/`NPF` 服务;全新机器上首次使用时点「一键安装」,
  UAC 确认一次后由 NPFInstall 静默注册(之后永久免管);
- WebView2 用 Win10/11 自带的;安装包仅对老系统引导下载;
- 账号和密码使用 DPAPI 加密存储(绑定 Windows 登录用户)。

## Windows 构建

```powershell
Set-Location .\src-tauri
cargo build --release
cargo tauri build
```

## Linux 构建与安装

Ubuntu 24.04 / Debian 13 构建依赖：

```sh
sudo apt update
sudo apt install build-essential curl wget file pkg-config libdbus-1-dev libssl-dev librsvg2-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev libpcap-dev \
  libsecret-tools iproute2 libcap2-bin

cd src-tauri
cargo tauri build --bundles deb
```

安装生成的 DEB：

```sh
sudo apt install ./target/release/bundle/deb/*.deb
```

DEB 的 `postinst` 会为 `/usr/bin/scu-auth` 设置 `CAP_NET_RAW` 与
`CAP_NET_ADMIN`，因此 GUI 以普通用户身份运行。若直接运行 release 二进制：

```sh
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/scu-auth
```

## WSL / Linux 命令行诊断版

`cli-linux` 直接复用 GUI 版的 `auth.rs`、`eapol.rs`、`ruijie.rs`、
`nic_linux.rs` 与 `wpcap_linux.rs`，可用于验证 Linux 编译和协议构造：

```sh
sudo apt install build-essential pkg-config libpcap-dev
cd cli-linux
cargo test
cargo run -- --self-test
cargo run -- --list
```

WSL2 的虚拟网卡不会转发 Windows 物理网卡的 EAPOL 二层报文，因此
`--connect` 只能在原生 Linux 上测试：

```sh
cargo build --release
sudo setcap cap_net_raw,cap_net_admin+ep ./target/release/scu-auth-cli
./target/release/scu-auth-cli --connect --interface enp1s0 --user 学号 --service 电信出口
```

## GitHub Actions 发布

推送到 `main` 或提交 PR 时，Actions 会同时构建 Windows NSIS 和 Linux DEB，
产物可从对应 workflow run 的 Artifacts 下载。

推送 `v*` 标签会在两端构建成功后自动创建 GitHub Release，并附带安装包、
DEB 和 `SHA256SUMS.txt`：

```powershell
git tag v0.1.0
git push origin v0.1.0
```

## 目录结构

```
scu-auth/
├── cli-linux/              复用同一协议源码的无 GUI Linux 诊断客户端
├── ui/                     前端(原生 HTML/JS/CSS, 零构建)
└── src-tauri/
    ├── resources/npcap-installer.exe   内嵌驱动安装器
    └── src/
        ├── eapol.rs        EAPOL/EAP 帧构造(逆向对照: 532AA0/533010/533200)
        ├── md5.rs          纯 Rust MD5(无外部 crate)
        ├── tlv.rs          0x1311 TLV / RC4 / 0xBF / 0xC0(对照: 534F30/470F20/472A80)
        ├── wpcap.rs        Windows Npcap 动态加载
        ├── wpcap_linux.rs  Linux libpcap 后端
        ├── nic.rs          Windows 网卡枚举(GetAdaptersInfo + 注册表)
        ├── nic_linux.rs    Linux /sys + iproute2 网卡信息
        ├── auth.rs         认证状态机与收发循环
        ├── config.rs       DPAPI / Secret Service 安全存储
        ├── npcap_setup.rs  Npcap 自举安装
        └── gbk.rs          GBK 解码(Win32 API)
```

协议实现依据本项目开发期间对锐捷客户端行为及实际 EAPOL 抓包的分析。

## 免责

仅供协议学习与个人使用, 请遵守校园网使用条款。
