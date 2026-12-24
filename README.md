# ZTEPlus WireGuard 回家组网

> 本仓库为 [ZTEPlus](https://github.com/MiohalationM/zteplus) 官方独立插件仓库（`v1.1.0` / `revision: 2`，已标记 `zteplus-plugin` Topic，支持在 ZTEPlus 面板「插件市场」直接搜索、验签与一键安装更新）。

- **一键安装**：打开 ZTEPlus Web 控制台 → **插件中心 → 社区插件市场** → 搜索 `wireguard` → 下载并安装
- **手动安装**：前往本仓库 [GitHub Releases](https://github.com/MiohalationM/zteplus-plugin-wireguard/releases/latest) 下载 `.rpkg` 安装包（附带官方 Ed25519 公钥 `zteplus-official-plugins.pub`）
- **官方发布者公钥**：`rpkg-v1-public 1347a70547897558af0068c33de919750521cd34cce23a25b635b5e8a6d3a925`

---

# WireGuard 回家组网（`wireguard`）

ZTEPlus v2 官方 `.rpkg` 插件，内置开源用户态 `wireguard-go` 服务端与原生扫码配置界面，手机/电脑扫码即可从外网（含 IPv6 或 DDNS）安全连回家访问路由器控制台、NAS 与局域网设备。

## 特性亮点

- **零刷机、不破坏原厂 FFE 加速**：仅使用独立的 `wg0` TUN 接口与接口级转发（`conf/wg0/forwarding`、`conf/${RPKG_LAN_BRIDGE:-br0}/forwarding`），绝不修改全局 `/proc/sys/net/ipv4/ip_forward`。
- **共享运行时与摘要上报（`v1.1.0`）**：控制器已导出为 `applet.Main()`（本地 `FlagSet`），`bin/run.sh` 与 `scripts/status.sh` 按 `RPKG_DEP_BIN` → `RPKG_BUILTIN_BOX --applet` → `RPKG_SHARED_BOX` → 独立 `wg-panel.xz` 顺序解析；提供轻量薄壳版 `wireguard-1.1.0-arm64-shared.rpkg`（依赖 `zteplus-box >= 2.1.0`）；配置 `RPKG_HOST_API` / `RPKG_HOST_TOKEN` 时自动异步上报无私钥状态摘要（接口状态、端口与在线设备数）至 `POST /v1/summary`。
- **兼容老旧内核 `iptables 1.4.13`**：专用 `ZTEPLUS_PLUG_WIREGUARD_*` 链，停用或卸载时自动幂等清理并恢复原状；同时支持 IPv4 / IPv6 UDP 入站放行。
- **即扫即连**：内置离线 SVG 二维码生成（零外链 CDN），支持「仅回家内网」（推荐，仅路由隧道网段与家庭局域网）与「全局回家」（全隧道仅转发 IPv4，IPv6 仍走客户端本地网络）两种模式。
- **默认后量子预共享密钥**：新增客户端默认生成独立 PresharedKey，私钥仅在用户显式点击「扫码 / 配置」时返回，设备列表接口永不返回私钥。
- **闪存安全**：状态文件 `${RPKG_DATA_DIR}/state.json`（`0600`）写入前强制校验剩余空间 `≥ 2.5 MiB + max(64 KiB, 序列化大小 + 16 KiB)`；运行参数 `wg.env` 与解压后的二进制均驻留 `tmpfs`（`${RPKG_RUNTIME_DIR}`）。

## 默认参数

- 隧道网卡：`wg0`
- 监听端口：`UDP 51820`
- 隧道网段：`10.66.66.1/24`
- 客户端 DNS：`${RPKG_LAN_IP}`（默认 `192.168.5.1`，外出也能享受 ZTEPlus 去广告与内网域名）
- MTU：`1380`（适配 PPPoE + IPv6 拨号环境）
- 后台端口：`127.0.0.1:${RPKG_ADMIN_PORT:-9114}`（仅经 ZTEPlus 面板同源反代访问）

## 使用方式

1. 在 ZTEPlus 面板「扩展插件」中安装并启动 `WireGuard 回家组网`。
2. 打开侧边栏「WireGuard」页面，在「服务端设置」中填入 DDNS 域名或点击一键填入检测到的公网 IPv6 / IPv4 地址并保存。
3. 点击「+ 添加设备」（如「iPhone」），选择访问模式并创建。
4. 点击设备卡片上的「扫码 / 配置」，用 WireGuard 客户端扫描二维码或下载 `.conf` 导入即可连接。

> 若宽带使用 IPv6 动态前缀且无固定公网 IPv4，建议搭配 ZTEPlus 官方 `DDNS` 插件绑定域名作为公网访问地址。

## 打包与离线验证

```bash
ZTEPLUS_ROOT=/path/to/zteplus bash verify.sh
ZTEPLUS_ROOT=/path/to/zteplus bash pack.sh --out-dir dist
# 单独产出共享薄壳或独立包：--variant standalone|shared|both
```

## 开源许可说明

本插件仅使用以下最小开源 Go 依赖（独立模块 `plugins/wireguard/go.mod`，不污染 `src/zteplus/go.mod`）：

- [`golang.zx2c4.com/wireguard`](https://git.zx2c4.com/wireguard-go) — MIT License
- [`golang.org/x/crypto`](https://pkg.go.dev/golang.org/x/crypto) — BSD-3-Clause License
- [`rsc.io/qr`](https://pkg.go.dev/rsc.io/qr) — BSD-3-Clause License
