<div align="center">

# sconnect

**轻量、原生、跨平台的深信服 VPN 命令行客户端**

同时支持 **aTrust** 与 **EasyConnect** · 开箱即用的本地代理、内网分流与后台守护

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square&color=blue)](https://github.com/hazicy/sangfor-connect/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/hazicy/sangfor-connect/build.yml?style=flat-square)](https://github.com/hazicy/sangfor-connect/actions/workflows/build.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/hazicy/sangfor-connect?style=flat-square)](go.mod)
[![License](https://img.shields.io/github/license/hazicy/sangfor-connect?style=flat-square)](LICENSE)

[English](README_en.md) · **简体中文**

</div>

---

`sconnect`（`sangfor-connect`）是一个纯 Go 编写的深信服 VPN 客户端，让你在终端与无头环境中稳定连接 **aTrust** 与 **EasyConnect**，告别臃肿的桌面客户端与常驻插件。

## 为什么选择 sconnect

| 能力 | 说明 |
| :--- | :--- |
| **双协议统一** | 一套 CLI 与配置体系同时覆盖 **aTrust** 与 **EasyConnect**，按协议隔离会话缓存与登出逻辑。 |
| **原生硬件指纹** | 对齐官方客户端的设备标识、真实硬件 MAC、进程信息与终端环境上报，避免随机指纹触发频繁二次验证。 |
| **完整认证支持** | 支持账号密码、短信验证码、图形验证码、TOTP、CAS、OAuth2、客户端证书（EasyConnect）及终端信任管理。 |
| **极简后台守护** | 内置 `configure / start / status / stop / logs / logout`，原生适配 macOS（LaunchAgent）、Linux 与 Windows。 |
| **灵活代理与分流** | 开箱提供 **SOCKS5** 与 **HTTP** 代理，同时支持 **Shadowsocks**、TCP/UDP 端口转发、内网 DNS 分流与实验性 TUN 模式。 |
| **断线自动恢复** | 支持网络切换探测、L3 隧道读写超时保护、多节点自动测速选线与内网 DNS 防泄露等待重试。 |

## 工作原理

```mermaid
flowchart LR
    A["终端 / 浏览器 / Clash / sing-box"] -->|"SOCKS5 :1080<br/>HTTP :1081"| B["sconnect"]
    B -->|"内网 DNS / 分流"| C["aTrust / EasyConnect 隧道"]
    C -->|"加密链路"| D["深信服 VPN 网关"]
    D --> E["公司 / 校园内网资源"]
```

## 快速开始

### 1. 安装

**预编译二进制（推荐）**

前往 [GitHub Releases](https://github.com/hazicy/sangfor-connect/releases) 下载对应平台（macOS / Linux / Windows，支持 amd64 & arm64）的可执行文件并放入 `PATH`。

**从源码编译**

```bash
go build -o sconnect .
```

**Docker 运行**

Docker 示例在容器内监听所有网卡，Compose 默认只向宿主机回环地址发布端口。同一 Docker 网络中的其他容器也可能访问代理，因此未启用认证时会看到警告。已有配置请保留，确认容器内使用 `socks_bind = ":1080"` 和 `http_bind = ":1081"`。

```bash
cp -n config.docker.toml.example config.toml
# 编辑 config.toml 填入网关与账号信息后启动
docker compose up -d
```

### 2. 首次配置

**aTrust：**

```bash
sconnect configure \
  --protocol atrust \
  --server <网关地址> \
  --login-domain <登录域> \
  --username <账号> \
  --save-password
```

**EasyConnect：**

```bash
sconnect configure \
  --protocol easyconnect \
  --server <网关地址> \
  --username <账号> \
  --save-password
```

> 不加 `--save-password` 时，每次 `sconnect start` 会在终端安全提示输入密码；也可通过环境变量 `SCONNECT_PASSWORD` 传入。

### 3. 启动并接入代理

```bash
sconnect start
```

默认监听 **SOCKS5 (`127.0.0.1:1080`)** 与 **HTTP (`127.0.0.1:1081`)**，在终端中配置代理即可访问内网资源：

```bash
export http_proxy=http://127.0.0.1:1081
export https_proxy=http://127.0.0.1:1081
export all_proxy=socks5://127.0.0.1:1080
```

升级时请检查已有配置，显式设置的监听地址会保留。需要局域网访问时，可将 `socks_bind` 设为本机局域网地址（如 `192.168.1.10:1080`），并同时设置 `socks_user` 和 `socks_passwd`。HTTP 代理不支持认证，建议保持本机监听。

## 配合 Clash / sing-box 分流

将 `sconnect` 作为本地出站节点接入 Clash（Mihomo）或 sing-box，即可实现**仅内网流量走 VPN，其余流量照常走日常代理或直连**。

### Clash (Mihomo)

```yaml
proxies:
  - name: "sconnect"
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true

rules:
  # 按需替换为你的内网域名与网段
  - DOMAIN-SUFFIX,corp.example.com,sconnect
  - IP-CIDR,10.0.0.0/8,sconnect,no-resolve
  - IP-CIDR,172.16.0.0/12,sconnect,no-resolve
```

### sing-box

```json
{
  "outbounds": [
    {
      "type": "socks",
      "tag": "sconnect",
      "server": "127.0.0.1",
      "server_port": 1080
    }
  ],
  "route": {
    "rules": [
      {
        "domain_suffix": ["corp.example.com"],
        "ip_cidr": ["10.0.0.0/8", "172.16.0.0/12"],
        "outbound": "sconnect"
      }
    ]
  }
}
```

## 命令速查

| 命令 | 说明 |
| :--- | :--- |
| `sconnect configure` | 保存默认连接配置（协议、网关、登录域、账号等） |
| `sconnect start` | 在后台启动 VPN 代理 |
| `sconnect status` | 查看后台代理进程与各节点组隧道运行状态 |
| `sconnect logs` | 查看最近的后台运行日志 |
| `sconnect stop` | 停止代理并自动登出（加 `--keep-session` 可保留会话） |
| `sconnect logout` | 登出已保存的会话（自动识别上次配置的协议） |
| `sconnect --help` | 查看常用选项（`--help-all` 查看全部高级与调试选项） |

> 不带子命令直接传参（如 `sconnect --protocol atrust ...`）将在前台运行。

## 配置与数据目录

支持 **CLI 参数 > 环境变量 (`SCONNECT_*`) > 配置文件 (`--config config.toml`) > `profile.json`** 分层覆盖，完整配置项见 [config.toml.example](config.toml.example)。

默认数据目录：

| 平台 | 路径 |
| :--- | :--- |
| macOS | `~/Library/Application Support/sconnect/` |
| Linux | `~/.config/sconnect/` |
| Windows | `%AppData%\sconnect\` |

目录结构：

- `profile.json`：`sconnect configure` 保存的默认配置
- `sessions/<protocol>/`：按协议与账号隔离的会话缓存
- `runtime/`：后台守护进程锁文件与 `background.log`

## 致谢与许可

- 本项目基于 [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) 二次开发，感谢上游作者与所有贡献者。
- 遵循 [LICENSE](LICENSE) 开源协议。
