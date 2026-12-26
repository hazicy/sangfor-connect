<div align="center">

# sconnect

**轻量、跨平台的深信服 VPN 命令行客户端（EasyConnect & aTrust）**

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square)](https://github.com/hazicy/sangfor-connect/releases)
[![License](https://img.shields.io/github/license/hazicy/sangfor-connect?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()

[English](README_en.md) · 简体中文

</div>

---

`sconnect`（sangfor-connect）让你在终端中轻松连接深信服 **EasyConnect** 与 **aTrust**，无需臃肿的官方客户端。开箱提供本地 SOCKS5 / HTTP 代理、智能内网分流与后台守护管理。

## 核心特性

- **双协议统一**：一套命令同时支持 **aTrust** 与 **EasyConnect**，内置会话持久化、自动重连与安全登出。
- **极简后台管理**：内置 `configure / start / status / stop / logs / logout`，一条命令后台常驻（macOS / Linux）。
- **灵活代理与分流**：支持 SOCKS5、HTTP、Shadowsocks、TCP/UDP 端口转发、内网 DNS 分流及实验性 TUN 模式。
- **清晰的配置与日志**：支持 CLI 参数、`config.toml` 与 `SCONNECT_*` 环境变量；终端日志自动分级着色，写入文件自动去色。

## 快速上手

### 1. 安装

**方式一：下载预编译二进制（推荐）**

前往 [GitHub Releases](https://github.com/hazicy/sangfor-connect/releases) 下载对应平台的可执行文件并放入 `PATH`（如 `~/.local/bin/sconnect`）。

**方式二：从源码编译**

```bash
go build -o sconnect .
mv sconnect ~/.local/bin/sconnect
```

### 2. 首次配置

**aTrust：**
```bash
sconnect configure --protocol atrust --server <网关地址> --login-domain <登录域> --username <账号> --save-password
```

**EasyConnect：**
```bash
sconnect configure --protocol easyconnect --server <网关地址> --username <账号> --save-password
```

> 不加 `--save-password` 时，每次启动会在终端安全提示输入密码，也可通过 `SCONNECT_PASSWORD` 环境变量传入。

### 3. 启动并使用代理

```bash
sconnect start
```

启动后默认监听 **SOCKS5 (`127.0.0.1:1080`)** 和 **HTTP (`127.0.0.1:1081`)**，在终端中配置代理即可访问内网：

```bash
export http_proxy=http://127.0.0.1:1081
export https_proxy=http://127.0.0.1:1081
export all_proxy=socks5://127.0.0.1:1080
```

## 常用命令

| 命令 | 说明 |
| :--- | :--- |
| `sconnect configure` | 保存默认连接配置（协议、网关、账号等） |
| `sconnect start` | 后台启动 VPN 代理 |
| `sconnect status` | 查看后台代理与隧道运行状态 |
| `sconnect logs` | 查看最近后台运行日志 |
| `sconnect stop` | 停止代理并自动登出（加 `--keep-session` 可保留会话） |
| `sconnect logout` | 登出已保存的会话（自动识别上次配置的协议） |
| `sconnect --help` | 查看常用选项（`--help-all` 查看全部高级与调试选项） |

> 不带子命令直接传参（如 `sconnect --protocol atrust ...`）将在前台运行。

## 配置与数据目录

支持通过 CLI 参数、`--config config.toml` 及 `SCONNECT_*` 环境变量进行分层配置，完整示例见 [config.toml.example](config.toml.example)。

默认数据目录（macOS：`~/Library/Application Support/sconnect/`，Linux：`~/.config/sconnect/`）：

- `profile.json`：`sconnect configure` 保存的默认配置
- `sessions/<protocol>/`：按协议隔离的会话缓存
- `runtime/`：后台守护进程锁文件与 `background.log`

<details>
<summary><b>进阶说明：aTrust 断线恢复、内网 DNS 保护与 macOS 后台机制</b></summary>

- **aTrust 断线恢复**：`sconnect status` 分别展示代理进程与各节点组的 L3 隧道状态。网络切换时客户端会自动探测并唤醒重连；已建立的 L3 隧道每帧读写超时为 30 秒；连续两次建连失败后会触发共享测速选线（60 秒冷却）。将 `update_best_nodes_interval` 设为 `0` 可关闭定期与故障触发的测速。
- **内网 DNS 保护**：启用远端 DNS 时，网关下发域名及此前解析到 VPN 私网段的域名（进程内记忆 24 小时）在隧道重连期间享有 8 秒等待与重试预算，失败时不会回退到直连或备用 DNS，避免内网域名泄露。
- **macOS 后台任务**：首次 `sconnect start` 会在 `~/Library/LaunchAgents/com.sconnect.background.plist` 注册用户任务并复用，默认 `RunAtLoad=false`，开机/登录时不会自动连接 VPN。

</details>

## 致谢与许可

- 本项目基于 [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) 二次开发，感谢上游作者与所有贡献者。
- 遵循原项目 [LICENSE](LICENSE) 开源协议。
