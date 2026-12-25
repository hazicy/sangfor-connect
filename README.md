# sangfor-connect (`sconnect`)

[English](README_en.md) | 简体中文

一个轻量、跨平台的深信服 VPN 命令行客户端，同时支持 **EasyConnect** 和 **aTrust** 双协议，提供 SOCKS5 / HTTP / Shadowsocks 代理、端口转发、内网 DNS 分流及后台守护管理。

> 本项目基于开源项目 [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) 二次开发，遵循原项目 [LICENSE](LICENSE) 开源协议。

## 特性

- **双协议统一**：一套 CLI 同时支持 EasyConnect（含硬件指纹、L3 隧道自动恢复、网关 DNS、网关登出）与 aTrust（含会话持久化、自动刷新、安全登出）。
- **开箱即用的后台管理**：内置 `configure / start / status / stop / logs / logout`（macOS / Linux），macOS 下首次启动时在 `~/Library/LaunchAgents/com.sconnect.background.plist` 注册用户任务，后续启动复用该任务，登录时不会自动连接 VPN。
- **灵活的代理与分流**：支持 SOCKS5、HTTP、Shadowsocks、TCP/UDP 端口转发、gVisor 用户态协议栈及实验性 TUN 模式。
- **多来源配置**：支持 CLI 参数、`config.toml` 配置文件以及 `SCONNECT_*` 环境变量。

## 快速开始

### 编译安装

```bash
go build -o sconnect .
# 可选：安装到 PATH
mv sconnect ~/.local/bin/sconnect
```

### 1. 首次配置

**aTrust：**
```bash
sconnect configure --protocol atrust --server <网关地址> --login-domain <登录域> --username <账号> --save-password
```

**EasyConnect：**
```bash
sconnect configure --protocol easyconnect --server <网关地址> --username <账号> --save-password
```

> 不加 `--save-password` 时，每次 `sconnect start` 会在终端安全提示输入密码（也可通过 `SCONNECT_PASSWORD` 环境变量传入）。

### 2. 日常使用

```bash
sconnect start      # 后台启动代理（默认 SOCKS5: 127.0.0.1:1080，HTTP: 127.0.0.1:1081）
sconnect status     # 查看运行状态
sconnect logs       # 查看后台最近日志
sconnect stop       # 停止代理并自动登出（加 --keep-session 可保留会话）
sconnect logout     # 手动登出已保存的会话（自动识别上次配置的协议）
```

### 3. 使用代理

```bash
export http_proxy=http://127.0.0.1:1081
export https_proxy=http://127.0.0.1:1081
export all_proxy=socks5://127.0.0.1:1080
```

查看常用参数与全部高级参数：
```bash
sconnect --help
sconnect --help-all
```

## 配置文件与数据目录

默认存储在系统用户配置目录下（macOS 为 `~/Library/Application Support/sconnect/`，Linux 为 `~/.config/sconnect/`）：

- `profile.json`：`sconnect configure` 保存的默认连接配置
- `sessions/<protocol>/`：按协议隔离的会话缓存
- `runtime/`：后台守护进程锁文件与 `background.log`

完整配置文件示例见 [config.toml.example](config.toml.example)。

## 致谢与许可

- 感谢上游项目 [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) 及所有贡献者。
- 本项目基于 [LICENSE](LICENSE) 开源。
