<div align="center">

<h1><img src="docs/sconnect.svg" width="320" alt="sconnect"></h1>

深信服 **aTrust** 与 **EasyConnect** 命令行客户端，提供本地 SOCKS5 和 HTTP 代理。

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square&color=blue)](https://github.com/hazicy/sangfor-connect/releases) [![Build](https://img.shields.io/github/actions/workflow/status/hazicy/sangfor-connect/build.yml?style=flat-square)](https://github.com/hazicy/sangfor-connect/actions/workflows/build.yml) [![English](https://img.shields.io/badge/English-555555?style=flat-square)](README_en.md) [![手动下载](https://img.shields.io/badge/%E6%89%8B%E5%8A%A8%E4%B8%8B%E8%BD%BD-555555?style=flat-square)](https://github.com/hazicy/sangfor-connect/releases) [![Docker Compose](https://img.shields.io/badge/Docker%20Compose-555555?style=flat-square)](docker-compose.yml)

<img src="docs/demo.gif" width="640" alt="运行 sconnect，选择 aTrust、输入网关和用户名，再选择仅本机代理">

</div>

## 安装

**macOS / Linux**

```sh
curl -fsSL https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.sh | sh
```

**Windows PowerShell**

```powershell
irm https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.ps1 | iex
```

升级时重新运行安装命令。Windows 请先执行 `sconnect stop`。

## 连接

```sh
sconnect
```

首次运行时，选择协议，输入 VPN 网关（如 `vpn.example.com:443`）和账号信息。代理范围选 **仅本机**。

连接后，在需要访问内网的应用中设置以下任一代理。

| 代理 | 地址 | 端口 |
| --- | --- | --- |
| SOCKS5 | `127.0.0.1` | `1080` |
| HTTP | `127.0.0.1` | `1081` |

## 常用命令

| 命令 | 用途 |
| --- | --- |
| `sconnect` | 首次配置或重新连接 |
| `sconnect status` | 查看连接状态和代理地址 |
| `sconnect stop` | 断开连接，默认退出登录 |
| `sconnect doctor` | 检查网关、隧道、DNS 和代理 |
| `sconnect logs` | 查看最近的日志 |
| `sconnect --help` | 查看命令和选项 |

## 常见问题

<details>
<summary>安装后找不到 sconnect？</summary>

在 macOS 或 Linux 上运行以下命令，并将它加入 Shell 启动文件。

```sh
export PATH="$HOME/.local/bin:$PATH"
```

</details>

<details>
<summary>已连接，但打不开内网网页？</summary>

先运行 `sconnect doctor`，再把下面的网址换成内网地址测试。Windows PowerShell 请用 `curl.exe`。

```sh
curl --proxy socks5h://127.0.0.1:1080 https://intranet.example.com
```

如果命令能访问网页，请检查浏览器的代理设置和内网域名绕过规则。

</details>

<details>
<summary>如何更换网关或账号？</summary>

先用 `sconnect stop` 断开当前连接。按协议选择一条命令，替换网关和用户名，保存后运行 `sconnect start`。

```sh
sconnect configure --protocol atrust --server vpn.example.com --username alice --login-domain Radius
```

```sh
sconnect configure --protocol easyconnect --server vpn.example.com --username alice
```

若设置了任意 `SCONNECT_*` 环境变量，直接运行 `sconnect` 会跳过向导。

</details>

<details>
<summary>如何更改端口或共享给局域网？</summary>

停止当前代理后，用以下命令更改本次连接的端口。

```sh
sconnect start --socks-port 2080 --http-port 2081
```

仅在需要共享时加 `--lan`。它会将本机代理开放到所有 IPv4 网卡，可能包括公网。HTTP 代理不支持认证，请用防火墙限制来源。SOCKS5 可用 `socks_user` 和 `socks_passwd` 设置认证。

</details>

<details>
<summary>如何用 Clash 或 sing-box 分流？</summary>

将下列片段合并到已有配置，把域名和网段换成实际内网范围，放在兜底规则之前。

**Clash (Mihomo)**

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

**sing-box**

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

</details>

<details>
<summary>还有哪些启动和查询选项？</summary>

启动时用 `sconnect start --keep-session`，停止代理后会保留会话。运行 `sconnect logout` 退出登录。

脚本可用 `sconnect status --json` 读取状态。运行 `sconnect --help-all` 查看所有选项。

</details>

<details>
<summary>配置和日志保存在哪里？</summary>

命令行参数优先于环境变量，环境变量优先于 [TOML 配置](config.toml.example)（用 `--config config.toml` 指定）。连接配置保存在 `profile.json`，会话缓存位于 `sessions/`，后台日志位于 `runtime/background.log`。

密码默认不保存。若选择保存，密码会以明文写入 `profile.json`。

| 平台 | 默认数据目录 |
| --- | --- |
| macOS | `~/Library/Application Support/sconnect/` |
| Linux | `~/.config/sconnect/` |
| Windows | `%AppData%\sconnect\` |

</details>

---

基于 [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) 开发 · [许可证](LICENSE)
