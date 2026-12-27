<div align="center">

# sconnect

**A lightweight, native, cross-platform CLI client for Sangfor VPNs**

Unified **aTrust** & **EasyConnect** · Local proxies, split DNS, and built-in background daemon

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square&color=blue)](https://github.com/hazicy/sangfor-connect/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/hazicy/sangfor-connect/build.yml?style=flat-square)](https://github.com/hazicy/sangfor-connect/actions/workflows/build.yml)
[![Go](https://img.shields.io/github/go-mod/go-version/hazicy/sangfor-connect?style=flat-square)](go.mod)
[![License](https://img.shields.io/github/license/hazicy/sangfor-connect?style=flat-square)](LICENSE)

**English** · [简体中文](README.md)

</div>

---

`sconnect` (`sangfor-connect`) is a pure-Go CLI client for Sangfor **aTrust** and **EasyConnect** gateways. Built for terminals and headless environments, it replaces bloated desktop clients with a single fast binary.

## Why sconnect

| Capability | Details |
| :--- | :--- |
| **Dual Protocol** | One CLI and configuration model for both **aTrust** and **EasyConnect**, with protocol-isolated session caches and clean logout. |
| **Native Device Identity** | Aligns device ID, burned-in hardware MACs, process identity, and endpoint environment reporting with official clients to avoid repeated re-verification. |
| **Rich Authentication** | Supports password, SMS code, graphical captcha, TOTP, CAS, OAuth2, client certificates (EasyConnect), and trusted device management. |
| **Built-in Daemon** | Simple `configure / start / status / doctor / stop / logs / logout` lifecycle across macOS (LaunchAgent), Linux, and Windows. |
| **Flexible Proxying** | Exposes **SOCKS5** and **HTTP** proxies out of the box, plus **Shadowsocks**, TCP/UDP port forwarding, split DNS, and experimental TUN mode. |
| **Resilient Tunnels** | Handles network change detection, 30s L3 frame deadlines, automatic multi-node speed testing, and leak-free internal DNS retry. |

## How It Works

```mermaid
flowchart LR
    A["Terminal / Browser / Clash / sing-box"] -->|"SOCKS5 :1080<br/>HTTP :1081"| B["sconnect"]
    B -->|"Split DNS / Routing"| C["aTrust / EasyConnect Tunnel"]
    C -->|"Encrypted Link"| D["Sangfor VPN Gateway"]
    D --> E["Internal Network Resources"]
```

## Quick Start

### 1. Install

**One-command install or upgrade**

Run the same command again to install the latest stable release. Restart any running daemon when ready to switch versions. Set `SCONNECT_INSTALL_DIR` to override the destination.

jsDelivr serves the installer, which downloads the binary archive directly from GitHub Releases.

macOS / Linux

```sh
curl -fsSL https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.sh | sh
```

Requires curl and unzip. If needed, add `export PATH="$HOME/.local/bin:$PATH"` to your shell profile.

Windows PowerShell

```powershell
irm https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.ps1 | iex
```

Installs to `%LOCALAPPDATA%\sconnect\bin` and updates your user PATH. Run `sconnect stop` before upgrading if the executable is in use.

**Manual download**

Download the binary for your platform (macOS / Linux / Windows, amd64 & arm64) from [GitHub Releases](https://github.com/hazicy/sangfor-connect/releases) and place it in your `PATH`.

**Build from Source**

```bash
go build -o sconnect .
```

**Docker Compose**

Use [docker-compose.yml](docker-compose.yml) alone. Fill in the gateway, username and protocol there or export them as shown below in Bash. The default protocol is EasyConnect. Docker administrators can inspect container environment variables.

```bash
export SCONNECT_PROTOCOL=atrust SCONNECT_SERVER_ADDRESS=vpn.example.com
read -rp "VPN username: " SCONNECT_USERNAME
read -rsp "VPN password: " SCONNECT_PASSWORD; echo
export SCONNECT_USERNAME SCONNECT_PASSWORD
docker compose up -d --build
unset SCONNECT_USERNAME SCONNECT_PASSWORD SCONNECT_PROTOCOL SCONNECT_SERVER_ADDRESS
```

For advanced settings, copy [config.toml.example](config.toml.example) to `config.toml` and uncomment `command` and `volumes` in Compose. Environment variables override TOML.

Compose publishes ports only on host loopback. The container listens on all interfaces so other containers on the same network may also reach the proxies.

### 2. Configure

Run `sconnect` in a terminal with no arguments or `SCONNECT_*` variables. The wizard asks for the protocol, gateway (host or host:port), credentials and proxy scope. It starts the background worker and saves a profile after startup succeeds. Password storage is opt-in and uses plaintext. Run `sconnect` again to reuse the profile. Skip the manual setup below if already connected.

Sharing applies to one run. `--lan` opens loopback listeners on **all IPv4 interfaces**, including public interfaces. HTTP has no authentication. Restrict access with a firewall. Disabled listeners and explicit CLI bind addresses are preserved.

```bash
sconnect stop
sconnect start --lan --socks-port 2080 --http-port 2081
```

**Manual setup**

**aTrust:**

```bash
sconnect configure \
  --protocol atrust \
  --server <gateway> \
  --login-domain <domain> \
  --username <user> \
  --save-password
```

**EasyConnect:**

```bash
sconnect configure \
  --protocol easyconnect \
  --server <gateway> \
  --username <user> \
  --save-password
```

> Omit `--save-password` to be prompted securely on each `sconnect start`, or pass `SCONNECT_PASSWORD` via environment variable.

### 3. Start & Use Proxy

```bash
sconnect start
```

By default, `sconnect` listens on **SOCKS5 (`127.0.0.1:1080`)** and **HTTP (`127.0.0.1:1081`)**:

```bash
export http_proxy=http://127.0.0.1:1081
export https_proxy=http://127.0.0.1:1081
export all_proxy=socks5://127.0.0.1:1080
```

For LAN access, set `socks_bind` to the host’s LAN address (e.g. `192.168.1.10:1080`) and configure both `socks_user` and `socks_passwd`. Keep HTTP on loopback since it has no authentication.

## Integrating with Clash / sing-box

Use `sconnect` as a local outbound proxy in Clash (Mihomo) or sing-box to **route only internal traffic through the VPN** while keeping all other traffic on your regular proxy or direct connection.

### Clash (Mihomo)

```yaml
proxies:
  - name: "sconnect"
    type: socks5
    server: 127.0.0.1
    port: 1080
    udp: true

rules:
  # Replace with your internal domains and CIDRs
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

## Commands

| Command | Description |
| :--- | :--- |
| `sconnect configure` | Save default VPN profile (protocol, server, domain, username, etc.) |
| `sconnect start` | Start the VPN proxy in the background |
| `sconnect status` | Show the background worker, gateway, virtual IP, interface, uptime, reconnects and VPN traffic |
| `sconnect status --json` | Read the same snapshot as JSON, with seconds and bytes |
| `sconnect doctor` | Check gateway TCP connectivity, tunnel state, VPN DNS and local proxy handshakes |
| `sconnect logs` | Show recent background proxy logs |
| `sconnect stop` | Stop the proxy and log out (use `--keep-session` to retain session) |
| `sconnect logout` | Log out the saved session (auto-detects protocol) |
| `sconnect --help` | Show common options (`--help-all` for all advanced & debug flags) |

Traffic counters include VPN handshakes and keepalives, exclude direct proxy traffic and reset on restart. `doctor` queries a concrete VPN domain when available, otherwise it checks the DNS root NS records. It reports the last known session state without refreshing credentials. A failed check or stopped worker returns a nonzero exit code.

> Passing flags without a subcommand (e.g., `sconnect --protocol atrust ...`) runs `sconnect` in the foreground.

## Configuration & Data Directory

Settings are layered in order: **CLI flags > Environment variables (`SCONNECT_*`) > Config file (`--config config.toml`) > `profile.json`**. See [config.toml.example](config.toml.example) for all available options.

Default data directory:

| Platform | Path |
| :--- | :--- |
| macOS | `~/Library/Application Support/sconnect/` |
| Linux | `~/.config/sconnect/` |
| Windows | `%AppData%\sconnect\` |

Layout:

- `profile.json`: Saved default profile from `sconnect configure`
- `sessions/<protocol>/`: Protocol- and account-isolated session cache
- `runtime/`: Background daemon lock files and `background.log`

## Acknowledgments & License

- Derived from [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect). Thanks to the upstream author and all contributors.
- Licensed under [LICENSE](LICENSE).
