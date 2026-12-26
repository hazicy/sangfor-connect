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
| **Built-in Daemon** | Simple `configure / start / status / stop / logs / logout` lifecycle across macOS (LaunchAgent), Linux, and Windows. |
| **Flexible Proxying** | Exposes **SOCKS5** and **HTTP** proxies out of the box, plus **Shadowsocks**, TCP/UDP port forwarding, split DNS, and experimental TUN mode. |
| **Resilient Tunnels** | Handles network change detection, 30s L3 frame deadlines, automatic multi-node speed testing, and leak-free internal DNS retry. |

## Quick Start

### 1. Install

**Prebuilt Binary (Recommended)**

Download the binary for your platform (macOS / Linux / Windows, amd64 & arm64) from [GitHub Releases](https://github.com/hazicy/sangfor-connect/releases) and place it in your `PATH`.

**Build from Source**

```bash
go build -o sconnect .
```

**Docker**

```bash
cp config.toml.example config.toml
# Edit config.toml with your gateway and credentials
docker compose up -d
```

### 2. Configure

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

## Commands

| Command | Description |
| :--- | :--- |
| `sconnect configure` | Save default VPN profile (protocol, server, domain, username, etc.) |
| `sconnect start` | Start the VPN proxy in the background |
| `sconnect status` | Show background proxy and per-node-group tunnel status |
| `sconnect logs` | Show recent background proxy logs |
| `sconnect stop` | Stop the proxy and log out (use `--keep-session` to retain session) |
| `sconnect logout` | Log out the saved session (auto-detects protocol) |
| `sconnect --help` | Show common options (`--help-all` for all advanced & debug flags) |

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

## Advanced

<details>
<summary><b>aTrust Recovery & Multi-Node Selection</b></summary>

- `sconnect status` reports the proxy process and each node group's L3 tunnel separately.
- Network changes trigger health checks and wake pending retries; established L3 tunnels enforce a 30s per-frame read/write deadline.
- Two consecutive dial failures trigger a shared node speed test (60s cooldown). Set `update_best_nodes_interval = 0` to disable both periodic and failure-triggered checks.

</details>

<details>
<summary><b>Split DNS Protection</b></summary>

- With remote DNS enabled, gateway domain rules and hostnames previously resolved to private VPN ranges (cached in memory for 24h) share an 8s wait/retry budget during tunnel reconnection.
- Queries never fall back to secondary DNS or direct dialing on failure, preventing internal hostname leaks.

</details>

<details>
<summary><b>macOS LaunchAgent & Environment Variables</b></summary>

- The first `sconnect start` registers a reusable user agent at `~/Library/LaunchAgents/com.sconnect.background.plist` with `RunAtLoad=false` (never auto-connects on login).
- Set `SCONNECT_LANG` (e.g. `zh-CN` / `en-US`) to override the language reported to aTrust gateways.

</details>

## Acknowledgments & License

- Derived from [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect). Thanks to the upstream author and all contributors.
- Licensed under [LICENSE](LICENSE).
