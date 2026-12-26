<div align="center">

# sconnect

**A lightweight, cross-platform CLI client for Sangfor VPNs (EasyConnect & aTrust)**

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square)](https://github.com/hazicy/sangfor-connect/releases)
[![License](https://img.shields.io/github/license/hazicy/sangfor-connect?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Windows-lightgrey?style=flat-square)]()

English · [简体中文](README.md)

</div>

---

`sconnect` (sangfor-connect) connects to Sangfor **EasyConnect** and **aTrust** gateways straight from your terminal—no bloated desktop client required. It provides local SOCKS5/HTTP proxies, split DNS, and built-in background daemon management out of the box.

## Features

- **Unified Dual Protocol**: One CLI for both **aTrust** and **EasyConnect**, with session persistence, auto-recovery, and clean logout.
- **Built-in Daemon Management**: Manage background connections effortlessly with `configure / start / status / stop / logs / logout` (macOS & Linux).
- **Flexible Proxying**: Supports SOCKS5, HTTP, Shadowsocks, TCP/UDP port forwarding, split DNS, and experimental TUN mode.
- **Layered Config & Clean Logs**: Configure via CLI flags, `config.toml`, or `SCONNECT_*` env vars. Logs feature leveled tags with automatic TTY coloring.

## Quick Start

### 1. Install

**Option A: Download prebuilt binary (Recommended)**

Grab the latest binary for your platform from [GitHub Releases](https://github.com/hazicy/sangfor-connect/releases) and place it in your `PATH` (e.g., `~/.local/bin/sconnect`).

**Option B: Build from source**

```bash
go build -o sconnect .
mv sconnect ~/.local/bin/sconnect
```

### 2. Configure

**aTrust:**
```bash
sconnect configure --protocol atrust --server <gateway> --login-domain <domain> --username <user> --save-password
```

**EasyConnect:**
```bash
sconnect configure --protocol easyconnect --server <gateway> --username <user> --save-password
```

> Omit `--save-password` to be prompted securely on each `sconnect start` (or pass `SCONNECT_PASSWORD` via environment variable).

### 3. Start & Use Proxy

```bash
sconnect start
```

By default, `sconnect` exposes **SOCKS5 (`127.0.0.1:1080`)** and **HTTP (`127.0.0.1:1081`)**:

```bash
export http_proxy=http://127.0.0.1:1081
export https_proxy=http://127.0.0.1:1081
export all_proxy=socks5://127.0.0.1:1080
```

## Commands

| Command | Description |
| :--- | :--- |
| `sconnect configure` | Save default VPN profile (protocol, server, username, etc.) |
| `sconnect start` | Start the VPN proxy in the background |
| `sconnect status` | Show background proxy and tunnel status |
| `sconnect logs` | Show recent background proxy logs |
| `sconnect stop` | Stop the proxy and log out (use `--keep-session` to retain session) |
| `sconnect logout` | Log out the saved session (auto-detects protocol) |
| `sconnect --help` | Show common options (`--help-all` for all advanced & debug flags) |

> Passing flags without a subcommand (e.g., `sconnect --protocol atrust ...`) runs `sconnect` in the foreground.

## Configuration & Data Directory

Configuration can be layered via CLI flags, `--config config.toml`, and `SCONNECT_*` environment variables. See [config.toml.example](config.toml.example) for a full reference.

Default data directory (macOS: `~/Library/Application Support/sconnect/`, Linux: `~/.config/sconnect/`):

- `profile.json`: Saved default profile from `sconnect configure`
- `sessions/<protocol>/`: Protocol-isolated session cache
- `runtime/`: Background daemon lock files and `background.log`

<details>
<summary><b>Advanced: aTrust Recovery, Split DNS Protection & macOS LaunchAgent</b></summary>

- **aTrust Recovery**: `sconnect status` reports the proxy process and each L3 tunnel separately. Network changes trigger health checks and wake pending retries. Established L3 tunnels enforce a 30s per-frame read/write deadline; two consecutive failures trigger a shared node speed test (60s cooldown). Set `update_best_nodes_interval = 0` to disable both periodic and failure-triggered checks.
- **Split DNS Protection**: With remote DNS enabled, gateway domain rules and names previously resolved to private VPN addresses (cached in memory for 24h) share an 8s wait/retry budget during tunnel reconnection and never fall back to secondary DNS or direct dialing on failure.
- **macOS Background Worker**: The first `sconnect start` registers a reusable user agent at `~/Library/LaunchAgents/com.sconnect.background.plist` with `RunAtLoad=false` (never auto-connects on login).

</details>

## Acknowledgments & License

- Derived from [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect). Thanks to the upstream author and all contributors.
- Licensed under [LICENSE](LICENSE).
