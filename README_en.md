# sangfor-connect (`sconnect`)

English | [简体中文](README.md)

A lightweight, cross-platform CLI client for Sangfor VPNs supporting both **EasyConnect** and **aTrust**, with SOCKS5 / HTTP / Shadowsocks proxy, port forwarding, split DNS, and built-in background daemon management.

> Derived from [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) under the original [LICENSE](LICENSE).

## Features

- **Dual Protocol**: Unified CLI for EasyConnect (hardware ID, L3 auto-recovery, gateway DNS, gateway logout) and aTrust (recoverable sessions, automatic refresh, verified logout).
- **Background Daemon**: Built-in `configure / start / status / stop / logs / logout` commands for macOS and Linux.
- **Flexible Proxying**: SOCKS5, HTTP, Shadowsocks, TCP/UDP port forwarding, gVisor user-space stack, and experimental TUN mode.
- **Layered Configuration**: Supports CLI flags, `config.toml`, and `SCONNECT_*` environment variables.

## Quick Start

### Build

```bash
go build -o sconnect .
# Optional: install to PATH
mv sconnect ~/.local/bin/sconnect
```

### 1. Configure

**aTrust:**
```bash
sconnect configure --protocol atrust --server <gateway> --login-domain <domain> --username <user> --save-password
```

**EasyConnect:**
```bash
sconnect configure --protocol easyconnect --server <gateway> --username <user> --save-password
```

### 2. Daily Commands

```bash
sconnect start      # Start in background (SOCKS5: 127.0.0.1:1080, HTTP: 127.0.0.1:1081)
sconnect status     # Show background status
sconnect logs       # View recent background logs
sconnect stop       # Stop proxy and log out (unless --keep-session)
sconnect logout     # Log out saved session (auto-detects protocol)
```

### aTrust recovery

`sconnect status` reports the proxy process and each L3 tunnel separately. Interface or address changes trigger a health check and wake pending retries. Established L3 tunnels use a 30-second deadline per frame for reads and writes. Two consecutive connection failures request an early node check. All groups share one check, with a 60-second cooldown for early checks. Set `update_best_nodes_interval` to 0 to disable both periodic and failure-triggered checks.

With remote DNS enabled, gateway domain rules and names previously resolved to private VPN resource addresses skip secondary DNS and direct dialing on lookup failure. Learned names stay in memory for 24 hours without extending the DNS record TTL. If the DNS tunnel is reconnecting, the wait and one retry share an eight-second budget.

### 3. Help

```bash
sconnect --help
sconnect --help-all
```

## Acknowledgments & License

- Built on top of [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect).
- Licensed under [LICENSE](LICENSE).
