<div align="center">

<h1><img src="docs/sconnect.svg" width="320" alt="sconnect"></h1>

A CLI for Sangfor **aTrust** and **EasyConnect** with local SOCKS5 and HTTP proxies.

[![Release](https://img.shields.io/github/v/release/hazicy/sangfor-connect?style=flat-square&color=blue)](https://github.com/hazicy/sangfor-connect/releases) [![Build](https://img.shields.io/github/actions/workflow/status/hazicy/sangfor-connect/build.yml?style=flat-square)](https://github.com/hazicy/sangfor-connect/actions/workflows/build.yml) [![简体中文](https://img.shields.io/badge/%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-555555?style=flat-square)](README.md) [![Manual download](https://img.shields.io/badge/Manual%20download-555555?style=flat-square)](https://github.com/hazicy/sangfor-connect/releases) [![Docker Compose](https://img.shields.io/badge/Docker%20Compose-555555?style=flat-square)](docker-compose.yml)

<img src="docs/demo.gif" width="640" alt="Running sconnect, selecting aTrust, entering a gateway and username, and choosing a local-only proxy">

</div>

## Install

**macOS / Linux**

```sh
curl -fsSL https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.sh | sh
```

**Windows PowerShell**

```powershell
irm https://cdn.jsdelivr.net/gh/hazicy/sangfor-connect@main/install.ps1 | iex
```

To upgrade, repeat the install command. On Windows, run `sconnect stop` first.

## Connect

```sh
sconnect
```

Follow the Chinese prompts to choose a protocol, enter your gateway (e.g. `vpn.example.com:443`) and sign in. Select **仅本机** (local only) for the proxy scope.

Once connected, configure the app that needs intranet access to use either proxy.

| Proxy | Host | Port |
| --- | --- | --- |
| SOCKS5 | `127.0.0.1` | `1080` |
| HTTP | `127.0.0.1` | `1081` |

## Commands

| Command | Purpose |
| --- | --- |
| `sconnect` | Set up or reconnect |
| `sconnect status` | Show connection status and proxy addresses |
| `sconnect stop` | Disconnect and log out by default |
| `sconnect doctor` | Check the gateway, tunnel, DNS and proxies |
| `sconnect logs` | Show recent logs |
| `sconnect --help` | Show commands and options |

## Common tasks

<details>
<summary>Shell can’t find sconnect?</summary>

On macOS or Linux, run this command and add it to your shell profile.

```sh
export PATH="$HOME/.local/bin:$PATH"
```

</details>

<details>
<summary>Connected but can’t open an intranet site?</summary>

Run `sconnect doctor`, then test with your intranet URL. Use `curl.exe` in Windows PowerShell.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://intranet.example.com
```

If the request succeeds, check your browser’s proxy settings and bypass rules for the intranet domain.

</details>

<details>
<summary>How do I change the gateway or account?</summary>

Disconnect with `sconnect stop`. Choose one command, substitute your gateway and username, then run `sconnect start`.

```sh
sconnect configure --protocol atrust --server vpn.example.com --username alice --login-domain Radius
```

```sh
sconnect configure --protocol easyconnect --server vpn.example.com --username alice
```

Setting any `SCONNECT_*` variable skips the interactive wizard.

</details>

<details>
<summary>How do I change ports or share on a LAN?</summary>

After stopping the proxy, change ports for this run with the following command.

```sh
sconnect start --socks-port 2080 --http-port 2081
```

Add `--lan` only when sharing. It exposes loopback listeners on all IPv4 interfaces, potentially including public ones. Restrict access with a firewall. HTTP has no authentication. Set `socks_user` and `socks_passwd` for SOCKS5 authentication.

</details>

<details>
<summary>How do I route intranet traffic with Clash or sing-box?</summary>

Merge the relevant snippet into your configuration. Replace the sample domains and subnets with your own and place the rules before any catch-all rule.

**Clash (Mihomo)**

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
<summary>What other startup and status options are available?</summary>

Start with `sconnect start --keep-session` to retain the session after stopping the proxy. Run `sconnect logout` to sign out.

Use `sconnect status --json` in scripts and `sconnect --help-all` to list all options.

</details>

<details>
<summary>Where are settings and logs stored?</summary>

CLI flags take precedence over environment variables, which override [TOML settings](config.toml.example) supplied via `--config config.toml`. The data directory contains `profile.json`, the `sessions/` cache and `runtime/background.log`.

Passwords are saved only if you opt in and are stored in plain text in `profile.json`.

| Platform | Default data directory |
| --- | --- |
| macOS | `~/Library/Application Support/sconnect/` |
| Linux | `~/.config/sconnect/` |
| Windows | `%AppData%\sconnect\` |

</details>

---

Based on [mythologyli/zju-connect](https://github.com/mythologyli/zju-connect) · [License](LICENSE)
