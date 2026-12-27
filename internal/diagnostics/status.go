// Package diagnostics contains the allowlisted data returned by the local control socket.
package diagnostics

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/internal/terminal"
)

var ErrFailed = errors.New("diagnostic checks failed")

type Snapshot struct {
	State      string  `json:"state"`
	PID        int     `json:"pid,omitempty"`
	Protocol   string  `json:"protocol,omitempty"`
	Gateway    string  `json:"gateway,omitempty"`
	VirtualIP  string  `json:"virtual_ip,omitempty"`
	Interface  string  `json:"interface,omitempty"`
	Uptime     int64   `json:"uptime_seconds"`
	SOCKS      string  `json:"socks5,omitempty"`
	HTTP       string  `json:"http,omitempty"`
	DNS        string  `json:"vpn_dns,omitempty"`
	Tunnel     string  `json:"tunnel,omitempty"`
	Details    string  `json:"tunnel_details,omitempty"`
	Reconnects uint64  `json:"reconnects"`
	Download   uint64  `json:"download_bytes"`
	Upload     uint64  `json:"upload_bytes"`
	Session    string  `json:"session,omitempty"`
	Checks     []Check `json:"checks,omitempty"`
}

// Collect updates a request-local snapshot. Only doctor may perform active probes.
type Collect func(*Snapshot, bool)
type Check struct {
	Name   string `json:"name"`
	Result string `json:"result"`
	Detail string `json:"detail"`
}

func (s *Snapshot) Add(name, result, detail string) {
	s.Checks = append(s.Checks, Check{name, result, detail})
}

func (s Snapshot) Print(out io.Writer, action string) error {
	switch action {
	case "status-json":
		return json.NewEncoder(out).Encode(s)
	case "doctor":
		failed := false
		for _, c := range s.Checks {
			style := terminal.Prompt
			switch c.Result {
			case "OK":
				style = terminal.Success
			case "FAIL":
				style = terminal.Failure
			case "WARN", "SKIP":
				style = terminal.Warning
			}
			fmt.Fprintf(out, "%s %s  %s\n", style.Text(out, "["+c.Result+"]"), c.Name, c.Detail)
			failed = failed || c.Result == "FAIL"
		}
		if len(s.Checks) == 0 {
			return errors.New("未收到诊断结果")
		}
		if failed {
			return ErrFailed
		}
		return nil
	}
	if s.State == "stopped" {
		fmt.Fprintln(out, terminal.Warning.Text(out, "后台代理未运行。")+"运行 sconnect start 启动代理。")
		return nil
	}
	state := s.State
	style := terminal.Warning
	switch state {
	case "running":
		state, style = "运行中", terminal.Success
	case "starting":
		state = "启动中"
	case "stopping":
		state = "停止中"
	}
	fmt.Fprintf(out, "sconnect · %s（PID %d）\n", style.Text(out, state), s.PID)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(out, "  %s  %s\n", k, v)
		}
	}
	row("协议    ", s.Protocol)
	row("网关    ", s.Gateway)
	row("虚拟 IP ", s.VirtualIP)
	row("网卡    ", s.Interface)
	row("运行时间", (time.Duration(s.Uptime) * time.Second).String())
	row("会话    ", strings.NewReplacer("startup ", "启动于 ", "last confirmed ", "上次确认于 ", "invalid", "已失效").Replace(s.Session))
	tunnel := map[string]string{"connected": "已连接", "idle": "空闲", "on-demand TCP": "按需连接 TCP", "reconnecting": "重连中", "degraded": "部分可用", "stopped": "已停止", "disconnected": "已断开"}[s.Tunnel]
	if tunnel == "" {
		tunnel = s.Tunnel
	}
	row("隧道    ", tunnel)
	row("重连次数", fmt.Sprint(s.Reconnects))
	row("SOCKS5  ", s.SOCKS)
	row("HTTP    ", s.HTTP)
	row("VPN DNS ", s.DNS)
	row("下载    ", bytesText(s.Download))
	row("上传    ", bytesText(s.Upload))
	if s.Details != "" {
		fmt.Fprintln(out, s.Details)
	}
	return nil
}

func bytesText(n uint64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	v := float64(n)
	for _, unit := range []string{"KiB", "MiB", "GiB", "TiB"} {
		v /= 1024
		if v < 1024 || unit == "TiB" {
			return fmt.Sprintf("%.1f %s", v, unit)
		}
	}
	return ""
}
