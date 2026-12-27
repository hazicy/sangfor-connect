package cli

import (
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"

	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/terminal"
	"github.com/hazicy/sangfor-connect/internal/underlay"
)

func proxyBinding(bind *string, lan bool, port int, override bool) error {
	if !lan && !override {
		return nil
	}
	if *bind == "" {
		if override {
			return fmt.Errorf("代理已禁用，无法设置端口")
		}
		return nil
	}
	host, p, err := net.SplitHostPort(*bind)
	if err != nil {
		return err
	}
	if override {
		if port < 1 || port > 65535 {
			return fmt.Errorf("端口 %d 无效，请输入 1–65535", port)
		}
		p = strconv.Itoa(port)
	}
	if lan && (net.ParseIP(host).IsLoopback() || strings.EqualFold(host, "localhost")) {
		host = "0.0.0.0"
	}
	*bind = net.JoinHostPort(host, p)
	return nil
}

func printProxyAddresses(out io.Writer, cfg config.Config) {
	lan := sync.OnceValues(defaultLAN)
	for _, proxy := range []struct{ name, bind string }{{"SOCKS5", cfg.SocksBind}, {"HTTP", cfg.HTTPBind}} {
		if proxy.bind == "" {
			continue
		}

		host, port, err := net.SplitHostPort(proxy.bind)
		if err != nil || host != "0.0.0.0" && host != "" {
			continue
		}
		if proxy.name == "HTTP" || cfg.SocksUser == "" || cfg.SocksPasswd == "" {
			fmt.Fprintf(out, "%s%s 在所有网卡上开放且无需认证，请用防火墙限制访问。\n", terminal.Warning.Text(out, "注意："), proxy.name)
		}
		name, ip := lan()
		if ip != "" {
			fmt.Fprintf(out, "  %s 局域网地址（%s）：%s\n", proxy.name, name, net.JoinHostPort(ip, port))
		}
	}
}

func defaultLAN() (string, string) {
	iface, err := net.InterfaceByName(underlay.DefaultInterfaceName())
	if err != nil || iface.Flags&net.FlagUp == 0 || iface.Flags&(net.FlagLoopback|net.FlagPointToPoint) != 0 {
		return "", ""
	}
	addrs, _ := iface.Addrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && ip.IP.IsPrivate() {
			return iface.Name, ip.IP.String()
		}
	}
	return "", ""
}
