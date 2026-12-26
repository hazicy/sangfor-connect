package hook_func

import (
	"context"
	"errors"
	"fmt"

	"net"
	"os"
	"os/exec"
	"slices"
	"strings"

	"github.com/hazicy/sangfor-connect/configs"
)

func init() {
	RegisterInitialFunc("check tun mode cap", func(_ context.Context, c configs.Config) error {
		if c.TUNMode && os.Geteuid() != 0 {
			return errors.New("run TUN mode using sudo to grant necessary permissions")
		}
		return nil
	})
}

func ConfigureDNS() error {
	return configureDNS(func(args ...string) (string, error) {
		cmd := exec.Command("/usr/sbin/networksetup", args...)
		cmd.Env = append(os.Environ(), "LC_ALL=C")
		out, err := cmd.CombinedOutput()
		if err != nil {
			return "", fmt.Errorf("networksetup %v: %w: %s", args, err, out)
		}
		return strings.TrimSpace(string(out)), nil
	}, RegisterTerminalFunc)
}

func configureDNS(run func(...string) (string, error), register func(string, TerminalFunc)) error {
	out, err := run("-listallnetworkservices")
	if err != nil {
		return err
	}
	for _, name := range strings.Split(out, "\n")[1:] {
		name = strings.TrimSpace(name)
		if name == "" || strings.HasPrefix(name, "*") {
			continue
		}
		get := func() ([]string, error) {
			out, err := run("-getdnsservers", name)
			if err != nil {
				return nil, err
			}
			if out == "There aren't any DNS Servers set on "+name+"." {
				return []string{"Empty"}, nil
			}
			ips := strings.Fields(out)
			if len(ips) == 0 {
				return nil, fmt.Errorf("missing DNS settings for %s", name)
			}
			for _, ip := range ips {
				if net.ParseIP(ip) == nil {
					return nil, fmt.Errorf("unexpected DNS settings for %s: %s", name, out)
				}
			}
			return ips, nil
		}
		set := func(ips []string) error {
			_, err := run(append([]string{"-setdnsservers", name}, ips...)...)
			return err
		}
		old, err := get()
		if err != nil {
			return err
		}
		local := []string{"127.0.0.1"}
		if slices.Equal(old, local) {
			continue
		}
		if err := set(local); err != nil {
			return err
		}
		register("RestoreDNS_"+name, func(context.Context) error {
			current, err := get()
			if err != nil || !slices.Equal(current, local) {
				return err
			}
			return set(old)
		})
	}
	return nil
}
