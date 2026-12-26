package underlay

import (
	"context"
	"fmt"
	"net"
	"time"

	"github.com/hazicy/sangfor-connect/internal/log"
	tun "github.com/mythologyli/sing-tun"
	"github.com/sagernet/sing/common/logger"
)

// WatchNetwork coalesces route notifications and reports usable link changes.
// A route to an unrelated destination must not trigger a tunnel probe.
func (d *Dialer) WatchNetwork(ctx context.Context, changed func()) {
	monitor, err := tun.NewNetworkUpdateMonitor(logger.NOP())
	if err != nil {
		log.DebugPrintf("Network monitor unavailable: %v", err)
		return
	}
	events := make(chan struct{}, 1)
	monitor.RegisterCallback(func() {
		select {
		case events <- struct{}{}:
		default:
		}
	})
	if err := monitor.Start(); err != nil {
		log.DebugPrintf("Network monitor start: %v", err)
		return
	}
	defer monitor.Close()
	previous := linkKey(d.InterfaceName())
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
		name := d.InterfaceName()
		if d.autoDetect {
			name = d.refreshInterface()
		}
		current := linkKey(name)
		if current != "" && current != previous {
			changed()
		}
		previous = current
	}
}

func linkKey(name string) string {
	iface, err := net.InterfaceByName(name)
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil || len(addrs) == 0 {
		return ""
	}
	return fmt.Sprint(iface.Index, ":", addrs)
}
