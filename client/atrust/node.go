package atrust

import (
	"context"
	"io"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/ping"
	"github.com/hazicy/sangfor-connect/internal/log"
)

const pingNum = 3

type NodeGroup struct {
	WAN []string
	LAN []string
}

type nodeGroupsProbeFunc func(map[string][]string) map[string]string

func getBestNodes(ctx context.Context, nodeGroups map[string]NodeGroup, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	return selectBestNodes(nodeGroups, func(nodeGroups map[string][]string) map[string]string {
		return getBestReachableNodes(ctx, nodeGroups, dialContext, keyLogWriter)
	})
}

func selectBestNodes(nodeGroups map[string]NodeGroup, probe nodeGroupsProbeFunc) map[string]string {
	wanNodeGroups := make(map[string][]string, len(nodeGroups))
	for group, nodes := range nodeGroups {
		wanNodeGroups[group] = nodes.WAN
	}
	bestNodes := probe(wanNodeGroups)

	fallbackNodeGroups := make(map[string][]string)
	for group, nodes := range nodeGroups {
		if bestNodes[group] == "" && len(nodes.LAN) > 0 {
			fallbackNodeGroups[group] = nodes.LAN
		}
	}

	if len(fallbackNodeGroups) == 0 {
		return bestNodes
	}
	for group, node := range probe(fallbackNodeGroups) {
		bestNodes[group] = node
	}
	return bestNodes
}

func getBestReachableNodes(ctx context.Context, nodeGroups map[string][]string, dialContext client.DialContextFunc, keyLogWriter io.Writer) map[string]string {
	bestNodes := make(map[string]string)
	for group, nodes := range nodeGroups {
		if len(nodes) > 0 {
			var pingList []*ping.TCPing
			var chList []<-chan struct{}

			for _, node := range nodes {
				parts := strings.Split(node, ":")
				host := parts[0]
				port, err := strconv.Atoi(parts[1])
				if err != nil {
					continue
				}

				tcping := ping.NewTCPing()
				tcping.SetDialContext(dialContext)
				tcping.SetKeyLogWriter(keyLogWriter)
				target := ping.Target{
					Protocol: ping.TCP,
					Host:     host,
					Port:     port,
					Counter:  pingNum,
					Interval: time.Duration(0.5 * float64(time.Second)),
					Timeout:  time.Duration(1 * float64(time.Second)),
				}
				tcping.SetTarget(&target)

				pingList = append(pingList, tcping)
				ch := tcping.StartWithContext(ctx)
				chList = append(chList, ch)
			}

			for _, ch := range chList {
				<-ch
			}

			bestScore := time.Duration(0)
			bestNode := ""
			for i, tcping := range pingList {
				result := tcping.Result()
				score, reachable := nodeProbeScore(result)
				if reachable && (bestScore == 0 || score < bestScore) {
					bestNode = nodes[i]
					bestScore = score
				}
			}

			if bestNode != "" {
				bestNodes[group] = bestNode
				log.Printf("Best node in group %s: %s with quality score %d ms", group, bestNode, bestScore.Milliseconds())
			}
		}
	}

	return bestNodes
}

func nodeProbeScore(result *ping.Result) (time.Duration, bool) {
	if result == nil || result.SuccessCounter == 0 {
		return 0, false
	}
	penalty := time.Second
	if result.Target != nil && result.Target.Timeout > 0 {
		penalty = result.Target.Timeout
	}
	return result.Avg() + time.Duration(result.Failed())*penalty, true
}

// Periodic and failure-triggered probes share one worker across all node groups.
func runNodeProbes(ctx context.Context, interval time.Duration, requests <-chan struct{}, probe func(context.Context)) {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	var nextFast time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-requests:
			if time.Now().Before(nextFast) {
				continue
			}
			log.Warnf("L3 tunnel repeatedly failed to connect, checking available nodes")
		}
		if ctx.Err() != nil {
			return
		}
		probe(ctx)
		nextFast = time.Now().Add(time.Minute)
		timer.Reset(interval)
	}
}

func (c *Client) updateBestNodes(ctx context.Context) {
	bestNodes := getBestNodes(ctx, c.NodeGroups, c.underlayDialer.DialContext, c.tlsKeyLogWriter)
	// A probe during a network outage cannot replace the last usable routes.
	if ctx.Err() != nil || len(bestNodes) == 0 {
		return
	}
	c.applyNodeProbes(bestNodes)
}

// A missing result means the probe failed, not that a group's route was removed.
func (c *Client) applyNodeProbes(results map[string]string) {
	c.BestNodesRWMutex.Lock()
	previous := c.BestNodes
	bestNodes := make(map[string]string, len(previous))
	maps.Copy(bestNodes, previous)
	maps.Copy(bestNodes, results)
	c.BestNodes = bestNodes
	c.BestNodesRWMutex.Unlock()

	c.l3TunnelMu.Lock()
	tunnel := c.l3Tunnel
	c.l3TunnelMu.Unlock()
	if tunnel != nil {
		tunnel.nodesChanged(previous, bestNodes, c.MajorNodeGroup)
	}
}

func nodeAddress(nodes map[string]string, group, major string) string {
	if addr := nodes[group]; addr != "" {
		return addr
	}
	return nodes[major]
}
