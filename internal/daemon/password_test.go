//go:build !tun && (darwin || linux || windows)

package daemon

import (
	"encoding/json"
	"net"
	"testing"
	"time"
)

func TestStartupPassword(t *testing.T) {
	parent, child := net.Pipe()
	defer parent.Close()
	defer child.Close()
	_ = child.SetDeadline(time.Now().Add(3 * time.Second))
	const secret = "  test \"密 码\"  "
	go func() {
		defer parent.Close()
		var event startupEvent
		if err := json.NewDecoder(parent).Decode(&event); err != nil || !event.Password || event.Read || event.Prompt != "" {
			return
		}
		_ = json.NewEncoder(parent).Encode(secret)
	}()
	c := startupChallenges{channel: &startupChannel{child, json.NewEncoder(child)}}
	if got, err := c.PromptPassword(); err != nil || got != secret {
		t.Fatalf("password handoff failed: %v", err)
	}
}
