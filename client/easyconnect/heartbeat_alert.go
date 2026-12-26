package easyconnect

import (
	"strings"
	"sync"

	"github.com/hazicy/sangfor-connect/internal/log"
)

var heartbeatAlertOnce sync.Once

// isTLSHeartbeatRejection reports whether err is the alert a TLS stack emits
// when it receives a record it cannot handle. Sangfor gateways send RFC 6520
// HeartbeatRequest records (content type 24) on the tunnel once the client
// advertises the heartbeat extension; stock TLS stacks answer with
// alertUnexpectedMessage, which surfaces as "remote error: tls: unexpected
// message". The vendored uTLS fork answers those records, so seeing this alert
// means something else is wrong and is worth calling out explicitly.
func isTLSHeartbeatRejection(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.Contains(message, "unexpected message") ||
		strings.Contains(message, "unexpected_message")
}

func reportHeartbeatRejection(err error) {
	if !isTLSHeartbeatRejection(err) {
		return
	}
	heartbeatAlertOnce.Do(func() {
		log.Printf("VPN tunnel: peer rejected a TLS record (%v); if this repeats, the gateway is sending TLS heartbeats the tunnel cannot answer", err)
	})
}
