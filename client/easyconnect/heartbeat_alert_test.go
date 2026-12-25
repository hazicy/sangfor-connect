package easyconnect

import (
	"errors"
	"testing"
)

func TestIsTLSHeartbeatRejection(t *testing.T) {
	for _, tt := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("EOF"), false},
		{errors.New("remote error: tls: unexpected message"), true},
		{errors.New("read tcp: tls: unexpected_message"), true},
	} {
		if got := isTLSHeartbeatRejection(tt.err); got != tt.want {
			t.Fatalf("isTLSHeartbeatRejection(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}
