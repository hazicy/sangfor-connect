package gvisor

import (
	"errors"
	"io"
	"testing"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/client/easyconnect"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type brokenClient struct{ client.Client }

func (brokenClient) NewL3Conn() (io.ReadWriteCloser, error) { return nil, io.ErrClosedPipe }

type recoveringLink struct{ io.ReadWriteCloser }

func (recoveringLink) Write([]byte) (int, error) { return 0, easyconnect.ErrTunnelUnavailable }

func TestStartAndTemporaryWriteFailure(t *testing.T) {
	ep := &Endpoint{client: brokenClient{}}
	s := Stack{endpoint: ep}
	fail := func(err error) { t.Errorf("unexpected shutdown: %v", err) }
	if err := s.Start(fail); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
	var packets stack.PacketBufferList
	packet := makeInboundPacketBuffer([]byte{1}, 1)
	defer packet.DecRef()
	packets.PushBack(packet)
	if n, err := ep.WritePackets(packets); n != 0 || err == nil {
		t.Fatalf("uninitialized write: %d %v", n, err)
	}
	ep.link.Store(&link{recoveringLink{}, fail})
	if n, err := ep.WritePackets(packets); n != 1 || err != nil {
		t.Fatalf("recovering write: %d %v", n, err)
	}
}
