package stack

import (
	"context"
	"net"
)

type Stack interface {
	DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error)
	DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error)
}

type Runtime interface {
	Stack
	Start(fail func(error)) error
}
