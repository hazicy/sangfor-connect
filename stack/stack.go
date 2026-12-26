package stack

import (
	"context"
	"net"

	"github.com/hazicy/sangfor-connect/client"
	"github.com/hazicy/sangfor-connect/internal/ippool"
	"github.com/hazicy/sangfor-connect/internal/zcdns"
)

type Stack interface {
	SetupResolve(r zcdns.LocalServer)
	SetupIPPool(ipPool *ippool.IPPool[[]client.DomainResource])
	DialTCP(ctx context.Context, addr *net.TCPAddr) (net.Conn, error)
	DialUDP(ctx context.Context, addr *net.UDPAddr) (net.Conn, error)
}

type Runtime interface {
	Stack
	Start(fail func(error)) error
}
