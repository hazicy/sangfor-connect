package tcptunnel

import (
	"github.com/hazicy/sangfor-connect/client"
)

type Stack struct {
	client client.Client
}

func (s *Stack) Start(func(error)) error { return nil }

func NewStack(client client.Client) (*Stack, error) {
	s := &Stack{
		client: client,
	}
	return s, nil
}
