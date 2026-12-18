package main

import (
	"context"
	"net"
)

func gatewayPeer(ctx context.Context, _ net.Conn) context.Context { return ctx }
