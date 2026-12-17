package main

import (
	"context"
	"net"
	"os/user"
	"strconv"
	"syscall"
)

func gatewayPeer(ctx context.Context, conn net.Conn) context.Context {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return ctx
	}
	raw, err := c.SyscallConn()
	if err != nil {
		return ctx
	}
	var cred *syscall.Ucred
	if raw.Control(func(fd uintptr) { cred, _ = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED) }) != nil || cred == nil {
		return ctx
	}
	if cred.Uid == 0 {
		return context.WithValue(ctx, trusted{}, true)
	}
	u, err := user.LookupId(strconv.FormatUint(uint64(cred.Uid), 10))
	if err == nil && (u.Username == "nginx" || u.Username == "www-data" || u.Username == "http") {
		return context.WithValue(ctx, trusted{}, true)
	}
	return ctx
}
