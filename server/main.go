package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

type panel struct {
	dir  string
	core *core
	mu   sync.RWMutex
}

func main() {
	path := flag.String("listen", "", "fnOS gateway socket")
	dir := flag.String("dir", "", "Mihomo control directory")
	flag.Parse()
	if !filepath.IsAbs(*dir) || !filepath.IsAbs(*path) {
		log.Fatal("absolute paths required")
	}
	listener, err := net.Listen("unix", *path)
	if err != nil {
		log.Fatal("cannot listen on gateway socket")
	}
	defer listener.Close()
	if err := os.Chmod(*path, 0666); err != nil {
		log.Fatal("cannot set gateway permissions")
	}
	app := &panel{dir: *dir, core: newCore(*dir)}
	server := http.Server{Handler: app, ConnContext: gatewayPeer, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32768}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	go func() { <-ctx.Done(); listener.Close() }()
	if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatal("gateway service failed")
	}
	end, done := context.WithTimeout(context.Background(), 8*time.Second)
	defer done()
	server.Shutdown(end)
}
