package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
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
	dir       string
	gateway   string
	updateDir string
	core      *core
	updater   *updater
	restartFn func(string) error
	mu        sync.RWMutex
}

func main() {
	path := flag.String("listen", "", "fnOS gateway socket")
	dir := flag.String("dir", "", "Mihomo control directory")
	gateway := flag.String("gateway", os.Getenv("LAN31_GATEWAY"), "optional gateway address displayed in UI")
	updateDir := flag.String("update-dir", os.Getenv("LAN31_UPDATE_DIR"), "optional directory for verified self-update binaries")
	showVersion := flag.Bool("version", false, "print application version and exit")
	flag.Parse()
	if *showVersion {
		fmt.Println(appVersion)
		return
	}
	if !filepath.IsAbs(*dir) || !filepath.IsAbs(*path) {
		log.Fatal("absolute paths required")
	}
	if *updateDir != "" && !filepath.IsAbs(*updateDir) {
		log.Fatal("update-dir must be an absolute path")
	}
	listener, err := net.Listen("unix", *path)
	if err != nil {
		log.Fatal("cannot listen on gateway socket")
	}
	if err := os.Chmod(*path, 0666); err != nil {
		listener.Close()
		log.Fatal("cannot set gateway permissions")
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer cancel()
	restartTarget := make(chan string, 1)
	app := &panel{
		dir:       *dir,
		gateway:   cleanGateway(*gateway),
		updateDir: *updateDir,
		core:      newCore(*dir),
		updater:   newUpdater(),
		restartFn: func(target string) error {
			select {
			case restartTarget <- target:
			default:
			}
			cancel()
			return nil
		},
	}
	server := http.Server{Handler: app, ConnContext: gatewayPeer, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 100 * time.Second, IdleTimeout: 45 * time.Second, MaxHeaderBytes: 32768}
	go func() { <-ctx.Done(); listener.Close() }()
	if err := server.Serve(listener); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Fatal("gateway service failed")
	}
	end, done := context.WithTimeout(context.Background(), 8*time.Second)
	defer done()
	server.Shutdown(end)
	select {
	case target := <-restartTarget:
		_ = os.Remove(*path)
		if err := syscall.Exec(target, os.Args, os.Environ()); err != nil {
			log.Fatalf("cannot exec updated binary: %v", err)
		}
	default:
	}
}
