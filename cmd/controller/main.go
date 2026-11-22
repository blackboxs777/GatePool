package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"gatepool/internal/api"
	"gatepool/internal/config"
	"gatepool/internal/docker"
	"gatepool/internal/pool"
	"gatepool/internal/store"
	"gatepool/internal/vpngate"
)

func main() {
	cfg := config.Load()

	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("init store (%s): %v", cfg.DataDir, err)
	}

	vg := vpngate.NewClient(cfg.VPNGateAPIURLs)
	rt := docker.NewManager(cfg.DockerSocket, cfg.DockerNetwork, cfg.WorkerImage, cfg.WorkerContextDir)
	mgr := pool.NewManager(cfg, st, vg, rt, pool.NewHTTPExitProber())

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	if err := mgr.Start(ctx); err != nil {
		cancel()
		log.Fatalf("start pool manager: %v", err)
	}
	cancel()

	apiSrv := api.NewServer(cfg, mgr)
	httpSrv := &http.Server{
		Addr:              fmt.Sprintf(":%d", cfg.PanelPort),
		Handler:           apiSrv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		log.Printf("GatePool web panel listening on :%d (SOCKS5/HTTP range %d-%d)", cfg.PanelPort, cfg.SocksPortStart, cfg.SocksPortEnd)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("panel server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh

	log.Println("shutting down GatePool...")
	mgr.Stop()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	_ = httpSrv.Shutdown(shutCtx)
}
