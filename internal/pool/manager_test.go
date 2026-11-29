package pool

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"gatepool/internal/config"
	"gatepool/internal/docker"
	"gatepool/internal/store"
	"gatepool/internal/vpngate"
)

type fakeRuntime struct {
	mu       sync.Mutex
	workers  map[string]string // slotID -> workerIP
	assigned map[string]string // workerIP -> remoteIP
	failNext map[string]bool   // remoteIP -> fail ConnectVPN
	downIP   map[string]bool   // workerIP -> simulate disconnected
	counter  int
}

func newFakeRuntime() *fakeRuntime {
	return &fakeRuntime{
		workers:  make(map[string]string),
		assigned: make(map[string]string),
		failNext: make(map[string]bool),
		downIP:   make(map[string]bool),
	}
}

func (f *fakeRuntime) EnsureReady(ctx context.Context) error { return nil }

func (f *fakeRuntime) StartWorker(ctx context.Context, slotID string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.counter++
	ip := fmt.Sprintf("127.0.10.%d", f.counter)
	f.workers[slotID] = ip
	return "cid-" + slotID, ip, nil
}

func (f *fakeRuntime) StopWorker(ctx context.Context, slotID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if wip, ok := f.workers[slotID]; ok {
		delete(f.assigned, wip)
		delete(f.workers, slotID)
	}
	return nil
}

func (f *fakeRuntime) ConnectVPN(ctx context.Context, workerIP string, req docker.ConnectVPNRequest) (*docker.WorkerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failNext[req.RemoteIP] {
		return &docker.WorkerStatus{State: "error", LastError: "simulated connect error"}, errors.New("simulated connect error")
	}
	f.assigned[workerIP] = req.RemoteIP
	delete(f.downIP, workerIP)
	return &docker.WorkerStatus{State: "connected", TunIP: "10.8.0.2", RemoteIP: req.RemoteIP}, nil
}

func (f *fakeRuntime) DisconnectVPN(ctx context.Context, workerIP string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.assigned, workerIP)
	return nil
}

func (f *fakeRuntime) GetWorkerStatus(ctx context.Context, workerIP string) (*docker.WorkerStatus, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.downIP[workerIP] {
		return &docker.WorkerStatus{State: "error", LastError: "simulated tunnel drop"}, nil
	}
	if _, ok := f.assigned[workerIP]; ok {
		return &docker.WorkerStatus{State: "connected", TunIP: "10.8.0.2"}, nil
	}
	return &docker.WorkerStatus{State: "idle"}, nil
}

func (f *fakeRuntime) ListManagedContainers(ctx context.Context) ([]docker.ManagedContainer, error) {
	return nil, nil
}

type fakeProber struct {
	rt      *fakeRuntime
	exitMap map[string]string // serverIP -> exitIP (allows testing NAT collision!)
}

func (p *fakeProber) ProbeExit(ctx context.Context, workerIP string) (*store.ExitInfo, error) {
	p.rt.mu.Lock()
	remote := p.rt.assigned[workerIP]
	down := p.rt.downIP[workerIP]
	p.rt.mu.Unlock()

	if down || remote == "" {
		return nil, errors.New("tunnel unreachable")
	}
	exitIP := remote
	if mapped, ok := p.exitMap[remote]; ok {
		exitIP = mapped
	}
	return &store.ExitInfo{
		ExitIP:      exitIP,
		Country:     "Japan",
		CountryCode: "JP",
		LatencyMs:   42,
	}, nil
}

func makeTestCSVServer(servers []struct {
	name, ip, country string
	score             int
}) string {
	lines := "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
	for _, s := range servers {
		ovpn := fmt.Sprintf("client\ndev tun\nproto tcp\nremote %s 443\ncipher AES-128-CBC\nauth SHA1\n", s.ip)
		b64 := base64.StdEncoding.EncodeToString([]byte(ovpn))
		lines += fmt.Sprintf("%s,%s,%d,10,50000000,%s,%s,5,86400000,10,1000,2weeks,op,msg,%s\n", s.name, s.ip, s.score, s.country, s.country, b64)
	}
	return lines
}

func TestUniqueExitIPsAndAutoFailover(t *testing.T) {
	csvPayload := makeTestCSVServer([]struct {
		name, ip, country string
		score             int
	}{
		{"srv1", "198.51.100.1", "JP", 5000000},
		{"srv2", "198.51.100.2", "JP", 4000000},
		{"srv3", "198.51.100.3", "JP", 3000000},
		{"srv4", "198.51.100.4", "JP", 2000000},
	})

	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(csvPayload))
	}))
	defer feed.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		PanelPort:           8080,
		SocksPortStart:      31000,
		SocksPortEnd:        31050,
		PoolGatewayPort:     0,
		VPNGateAPIURLs:      []string{feed.URL},
		VPNGateSyncInterval: 10 * time.Minute,
		HealthCheckInterval: 50 * time.Millisecond,
		MaxHealthFailures:   1,
		ConnectTimeout:      5 * time.Second,
	}

	rt := newFakeRuntime()
	// srv2 shares the EXACT same exit IP as srv1 (NAT collision test!)
	prober := &fakeProber{
		rt: rt,
		exitMap: map[string]string{
			"198.51.100.1": "203.0.113.100",
			"198.51.100.2": "203.0.113.100", // collides with srv1!
			"198.51.100.3": "203.0.113.200",
			"198.51.100.4": "203.0.113.250",
		},
	}

	mgr := NewManager(cfg, st, vpngate.NewClient(cfg.VPNGateAPIURLs), rt, prober)
	mgr.bindHost = "127.0.0.1"
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	s1, err := mgr.CreateSlot(CreateSlotInput{Name: "slot-1", Port: 31001, Country: "JP"})
	if err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, s1.Config.ID, "203.0.113.100")

	// Slot 2 MUST reject srv2 (same exit IP 203.0.113.100) and land on srv3 (203.0.113.200)
	s2, err := mgr.CreateSlot(CreateSlotInput{Name: "slot-2", Port: 31002, Country: "JP"})
	if err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, s2.Config.ID, "203.0.113.200")

	// Manual refresh on slot-2 MUST switch to a NEW unique IP (203.0.113.250), never repeating 203.0.113.200 or 203.0.113.100
	if _, err := mgr.RefreshSlotIP(context.Background(), s2.Config.ID, false); err != nil {
		t.Fatal(err)
	}
	snap2, _ := mgr.GetSlot(s2.Config.ID)
	if snap2.Exit == nil || snap2.Exit.ExitIP != "203.0.113.250" {
		t.Fatalf("expected slot-2 refreshed exit IP 203.0.113.250, got %+v", snap2.Exit)
	}

	// Simulate tunnel drop on slot-1 -> health check must auto-rotate slot-1 to a unique IP (203.0.113.200)
	rt.mu.Lock()
	rt.downIP[snapWorkerIP(mgr, s1.Config.ID)] = true
	rt.mu.Unlock()

	waitSlotOnline(t, mgr, s1.Config.ID, "203.0.113.200")
	snap1, _ := mgr.GetSlot(s1.Config.ID)
	if snap1.Exit.ExitIP == snap2.Exit.ExitIP {
		t.Fatalf("slot-1 and slot-2 ended up with identical exit IPs: %s", snap1.Exit.ExitIP)
	}
}

func TestPinnedServerRefreshAndErrorPreservation(t *testing.T) {
	csvPayload := makeTestCSVServer([]struct {
		name, ip, country string
		score             int
	}{
		{"srv1", "198.51.100.1", "JP", 5000000},
		{"srv2", "198.51.100.2", "JP", 4000000},
	})
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(csvPayload))
	}))
	defer feed.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		PanelPort:           8080,
		SocksPortStart:      31100,
		SocksPortEnd:        31150,
		PoolGatewayPort:     0,
		VPNGateAPIURLs:      []string{feed.URL},
		VPNGateSyncInterval: 10 * time.Minute,
		HealthCheckInterval: 10 * time.Minute,
		MaxHealthFailures:   1,
		ConnectTimeout:      5 * time.Second,
	}

	rt := newFakeRuntime()
	rt.failNext["198.51.100.1"] = true
	prober := &fakeProber{rt: rt, exitMap: map[string]string{}}

	mgr := NewManager(cfg, st, vpngate.NewClient(cfg.VPNGateAPIURLs), rt, prober)
	mgr.bindHost = "127.0.0.1"
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	// 1. With auto_rotate=false, pinned server failure must stay pinned and preserve "simulated connect error"
	autoOff := false
	s1, err := mgr.CreateSlot(CreateSlotInput{Name: "pinned-fail", Port: 31101, Country: "JP", PinnedServerIP: "198.51.100.1", AutoRotate: &autoOff})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap, _ := mgr.GetSlot(s1.Config.ID)
		if snap.Status == store.StatusError {
			if !strings.Contains(snap.LastError, "simulated connect error") {
				t.Fatalf("expected underlying error preserved, got: %s", snap.LastError)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 2. Refreshing a pinned slot must unpin it and connect to the other available JP server (198.51.100.2)
	if _, err := mgr.RefreshSlotIP(context.Background(), s1.Config.ID, false); err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, s1.Config.ID, "198.51.100.2")

	// 3. With auto_rotate=true, pinned server failure must automatically fall back to another JP server (198.51.100.2)
	_ = mgr.DeleteSlot(s1.Config.ID)
	s2, err := mgr.CreateSlot(CreateSlotInput{Name: "pinned-fallback", Port: 31102, Country: "JP", PinnedServerIP: "198.51.100.1"})
	if err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, s2.Config.ID, "198.51.100.2")
}

func TestMinimumUptime24Hours(t *testing.T) {
	makeCSVWithUptime := func(servers []struct {
		name, ip, country string
		score             int
		uptimeMs          int64
	}) string {
		lines := "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n"
		for _, s := range servers {
			ovpn := fmt.Sprintf("client\ndev tun\nproto tcp\nremote %s 443\ncipher AES-128-CBC\nauth SHA1\n", s.ip)
			b64 := base64.StdEncoding.EncodeToString([]byte(ovpn))
			lines += fmt.Sprintf("%s,%s,%d,10,50000000,%s,%s,5,%d,10,1000,2weeks,op,msg,%s\n", s.name, s.ip, s.score, s.country, s.country, s.uptimeMs, b64)
		}
		return lines
	}

	csvPayload := makeCSVWithUptime([]struct {
		name, ip, country string
		score             int
		uptimeMs          int64
	}{
		{"jp-young", "198.51.100.11", "JP", 9000000, 86399000},  // 23h59m59s (< 24h)
		{"jp-mature", "198.51.100.12", "JP", 1000000, 86400000}, // exactly 24h (>= 24h)
		{"us-young", "198.51.100.21", "US", 5000000, 3600000},   // 1h (< 24h)
	})

	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(csvPayload))
	}))
	defer feed.Close()

	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		PanelPort:           8080,
		SocksPortStart:      31200,
		SocksPortEnd:        31250,
		PoolGatewayPort:     0,
		VPNGateAPIURLs:      []string{feed.URL},
		VPNGateSyncInterval: 10 * time.Minute,
		HealthCheckInterval: 10 * time.Minute,
		MaxHealthFailures:   1,
		ConnectTimeout:      5 * time.Second,
	}

	rt := newFakeRuntime()
	prober := &fakeProber{rt: rt, exitMap: map[string]string{}}
	mgr := NewManager(cfg, st, vpngate.NewClient(cfg.VPNGateAPIURLs), rt, prober)
	mgr.bindHost = "127.0.0.1"
	if err := mgr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer mgr.Stop()

	// 1. Auto-select in JP must skip higher-scored jp-young (<24h) and pick jp-mature (>=24h)
	sJP, err := mgr.CreateSlot(CreateSlotInput{Name: "jp-slot", Port: 31201, Country: "JP"})
	if err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, sJP.Config.ID, "198.51.100.12")

	// 2. Auto-select in US (where only <24h node exists) must fail with filtered_uptime=1
	sUS, err := mgr.CreateSlot(CreateSlotInput{Name: "us-slot", Port: 31202, Country: "US"})
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap, _ := mgr.GetSlot(sUS.Config.ID)
		if snap.Status == store.StatusError {
			if !strings.Contains(snap.LastError, "filtered_uptime=1") {
				t.Fatalf("expected filtered_uptime=1 in error, got: %s", snap.LastError)
			}
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if snap, _ := mgr.GetSlot(sUS.Config.ID); snap.Status != store.StatusError {
		t.Fatalf("expected us-slot to enter error state, got %s", snap.Status)
	}

	// 3. Explicit pinned server still works even if uptime < 24h
	autoOff := false
	sPinned, err := mgr.CreateSlot(CreateSlotInput{Name: "us-pinned", Port: 31203, Country: "US", PinnedServerIP: "198.51.100.21", AutoRotate: &autoOff})
	if err != nil {
		t.Fatal(err)
	}
	waitSlotOnline(t, mgr, sPinned.Config.ID, "198.51.100.21")
}

func snapWorkerIP(mgr *Manager, id string) string {
	snap, _ := mgr.GetSlot(id)
	return snap.WorkerIP
}

func waitSlotOnline(t *testing.T, mgr *Manager, id string, expectedIP string) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		snap, ok := mgr.GetSlot(id)
		if ok && snap.Status == store.StatusOnline && snap.Exit != nil && snap.Exit.ExitIP == expectedIP {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	snap, _ := mgr.GetSlot(id)
	t.Fatalf("timed out waiting for slot %s exit IP %s (got status=%s exit=%+v err=%s)", id, expectedIP, snap.Status, snap.Exit, snap.LastError)
}
