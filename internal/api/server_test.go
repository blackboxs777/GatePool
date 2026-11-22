package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"gatepool/internal/config"
	"gatepool/internal/docker"
	"gatepool/internal/pool"
	"gatepool/internal/store"
	"gatepool/internal/vpngate"
)

type noopRuntime struct{}

func (noopRuntime) EnsureReady(context.Context) error                              { return nil }
func (noopRuntime) StartWorker(context.Context, string) (string, string, error)    { return "c1", "127.0.0.1", nil }
func (noopRuntime) StopWorker(context.Context, string) error                       { return nil }
func (noopRuntime) ConnectVPN(context.Context, string, docker.ConnectVPNRequest) (*docker.WorkerStatus, error) {
	return &docker.WorkerStatus{State: "error", LastError: "no servers"}, context.DeadlineExceeded
}
func (noopRuntime) DisconnectVPN(context.Context, string) error { return nil }
func (noopRuntime) GetWorkerStatus(context.Context, string) (*docker.WorkerStatus, error) {
	return &docker.WorkerStatus{State: "idle"}, nil
}
func (noopRuntime) ListManagedContainers(context.Context) ([]docker.ManagedContainer, error) {
	return nil, nil
}

func TestAPIAuthAndSlotCRUD(t *testing.T) {
	st, err := store.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		PanelPort:           8080,
		PanelPassword:       "secret123",
		SocksPortStart:      32000,
		SocksPortEnd:        32050,
		PoolGatewayPort:     0,
		VPNGateSyncInterval: 10 * time.Minute,
		HealthCheckInterval: 10 * time.Minute,
		MaxHealthFailures:   2,
		ConnectTimeout:      time.Second,
	}
	mgr := pool.NewManager(cfg, st, vpngate.NewClient(nil), noopRuntime{}, nil)
	srv := NewServer(cfg, mgr)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// Unauthenticated request rejected
	resp, err := http.Get(ts.URL + "/api/slots")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", resp.StatusCode)
	}

	// Bearer token create disabled slot (CRUD)
	body := `{"name":"test-slot","port":32001,"country":"JP","enabled":false}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/slots", bytes.NewBufferString(body))
	req.Header.Set("Authorization", "Bearer secret123")
	req.Header.Set("Content-Type", "application/json")
	cResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer cResp.Body.Close()
	if cResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 created, got %d", cResp.StatusCode)
	}
	var created store.SlotSnapshot
	if err := json.NewDecoder(cResp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if created.Config.Name != "test-slot" || created.Config.Port != 32001 {
		t.Fatalf("unexpected created slot: %+v", created.Config)
	}

	// Update slot name
	uReq, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/slots/"+created.Config.ID, bytes.NewBufferString(`{"name":"renamed-slot"}`))
	uReq.Header.Set("Authorization", "Bearer secret123")
	uReq.Header.Set("Content-Type", "application/json")
	uResp, err := http.DefaultClient.Do(uReq)
	if err != nil {
		t.Fatal(err)
	}
	defer uResp.Body.Close()
	var updated store.SlotSnapshot
	_ = json.NewDecoder(uResp.Body).Decode(&updated)
	if updated.Config.Name != "renamed-slot" {
		t.Fatalf("expected renamed-slot, got %s", updated.Config.Name)
	}

	// Delete slot
	dReq, _ := http.NewRequest(http.MethodDelete, ts.URL+"/api/slots/"+created.Config.ID, nil)
	dReq.Header.Set("Authorization", "Bearer secret123")
	dResp, err := http.DefaultClient.Do(dReq)
	if err != nil {
		t.Fatal(err)
	}
	dResp.Body.Close()
	if dResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 delete, got %d", dResp.StatusCode)
	}
	if len(mgr.ListSlots()) != 0 {
		t.Fatalf("expected 0 slots after delete")
	}
}
