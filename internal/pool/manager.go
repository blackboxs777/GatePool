package pool

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gatepool/internal/config"
	"gatepool/internal/docker"
	"gatepool/internal/proxy"
	"gatepool/internal/store"
	"gatepool/internal/vpngate"
)

type WorkerRuntime interface {
	EnsureReady(ctx context.Context) error
	StartWorker(ctx context.Context, slotID string) (containerID string, workerIP string, err error)
	StopWorker(ctx context.Context, slotID string) error
	ConnectVPN(ctx context.Context, workerIP string, req docker.ConnectVPNRequest) (*docker.WorkerStatus, error)
	DisconnectVPN(ctx context.Context, workerIP string) error
	GetWorkerStatus(ctx context.Context, workerIP string) (*docker.WorkerStatus, error)
	ListManagedContainers(ctx context.Context) ([]docker.ManagedContainer, error)
}

type slotState struct {
	cfg                 store.SlotConfig
	status              store.SlotStatus
	workerContainerID   string
	workerIP            string
	reservedServerIP    string
	server              *vpngate.Server
	exit                *store.ExitInfo
	lastError           string
	connectedAt         *time.Time
	lastCheckedAt       *time.Time
	lastRetryAt         *time.Time
	consecutiveFailures int
	rotationCount       int
	rotating            bool
	listener            *proxy.Listener
	stats               *proxy.Stats
	events              []store.SlotEvent
}

type Manager struct {
	cfg      *config.Config
	store    *store.Store
	vgClient *vpngate.Client
	runtime  WorkerRuntime
	prober   ExitProber
	bindHost string // "0.0.0.0" in prod, "127.0.0.1" in tests

	mu           sync.RWMutex
	slots        map[string]*slotState
	slotOrder    []string
	servers      []vpngate.Server
	serversAt    *time.Time
	syncing      bool
	penalties    map[string]int
	cooldowns    map[string]time.Time // serverIP -> cooldown expiry
	vpsPublicIP  string
	gateway      *proxy.Listener
	gatewayStats *proxy.Stats
	rrCounter    atomic.Uint64

	stopCh   chan struct{}
	stopOnce sync.Once
}

func NewManager(cfg *config.Config, st *store.Store, vg *vpngate.Client, rt WorkerRuntime, prober ExitProber) *Manager {
	if prober == nil {
		prober = NewHTTPExitProber()
	}
	cachedServers, cachedAt := st.GetVPNGateCache()
	m := &Manager{
		cfg:          cfg,
		store:        st,
		vgClient:     vg,
		runtime:      rt,
		prober:       prober,
		bindHost:     "0.0.0.0",
		slots:        make(map[string]*slotState),
		servers:      cachedServers,
		serversAt:    cachedAt,
		penalties:    make(map[string]int),
		cooldowns:    make(map[string]time.Time),
		gatewayStats: &proxy.Stats{},
		stopCh:       make(chan struct{}),
	}
	for _, sc := range st.GetSlots() {
		m.slots[sc.ID] = &slotState{
			cfg:    sc,
			status: store.StatusStopped,
			stats:  &proxy.Stats{},
		}
		m.slotOrder = append(m.slotOrder, sc.ID)
	}
	return m
}

func (m *Manager) Start(ctx context.Context) error {
	if err := m.runtime.EnsureReady(ctx); err != nil {
		return fmt.Errorf("docker runtime init: %w", err)
	}

	if ip := DetectDirectPublicIP(ctx); ip != "" {
		m.mu.Lock()
		m.vpsPublicIP = ip
		m.mu.Unlock()
		log.Printf("detected VPS direct public IP: %s", ip)
	}

	// Clean up orphaned managed containers not present in saved slots
	if containers, err := m.runtime.ListManagedContainers(ctx); err == nil {
		m.mu.RLock()
		known := make(map[string]bool, len(m.slots))
		for id := range m.slots {
			known[id] = true
		}
		m.mu.RUnlock()
		for _, c := range containers {
			if c.SlotID != "" && !known[c.SlotID] {
				log.Printf("cleaning up orphaned worker container %s", c.Name)
				_ = m.runtime.StopWorker(ctx, c.SlotID)
			}
		}
	}

	// Sync VPN Gate server list if cache is empty or stale
	m.mu.RLock()
	needSync := len(m.servers) == 0 || m.serversAt == nil || time.Since(*m.serversAt) > m.cfg.VPNGateSyncInterval
	m.mu.RUnlock()
	if needSync {
		if _, err := m.SyncVPNGateServers(ctx); err != nil {
			log.Printf("initial vpngate sync warning: %v", err)
		}
	}

	// Start unified pool gateway if configured
	if m.cfg.PoolGatewayPort > 0 {
		addr := fmt.Sprintf("%s:%d", m.bindHost, m.cfg.PoolGatewayPort)
		auth := proxy.AuthConfig{Username: m.cfg.PoolGatewayUser, Password: m.cfg.PoolGatewayPass}
		gw, err := proxy.StartListener(addr, auth, m.dialPoolGateway, m.gatewayStats)
		if err != nil {
			log.Printf("warning: failed to start pool gateway on %s: %v", addr, err)
		} else {
			m.gateway = gw
			log.Printf("pool gateway listening on %s", addr)
		}
	}

	// Start listeners & connect enabled slots
	m.mu.RLock()
	ids := append([]string(nil), m.slotOrder...)
	m.mu.RUnlock()
	for _, id := range ids {
		m.mu.RLock()
		s := m.slots[id]
		enabled := s != nil && s.cfg.Enabled
		m.mu.RUnlock()
		if enabled {
			if err := m.ensureSlotListener(id); err != nil {
				log.Printf("slot %s listener warning: %v", id, err)
			}
			go m.rotateSlot(id, "startup", false)
		}
	}

	go m.healthLoop()
	go m.syncLoop()
	return nil
}

func (m *Manager) Stop() {
	m.stopOnce.Do(func() {
		close(m.stopCh)
	})
	if m.gateway != nil {
		_ = m.gateway.Close()
	}
	m.mu.Lock()
	for _, s := range m.slots {
		if s.listener != nil {
			_ = s.listener.Close()
			s.listener = nil
		}
	}
	m.mu.Unlock()
}

func (m *Manager) VPSPublicIP() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.vpsPublicIP
}

func (m *Manager) GatewayInfo() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	onlineCount := 0
	for _, s := range m.slots {
		if s.status == store.StatusOnline {
			onlineCount++
		}
	}
	return map[string]any{
		"enabled":      m.cfg.PoolGatewayPort > 0,
		"port":         m.cfg.PoolGatewayPort,
		"auth_enabled": m.cfg.PoolGatewayUser != "" || m.cfg.PoolGatewayPass != "",
		"username":     m.cfg.PoolGatewayUser,
		"online_nodes": onlineCount,
		"active_conns": m.gatewayStats.ActiveConns.Load(),
		"bytes_up":     m.gatewayStats.BytesUp.Load(),
		"bytes_down":   m.gatewayStats.BytesDown.Load(),
	}
}

func (m *Manager) SyncVPNGateServers(ctx context.Context) (int, error) {
	m.mu.Lock()
	if m.syncing {
		m.mu.Unlock()
		return len(m.servers), nil
	}
	m.syncing = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		m.syncing = false
		m.mu.Unlock()
	}()

	servers, err := m.vgClient.FetchServers(ctx)
	if err != nil {
		return 0, err
	}

	now := time.Now()
	m.mu.Lock()
	vpngate.SortByStability(servers, m.penalties)
	m.servers = servers
	m.serversAt = &now
	m.mu.Unlock()

	if err := m.store.SaveVPNGateCache(servers, now); err != nil {
		log.Printf("save vpngate cache warning: %v", err)
	}
	return len(servers), nil
}

func (m *Manager) ListVPNGateServers() ([]vpngate.Server, *time.Time, map[string]string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	inUse := make(map[string]string)
	for _, s := range m.slots {
		if s.server != nil {
			inUse[s.server.IP] = s.cfg.Name
		}
		if s.reservedServerIP != "" {
			inUse[s.reservedServerIP] = s.cfg.Name
		}
	}
	out := make([]vpngate.Server, len(m.servers))
	for i, srv := range m.servers {
		srv.OpenVPNBase64 = "" // omit large payload in UI listing
		out[i] = srv
	}
	var t *time.Time
	if m.serversAt != nil {
		tc := *m.serversAt
		t = &tc
	}
	return out, t, inUse
}

func (m *Manager) ListSlots() []store.SlotSnapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]store.SlotSnapshot, 0, len(m.slotOrder))
	for _, id := range m.slotOrder {
		if s, ok := m.slots[id]; ok {
			out = append(out, snapshotLocked(s))
		}
	}
	return out
}

func (m *Manager) GetSlot(id string) (store.SlotSnapshot, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.slots[id]
	if !ok {
		return store.SlotSnapshot{}, false
	}
	return snapshotLocked(s), true
}

func snapshotLocked(s *slotState) store.SlotSnapshot {
	var srvCopy *vpngate.Server
	if s.server != nil {
		c := *s.server
		c.OpenVPNBase64 = ""
		srvCopy = &c
	}
	var exitCopy *store.ExitInfo
	if s.exit != nil {
		c := *s.exit
		exitCopy = &c
	}
	eventsCopy := make([]store.SlotEvent, len(s.events))
	copy(eventsCopy, s.events)

	return store.SlotSnapshot{
		Config:              s.cfg,
		Status:              s.status,
		WorkerIP:            s.workerIP,
		Server:              srvCopy,
		Exit:                exitCopy,
		LastError:           s.lastError,
		ConnectedAt:         s.connectedAt,
		LastCheckedAt:       s.lastCheckedAt,
		ConsecutiveFailures: s.consecutiveFailures,
		RotationCount:       s.rotationCount,
		ActiveConns:         s.stats.ActiveConns.Load(),
		BytesUp:             s.stats.BytesUp.Load(),
		BytesDown:           s.stats.BytesDown.Load(),
		Events:              eventsCopy,
	}
}

type CreateSlotInput struct {
	Name           string  `json:"name"`
	Port           int     `json:"port"`
	Country        string  `json:"country"`
	MinSpeedMbps   float64 `json:"min_speed_mbps"`
	MaxPing        int     `json:"max_ping"`
	Username       string  `json:"username"`
	Password       string  `json:"password"`
	Enabled        *bool   `json:"enabled"`
	AutoRotate     *bool   `json:"auto_rotate"`
	PinnedServerIP string  `json:"pinned_server_ip"`
}

func (m *Manager) CreateSlot(in CreateSlotInput) (store.SlotSnapshot, error) {
	m.mu.Lock()
	port := in.Port
	if port == 0 {
		port = m.nextAvailablePortLocked()
	}
	if err := m.validatePortLocked(port, ""); err != nil {
		m.mu.Unlock()
		return store.SlotSnapshot{}, err
	}

	name := strings.TrimSpace(in.Name)
	if name == "" {
		name = fmt.Sprintf("node-%d", port)
	}
	enabled := true
	if in.Enabled != nil {
		enabled = *in.Enabled
	}
	autoRotate := true
	if in.AutoRotate != nil {
		autoRotate = *in.AutoRotate
	}

	user := strings.TrimSpace(in.Username)
	pass := in.Password
	if user == "" && pass == "" && (m.cfg.DefaultProxyUser != "" || m.cfg.DefaultProxyPass != "") {
		user = m.cfg.DefaultProxyUser
		pass = m.cfg.DefaultProxyPass
	}

	now := time.Now()
	cfg := store.SlotConfig{
		ID:             newShortID(),
		Name:           name,
		Port:           port,
		Country:        strings.ToUpper(strings.TrimSpace(in.Country)),
		MinSpeedMbps:   in.MinSpeedMbps,
		MaxPing:        in.MaxPing,
		Username:       user,
		Password:       pass,
		Enabled:        enabled,
		AutoRotate:     autoRotate,
		PinnedServerIP: strings.TrimSpace(in.PinnedServerIP),
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	st := &slotState{
		cfg:    cfg,
		status: store.StatusStopped,
		stats:  &proxy.Stats{},
	}
	addEventLocked(st, "created", fmt.Sprintf("Slot created on port %d", cfg.Port), "", "")
	m.slots[cfg.ID] = st
	m.slotOrder = append(m.slotOrder, cfg.ID)
	m.persistSlotsLocked()
	snap := snapshotLocked(st)
	m.mu.Unlock()

	if enabled {
		if err := m.ensureSlotListener(cfg.ID); err != nil {
			m.setSlotError(cfg.ID, err.Error())
		} else {
			go m.rotateSlot(cfg.ID, "initial_connect", false)
		}
	}
	snap, _ = m.GetSlot(cfg.ID)
	return snap, nil
}

type UpdateSlotInput struct {
	Name           *string  `json:"name"`
	Port           *int     `json:"port"`
	Country        *string  `json:"country"`
	MinSpeedMbps   *float64 `json:"min_speed_mbps"`
	MaxPing        *int     `json:"max_ping"`
	Username       *string  `json:"username"`
	Password       *string  `json:"password"`
	Enabled        *bool    `json:"enabled"`
	AutoRotate     *bool    `json:"auto_rotate"`
	PinnedServerIP *string  `json:"pinned_server_ip"`
}

func (m *Manager) UpdateSlot(id string, in UpdateSlotInput) (store.SlotSnapshot, error) {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.Unlock()
		return store.SlotSnapshot{}, errors.New("slot not found")
	}

	portChanged := false
	enabledChanged := false
	filterChanged := false
	authChanged := false

	if in.Port != nil && *in.Port != s.cfg.Port {
		if err := m.validatePortLocked(*in.Port, id); err != nil {
			m.mu.Unlock()
			return store.SlotSnapshot{}, err
		}
		s.cfg.Port = *in.Port
		portChanged = true
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) != "" {
		s.cfg.Name = strings.TrimSpace(*in.Name)
	}
	if in.Country != nil {
		c := strings.ToUpper(strings.TrimSpace(*in.Country))
		if c != s.cfg.Country {
			s.cfg.Country = c
			filterChanged = true
		}
	}
	if in.MinSpeedMbps != nil && *in.MinSpeedMbps != s.cfg.MinSpeedMbps {
		s.cfg.MinSpeedMbps = *in.MinSpeedMbps
		filterChanged = true
	}
	if in.MaxPing != nil && *in.MaxPing != s.cfg.MaxPing {
		s.cfg.MaxPing = *in.MaxPing
		filterChanged = true
	}
	if in.Username != nil {
		s.cfg.Username = strings.TrimSpace(*in.Username)
		authChanged = true
	}
	if in.Password != nil {
		s.cfg.Password = *in.Password
		authChanged = true
	}
	if in.AutoRotate != nil {
		s.cfg.AutoRotate = *in.AutoRotate
	}
	if in.PinnedServerIP != nil {
		p := strings.TrimSpace(*in.PinnedServerIP)
		if p != s.cfg.PinnedServerIP {
			s.cfg.PinnedServerIP = p
			filterChanged = true
		}
	}
	if in.Enabled != nil && *in.Enabled != s.cfg.Enabled {
		s.cfg.Enabled = *in.Enabled
		enabledChanged = true
	}

	s.cfg.UpdatedAt = time.Now()
	addEventLocked(s, "edited", "Slot configuration updated", "", "")
	m.persistSlotsLocked()
	enabled := s.cfg.Enabled
	auth := proxy.AuthConfig{Username: s.cfg.Username, Password: s.cfg.Password}
	ln := s.listener
	m.mu.Unlock()

	if authChanged && ln != nil {
		ln.UpdateAuth(auth)
	}
	if portChanged && ln != nil {
		_ = ln.Close()
		m.mu.Lock()
		if cur, ok := m.slots[id]; ok {
			cur.listener = nil
		}
		m.mu.Unlock()
	}

	if !enabled {
		m.stopSlotRuntime(id)
	} else {
		if err := m.ensureSlotListener(id); err != nil {
			m.setSlotError(id, err.Error())
		} else if enabledChanged || filterChanged {
			go m.rotateSlot(id, "config_updated", false)
		}
	}

	snap, _ := m.GetSlot(id)
	return snap, nil
}

func (m *Manager) DeleteSlot(id string) error {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("slot not found")
	}
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	delete(m.slots, id)
	newOrder := make([]string, 0, len(m.slotOrder)-1)
	for _, oid := range m.slotOrder {
		if oid != id {
			newOrder = append(newOrder, oid)
		}
	}
	m.slotOrder = newOrder
	m.persistSlotsLocked()
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return m.runtime.StopWorker(ctx, id)
}

// RefreshSlotIP forces rotation to a NEW VPN Gate node with a guaranteed different, unique exit IP.
func (m *Manager) RefreshSlotIP(ctx context.Context, id string, async bool) (store.SlotSnapshot, error) {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.Unlock()
		return store.SlotSnapshot{}, errors.New("slot not found")
	}
	enabled := s.cfg.Enabled
	if enabled && s.cfg.PinnedServerIP != "" {
		// Unpin on manual IP refresh so the slot can rotate to a new unique node
		s.cfg.PinnedServerIP = ""
		s.cfg.UpdatedAt = time.Now()
		m.persistSlotsLocked()
	}
	m.mu.Unlock()

	if !enabled {
		return store.SlotSnapshot{}, errors.New("slot is disabled; enable it before refreshing")
	}
	if err := m.ensureSlotListener(id); err != nil {
		return store.SlotSnapshot{}, err
	}
	if async {
		go m.rotateSlot(id, "manual_refresh", true)
		snap, _ := m.GetSlot(id)
		return snap, nil
	}
	m.rotateSlot(id, "manual_refresh", true)
	snap, _ := m.GetSlot(id)
	return snap, nil
}

// TestSlotExit actively probes the slot's current exit IP and latency on demand.
func (m *Manager) TestSlotExit(ctx context.Context, id string) (store.SlotSnapshot, error) {
	m.mu.RLock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.RUnlock()
		return store.SlotSnapshot{}, errors.New("slot not found")
	}
	workerIP := s.workerIP
	status := s.status
	m.mu.RUnlock()

	if workerIP == "" || status != store.StatusOnline {
		return store.SlotSnapshot{}, errors.New("slot is not online")
	}

	exit, err := m.prober.ProbeExit(ctx, workerIP)
	now := time.Now()
	m.mu.Lock()
	if cur, ok := m.slots[id]; ok {
		cur.lastCheckedAt = &now
		if err != nil {
			cur.lastError = err.Error()
			addEventLocked(cur, "health_fail", "Manual probe failed: "+err.Error(), "", "")
		} else {
			cur.exit = exit
			cur.lastError = ""
			cur.consecutiveFailures = 0
		}
	}
	m.mu.Unlock()
	snap, _ := m.GetSlot(id)
	return snap, err
}

func (m *Manager) stopSlotRuntime(id string) {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.Unlock()
		return
	}
	if s.listener != nil {
		_ = s.listener.Close()
		s.listener = nil
	}
	s.status = store.StatusStopped
	s.workerIP = ""
	s.workerContainerID = ""
	s.reservedServerIP = ""
	s.server = nil
	s.exit = nil
	s.connectedAt = nil
	s.lastError = ""
	s.consecutiveFailures = 0
	addEventLocked(s, "stopped", "Slot stopped", "", "")
	m.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_ = m.runtime.StopWorker(ctx, id)
}

func (m *Manager) ensureSlotListener(id string) error {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok {
		m.mu.Unlock()
		return errors.New("slot not found")
	}
	if s.listener != nil {
		m.mu.Unlock()
		return nil
	}
	addr := fmt.Sprintf("%s:%d", m.bindHost, s.cfg.Port)
	auth := proxy.AuthConfig{Username: s.cfg.Username, Password: s.cfg.Password}
	stats := s.stats
	m.mu.Unlock()

	ln, err := proxy.StartListener(addr, auth, func(ctx context.Context, target string) (net.Conn, error) {
		return m.dialSlot(ctx, id, target)
	}, stats)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", addr, err)
	}

	m.mu.Lock()
	if cur, ok := m.slots[id]; ok {
		if cur.listener != nil {
			_ = ln.Close()
		} else {
			cur.listener = ln
		}
	} else {
		_ = ln.Close()
	}
	m.mu.Unlock()
	return nil
}

func (m *Manager) dialSlot(ctx context.Context, id string, target string) (net.Conn, error) {
	m.mu.RLock()
	s, ok := m.slots[id]
	if !ok || !s.cfg.Enabled || s.status != store.StatusOnline || s.workerIP == "" {
		m.mu.RUnlock()
		return nil, proxy.ErrNoUpstream
	}
	workerAddr := s.workerIP + ":1080"
	m.mu.RUnlock()
	return proxy.DialViaSOCKS5(ctx, workerAddr, target)
}

func (m *Manager) dialPoolGateway(ctx context.Context, target string) (net.Conn, error) {
	m.mu.RLock()
	var online []string
	for _, id := range m.slotOrder {
		if s, ok := m.slots[id]; ok && s.cfg.Enabled && s.status == store.StatusOnline && s.workerIP != "" {
			online = append(online, s.workerIP+":1080")
		}
	}
	m.mu.RUnlock()

	if len(online) == 0 {
		return nil, proxy.ErrNoUpstream
	}
	startIdx := int(m.rrCounter.Add(1)-1) % len(online)
	var lastErr error
	for i := 0; i < len(online); i++ {
		addr := online[(startIdx+i)%len(online)]
		conn, err := proxy.DialViaSOCKS5(ctx, addr, target)
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// rotateSlot selects a unique VPN Gate candidate, connects the worker container,
// verifies exit IP uniqueness & no VPS leak, and updates slot state.
func (m *Manager) rotateSlot(id string, reason string, excludeOwnCurrentIP bool) {
	m.mu.Lock()
	s, ok := m.slots[id]
	if !ok || !s.cfg.Enabled || s.rotating {
		m.mu.Unlock()
		return
	}
	s.rotating = true
	oldExitIP := ""
	if s.exit != nil {
		oldExitIP = s.exit.ExitIP
	}
	oldServerIP := ""
	if s.server != nil {
		oldServerIP = s.server.IP
	}
	if s.status == store.StatusOnline {
		s.status = store.StatusRotating
	} else {
		s.status = store.StatusConnecting
	}
	s.lastError = ""
	cfg := s.cfg
	workerIP := s.workerIP
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		if cur, ok := m.slots[id]; ok {
			cur.rotating = false
			cur.reservedServerIP = ""
		}
		m.mu.Unlock()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.ConnectTimeout*4)
	defer cancel()

	// Ensure server pool is populated
	m.mu.RLock()
	hasServers := len(m.servers) > 0
	m.mu.RUnlock()
	if !hasServers {
		if _, err := m.SyncVPNGateServers(ctx); err != nil {
			m.failRotation(id, "sync vpngate list failed: "+err.Error())
			return
		}
	}

	// Ensure worker container is up
	if workerIP == "" {
		cid, wip, err := m.runtime.StartWorker(ctx, id)
		if err != nil {
			m.failRotation(id, "start worker container: "+err.Error())
			return
		}
		workerIP = wip
		m.mu.Lock()
		if cur, ok := m.slots[id]; ok {
			cur.workerContainerID = cid
			cur.workerIP = wip
		}
		m.mu.Unlock()
	}

	const maxAttempts = 6
	var lastErr error
	triedThisRound := make(map[string]bool)
	if excludeOwnCurrentIP {
		if oldServerIP != "" {
			triedThisRound[oldServerIP] = true
		}
		if oldExitIP != "" {
			triedThisRound[oldExitIP] = true
		}
	}

	for attempt := 0; attempt < maxAttempts; attempt++ {
		m.mu.RLock()
		stillValid := false
		if cur, ok := m.slots[id]; ok && cur.cfg.Enabled {
			stillValid = true
			cfg = cur.cfg
		}
		m.mu.RUnlock()
		if !stillValid {
			return
		}

		cand, err := m.pickAndReserveCandidate(id, cfg, triedThisRound)
		if err != nil {
			if cfg.PinnedServerIP != "" && cfg.AutoRotate {
				m.clearPinnedServer(id, cfg.PinnedServerIP, lastErr)
				cfg.PinnedServerIP = ""
				cand, err = m.pickAndReserveCandidate(id, cfg, triedThisRound)
			}
			if err != nil {
				if lastErr == nil {
					lastErr = err
				} else {
					lastErr = fmt.Errorf("%v (and no more candidates: %v)", lastErr, err)
				}
				break
			}
		}
		triedThisRound[cand.IP] = true

		sanitized, err := vpngate.SanitizeBase64OVPN(cand.OpenVPNBase64, cand.IP)
		if err != nil {
			m.penalizeServer(cand.IP, 10*time.Minute)
			lastErr = err
			continue
		}

		connCtx, connCancel := context.WithTimeout(ctx, m.cfg.ConnectTimeout)
		_, err = m.runtime.ConnectVPN(connCtx, workerIP, docker.ConnectVPNRequest{
			OVPNConfig: sanitized.ConfigText,
			RemoteIP:   sanitized.RemoteIP,
			RemotePort: sanitized.RemotePort,
			Proto:      sanitized.Proto,
		})
		connCancel()
		if err != nil {
			// If worker container itself died/unreachable, recreate it once
			if _, statErr := m.runtime.GetWorkerStatus(ctx, workerIP); statErr != nil {
				if cid, wip, wErr := m.runtime.StartWorker(ctx, id); wErr == nil {
					workerIP = wip
					m.mu.Lock()
					if cur, ok := m.slots[id]; ok {
						cur.workerContainerID = cid
						cur.workerIP = wip
					}
					m.mu.Unlock()
				}
			}
			m.penalizeServer(cand.IP, 10*time.Minute)
			lastErr = err
			continue
		}

		probeCtx, probeCancel := context.WithTimeout(ctx, 15*time.Second)
		exitInfo, err := m.prober.ProbeExit(probeCtx, workerIP)
		probeCancel()
		if err != nil || exitInfo == nil || exitInfo.ExitIP == "" {
			_ = m.runtime.DisconnectVPN(ctx, workerIP)
			m.penalizeServer(cand.IP, 10*time.Minute)
			if err == nil {
				err = errors.New("empty exit IP returned")
			}
			lastErr = err
			continue
		}

		// Leak check: exit IP must NOT match VPS public IP
		m.mu.RLock()
		vpsIP := m.vpsPublicIP
		m.mu.RUnlock()
		if vpsIP != "" && exitInfo.ExitIP == vpsIP {
			_ = m.runtime.DisconnectVPN(ctx, workerIP)
			m.penalizeServer(cand.IP, 30*time.Minute)
			lastErr = fmt.Errorf("detected IP leak (exit IP %s matches VPS IP)", exitInfo.ExitIP)
			continue
		}

		// Uniqueness check: if refreshing, must differ from oldExitIP AND all other slots
		if excludeOwnCurrentIP && oldExitIP != "" && exitInfo.ExitIP == oldExitIP {
			_ = m.runtime.DisconnectVPN(ctx, workerIP)
			m.penalizeServer(cand.IP, 5*time.Minute)
			lastErr = fmt.Errorf("candidate exit IP %s matched previous IP", exitInfo.ExitIP)
			continue
		}

		if ok := m.confirmUniqueExit(id, cand, exitInfo, oldExitIP, reason); !ok {
			_ = m.runtime.DisconnectVPN(ctx, workerIP)
			m.penalizeServer(cand.IP, 5*time.Minute)
			lastErr = fmt.Errorf("exit IP %s already in use by another slot", exitInfo.ExitIP)
			continue
		}

		return
	}

	msg := "no unique working VPN Gate server found"
	if lastErr != nil {
		msg = lastErr.Error()
	}
	m.failRotation(id, msg)
}

const minCandidateUptimeSec int64 = 24 * 3600

func (m *Manager) pickAndReserveCandidate(slotID string, cfg store.SlotConfig, extraExclude map[string]bool) (vpngate.Server, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := time.Now()
	excluded := make(map[string]bool)
	if m.vpsPublicIP != "" {
		excluded[m.vpsPublicIP] = true
	}
	for ip := range extraExclude {
		excluded[ip] = true
	}
	for otherID, s := range m.slots {
		if otherID == slotID {
			continue
		}
		if s.reservedServerIP != "" {
			excluded[s.reservedServerIP] = true
		}
		if s.server != nil && s.server.IP != "" {
			excluded[s.server.IP] = true
		}
		if s.exit != nil && s.exit.ExitIP != "" {
			excluded[s.exit.ExitIP] = true
		}
	}

	var countryMatched, excludedCount, filteredUptime, filteredSpeedPing int

	// Pass 1: respect cooldowns; Pass 2: allow cooled-down servers if nothing else matches
	for pass := 0; pass < 2; pass++ {
		for _, srv := range m.servers {
			if cfg.PinnedServerIP != "" && srv.IP != cfg.PinnedServerIP {
				continue
			}
			if cfg.PinnedServerIP == "" {
				if cfg.Country != "" && !strings.EqualFold(srv.CountryShort, cfg.Country) {
					continue
				}
				if pass == 0 {
					countryMatched++
				}
				if srv.UptimeSec < minCandidateUptimeSec {
					if pass == 0 {
						filteredUptime++
					}
					continue
				}
				if cfg.MinSpeedMbps > 0 && srv.SpeedMbps < cfg.MinSpeedMbps {
					if pass == 0 {
						filteredSpeedPing++
					}
					continue
				}
				if cfg.MaxPing > 0 && srv.Ping > cfg.MaxPing {
					if pass == 0 {
						filteredSpeedPing++
					}
					continue
				}
			}
			if excluded[srv.IP] {
				if pass == 0 {
					excludedCount++
				}
				continue
			}
			if pass == 0 {
				if exp, cooled := m.cooldowns[srv.IP]; cooled && now.Before(exp) {
					continue
				}
			}
			if s, ok := m.slots[slotID]; ok {
				s.reservedServerIP = srv.IP
			}
			return srv, nil
		}
	}

	return vpngate.Server{}, fmt.Errorf(
		"no unique available VPN Gate servers (total=%d, country=%q matched=%d, excluded=%d, filtered_uptime=%d, filtered_speed_ping=%d, pinned=%q)",
		len(m.servers), cfg.Country, countryMatched, excludedCount, filteredUptime, filteredSpeedPing, cfg.PinnedServerIP,
	)
}

func (m *Manager) confirmUniqueExit(slotID string, srv vpngate.Server, exit *store.ExitInfo, oldExitIP string, reason string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	s, ok := m.slots[slotID]
	if !ok || !s.cfg.Enabled {
		return false
	}

	for otherID, other := range m.slots {
		if otherID == slotID {
			continue
		}
		if other.exit != nil && other.exit.ExitIP == exit.ExitIP {
			return false
		}
		if other.server != nil && other.server.IP == exit.ExitIP {
			return false
		}
	}

	now := time.Now()
	s.status = store.StatusOnline
	srvCopy := srv
	s.server = &srvCopy
	s.reservedServerIP = ""
	s.exit = exit
	s.connectedAt = &now
	s.lastCheckedAt = &now
	s.lastError = ""
	s.consecutiveFailures = 0
	if oldExitIP != "" {
		s.rotationCount++
		addEventLocked(s, "rotated", fmt.Sprintf("Rotated IP (%s): %s -> %s (%s)", reason, oldExitIP, exit.ExitIP, srv.CountryShort), oldExitIP, exit.ExitIP)
	} else {
		addEventLocked(s, "connected", fmt.Sprintf("Connected via %s (%s), exit IP %s", srv.HostName, srv.CountryShort, exit.ExitIP), "", exit.ExitIP)
	}
	return true
}

func (m *Manager) clearPinnedServer(slotID string, pinnedIP string, cause error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if s, ok := m.slots[slotID]; ok && s.cfg.PinnedServerIP == pinnedIP {
		s.cfg.PinnedServerIP = ""
		s.cfg.UpdatedAt = time.Now()
		msg := fmt.Sprintf("Pinned server %s unavailable, falling back to pool", pinnedIP)
		if cause != nil {
			msg = fmt.Sprintf("Pinned server %s failed (%v), falling back to pool", pinnedIP, cause)
		}
		addEventLocked(s, "rotated", msg, pinnedIP, "")
		m.persistSlotsLocked()
	}
}

func (m *Manager) failRotation(slotID string, errMsg string) {
	now := time.Now()
	m.mu.Lock()
	if s, ok := m.slots[slotID]; ok {
		if s.cfg.Enabled {
			s.status = store.StatusError
		} else {
			s.status = store.StatusStopped
		}
		s.server = nil
		s.exit = nil
		s.connectedAt = nil
		s.lastError = errMsg
		s.lastRetryAt = &now
		addEventLocked(s, "error", errMsg, "", "")
	}
	m.mu.Unlock()
}

func (m *Manager) setSlotError(slotID string, errMsg string) {
	m.mu.Lock()
	if s, ok := m.slots[slotID]; ok {
		s.status = store.StatusError
		s.lastError = errMsg
		addEventLocked(s, "error", errMsg, "", "")
	}
	m.mu.Unlock()
}

func (m *Manager) penalizeServer(serverIP string, d time.Duration) {
	m.mu.Lock()
	m.penalties[serverIP]++
	m.cooldowns[serverIP] = time.Now().Add(d)
	m.mu.Unlock()
}

func (m *Manager) healthLoop() {
	ticker := time.NewTicker(m.cfg.HealthCheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.runHealthCheckPass()
		}
	}
}

func (m *Manager) syncLoop() {
	ticker := time.NewTicker(m.cfg.VPNGateSyncInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			if _, err := m.SyncVPNGateServers(ctx); err != nil {
				log.Printf("periodic vpngate sync failed: %v", err)
			}
			cancel()
		}
	}
}

func (m *Manager) runHealthCheckPass() {
	type target struct {
		id         string
		workerIP   string
		status     store.SlotStatus
		autoRotate bool
		lastRetry  *time.Time
		pinnedIP   string
	}
	m.mu.RLock()
	var list []target
	for _, id := range m.slotOrder {
		s := m.slots[id]
		if s == nil || !s.cfg.Enabled || s.rotating {
			continue
		}
		list = append(list, target{
			id:         id,
			workerIP:   s.workerIP,
			status:     s.status,
			autoRotate: s.cfg.AutoRotate,
			lastRetry:  s.lastRetryAt,
			pinnedIP:   s.cfg.PinnedServerIP,
		})
	}
	m.mu.RUnlock()

	for _, t := range list {
		if t.status == store.StatusError {
			if t.autoRotate && (t.lastRetry == nil || time.Since(*t.lastRetry) >= 60*time.Second) {
				go m.rotateSlot(t.id, "auto_recovery", true)
			}
			continue
		}
		if t.status != store.StatusOnline || t.workerIP == "" {
			continue
		}

		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		ws, wsErr := m.runtime.GetWorkerStatus(ctx, t.workerIP)
		var exit *store.ExitInfo
		var probeErr error
		if wsErr == nil && ws != nil && ws.State == "connected" {
			exit, probeErr = m.prober.ProbeExit(ctx, t.workerIP)
		} else if wsErr != nil {
			probeErr = wsErr
		} else {
			probeErr = fmt.Errorf("worker state=%v (%s)", ws.State, ws.LastError)
		}
		cancel()

		now := time.Now()
		needRotate := false
		m.mu.Lock()
		s, ok := m.slots[t.id]
		if ok && s.cfg.Enabled && !s.rotating {
			s.lastCheckedAt = &now
			duplicate := false
			leak := false
			if probeErr == nil && exit != nil && exit.ExitIP != "" {
				if m.vpsPublicIP != "" && exit.ExitIP == m.vpsPublicIP {
					leak = true
				}
				for otherID, other := range m.slots {
					if otherID != t.id && other.exit != nil && other.exit.ExitIP == exit.ExitIP {
						duplicate = true
						break
					}
				}
			}

			if probeErr != nil || exit == nil || exit.ExitIP == "" || leak || duplicate {
				s.consecutiveFailures++
				reason := "probe failed"
				if probeErr != nil {
					reason = probeErr.Error()
				} else if leak {
					reason = "IP leak detected"
				} else if duplicate {
					reason = "duplicate exit IP detected"
				}
				s.lastError = reason
				addEventLocked(s, "health_fail", fmt.Sprintf("Health check failed (%d/%d): %s", s.consecutiveFailures, m.cfg.MaxHealthFailures, reason), "", "")
				if s.consecutiveFailures >= m.cfg.MaxHealthFailures && s.cfg.AutoRotate {
					if s.server != nil {
						m.penalties[s.server.IP]++
						m.cooldowns[s.server.IP] = time.Now().Add(10 * time.Minute)
					}
					needRotate = true
				}
			} else {
				s.consecutiveFailures = 0
				s.lastError = ""
				s.exit = exit
			}
		}
		m.mu.Unlock()

		if needRotate {
			// If pinned IP was set and failed, keep trying unless user unpinned, or rotate excluding old IP if unpinned
			excludeOld := t.pinnedIP == ""
			go m.rotateSlot(t.id, "health_check_failed", excludeOld)
		}
	}
}

func (m *Manager) nextAvailablePortLocked() int {
	used := make(map[int]bool)
	if m.cfg.PoolGatewayPort > 0 {
		used[m.cfg.PoolGatewayPort] = true
	}
	for _, s := range m.slots {
		used[s.cfg.Port] = true
	}
	start := m.cfg.SocksPortStart
	if start == m.cfg.PoolGatewayPort {
		start++
	}
	for p := start; p <= m.cfg.SocksPortEnd; p++ {
		if !used[p] {
			return p
		}
	}
	return start
}

func (m *Manager) validatePortLocked(port int, ignoreID string) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("invalid port %d", port)
	}
	if port == m.cfg.PanelPort {
		return fmt.Errorf("port %d is reserved for web panel", port)
	}
	if m.cfg.PoolGatewayPort > 0 && port == m.cfg.PoolGatewayPort {
		return fmt.Errorf("port %d is reserved for pool gateway", port)
	}
	if port < m.cfg.SocksPortStart || port > m.cfg.SocksPortEnd {
		return fmt.Errorf("port %d must be within exposed Docker range %d-%d", port, m.cfg.SocksPortStart, m.cfg.SocksPortEnd)
	}
	for id, s := range m.slots {
		if id != ignoreID && s.cfg.Port == port {
			return fmt.Errorf("port %d is already used by slot %q", port, s.cfg.Name)
		}
	}
	return nil
}

func (m *Manager) persistSlotsLocked() {
	list := make([]store.SlotConfig, 0, len(m.slotOrder))
	for _, id := range m.slotOrder {
		if s, ok := m.slots[id]; ok {
			list = append(list, s.cfg)
		}
	}
	if err := m.store.SaveSlots(list); err != nil {
		log.Printf("persist slots error: %v", err)
	}
}

func addEventLocked(s *slotState, evType, msg, oldIP, newIP string) {
	s.events = append(s.events, store.SlotEvent{
		Time:    time.Now(),
		Type:    evType,
		Message: msg,
		OldIP:   oldIP,
		NewIP:   newIP,
	})
	if len(s.events) > 50 {
		s.events = s.events[len(s.events)-50:]
	}
}

func newShortID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "slot-" + hex.EncodeToString(b[:])
}
