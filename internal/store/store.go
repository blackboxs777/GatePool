package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"

	"gatepool/internal/vpngate"
)

type SlotStatus string

const (
	StatusStopped    SlotStatus = "stopped"
	StatusConnecting SlotStatus = "connecting"
	StatusOnline     SlotStatus = "online"
	StatusRotating   SlotStatus = "rotating"
	StatusError      SlotStatus = "error"
)

type SlotConfig struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Port           int       `json:"port"`
	Country        string    `json:"country"` // ISO2 e.g. JP, US, or "" for any
	MinSpeedMbps   float64   `json:"min_speed_mbps"`
	MaxPing        int       `json:"max_ping"`
	Username       string    `json:"username"`
	Password       string    `json:"password"`
	Enabled        bool      `json:"enabled"`
	AutoRotate     bool      `json:"auto_rotate"`
	PinnedServerIP string    `json:"pinned_server_ip,omitempty"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type ExitInfo struct {
	ExitIP      string `json:"exit_ip"`
	Country     string `json:"country"`
	CountryCode string `json:"country_code"`
	Region      string `json:"region"`
	City        string `json:"city"`
	ISP         string `json:"isp"`
	Org         string `json:"org"`
	AS          string `json:"as"`
	LatencyMs   int    `json:"latency_ms"`
}

type SlotEvent struct {
	Time    time.Time `json:"time"`
	Type    string    `json:"type"`
	Message string    `json:"message"`
	OldIP   string    `json:"old_ip,omitempty"`
	NewIP   string    `json:"new_ip,omitempty"`
}

type SlotSnapshot struct {
	Config              SlotConfig      `json:"config"`
	Status              SlotStatus      `json:"status"`
	WorkerIP            string          `json:"worker_ip,omitempty"`
	Server              *vpngate.Server `json:"server,omitempty"`
	Exit                *ExitInfo       `json:"exit,omitempty"`
	LastError           string          `json:"last_error,omitempty"`
	ConnectedAt         *time.Time      `json:"connected_at,omitempty"`
	LastCheckedAt       *time.Time      `json:"last_checked_at,omitempty"`
	ConsecutiveFailures int             `json:"consecutive_failures"`
	RotationCount       int             `json:"rotation_count"`
	ActiveConns         int64           `json:"active_conns"`
	BytesUp             int64           `json:"bytes_up"`
	BytesDown           int64           `json:"bytes_down"`
	Events              []SlotEvent     `json:"events,omitempty"`
}

type PersistedState struct {
	Slots            []SlotConfig     `json:"slots"`
	VPNGateCache     []vpngate.Server `json:"vpngate_cache,omitempty"`
	VPNGateUpdatedAt *time.Time       `json:"vpngate_updated_at,omitempty"`
}

type Store struct {
	mu       sync.RWMutex
	filePath string
	state    PersistedState
}

func New(dataDir string) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{
		filePath: filepath.Join(dataDir, "state.json"),
	}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) load() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			s.state = PersistedState{Slots: []SlotConfig{}}
			return nil
		}
		return err
	}
	if len(raw) == 0 {
		s.state = PersistedState{Slots: []SlotConfig{}}
		return nil
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return err
	}
	if s.state.Slots == nil {
		s.state.Slots = []SlotConfig{}
	}
	return nil
}

func (s *Store) saveLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.filePath + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.filePath)
}

func (s *Store) GetSlots() []SlotConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SlotConfig, len(s.state.Slots))
	copy(out, s.state.Slots)
	return out
}

func (s *Store) SaveSlots(slots []SlotConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Slots = make([]SlotConfig, len(slots))
	copy(s.state.Slots, slots)
	return s.saveLocked()
}

func (s *Store) GetVPNGateCache() ([]vpngate.Server, *time.Time) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]vpngate.Server, len(s.state.VPNGateCache))
	copy(out, s.state.VPNGateCache)
	var tCopy *time.Time
	if s.state.VPNGateUpdatedAt != nil {
		t := *s.state.VPNGateUpdatedAt
		tCopy = &t
	}
	return out, tCopy
}

func (s *Store) SaveVPNGateCache(servers []vpngate.Server, updatedAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.VPNGateCache = make([]vpngate.Server, len(servers))
	copy(s.state.VPNGateCache, servers)
	t := updatedAt
	s.state.VPNGateUpdatedAt = &t
	return s.saveLocked()
}
