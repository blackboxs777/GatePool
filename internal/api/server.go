package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"gatepool/internal/config"
	"gatepool/internal/pool"
	"gatepool/internal/vpngate"
)

//go:embed web/*
var webFS embed.FS

type Server struct {
	cfg      *config.Config
	mgr      *pool.Manager
	mu       sync.Mutex
	sessions map[string]time.Time
}

func NewServer(cfg *config.Config, mgr *pool.Manager) *Server {
	return &Server{
		cfg:      cfg,
		mgr:      mgr,
		sessions: make(map[string]time.Time),
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Auth endpoints
	mux.HandleFunc("/api/auth/status", s.handleAuthStatus)
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/logout", s.handleLogout)

	// Protected API endpoints
	mux.Handle("/api/overview", s.withAuth(http.HandlerFunc(s.handleOverview)))
	mux.Handle("/api/slots", s.withAuth(http.HandlerFunc(s.handleSlots)))
	mux.Handle("/api/slots/refresh-all", s.withAuth(http.HandlerFunc(s.handleRefreshAll)))
	mux.Handle("/api/slots/", s.withAuth(http.HandlerFunc(s.handleSlotByID)))
	mux.Handle("/api/vpngate/servers", s.withAuth(http.HandlerFunc(s.handleVPNGateServers)))
	mux.Handle("/api/vpngate/sync", s.withAuth(http.HandlerFunc(s.handleVPNGateSync)))

	// Static Web UI
	sub, _ := fs.Sub(webFS, "web")
	fileServer := http.FileServer(http.FS(sub))
	mux.Handle("/", fileServer)

	return mux
}

func (s *Server) authRequired() bool {
	return strings.TrimSpace(s.cfg.PanelPassword) != ""
}

func (s *Server) isAuthenticated(r *http.Request) bool {
	if !s.authRequired() {
		return true
	}
	if authHdr := r.Header.Get("Authorization"); strings.HasPrefix(authHdr, "Bearer ") {
		token := strings.TrimPrefix(authHdr, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.cfg.PanelPassword)) == 1 {
			return true
		}
	}
	c, err := r.Cookie("gatepool_session")
	if err != nil || c.Value == "" {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.sessions[c.Value]
	if !ok || time.Now().After(exp) {
		delete(s.sessions, c.Value)
		return false
	}
	return true
}

func (s *Server) withAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.isAuthenticated(r) {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"auth_required": s.authRequired(),
		"authenticated": s.isAuthenticated(r),
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	if !s.authRequired() {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "invalid JSON"})
		return
	}
	if subtle.ConstantTimeCompare([]byte(req.Password), []byte(s.cfg.PanelPassword)) != 1 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "密码错误"})
		return
	}
	var b [24]byte
	_, _ = rand.Read(b[:])
	token := hex.EncodeToString(b[:])

	s.mu.Lock()
	s.sessions[token] = time.Now().Add(7 * 24 * time.Hour)
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "gatepool_session",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   7 * 24 * 3600,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie("gatepool_session"); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "gatepool_session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1,
	})
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	slots := s.mgr.ListSlots()
	servers, updatedAt, _ := s.mgr.ListVPNGateServers()

	countryCounts := make(map[string]struct {
		Code  string `json:"code"`
		Name  string `json:"name"`
		Count int    `json:"count"`
	})
	for _, srv := range servers {
		if srv.CountryShort == "" {
			continue
		}
		entry := countryCounts[srv.CountryShort]
		entry.Code = srv.CountryShort
		entry.Name = srv.CountryLong
		entry.Count++
		countryCounts[srv.CountryShort] = entry
	}
	type countryStat struct {
		Code  string `json:"code"`
		Name  string `json:"name"`
		Count int    `json:"count"`
	}
	countries := make([]countryStat, 0, len(countryCounts))
	for _, c := range countryCounts {
		countries = append(countries, countryStat(c))
	}
	sort.Slice(countries, func(i, j int) bool {
		return countries[i].Count > countries[j].Count
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"vps_public_ip":      s.mgr.VPSPublicIP(),
		"socks_port_start":   s.cfg.SocksPortStart,
		"socks_port_end":     s.cfg.SocksPortEnd,
		"gateway":            s.mgr.GatewayInfo(),
		"slots":              slots,
		"vpngate_count":      len(servers),
		"vpngate_updated_at": updatedAt,
		"countries":          countries,
	})
}

func (s *Server) handleSlots(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"slots": s.mgr.ListSlots()})
	case http.MethodPost:
		var in pool.CreateSlotInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		snap, err := s.mgr.CreateSlot(in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, snap)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleRefreshAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	slots := s.mgr.ListSlots()
	started := 0
	for _, sl := range slots {
		if sl.Config.Enabled {
			if _, err := s.mgr.RefreshSlotIP(r.Context(), sl.Config.ID, true); err == nil {
				started++
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"triggered": started})
}

func (s *Server) handleSlotByID(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/slots/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "slot id required"})
		return
	}
	id := parts[0]

	if len(parts) == 2 {
		switch parts[1] {
		case "refresh":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
			async := r.URL.Query().Get("async") == "1" || r.URL.Query().Get("async") == "true"
			snap, err := s.mgr.RefreshSlotIP(r.Context(), id, async)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
				return
			}
			writeJSON(w, http.StatusOK, snap)
			return
		case "test":
			if r.Method != http.MethodPost {
				writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
				return
			}
			ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
			defer cancel()
			snap, err := s.mgr.TestSlotExit(ctx, id)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error(), "slot": snap})
				return
			}
			writeJSON(w, http.StatusOK, snap)
			return
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unknown action"})
		return
	}

	switch r.Method {
	case http.MethodGet:
		snap, ok := s.mgr.GetSlot(id)
		if !ok {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "slot not found"})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodPut, http.MethodPatch:
		var in pool.UpdateSlotInput
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		snap, err := s.mgr.UpdateSlot(id, in)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodDelete:
		if err := s.mgr.DeleteSlot(id); err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleVPNGateServers(w http.ResponseWriter, r *http.Request) {
	servers, updatedAt, inUse := s.mgr.ListVPNGateServers()
	country := strings.ToUpper(strings.TrimSpace(r.URL.Query().Get("country")))
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))

	type serverItem struct {
		vpngate.Server
		InUseBy string `json:"in_use_by,omitempty"`
	}
	var filtered []serverItem
	for _, srv := range servers {
		if country != "" && srv.CountryShort != country {
			continue
		}
		if q != "" {
			hay := strings.ToLower(srv.HostName + " " + srv.IP + " " + srv.CountryLong + " " + srv.CountryShort + " " + srv.Operator)
			if !strings.Contains(hay, q) {
				continue
			}
		}
		filtered = append(filtered, serverItem{
			Server:  srv,
			InUseBy: inUse[srv.IP],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"servers":    filtered,
		"total":      len(servers),
		"updated_at": updatedAt,
	})
}

func (s *Server) handleVPNGateSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	count, err := s.mgr.SyncVPNGateServers(ctx)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"count": count})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
