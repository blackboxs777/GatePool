package vpngate

import (
	"context"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Server represents a single VPN Gate public relay server from the CSV API.
type Server struct {
	HostName      string  `json:"hostname"`
	IP            string  `json:"ip"`
	Score         int64   `json:"score"`
	Ping          int     `json:"ping"` // ms (-1 if unknown)
	Speed         int64   `json:"speed"` // bps
	SpeedMbps     float64 `json:"speed_mbps"`
	CountryLong   string  `json:"country_long"`
	CountryShort  string  `json:"country_short"`
	NumSessions   int     `json:"num_sessions"`
	UptimeSec     int64   `json:"uptime_sec"`
	TotalUsers    int64   `json:"total_users"`
	TotalTraffic  int64   `json:"total_traffic"`
	LogType       string  `json:"log_type"`
	Operator      string  `json:"operator"`
	Message       string  `json:"message"`
	OpenVPNBase64 string  `json:"openvpn_base64,omitempty"`
	Proto         string  `json:"proto"` // tcp or udp
	Port          int     `json:"port"`
}

type Client struct {
	apiURLs    []string
	httpClient *http.Client
}

func NewClient(apiURLs []string) *Client {
	return &Client{
		apiURLs: apiURLs,
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
	}
}

func (c *Client) FetchServers(ctx context.Context) ([]Server, error) {
	var lastErr error
	for _, u := range c.apiURLs {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("User-Agent", "GatePool/1.0")
		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		servers, parseErr := ParseCSV(resp.Body)
		resp.Body.Close()
		if parseErr != nil {
			lastErr = parseErr
			continue
		}
		if len(servers) == 0 {
			lastErr = errors.New("vpngate returned 0 valid servers")
			continue
		}
		return servers, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no vpngate API URLs configured")
	}
	return nil, fmt.Errorf("fetch vpngate list failed: %w", lastErr)
}

func ParseCSV(r io.Reader) ([]Server, error) {
	cr := csv.NewReader(r)
	cr.LazyQuotes = true
	cr.FieldsPerRecord = -1
	cr.Comment = 0 // handle * and # manually

	var servers []Server
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Skip malformed lines rather than failing the whole feed
			continue
		}
		if len(rec) == 0 {
			continue
		}
		first := strings.TrimSpace(rec[0])
		if first == "" || strings.HasPrefix(first, "*") || strings.HasPrefix(first, "#") {
			continue
		}
		if len(rec) < 15 {
			continue
		}

		ip := strings.TrimSpace(rec[1])
		b64 := strings.TrimSpace(rec[14])
		if ip == "" || b64 == "" {
			continue
		}
		rawOVPN, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(rawOVPN) < 50 {
			continue
		}

		score, _ := strconv.ParseInt(strings.TrimSpace(rec[2]), 10, 64)
		ping, err := strconv.Atoi(strings.TrimSpace(rec[3]))
		if err != nil || ping < 0 {
			ping = 999
		}
		speed, _ := strconv.ParseInt(strings.TrimSpace(rec[4]), 10, 64)
		sessions, _ := strconv.Atoi(strings.TrimSpace(rec[7]))
		uptimeMs, _ := strconv.ParseInt(strings.TrimSpace(rec[8]), 10, 64)
		totalUsers, _ := strconv.ParseInt(strings.TrimSpace(rec[9]), 10, 64)
		totalTraffic, _ := strconv.ParseInt(strings.TrimSpace(rec[10]), 10, 64)

		proto, port := ExtractEndpoint(string(rawOVPN))
		if port == 0 {
			continue
		}

		servers = append(servers, Server{
			HostName:      first,
			IP:            ip,
			Score:         score,
			Ping:          ping,
			Speed:         speed,
			SpeedMbps:     float64(speed) / 1_000_000.0,
			CountryLong:   strings.TrimSpace(rec[5]),
			CountryShort:  strings.ToUpper(strings.TrimSpace(rec[6])),
			NumSessions:   sessions,
			UptimeSec:     uptimeMs / 1000,
			TotalUsers:    totalUsers,
			TotalTraffic:  totalTraffic,
			LogType:       strings.TrimSpace(rec[11]),
			Operator:      strings.TrimSpace(rec[12]),
			Message:       strings.TrimSpace(rec[13]),
			OpenVPNBase64: b64,
			Proto:         proto,
			Port:          port,
		})
	}

	SortByStability(servers, nil)
	return servers, nil
}

// SortByStability ranks servers preferring high Score, high Speed, long Uptime, low Ping,
// while penalizing servers with recent local failures.
func SortByStability(servers []Server, penaltyMap map[string]int) {
	sort.SliceStable(servers, func(i, j int) bool {
		si := stabilityRank(servers[i], penaltyMap)
		sj := stabilityRank(servers[j], penaltyMap)
		return si > sj
	})
}

func stabilityRank(s Server, penaltyMap map[string]int) float64 {
	// Base from VPN Gate Score + Speed bonus + Uptime bonus - Ping penalty
	score := float64(s.Score)
	speedBonus := s.SpeedMbps * 10000.0
	uptimeDays := float64(s.UptimeSec) / 86400.0
	uptimeBonus := uptimeDays * 25000.0
	if uptimeBonus > 500000 {
		uptimeBonus = 500000
	}
	pingPenalty := float64(s.Ping) * 1500.0

	// Slight preference for TCP 443/UDP servers with reasonable session counts
	sessionPenalty := 0.0
	if s.NumSessions > 80 {
		sessionPenalty = float64(s.NumSessions-80) * 5000.0
	}

	localPenalty := 0.0
	if penaltyMap != nil {
		if p, ok := penaltyMap[s.IP]; ok && p > 0 {
			localPenalty = float64(p) * 10_000_000.0
		}
	}

	return score + speedBonus + uptimeBonus - pingPenalty - sessionPenalty - localPenalty
}
