package pool

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"gatepool/internal/proxy"
	"gatepool/internal/store"
)

type ExitProber interface {
	ProbeExit(ctx context.Context, workerIP string) (*store.ExitInfo, error)
}

type HTTPExitProber struct{}

func NewHTTPExitProber() *HTTPExitProber {
	return &HTTPExitProber{}
}

func (p *HTTPExitProber) ProbeExit(ctx context.Context, workerIP string) (*store.ExitInfo, error) {
	client := proxy.NewHTTPClientViaSOCKS5(fmt.Sprintf("%s:1080", workerIP), 12*time.Second)
	return probeWithHTTPClient(ctx, client)
}

// DetectDirectPublicIP queries the host's direct exit IP (without VPN) to detect leaks.
func DetectDirectPublicIP(ctx context.Context) string {
	client := &http.Client{Timeout: 6 * time.Second}
	info, err := probeWithHTTPClient(ctx, client)
	if err != nil || info == nil {
		return ""
	}
	return info.ExitIP
}

func probeWithHTTPClient(ctx context.Context, client *http.Client) (*store.ExitInfo, error) {
	start := time.Now()

	// Primary: ip-api.com (rich GeoIP + ISP + AS)
	if info, err := queryIPAPI(ctx, client, start); err == nil && info.ExitIP != "" {
		return info, nil
	}
	// Fallback 1: ipinfo.io
	if info, err := queryIPInfo(ctx, client, start); err == nil && info.ExitIP != "" {
		return info, nil
	}
	// Fallback 2: api.ipify.org
	if ip, err := queryPlainIP(ctx, client, "https://api.ipify.org"); err == nil && ip != "" {
		return &store.ExitInfo{
			ExitIP:    ip,
			LatencyMs: int(time.Since(start).Milliseconds()),
		}, nil
	}
	// Fallback 3: checkip.amazonaws.com
	if ip, err := queryPlainIP(ctx, client, "http://checkip.amazonaws.com"); err == nil && ip != "" {
		return &store.ExitInfo{
			ExitIP:    ip,
			LatencyMs: int(time.Since(start).Milliseconds()),
		}, nil
	}
	return nil, errors.New("all exit IP probes failed")
}

func queryIPAPI(ctx context.Context, client *http.Client, start time.Time) (*store.ExitInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://ip-api.com/json/?fields=status,country,countryCode,regionName,city,isp,org,as,query", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ip-api status %d", resp.StatusCode)
	}
	var payload struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		ISP         string `json:"isp"`
		Org         string `json:"org"`
		AS          string `json:"as"`
		Query       string `json:"query"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.Status != "success" || payload.Query == "" {
		return nil, errors.New("ip-api returned non-success")
	}
	return &store.ExitInfo{
		ExitIP:      strings.TrimSpace(payload.Query),
		Country:     payload.Country,
		CountryCode: payload.CountryCode,
		Region:      payload.RegionName,
		City:        payload.City,
		ISP:         payload.ISP,
		Org:         payload.Org,
		AS:          payload.AS,
		LatencyMs:   int(time.Since(start).Milliseconds()),
	}, nil
}

func queryIPInfo(ctx context.Context, client *http.Client, start time.Time) (*store.ExitInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://ipinfo.io/json", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ipinfo status %d", resp.StatusCode)
	}
	var payload struct {
		IP      string `json:"ip"`
		City    string `json:"city"`
		Region  string `json:"region"`
		Country string `json:"country"`
		Org     string `json:"org"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&payload); err != nil {
		return nil, err
	}
	if payload.IP == "" {
		return nil, errors.New("ipinfo empty ip")
	}
	return &store.ExitInfo{
		ExitIP:      strings.TrimSpace(payload.IP),
		Country:     payload.Country,
		CountryCode: payload.Country,
		Region:      payload.Region,
		City:        payload.City,
		Org:         payload.Org,
		LatencyMs:   int(time.Since(start).Milliseconds()),
	}, nil
}

func queryPlainIP(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}
