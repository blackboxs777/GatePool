package docker

import (
	"archive/tar"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type ConnectVPNRequest struct {
	OVPNConfig string `json:"ovpn_config"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Proto      string `json:"proto"`
}

type WorkerStatus struct {
	State      string `json:"state"` // idle, connecting, connected, error
	TunIP      string `json:"tun_ip,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	Proto      string `json:"proto,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	LogTail    string `json:"log_tail,omitempty"`
}

type ManagedContainer struct {
	ID     string
	Name   string
	SlotID string
	State  string
	IP     string
}

type Manager struct {
	socketPath    string
	networkName   string
	workerImage   string
	workerCtxDir  string
	dockerClient  *http.Client
	workerHTTP    *http.Client
	expectedLabel string
}

func NewManager(socketPath, networkName, workerImage, workerCtxDir string) *Manager {
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	dockerTransport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, "unix", socketPath)
		},
	}
	return &Manager{
		socketPath:   socketPath,
		networkName:  networkName,
		workerImage:  workerImage,
		workerCtxDir: workerCtxDir,
		dockerClient: &http.Client{
			Transport: dockerTransport,
			Timeout:   5 * time.Minute,
		},
		workerHTTP: &http.Client{
			Timeout: 60 * time.Second,
		},
	}
}

func (m *Manager) EnsureReady(ctx context.Context) error {
	// Verify Docker socket is reachable
	resp, err := m.doDocker(ctx, http.MethodGet, "/_ping", nil, "")
	if err != nil {
		return fmt.Errorf("docker socket ping (%s): %w", m.socketPath, err)
	}
	resp.Body.Close()

	if err := m.ensureNetwork(ctx); err != nil {
		return err
	}
	if err := m.ensureWorkerImage(ctx); err != nil {
		return err
	}
	return nil
}

func (m *Manager) ensureNetwork(ctx context.Context) error {
	path := "/networks/" + url.PathEscape(m.networkName)
	resp, err := m.doDocker(ctx, http.MethodGet, path, nil, "")
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		return nil
	}
	body := map[string]any{
		"Name":       m.networkName,
		"CheckDuplicate": true,
		"Driver":     "bridge",
	}
	raw, _ := json.Marshal(body)
	cResp, err := m.doDocker(ctx, http.MethodPost, "/networks/create", bytes.NewReader(raw), "application/json")
	if err != nil {
		return fmt.Errorf("create network %s: %w", m.networkName, err)
	}
	defer cResp.Body.Close()
	if cResp.StatusCode >= 300 && cResp.StatusCode != http.StatusConflict {
		msg, _ := io.ReadAll(cResp.Body)
		return fmt.Errorf("create network %s failed (%d): %s", m.networkName, cResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func (m *Manager) ensureWorkerImage(ctx context.Context) error {
	ctxHash, hasCtx := m.computeWorkerContextHash()
	m.expectedLabel = ctxHash

	resp, err := m.doDocker(ctx, http.MethodGet, "/images/"+url.PathEscape(m.workerImage)+"/json", nil, "")
	if err == nil {
		var imgInfo struct {
			Config struct {
				Labels map[string]string `json:"Labels"`
			} `json:"Config"`
		}
		decErr := json.NewDecoder(resp.Body).Decode(&imgInfo)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK && decErr == nil {
			if !hasCtx || imgInfo.Config.Labels["gatepool.worker_hash"] == ctxHash {
				return nil
			}
		}
	}

	if !hasCtx {
		return fmt.Errorf("worker image %s not found and worker context dir %s unavailable", m.workerImage, m.workerCtxDir)
	}

	return m.buildWorkerImage(ctx, ctxHash)
}

func (m *Manager) computeWorkerContextHash() (string, bool) {
	info, err := os.Stat(m.workerCtxDir)
	if err != nil || !info.IsDir() {
		return "", false
	}
	h := sha256.New()
	err = filepath.WalkDir(m.workerCtxDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(m.workerCtxDir, path)
		h.Write([]byte(filepath.ToSlash(rel)))
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		h.Write(data)
		return nil
	})
	if err != nil {
		return "", false
	}
	return hex.EncodeToString(h.Sum(nil))[:16], true
}

func (m *Manager) buildWorkerImage(ctx context.Context, ctxHash string) error {
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	err := filepath.WalkDir(m.workerCtxDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(m.workerCtxDir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		hdr := &tar.Header{
			Name: filepath.ToSlash(rel),
			Size: int64(len(data)),
			Mode: int64(fi.Mode().Perm()),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		_, err = tw.Write(data)
		return err
	})
	if err != nil {
		return fmt.Errorf("pack worker build context: %w", err)
	}
	if err := tw.Close(); err != nil {
		return err
	}

	q := url.Values{}
	q.Set("t", m.workerImage)
	q.Set("rm", "true")
	q.Set("labels", fmt.Sprintf(`{"gatepool.worker_hash":%q}`, ctxHash))

	resp, err := m.doDocker(ctx, http.MethodPost, "/build?"+q.Encode(), &tarBuf, "application/x-tar")
	if err != nil {
		return fmt.Errorf("docker build worker image: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("docker build worker failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		var ev struct {
			Error       string `json:"error"`
			ErrorDetail struct {
				Message string `json:"message"`
			} `json:"errorDetail"`
		}
		if json.Unmarshal(line, &ev) == nil && ev.Error != "" {
			return fmt.Errorf("docker build worker error: %s", ev.Error)
		}
	}
	return scanner.Err()
}

func ContainerName(slotID string) string {
	return "gatepool-worker-" + slotID
}

func (m *Manager) StartWorker(ctx context.Context, slotID string) (string, string, error) {
	name := ContainerName(slotID)
	_ = m.StopWorker(ctx, slotID)

	createBody := map[string]any{
		"Image": m.workerImage,
		"Labels": map[string]string{
			"gatepool.managed": "true",
			"gatepool.slot_id": slotID,
		},
		"HostConfig": map[string]any{
			"CapAdd":      []string{"NET_ADMIN"},
			"NetworkMode": m.networkName,
			"Devices": []map[string]string{
				{
					"PathOnHost":        "/dev/net/tun",
					"PathInContainer":   "/dev/net/tun",
					"CgroupPermissions": "rwm",
				},
			},
			"Sysctls": map[string]string{
				"net.ipv6.conf.all.disable_ipv6":     "1",
				"net.ipv6.conf.default.disable_ipv6": "1",
			},
			"RestartPolicy": map[string]any{
				"Name": "unless-stopped",
			},
		},
	}
	raw, _ := json.Marshal(createBody)
	resp, err := m.doDocker(ctx, http.MethodPost, "/containers/create?name="+url.QueryEscape(name), bytes.NewReader(raw), "application/json")
	if err != nil {
		return "", "", fmt.Errorf("create worker container %s: %w", name, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("create worker %s (%d): %s", name, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var created struct {
		ID string `json:"Id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return "", "", err
	}

	sResp, err := m.doDocker(ctx, http.MethodPost, "/containers/"+created.ID+"/start", nil, "")
	if err != nil {
		return "", "", fmt.Errorf("start worker %s: %w", name, err)
	}
	sResp.Body.Close()
	if sResp.StatusCode >= 300 && sResp.StatusCode != http.StatusNotModified {
		return "", "", fmt.Errorf("start worker %s status %d", name, sResp.StatusCode)
	}

	ip, err := m.inspectContainerIP(ctx, created.ID)
	if err != nil {
		_ = m.StopWorker(ctx, slotID)
		return "", "", err
	}

	if err := m.waitWorkerHealthy(ctx, ip); err != nil {
		_ = m.StopWorker(ctx, slotID)
		return "", "", err
	}
	return created.ID, ip, nil
}

func (m *Manager) StopWorker(ctx context.Context, slotID string) error {
	name := ContainerName(slotID)
	resp, err := m.doDocker(ctx, http.MethodDelete, "/containers/"+url.PathEscape(name)+"?force=true", nil, "")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode < 300 {
		return nil
	}
	msg, _ := io.ReadAll(resp.Body)
	return fmt.Errorf("remove worker %s (%d): %s", name, resp.StatusCode, strings.TrimSpace(string(msg)))
}

func (m *Manager) ListManagedContainers(ctx context.Context) ([]ManagedContainer, error) {
	filters := `{"label":["gatepool.managed=true"]}`
	resp, err := m.doDocker(ctx, http.MethodGet, "/containers/json?all=true&filters="+url.QueryEscape(filters), nil, "")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("list containers (%d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var rawList []struct {
		ID              string            `json:"Id"`
		Names           []string          `json:"Names"`
		State           string            `json:"State"`
		Labels          map[string]string `json:"Labels"`
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rawList); err != nil {
		return nil, err
	}
	out := make([]ManagedContainer, 0, len(rawList))
	for _, c := range rawList {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		ip := ""
		if netInfo, ok := c.NetworkSettings.Networks[m.networkName]; ok {
			ip = netInfo.IPAddress
		}
		out = append(out, ManagedContainer{
			ID:     c.ID,
			Name:   name,
			SlotID: c.Labels["gatepool.slot_id"],
			State:  c.State,
			IP:     ip,
		})
	}
	return out, nil
}

func (m *Manager) inspectContainerIP(ctx context.Context, idOrName string) (string, error) {
	resp, err := m.doDocker(ctx, http.MethodGet, "/containers/"+url.PathEscape(idOrName)+"/json", nil, "")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("inspect container %s status %d", idOrName, resp.StatusCode)
	}
	var info struct {
		NetworkSettings struct {
			Networks map[string]struct {
				IPAddress string `json:"IPAddress"`
			} `json:"Networks"`
		} `json:"NetworkSettings"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		return "", err
	}
	if n, ok := info.NetworkSettings.Networks[m.networkName]; ok && n.IPAddress != "" {
		return n.IPAddress, nil
	}
	for _, n := range info.NetworkSettings.Networks {
		if n.IPAddress != "" {
			return n.IPAddress, nil
		}
	}
	return "", errors.New("worker container has no IP address assigned")
}

func (m *Manager) waitWorkerHealthy(ctx context.Context, workerIP string) error {
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s:9090/health", workerIP), nil)
		resp, err := m.workerHTTP.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return fmt.Errorf("worker %s:9090 did not become healthy in time", workerIP)
}

func (m *Manager) ConnectVPN(ctx context.Context, workerIP string, reqBody ConnectVPNRequest) (*WorkerStatus, error) {
	raw, _ := json.Marshal(reqBody)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://%s:9090/connect", workerIP), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.workerHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var st WorkerStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 || st.State != "connected" {
		errMsg := st.LastError
		if errMsg == "" {
			errMsg = fmt.Sprintf("worker connect failed (http %d, state=%s)", resp.StatusCode, st.State)
		}
		if st.LogTail != "" {
			lines := strings.Split(strings.TrimSpace(st.LogTail), "\n")
			if len(lines) > 3 {
				lines = lines[len(lines)-3:]
			}
			errMsg = errMsg + " | " + strings.Join(lines, " / ")
		}
		return &st, errors.New(errMsg)
	}
	return &st, nil
}

func (m *Manager) DisconnectVPN(ctx context.Context, workerIP string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://%s:9090/disconnect", workerIP), nil)
	if err != nil {
		return err
	}
	resp, err := m.workerHTTP.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func (m *Manager) GetWorkerStatus(ctx context.Context, workerIP string) (*WorkerStatus, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("http://%s:9090/status", workerIP), nil)
	if err != nil {
		return nil, err
	}
	resp, err := m.workerHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var st WorkerStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func (m *Manager) doDocker(ctx context.Context, method, path string, body io.Reader, contentType string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, "http://docker"+path, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	return m.dockerClient.Do(req)
}
