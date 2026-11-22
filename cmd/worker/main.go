package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"gatepool/internal/proxy"
)

type connectReq struct {
	OVPNConfig string `json:"ovpn_config"`
	RemoteIP   string `json:"remote_ip"`
	RemotePort int    `json:"remote_port"`
	Proto      string `json:"proto"`
}

type workerStatus struct {
	State      string `json:"state"` // idle, connecting, connected, error
	TunIP      string `json:"tun_ip,omitempty"`
	RemoteIP   string `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	Proto      string `json:"proto,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	LogTail    string `json:"log_tail,omitempty"`
}

type worker struct {
	mu         sync.Mutex
	state      string
	tunIP      string
	remoteIP   string
	remotePort int
	proto      string
	lastError  string
	logs       []string
	cmd        *exec.Cmd
	gen        uint64
	iptBin     string
	dnsRes     *net.Resolver
}

func newWorker() *worker {
	ipt := detectIptables()
	// Custom DNS resolver sending queries directly to 1.1.1.1 / 8.8.8.8 so DNS
	// routes strictly over tun0 rather than Docker's 127.0.0.11 (eth0).
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			d := net.Dialer{Timeout: 5 * time.Second}
			conn, err := d.DialContext(ctx, "udp4", "1.1.1.1:53")
			if err != nil {
				return d.DialContext(ctx, "udp4", "8.8.8.8:53")
			}
			return conn, nil
		},
	}
	return &worker{
		state:  "idle",
		iptBin: ipt,
		dnsRes: res,
	}
}

func detectIptables() string {
	for _, bin := range []string{"iptables", "iptables-legacy"} {
		if err := exec.Command(bin, "-L", "-n").Run(); err == nil {
			return bin
		}
	}
	return "iptables"
}

func (w *worker) appendLog(line string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.logs = append(w.logs, line)
	if len(w.logs) > 40 {
		w.logs = w.logs[len(w.logs)-40:]
	}
}

func (w *worker) statusSnapshot() workerStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state == "connected" {
		if ip := getTunIP(); ip == "" {
			w.state = "error"
			w.tunIP = ""
			if w.lastError == "" {
				w.lastError = "tun0 interface down"
			}
		} else {
			w.tunIP = ip
		}
	}
	return workerStatus{
		State:      w.state,
		TunIP:      w.tunIP,
		RemoteIP:   w.remoteIP,
		RemotePort: w.remotePort,
		Proto:      w.proto,
		LastError:  w.lastError,
		LogTail:    strings.Join(w.logs, "\n"),
	}
}

func (w *worker) applyKillSwitch(remoteIP string, remotePort int, proto string) error {
	subnet := detectEth0Subnet()
	if proto != "tcp" && proto != "udp" {
		proto = "udp"
	}

	cmds := [][]string{
		{"-P", "OUTPUT", "ACCEPT"},
		{"-F", "OUTPUT"},
		{"-A", "OUTPUT", "-o", "lo", "-j", "ACCEPT"},
	}
	if subnet != "" {
		cmds = append(cmds, []string{"-A", "OUTPUT", "-o", "eth0", "-d", subnet, "-j", "ACCEPT"})
	} else {
		// Fallback to RFC1918 private ranges for Docker bridge communication
		for _, cidr := range []string{"172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16"} {
			cmds = append(cmds, []string{"-A", "OUTPUT", "-o", "eth0", "-d", cidr, "-j", "ACCEPT"})
		}
	}
	if remoteIP != "" && remotePort > 0 {
		cmds = append(cmds, []string{
			"-A", "OUTPUT", "-o", "eth0",
			"-p", proto, "-d", remoteIP, "--dport", fmt.Sprintf("%d", remotePort),
			"-j", "ACCEPT",
		})
	}
	cmds = append(cmds,
		[]string{"-A", "OUTPUT", "-o", "tun+", "-j", "ACCEPT"},
		[]string{"-P", "OUTPUT", "DROP"},
	)

	for _, args := range cmds {
		out, err := exec.Command(w.iptBin, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%s %v failed: %v (%s)", w.iptBin, args, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func detectEth0Subnet() string {
	out, err := exec.Command("ip", "-4", "route", "show", "dev", "eth0").Output()
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) > 0 && strings.Contains(fields[0], "/") {
			return fields[0]
		}
	}
	return ""
}

func getTunIP() string {
	iface, err := net.InterfaceByName("tun0")
	if err != nil || iface.Flags&net.FlagUp == 0 {
		return ""
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return ""
	}
	for _, a := range addrs {
		if ipNet, ok := a.(*net.IPNet); ok {
			if v4 := ipNet.IP.To4(); v4 != nil {
				return v4.String()
			}
		}
	}
	return ""
}

func (w *worker) stopOpenVPNLocked() {
	w.gen++
	if w.cmd != nil && w.cmd.Process != nil {
		_ = w.cmd.Process.Signal(syscall.SIGTERM)
		done := make(chan struct{})
		cmd := w.cmd
		go func() {
			_, _ = cmd.Process.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			_ = w.cmd.Process.Kill()
		}
	}
	w.cmd = nil
	w.tunIP = ""
}

func (w *worker) disconnect() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.stopOpenVPNLocked()
	w.state = "idle"
	w.lastError = ""
	_ = w.applyKillSwitch("", 0, "")
}

func (w *worker) connect(ctx context.Context, req connectReq) (workerStatus, error) {
	if req.OVPNConfig == "" || req.RemoteIP == "" || req.RemotePort <= 0 {
		return workerStatus{State: "error", LastError: "invalid connect request"}, errors.New("invalid connect request")
	}

	w.mu.Lock()
	w.stopOpenVPNLocked()
	w.gen++
	myGen := w.gen
	w.state = "connecting"
	w.remoteIP = req.RemoteIP
	w.remotePort = req.RemotePort
	w.proto = req.Proto
	w.lastError = ""
	w.logs = nil
	w.mu.Unlock()

	if err := w.applyKillSwitch(req.RemoteIP, req.RemotePort, req.Proto); err != nil {
		w.mu.Lock()
		w.state = "error"
		w.lastError = "kill-switch setup failed: " + err.Error()
		st := w.statusLocked()
		w.mu.Unlock()
		return st, err
	}

	cfgPath := "/tmp/client.ovpn"
	if err := os.WriteFile(cfgPath, []byte(req.OVPNConfig), 0o600); err != nil {
		return workerStatus{State: "error", LastError: err.Error()}, err
	}

	cmd := exec.Command("openvpn", "--config", cfgPath)
	pr, pw := io.Pipe()
	cmd.Stdout = pw
	cmd.Stderr = pw

	if err := cmd.Start(); err != nil {
		_ = pw.Close()
		_ = pr.Close()
		w.mu.Lock()
		w.state = "error"
		w.lastError = "start openvpn: " + err.Error()
		st := w.statusLocked()
		w.mu.Unlock()
		return st, err
	}

	w.mu.Lock()
	w.cmd = cmd
	w.mu.Unlock()

	readyCh := make(chan struct{})
	exitCh := make(chan error, 1)

	go func() {
		scanner := bufio.NewScanner(pr)
		var once sync.Once
		for scanner.Scan() {
			line := scanner.Text()
			w.appendLog(line)
			if strings.Contains(line, "Initialization Sequence Completed") {
				once.Do(func() { close(readyCh) })
			}
			if strings.Contains(line, "AUTH_FAILED") {
				w.mu.Lock()
				w.lastError = "openvpn AUTH_FAILED"
				w.mu.Unlock()
			}
		}
	}()

	go func() {
		err := cmd.Wait()
		_ = pw.Close()
		exitCh <- err
		w.mu.Lock()
		if w.gen == myGen {
			if w.state != "idle" {
				w.state = "error"
				w.tunIP = ""
				if w.lastError == "" {
					if err != nil {
						w.lastError = "openvpn exited: " + err.Error()
					} else {
						w.lastError = "openvpn exited unexpectedly"
					}
				}
			}
		}
		w.mu.Unlock()
	}()

	waitCtx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()

	select {
	case <-readyCh:
		// Wait briefly for tun0 IPv4 address assignment
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if ip := getTunIP(); ip != "" {
				w.mu.Lock()
				if w.gen == myGen {
					w.state = "connected"
					w.tunIP = ip
					w.lastError = ""
				}
				st := w.statusLocked()
				w.mu.Unlock()
				return st, nil
			}
			time.Sleep(150 * time.Millisecond)
		}
		w.disconnect()
		return workerStatus{State: "error", LastError: "tun0 has no IPv4 address"}, errors.New("tun0 has no IPv4 address")

	case err := <-exitCh:
		msg := "openvpn terminated during handshake"
		if err != nil {
			msg = fmt.Sprintf("openvpn exited during handshake: %v", err)
		}
		w.mu.Lock()
		w.state = "error"
		if w.lastError == "" {
			w.lastError = msg
		}
		st := w.statusLocked()
		w.mu.Unlock()
		return st, errors.New(st.LastError)

	case <-waitCtx.Done():
		w.mu.Lock()
		w.stopOpenVPNLocked()
		w.state = "error"
		w.lastError = "openvpn handshake timed out"
		st := w.statusLocked()
		w.mu.Unlock()
		return st, errors.New(st.LastError)
	}
}

func (w *worker) statusLocked() workerStatus {
	return workerStatus{
		State:      w.state,
		TunIP:      w.tunIP,
		RemoteIP:   w.remoteIP,
		RemotePort: w.remotePort,
		Proto:      w.proto,
		LastError:  w.lastError,
		LogTail:    strings.Join(w.logs, "\n"),
	}
}

func (w *worker) dialViaTunnel(ctx context.Context, targetAddr string) (net.Conn, error) {
	w.mu.Lock()
	state := w.state
	w.mu.Unlock()
	if state != "connected" || getTunIP() == "" {
		return nil, errors.New("vpn tunnel is not connected")
	}
	return proxy.DirectSOCKS5Dial(ctx, w.dnsRes, targetAddr)
}

func main() {
	w := newWorker()
	// Enforce drop-all external kill switch from boot
	if err := w.applyKillSwitch("", 0, ""); err != nil {
		log.Printf("warning: initial kill-switch setup failed: %v", err)
	}

	socksLn, err := proxy.StartListener(":1080", proxy.AuthConfig{}, w.dialViaTunnel, nil)
	if err != nil {
		log.Fatalf("start worker socks5 on :1080: %v", err)
	}
	defer socksLn.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(rw http.ResponseWriter, r *http.Request) {
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok"))
	})
	mux.HandleFunc("/status", func(rw http.ResponseWriter, r *http.Request) {
		writeJSON(rw, http.StatusOK, w.statusSnapshot())
	})
	mux.HandleFunc("/disconnect", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.disconnect()
		writeJSON(rw, http.StatusOK, w.statusSnapshot())
	})
	mux.HandleFunc("/connect", func(rw http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(rw, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req connectReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(rw, err.Error(), http.StatusBadRequest)
			return
		}
		st, err := w.connect(r.Context(), req)
		if err != nil {
			writeJSON(rw, http.StatusBadGateway, st)
			return
		}
		writeJSON(rw, http.StatusOK, st)
	})

	srv := &http.Server{
		Addr:    ":9090",
		Handler: mux,
	}

	go func() {
		log.Println("gatepool-worker listening: control=:9090 socks5=:1080")
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("control server error: %v", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	w.disconnect()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
