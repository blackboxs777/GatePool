package proxy

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type AuthConfig struct {
	Username string
	Password string
}

func (a AuthConfig) Enabled() bool {
	return a.Username != "" || a.Password != ""
}

func (a AuthConfig) Verify(user, pass string) bool {
	if !a.Enabled() {
		return true
	}
	uMatch := subtle.ConstantTimeCompare([]byte(user), []byte(a.Username)) == 1
	pMatch := subtle.ConstantTimeCompare([]byte(pass), []byte(a.Password)) == 1
	return uMatch && pMatch
}

type Stats struct {
	ActiveConns atomic.Int64
	BytesUp     atomic.Int64
	BytesDown   atomic.Int64
}

// DialFunc establishes a connection to targetAddr ("host:port").
type DialFunc func(ctx context.Context, targetAddr string) (net.Conn, error)

// Listener serves both SOCKS5 and HTTP/HTTPS CONNECT proxy protocols on a single TCP port.
type Listener struct {
	ln       net.Listener
	mu       sync.RWMutex
	auth     AuthConfig
	dial     DialFunc
	stats    *Stats
	closeCh  chan struct{}
	closeOne sync.Once
}

func StartListener(listenAddr string, auth AuthConfig, dial DialFunc, stats *Stats) (*Listener, error) {
	if stats == nil {
		stats = &Stats{}
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, err
	}
	l := &Listener{
		ln:      ln,
		auth:    auth,
		dial:    dial,
		stats:   stats,
		closeCh: make(chan struct{}),
	}
	go l.acceptLoop()
	return l, nil
}

func (l *Listener) Addr() string {
	return l.ln.Addr().String()
}

func (l *Listener) UpdateAuth(auth AuthConfig) {
	l.mu.Lock()
	l.auth = auth
	l.mu.Unlock()
}

func (l *Listener) UpdateDial(dial DialFunc) {
	l.mu.Lock()
	l.dial = dial
	l.mu.Unlock()
}

func (l *Listener) Close() error {
	var err error
	l.closeOne.Do(func() {
		close(l.closeCh)
		err = l.ln.Close()
	})
	return err
}

func (l *Listener) getConfig() (AuthConfig, DialFunc) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.auth, l.dial
}

func (l *Listener) acceptLoop() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			select {
			case <-l.closeCh:
				return
			default:
				time.Sleep(50 * time.Millisecond)
				continue
			}
		}
		go l.handleConn(conn)
	}
}

func (l *Listener) handleConn(client net.Conn) {
	defer client.Close()
	l.stats.ActiveConns.Add(1)
	defer l.stats.ActiveConns.Add(-1)

	br := bufio.NewReaderSize(client, 8192)
	_ = client.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	_ = client.SetReadDeadline(time.Time{})

	if first[0] == socksVersion5 {
		l.handleSOCKS5(client, br)
		return
	}
	l.handleHTTP(client, br)
}

func (l *Listener) handleSOCKS5(client net.Conn, br *bufio.Reader) {
	auth, dialFn := l.getConfig()

	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socksVersion5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	requireAuth := auth.Enabled()
	chosen := byte(authNoAccept)
	for _, m := range methods {
		if requireAuth && m == authUserPass {
			chosen = authUserPass
			break
		}
		if !requireAuth && m == authNone {
			chosen = authNone
			break
		}
	}
	if _, err := client.Write([]byte{socksVersion5, chosen}); err != nil {
		return
	}
	if chosen == authNoAccept {
		return
	}

	if chosen == authUserPass {
		// RFC 1929: VER(1)=0x01 | ULEN(1) | UNAME | PLEN(1) | PASSWD
		var verLen [2]byte
		if _, err := io.ReadFull(br, verLen[:]); err != nil {
			return
		}
		if verLen[0] != 0x01 {
			_, _ = client.Write([]byte{0x01, 0x01})
			return
		}
		uname := make([]byte, int(verLen[1]))
		if _, err := io.ReadFull(br, uname); err != nil {
			return
		}
		var plenBuf [1]byte
		if _, err := io.ReadFull(br, plenBuf[:]); err != nil {
			return
		}
		passwd := make([]byte, int(plenBuf[0]))
		if _, err := io.ReadFull(br, passwd); err != nil {
			return
		}
		if !auth.Verify(string(uname), string(passwd)) {
			_, _ = client.Write([]byte{0x01, 0x01})
			return
		}
		if _, err := client.Write([]byte{0x01, 0x00}); err != nil {
			return
		}
	}

	// Read CONNECT request
	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socksVersion5 {
		return
	}
	if reqHdr[1] != cmdConnect {
		_, _ = client.Write([]byte{socksVersion5, repCmdNotSupported, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch reqHdr[3] {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var lenB [1]byte
		if _, err := io.ReadFull(br, lenB[:]); err != nil {
			return
		}
		dom := make([]byte, int(lenB[0]))
		if _, err := io.ReadFull(br, dom); err != nil {
			return
		}
		host = string(dom)
	default:
		_, _ = client.Write([]byte{socksVersion5, repAddrNotSupported, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}

	var portB [2]byte
	if _, err := io.ReadFull(br, portB[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portB[:])
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	if dialFn == nil {
		_, _ = client.Write([]byte{socksVersion5, repHostUnreachable, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upstream, err := dialFn(ctx, target)
	cancel()
	if err != nil {
		_, _ = client.Write([]byte{socksVersion5, repGeneralFailure, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()

	if _, err := client.Write([]byte{socksVersion5, repSuccess, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}

	relay(client, br, upstream, l.stats)
}

func (l *Listener) handleHTTP(client net.Conn, br *bufio.Reader) {
	auth, dialFn := l.getConfig()

	req, err := http.ReadRequest(br)
	if err != nil {
		return
	}

	if auth.Enabled() {
		ok := false
		if hdr := req.Header.Get("Proxy-Authorization"); strings.HasPrefix(hdr, "Basic ") {
			decoded, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(hdr, "Basic "))
			if err == nil {
				parts := strings.SplitN(string(decoded), ":", 2)
				if len(parts) == 2 && auth.Verify(parts[0], parts[1]) {
					ok = true
				}
			}
		}
		if !ok {
			_, _ = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"GatePool\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
	}

	if dialFn == nil {
		_, _ = io.WriteString(client, "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	if req.Method == http.MethodConnect {
		target := req.Host
		if _, _, err := net.SplitHostPort(target); err != nil {
			target = net.JoinHostPort(target, "443")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		upstream, err := dialFn(ctx, target)
		cancel()
		if err != nil {
			_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
			return
		}
		defer upstream.Close()

		if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
			return
		}
		relay(client, br, upstream, l.stats)
		return
	}

	// Plain HTTP proxy request
	target := req.Host
	if target == "" && req.URL != nil {
		target = req.URL.Host
	}
	if target == "" {
		_, _ = io.WriteString(client, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}
	if _, _, err := net.SplitHostPort(target); err != nil {
		target = net.JoinHostPort(target, "80")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	upstream, err := dialFn(ctx, target)
	cancel()
	if err != nil {
		_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer upstream.Close()

	req.Header.Del("Proxy-Authorization")
	req.Header.Del("Proxy-Connection")
	req.RequestURI = ""
	if req.URL != nil {
		req.URL.Scheme = ""
		req.URL.Host = ""
	}
	if err := req.Write(upstream); err != nil {
		return
	}
	relay(client, br, upstream, l.stats)
}

func relay(client net.Conn, clientReader *bufio.Reader, upstream net.Conn, stats *Stats) {
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		n, _ := io.Copy(upstream, clientReader)
		stats.BytesUp.Add(n)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	go func() {
		defer wg.Done()
		n, _ := io.Copy(client, upstream)
		stats.BytesDown.Add(n)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()

	wg.Wait()
}

// DirectSOCKS5Dial creates a direct TCP connection inside the worker (using custom DNS if provided).
func DirectSOCKS5Dial(ctx context.Context, resolver *net.Resolver, targetAddr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil && resolver != nil {
		ips, err := resolver.LookupIP(ctx, "ip4", host)
		if err != nil || len(ips) == 0 {
			return nil, fmt.Errorf("dns lookup failed for %s: %w", host, err)
		}
		targetAddr = net.JoinHostPort(ips[0].String(), port)
	}
	d := &net.Dialer{Timeout: 15 * time.Second}
	return d.DialContext(ctx, "tcp4", targetAddr)
}

var ErrNoUpstream = errors.New("no healthy upstream node available")
