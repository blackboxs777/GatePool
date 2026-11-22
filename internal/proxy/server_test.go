package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDualProtocolSOCKS5AndHTTP(t *testing.T) {
	// Target HTTP test server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "hello-from-target")
	}))
	defer ts.Close()

	// Upstream worker-style no-auth SOCKS5 server
	workerLn, err := StartListener("127.0.0.1:0", AuthConfig{}, func(ctx context.Context, target string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", target)
	}, nil)
	if err != nil {
		t.Fatalf("start worker listener: %v", err)
	}
	defer workerLn.Close()

	// Controller-style dual-protocol listener with auth forwarding via worker SOCKS5
	stats := &Stats{}
	ctrlLn, err := StartListener("127.0.0.1:0", AuthConfig{Username: "u1", Password: "p1"}, func(ctx context.Context, target string) (net.Conn, error) {
		return DialViaSOCKS5(ctx, workerLn.Addr(), target)
	}, stats)
	if err != nil {
		t.Fatalf("start ctrl listener: %v", err)
	}
	defer ctrlLn.Close()

	// 1. Test SOCKS5 with wrong password -> rejected
	conn, err := net.DialTimeout("tcp", ctrlLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = conn.Write([]byte{0x05, 1, 0x02})
	var m [2]byte
	_, _ = io.ReadFull(conn, m[:])
	if m[1] != 0x02 {
		t.Fatalf("expected user/pass method 0x02, got %d", m[1])
	}
	_, _ = conn.Write([]byte{0x01, 2, 'u', '1', 3, 'b', 'a', 'd'})
	var authRes [2]byte
	_, _ = io.ReadFull(conn, authRes[:])
	if authRes[1] == 0x00 {
		t.Fatal("expected auth failure for wrong password")
	}
	conn.Close()

	// 2. Test SOCKS5 with valid password -> succeeds
	conn2, err := net.DialTimeout("tcp", ctrlLn.Addr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()
	_, _ = conn2.Write([]byte{0x05, 1, 0x02})
	_, _ = io.ReadFull(conn2, m[:])
	_, _ = conn2.Write([]byte{0x01, 2, 'u', '1', 2, 'p', '1'})
	_, _ = io.ReadFull(conn2, authRes[:])
	if authRes[1] != 0x00 {
		t.Fatalf("expected auth success, got %d", authRes[1])
	}
	u, _ := url.Parse(ts.URL)
	host, portStr, _ := net.SplitHostPort(u.Host)
	ip := net.ParseIP(host).To4()
	var portNum uint16
	_, _ = io.ReadFull(strings.NewReader(""), nil)
	portNum = uint16(mustAtoi(portStr))
	req := []byte{0x05, 0x01, 0x00, 0x01, ip[0], ip[1], ip[2], ip[3], 0, 0}
	binary.BigEndian.PutUint16(req[8:10], portNum)
	_, _ = conn2.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(conn2, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != 0x00 {
		t.Fatalf("expected socks5 connect success, got %d", rep[1])
	}
	_, _ = io.WriteString(conn2, "GET / HTTP/1.1\r\nHost: "+u.Host+"\r\nConnection: close\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn2), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello-from-target" {
		t.Fatalf("unexpected body via SOCKS5: %q", string(body))
	}

	// 3. Test HTTP proxy with auth on the SAME port
	proxyURL, _ := url.Parse("http://u1:p1@" + ctrlLn.Addr())
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}
	httpResp, err := httpClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP proxy request failed: %v", err)
	}
	httpBody, _ := io.ReadAll(httpResp.Body)
	httpResp.Body.Close()
	if string(httpBody) != "hello-from-target" {
		t.Fatalf("unexpected body via HTTP proxy: %q", string(httpBody))
	}
}

func mustAtoi(s string) int {
	n := 0
	for _, c := range s {
		n = n*10 + int(c-'0')
	}
	return n
}
