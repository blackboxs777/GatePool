package proxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	socksVersion5 = 0x05
	authNone      = 0x00
	authUserPass  = 0x02
	authNoAccept  = 0xFF

	cmdConnect = 0x01

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess          = 0x00
	repGeneralFailure   = 0x01
	repHostUnreachable  = 0x04
	repCmdNotSupported  = 0x07
	repAddrNotSupported = 0x08
)

// DialViaSOCKS5 connects to targetAddr ("host:port") through an upstream SOCKS5 proxy (no-auth).
func DialViaSOCKS5(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 proxy %s: %w", proxyAddr, err)
	}

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	}

	// Greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
	if _, err := conn.Write([]byte{socksVersion5, 1, authNone}); err != nil {
		conn.Close()
		return nil, err
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if greetResp[0] != socksVersion5 || greetResp[1] != authNone {
		conn.Close()
		return nil, fmt.Errorf("socks5 greeting rejected: %v", greetResp)
	}

	// Request: VER=5, CMD=1, RSV=0, ATYP, ADDR, PORT
	req := make([]byte, 0, 7+len(host))
	req = append(req, socksVersion5, cmdConnect, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, atypIPv4)
			req = append(req, v4...)
		} else if v6 := ip.To16(); v6 != nil {
			req = append(req, atypIPv6)
			req = append(req, v6...)
		} else {
			conn.Close()
			return nil, errors.New("invalid IP")
		}
	} else {
		if len(host) > 255 {
			conn.Close()
			return nil, errors.New("hostname too long")
		}
		req = append(req, atypDomain, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if hdr[0] != socksVersion5 {
		conn.Close()
		return nil, fmt.Errorf("unexpected socks5 reply version %d", hdr[0])
	}
	if hdr[1] != repSuccess {
		conn.Close()
		return nil, fmt.Errorf("socks5 connect failed with code %d", hdr[1])
	}

	// Drain BND.ADDR + BND.PORT
	switch hdr[3] {
	case atypIPv4:
		var tmp [6]byte
		if _, err := io.ReadFull(conn, tmp[:]); err != nil {
			conn.Close()
			return nil, err
		}
	case atypIPv6:
		var tmp [18]byte
		if _, err := io.ReadFull(conn, tmp[:]); err != nil {
			conn.Close()
			return nil, err
		}
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			conn.Close()
			return nil, err
		}
		tmp := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(conn, tmp); err != nil {
			conn.Close()
			return nil, err
		}
	default:
		conn.Close()
		return nil, fmt.Errorf("unknown socks5 atyp %d", hdr[3])
	}

	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// NewHTTPClientViaSOCKS5 returns an http.Client whose connections (and DNS via SOCKS5)
// go exclusively through proxyAddr.
func NewHTTPClientViaSOCKS5(proxyAddr string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !strings.HasPrefix(network, "tcp") {
				return nil, fmt.Errorf("unsupported network %s", network)
			}
			return DialViaSOCKS5(ctx, proxyAddr, addr)
		},
		DisableKeepAlives: true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
