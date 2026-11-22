package vpngate

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
)

type SanitizedConfig struct {
	ConfigText string
	RemoteIP   string
	RemotePort int
	Proto      string // "tcp" or "udp"
}

var allowedDirectives = map[string]bool{
	"client":               true,
	"tls-client":           true,
	"dev":                  true,
	"proto":                true,
	"remote":               true,
	"resolv-retry":         true,
	"nobind":               true,
	"persist-key":          true,
	"persist-tun":          true,
	"remote-cert-tls":      true,
	"cipher":               true,
	"data-ciphers":         true,
	"data-ciphers-fallback": true,
	"auth":                 true,
	"verb":                 true,
	"mute":                 true,
	"comp-lzo":             true,
	"compress":             true,
	"key-direction":        true,
	"tun-mtu":              true,
	"mssfix":               true,
	"fragment":             true,
	"sndbuf":               true,
	"rcvbuf":               true,
	"fast-io":              true,
	"verify-x509-name":     true,
	"reneg-sec":            true,
	"redirect-gateway":     true,
	"auth-nocache":         true,
	"mute-replay-warnings": true,
}

var allowedInlineBlocks = map[string]string{
	"<ca>":        "</ca>",
	"<cert>":      "</cert>",
	"<key>":       "</key>",
	"<tls-auth>":  "</tls-auth>",
	"<tls-crypt>": "</tls-crypt>",
}

// ExtractEndpoint reads proto and remote <host> <port> from raw .ovpn text.
func ExtractEndpoint(raw string) (proto string, port int) {
	proto = "udp"
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		switch strings.ToLower(fields[0]) {
		case "proto":
			if len(fields) >= 2 {
				p := strings.ToLower(fields[1])
				if strings.HasPrefix(p, "tcp") {
					proto = "tcp"
				} else if strings.HasPrefix(p, "udp") {
					proto = "udp"
				}
			}
		case "remote":
			if len(fields) >= 3 {
				if p, err := strconv.Atoi(fields[2]); err == nil && p > 0 && p <= 65535 {
					port = p
				}
			}
		}
	}
	return proto, port
}

// SanitizeBase64OVPN decodes, validates, strips unsafe script/hook directives,
// resolves remote to an IPv4 address (fallbackIP if needed), and adds OpenVPN 2.6 compat flags.
func SanitizeBase64OVPN(b64 string, fallbackIP string) (*SanitizedConfig, error) {
	rawBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode ovpn base64: %w", err)
	}
	return SanitizeOVPN(string(rawBytes), fallbackIP)
}

func SanitizeOVPN(raw string, fallbackIP string) (*SanitizedConfig, error) {
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var out []string
	var activeEndTag string
	var remoteHost string
	var remotePort int
	proto := "udp"
	cipherSeen := ""
	hasRedirectGateway := false

	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if activeEndTag != "" {
			out = append(out, line)
			if strings.EqualFold(line, activeEndTag) {
				activeEndTag = ""
			}
			continue
		}

		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		lower := strings.ToLower(line)
		if endTag, isBlock := allowedInlineBlocks[lower]; isBlock {
			activeEndTag = endTag
			out = append(out, lower)
			continue
		}

		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		directive := strings.ToLower(fields[0])
		if !allowedDirectives[directive] {
			continue
		}

		switch directive {
		case "proto":
			if len(fields) >= 2 {
				p := strings.ToLower(fields[1])
				if strings.HasPrefix(p, "tcp") {
					proto = "tcp"
					out = append(out, "proto tcp-client")
				} else {
					proto = "udp"
					out = append(out, "proto udp")
				}
			}
			continue
		case "remote":
			if len(fields) >= 3 {
				remoteHost = fields[1]
				if p, err := strconv.Atoi(fields[2]); err == nil && p > 0 && p <= 65535 {
					remotePort = p
				}
			}
			// We will emit canonical remote IP line below
			continue
		case "cipher":
			if len(fields) >= 2 {
				cipherSeen = strings.ToUpper(fields[1])
			}
		case "data-ciphers", "data-ciphers-fallback":
			// Emitted cleanly in footer with OpenVPN 2.6 compatibility
			continue
		case "redirect-gateway":
			hasRedirectGateway = true
		case "resolv-retry":
			// Replace infinite resolv-retry with fast bounded retry
			continue
		case "verb":
			continue
		}

		out = append(out, line)
	}

	if activeEndTag != "" {
		return nil, fmt.Errorf("unclosed inline block waiting for %s", activeEndTag)
	}
	if remotePort == 0 {
		return nil, errors.New("missing valid remote port in ovpn config")
	}

	resolvedIP := resolveIPv4(remoteHost, fallbackIP)
	if resolvedIP == "" {
		return nil, fmt.Errorf("unable to resolve remote host %q to IPv4", remoteHost)
	}

	var header []string
	header = append(header, fmt.Sprintf("remote %s %d", resolvedIP, remotePort))
	if !hasRedirectGateway {
		header = append(header, "redirect-gateway def1")
	}

	// OpenVPN 2.5/2.6 cipher compatibility for VPN Gate legacy AES-128-CBC servers
	dataCiphers := "AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC"
	if cipherSeen != "" && !strings.Contains(dataCiphers, cipherSeen) {
		dataCiphers = cipherSeen + ":" + dataCiphers
	}
	fallbackCipher := "AES-128-CBC"
	if cipherSeen != "" {
		fallbackCipher = cipherSeen
	}

	footer := []string{
		"data-ciphers " + dataCiphers,
		"data-ciphers-fallback " + fallbackCipher,
		"pull-filter ignore \"ifconfig-ipv6\"",
		"pull-filter ignore \"route-ipv6\"",
		"pull-filter ignore \"redirect-gateway ipv6\"",
		"resolv-retry 2",
		"connect-retry 2 5",
		"connect-retry-max 2",
		"server-poll-timeout 10",
		"hand-window 15",
		"auth-nocache",
		"mute-replay-warnings",
		"verb 3",
	}

	finalLines := make([]string, 0, len(header)+len(out)+len(footer))
	finalLines = append(finalLines, header...)
	finalLines = append(finalLines, out...)
	finalLines = append(finalLines, footer...)

	return &SanitizedConfig{
		ConfigText: strings.Join(finalLines, "\n") + "\n",
		RemoteIP:   resolvedIP,
		RemotePort: remotePort,
		Proto:      proto,
	}, nil
}

func resolveIPv4(host string, fallbackIP string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	if host != "" {
		if addrs, err := net.LookupIP(host); err == nil {
			for _, a := range addrs {
				if v4 := a.To4(); v4 != nil {
					return v4.String()
				}
			}
		}
	}
	if ip := net.ParseIP(fallbackIP); ip != nil && ip.To4() != nil {
		return ip.To4().String()
	}
	return ""
}
