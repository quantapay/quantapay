package p2p

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// isOnionHost reports whether host targets a Tor hidden service (.onion).
func isOnionHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(host)), ".onion")
}

// dialSOCKS5 establishes a TCP tunnel through an RFC 1928 SOCKS5 proxy (such as Tor on
// 127.0.0.1:9050) without external dependencies. Domain names—including .onion hidden
// services—are sent via ATYP=0x03 so DNS resolution happens exclusively inside Tor with
// zero local DNS leaks.
func dialSOCKS5(proxyAddr, targetAddr string, timeout time.Duration) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("invalid target address %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid target port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, fmt.Errorf("invalid target host length %d", len(host))
	}

	conn, err := net.DialTimeout("tcp", proxyAddr, timeout)
	if err != nil {
		return nil, fmt.Errorf("connect SOCKS5 proxy %s: %w", proxyAddr, err)
	}
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. Greeting: VER=5, NMETHODS=1, METHOD=0x00 (no auth).
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting write: %w", err)
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 greeting read: %w", err)
	}
	if greetResp[0] != 0x05 || greetResp[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 auth rejected (ver=%d method=%d)", greetResp[0], greetResp[1])
	}

	// 2. CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0, ATYP, DST.ADDR, DST.PORT.
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			req = append(req, 0x01)
			req = append(req, ip4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		// Domain name (including .onion): remote resolution inside Tor.
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)

	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect write: %w", err)
	}

	// 3. CONNECT reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT.
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 reply header read: %w", err)
	}
	if hdr[0] != 0x05 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 invalid reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 connect failed (code=0x%02x)", hdr[1])
	}
	var skipLen int
	switch hdr[3] {
	case 0x01:
		skipLen = 4 + 2
	case 0x04:
		skipLen = 16 + 2
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("socks5 bound domain len: %w", err)
		}
		skipLen = int(l[0]) + 2
	default:
		_ = conn.Close()
		return nil, errors.New("socks5 unsupported bound address type")
	}
	if _, err := io.CopyN(io.Discard, conn, int64(skipLen)); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("socks5 bound addr drain: %w", err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}
