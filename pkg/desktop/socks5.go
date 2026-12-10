package desktop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"
)

// DialSOCKS5 connects to targetHostPort through an RFC 1928 SOCKS5 proxy using ATYP=0x03
// (remote domain resolution) so Tor never leaks local DNS queries.
func DialSOCKS5(ctx context.Context, proxyAddr, targetHostPort string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetHostPort)
	if err != nil {
		return nil, fmt.Errorf("invalid target host:port %q: %w", targetHostPort, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum < 1 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q", portStr)
	}
	if len(host) == 0 || len(host) > 255 {
		return nil, errors.New("target hostname length must be 1..255")
	}

	var d net.Dialer
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
	}
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("dial Tor SOCKS5 %s: %w", proxyAddr, err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		}
	}()

	// 1. Greeting: SOCKS5, 1 auth method, 0x00 (No Authentication Required)
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return nil, err
	}
	var authResp [2]byte
	if _, err := io.ReadFull(conn, authResp[:]); err != nil {
		return nil, err
	}
	if authResp[0] != 0x05 || authResp[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 auth method rejected: %x", authResp)
	}

	// 2. CONNECT request using ATYP=0x03 (Domain Name)
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = append(req, byte(portNum>>8), byte(portNum&0xff))
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 connect failed with code 0x%02x", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var b [4 + 2]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return nil, err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, int(l[0])+2)
		if _, err := io.ReadFull(conn, buf); err != nil {
			return nil, err
		}
	case 0x04:
		var b [16 + 2]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("unsupported SOCKS5 ATYP 0x%02x", hdr[3])
	}
	_ = conn.SetDeadline(time.Time{})
	success = true
	return conn, nil
}
