package p2p

import (
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
)

func TestTorSOCKS5OnionP2PTransport(t *testing.T) {
	idA, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen idA: %v", err)
	}
	idB, err := pqcrypto.GenerateIdentity()
	if err != nil {
		t.Fatalf("gen idB: %v", err)
	}

	nodeB, err := NewNode(idB, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer nodeB.Close()

	nodeA, err := NewNode(idA, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer nodeA.Close()

	// 1. Fail-closed check: dialing a .onion peer WITHOUT a Tor SOCKS5 proxy MUST fail without DNS leakage.
	onionPeer := "quantapaytestvalidatorv3addressxxxxxxxxxxxxxxxxxxxxxxxxx.onion:9000"
	if err := nodeA.Connect(onionPeer); err == nil || !strings.Contains(err.Error(), "tor-proxy") {
		t.Fatalf("expected fail-closed tor-proxy error for .onion without proxy, got: %v", err)
	}

	// 2. Start an in-process RFC 1928 SOCKS5 proxy that intercepts the .onion host and forwards to nodeB.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	defer proxyLn.Close()

	var seenHost string
	seenCh := make(chan string, 1)
	go func() {
		c, err := proxyLn.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var greet [3]byte
		if _, err := io.ReadFull(c, greet[:]); err != nil {
			return
		}
		_, _ = c.Write([]byte{0x05, 0x00})

		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		if hdr[3] != 0x03 {
			return
		}
		var dlen [1]byte
		if _, err := io.ReadFull(c, dlen[:]); err != nil {
			return
		}
		dom := make([]byte, dlen[0])
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		var pbuf [2]byte
		if _, err := io.ReadFull(c, pbuf[:]); err != nil {
			return
		}
		_ = binary.BigEndian.Uint16(pbuf[:])
		seenCh <- string(dom)

		upstream, err := net.DialTimeout("tcp", nodeB.Addr(), 3*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer upstream.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

		done := make(chan struct{}, 2)
		go func() { _, _ = io.Copy(upstream, c); done <- struct{}{} }()
		go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
		<-done
	}()

	// 3. Configure Tor SOCKS5 proxy on nodeA and dial the .onion peer end-to-end with PQ TLS 1.3 + ML-DSA-87!
	nodeA.SetSOCKS5Proxy(proxyLn.Addr().String(), false)
	if err := nodeA.Connect(onionPeer); err != nil {
		t.Fatalf("Connect over Tor SOCKS5 failed: %v", err)
	}

	select {
	case seenHost = <-seenCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("mock SOCKS5 did not receive domain request")
	}
	if !strings.HasSuffix(seenHost, ".onion") {
		t.Fatalf("expected .onion remote resolution via SOCKS5 ATYP=0x03, got %q", seenHost)
	}
	if nodeA.PeerCount() != 1 {
		t.Fatalf("expected 1 authenticated PQ TLS 1.3 peer over SOCKS5, got %d", nodeA.PeerCount())
	}
	if curves := nodeA.NegotiatedCurves(); len(curves) == 0 {
		t.Fatalf("expected PQ TLS 1.3 curve over SOCKS5 tunnel")
	}
}
