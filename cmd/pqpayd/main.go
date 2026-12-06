// Command pqpayd runs a standalone persistent pqpay post-quantum zero-knowledge
// node daemon suitable for Oracle Cloud (OCI Always Free ARM64/AMD64), AWS, or Docker.
package main

import (
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"pqpay/pkg/monetary"
	"pqpay/pkg/node"
)

func main() {
	dataDir := flag.String("data-dir", "./pqpay-data", "persistent directory for node.key and state.json")
	p2pListen := flag.String("p2p-listen", "0.0.0.0:9000", "PQ TLS 1.3 P2P listen address")
	rpcListen := flag.String("rpc-listen", "127.0.0.1:8080", "HTTP JSON-RPC & Web Explorer listen address (bind 127.0.0.1 behind SSH tunnel or Caddy HTTPS)")
	peersCSV := flag.String("peers", "", "comma-separated peer P2P addresses (e.g. 10.0.0.2:9000,10.0.0.3:9000)")
	validator := flag.Bool("validator", false, "enable block production on --block-interval")
	blockInterval := flag.Duration("block-interval", 5*time.Second, "validator block interval")
	founderAddr := flag.String("founder-addr", "", "optional qtpzk1... address for Epoch-0 20% Zcash-style founder stream")
	apiToken := flag.String("api-token", os.Getenv("PQPAY_API_TOKEN"), "optional Bearer token for wallet & mutating RPC/UI actions")
	timelockBlks := flag.Uint64("timelock-blocks", 4, "minimum constitutional timelock blocks for forkless upgrades")
	flag.Parse()

	if strings.TrimSpace(*rpcListen) == "" {
		*rpcListen = "127.0.0.1:8080"
	}

	var peers []string
	for _, raw := range strings.Split(*peersCSV, ",") {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			peers = append(peers, trimmed)
		}
	}

	d, err := node.Start(node.Config{
		DataDir:       *dataDir,
		P2PListen:     *p2pListen,
		RPCListen:     *rpcListen,
		Peers:         peers,
		Validator:     *validator,
		BlockInterval: *blockInterval,
		FounderAddr:   *founderAddr,
		APIToken:      *apiToken,
		Policy:        monetary.DevnetFullEconomicsPolicy(),
		TimelockBlks:  *timelockBlks,
	})
	if err != nil {
		log.Fatalf("[pqpayd] fatal startup error: %v", err)
	}

	log.Printf("[pqpayd] READY | P2P=%s (PQ TLS 1.3) | Web/RPC=http://%s | Validator=%v",
		d.P2PAddr(), d.RPCAddr(), *validator)
	log.Printf("[pqpayd] Node ZK Wallet Address: %s", d.Wallet().Address().Encode())

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("[pqpayd] Received %v, flushing disk state and shutting down...", sig)
	d.Stop()
	log.Printf("[pqpayd] Clean shutdown complete.")
}
