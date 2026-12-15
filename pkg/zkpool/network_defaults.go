package zkpool

import "strings"

// TestnetTrustedValidators lists the active trusted BFT validator IDs (64-char hex
// ML-DSA-65 public key hashes) for the public quantapay-testnet-1 network. Built-in
// trusted anchors let joining full nodes and sentries verify snapshots and fast-sync
// safely past MaxInMemoryBlocks (512) without manually passing --validators.
var TestnetTrustedValidators = []string{
	"27bcd5ce3b9bb08ceb56c845ef375d742bebd03474c06422441eddef7cc30960",
	"5e6429b9d4d67a23eacf7e7b05ea675bc4301b73a4f496460e9b8e68053d1bae",
	"ab27d6faf053110a1e13b1e66712fb2ee4d64ef10b30faa7ed942ea9ff20ee63",
	"b688103a91b38f1cd6625bf0b90a0e0333b2de9bca464f5226a69a59e80684f6",
}

// DefaultTrustedValidatorsForChain returns a copy of built-in trusted BFT validator IDs
// for well-known public networks so roster-less full nodes fail closed on unknown chains
// while fast-syncing cleanly on public networks.
func DefaultTrustedValidatorsForChain(chainID string) []string {
	switch strings.TrimSpace(chainID) {
	case TestnetChainID:
		return append([]string(nil), TestnetTrustedValidators...)
	default:
		return nil
	}
}
