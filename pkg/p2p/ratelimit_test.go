package p2p

import (
	"encoding/json"
	"sync/atomic"
	"testing"
	"time"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

func TestP2PPerPeerRateLimitAndInvalidSTARKAutoBan(t *testing.T) {
	victimID, _ := pqcrypto.GenerateIdentity()
	attackerID, _ := pqcrypto.GenerateIdentity()
	honestID, _ := pqcrypto.GenerateIdentity()

	var honestProposals atomic.Int32
	var forwardedToHonest atomic.Int32

	victim, err := NewNode(victimID, "127.0.0.1:0", Handlers{
		ValidateZKTx: func(tx *zkpool.ZKTransaction) (bool, int, string) {
			// Reject forged ZK transactions with StrikeInvalidSTARK.
			if len(tx.ProofBytes) == 0 || tx.ProofBytes[0] == 0xBA {
				return false, StrikeInvalidSTARK, "forged zk-STARK proof"
			}
			return true, 0, ""
		},
		OnZKProposal: func(b *zkpool.ZKBlock) {
			honestProposals.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewNode victim: %v", err)
	}
	defer victim.Close()

	// Configure tight ban duration & tx burst for deterministic fast test.
	cfg := DefaultRateLimitConfig()
	cfg.ZKTxRate = 2.0
	cfg.ZKTxBurst = 5.0
	cfg.BanThreshold = 100
	cfg.BanDuration = 2 * time.Second
	victim.SetRateLimitConfig(cfg)

	attacker, err := NewNode(attackerID, "127.0.0.1:0", Handlers{})
	if err != nil {
		t.Fatalf("NewNode attacker: %v", err)
	}
	defer attacker.Close()

	honest, err := NewNode(honestID, "127.0.0.1:0", Handlers{
		OnZKTx: func(tx *zkpool.ZKTransaction, fromStem bool) {
			forwardedToHonest.Add(1)
		},
	})
	if err != nil {
		t.Fatalf("NewNode honest: %v", err)
	}
	defer honest.Close()

	if err := attacker.Connect(victim.Addr()); err != nil {
		t.Fatalf("attacker connect: %v", err)
	}
	if err := honest.Connect(victim.Addr()); err != nil {
		t.Fatalf("honest connect: %v", err)
	}
	waitPeers := time.Now().Add(2 * time.Second)
	for victim.PeerCount() < 2 && time.Now().Before(waitPeers) {
		time.Sleep(10 * time.Millisecond)
	}
	if victim.PeerCount() != 2 {
		t.Fatalf("expected 2 connected peers, got %d", victim.PeerCount())
	}

	// 1. Attacker sends 4 forged zk-STARK transactions -> 4 * 25 = 100 strikes -> instant disconnect & ban,
	// AND ZERO amplification to honest peer!
	for i := 0; i < 4; i++ {
		badTx := &zkpool.ZKTransaction{
			Fee:        uint64(10_000 + i),
			ProofBytes: []byte{0xBA, 0xAD, byte(i)},
		}
		payload, _ := json.Marshal(badTx)
		attacker.broadcastExcept(pqcrypto.Hash{}, &Envelope{
			Type:    MsgZKTxFluff,
			Payload: payload,
		})
	}

	banWait := time.Now().Add(2 * time.Second)
	for !victim.IsPeerBanned(attacker.PeerID()) && time.Now().Before(banWait) {
		time.Sleep(15 * time.Millisecond)
	}
	if !victim.IsPeerBanned(attacker.PeerID()) {
		t.Fatalf("expected attacker to be auto-banned after 4 invalid zk-STARK proofs; stats=%+v", victim.GuardStats())
	}
	if forwardedToHonest.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: victim amplified %d invalid zk-STARK txs to honest peer!", forwardedToHonest.Load())
	}

	// 2. Banned attacker MUST be dropped on immediate reconnect attempt (victim never re-admits it).
	_ = attacker.Connect(victim.Addr())
	dropWait := time.Now().Add(500 * time.Millisecond)
	for attacker.PeerCount() > 0 && time.Now().Before(dropWait) {
		time.Sleep(10 * time.Millisecond)
	}
	if attacker.PeerCount() != 0 || victim.PeerCount() != 1 {
		t.Fatalf("expected banned attacker reconnect to be dropped: attackerPeers=%d victimPeers=%d",
			attacker.PeerCount(), victim.PeerCount())
	}

	// 3. Honest peer MUST remain connected and able to deliver BFT proposals unimpeded!
	for i := 0; i < 5; i++ {
		_ = honest.BroadcastZKProposal(&zkpool.ZKBlock{Height: uint64(i + 1)})
	}
	propWait := time.Now().Add(2 * time.Second)
	for honestProposals.Load() < 5 && time.Now().Before(propWait) {
		time.Sleep(15 * time.Millisecond)
	}
	if honestProposals.Load() < 5 {
		t.Fatalf("honest peer BFT proposals were disrupted: got %d/5", honestProposals.Load())
	}

	stats := victim.GuardStats()
	if stats.InvalidSTARKDrops < 4 || stats.MisbehaviorBans < 1 {
		t.Fatalf("unexpected DoS guard stats: %+v", stats)
	}
}

func TestPeerGuardRateLimitOversizeAndDecay(t *testing.T) {
	cfg := DefaultRateLimitConfig()
	cfg.ZKTxRate = 1.0
	cfg.ZKTxBurst = 2.0
	cfg.BanThreshold = 50
	cfg.BanDuration = time.Minute
	cfg.StrikeDecayPerSec = 1.0

	g := newPeerGuard(cfg)
	peer := pqcrypto.HashDomain("dos.test.peer")
	now := time.Now()

	// Oversized ZK tx payload (>2 MiB) is rejected before unmarshaling and adds StrikeInvalidFrame (15).
	allowed, banned, _ := g.allowFrame(peer, "203.0.113.10:9000", MsgZKTxFluff, MaxZKTxPayloadBytes+1, now)
	if allowed || banned {
		t.Fatalf("expected oversized frame rejected without immediate ban: allowed=%v banned=%v", allowed, banned)
	}
	if g.stats(now).OversizedFrames != 1 {
		t.Fatalf("expected OversizedFrames=1")
	}

	// After 20s of honest behavior, strikes decay back to 0!
	now = now.Add(20 * time.Second)
	for i := 0; i < 2; i++ {
		ok, b, _ := g.allowFrame(peer, "203.0.113.10:9000", MsgZKTxFluff, 1024, now)
		if !ok || b {
			t.Fatalf("expected burst frame %d allowed", i)
		}
	}

	// Sustained spam flood (5 consecutive drops * 10 strikes = 50 >= BanThreshold) bans both PeerID and non-loopback IP!
	var gotBan bool
	for i := 0; i < 6; i++ {
		ok, b, _ := g.allowFrame(peer, "203.0.113.10:9000", MsgZKTxFluff, 1024, now)
		if ok {
			t.Fatalf("expected spam frame %d rate-limited", i)
		}
		if b {
			gotBan = true
			break
		}
	}
	if !gotBan {
		t.Fatalf("expected spam burst to trigger ban")
	}
	if !g.isPeerBanned(peer, now) || !g.isIPBanned("203.0.113.10:55555", now) {
		t.Fatalf("expected both PeerID and non-loopback IP to be banned")
	}
	// Loopback IPs are never IP-banned (so local multi-node setups keep working).
	if g.isIPBanned("127.0.0.1:55555", now) {
		t.Fatalf("loopback IP must never be banned")
	}
}
