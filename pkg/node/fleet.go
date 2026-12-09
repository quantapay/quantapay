package node

import (
	"math"
	"sort"
	"strconv"
	"strings"

	"pqpay/pkg/buildinfo"
	"pqpay/pkg/monetary"
	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/zkpool"
)

const fleetQCWindow = 20

// ValidatorFleetStatus reports a single active validator's authenticated software version
// and live BFT QuorumCert participation without requiring SSH access to any peer.
type ValidatorFleetStatus struct {
	ValidatorID     string `json:"validator_id"`
	Moniker         string `json:"moniker"`
	SoftwareVersion string `json:"software_version"`
	StakeQTP        string `json:"stake_qtp"`
	Connected       bool   `json:"connected"`
	RecentQCSigned  int    `json:"recent_qc_signed"`
	RecentQCWindow  int    `json:"recent_qc_window"`
}

// FleetUpgradeStatus aggregates zero-SSH, cryptographically authenticated P2P version
// signaling and BFT QuorumCert liveness across the entire active validator set.
type FleetUpgradeStatus struct {
	SelfVersion        string                 `json:"self_version"`
	TargetVersion      string                 `json:"target_version"`
	VersionCounts      map[string]int         `json:"version_counts"`
	PeerVersionCounts  map[string]int         `json:"peer_version_counts"`
	ActiveValidators   int                    `json:"active_validators"`
	UpgradedValidators int                    `json:"upgraded_validators"`
	UpgradedStakePct   float64                `json:"upgraded_stake_pct"`
	SupermajorityReady bool                   `json:"supermajority_ready"`
	AllUpgraded        bool                   `json:"all_upgraded"`
	AllSigningQC       bool                   `json:"all_signing_qc"`
	Validators         []ValidatorFleetStatus `json:"validators"`
}

// FleetUpgradeStatus computes live fleet-wide rolling upgrade progress and BFT signing health.
func (d *Daemon) FleetUpgradeStatus() FleetUpgradeStatus {
	selfVer := buildinfo.Version
	if strings.TrimSpace(selfVer) == "" {
		selfVer = "dev"
	}
	peerValVers := make(map[pqcrypto.Hash]string)
	peerCounts := make(map[string]int)
	if d.net != nil {
		peerValVers = d.net.ValidatorPeerVersions()
		peerCounts = d.net.AllPeerVersionCounts()
	}
	peerCounts[selfVer]++

	selfID := d.bft.selfID

	// Count each validator's ML-DSA-65 QuorumCert signatures across the most recent 20 blocks.
	recentBlocks := d.pool.RecentBlocks(fleetQCWindow)
	qcWindow := len(recentBlocks)
	qcSigned := make(map[pqcrypto.Hash]int)
	for _, b := range recentBlocks {
		if b == nil {
			continue
		}
		if len(b.QuorumCert) > 0 {
			seen := make(map[pqcrypto.Hash]struct{}, len(b.QuorumCert))
			for _, v := range b.QuorumCert {
				if v != nil && !v.VoterID.IsZero() {
					if _, dup := seen[v.VoterID]; !dup {
						seen[v.VoterID] = struct{}{}
						qcSigned[v.VoterID]++
					}
				}
			}
		} else if !b.ProposerPKHash.IsZero() {
			qcSigned[b.ProposerPKHash]++
		}
	}

	// Build active validator view from on-chain staking registry (fallback to BFT roster).
	type valEntry struct {
		id      pqcrypto.Hash
		moniker string
		stake   uint64
	}
	entries := make([]valEntry, 0)
	if d.staking != nil {
		for _, v := range d.staking.List() {
			if v.Status != "ACTIVE" {
				continue
			}
			stake := v.EffectiveStake()
			if stake == 0 {
				stake = 1
			}
			entries = append(entries, valEntry{
				id:      v.ValidatorID,
				moniker: v.Moniker,
				stake:   stake,
			})
		}
	}
	if len(entries) == 0 {
		weights, _, _ := d.bft.snapshotWeights()
		for vid, w := range weights {
			entries = append(entries, valEntry{
				id:      vid,
				moniker: vid.Short(),
				stake:   w,
			})
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].moniker != entries[j].moniker {
			return entries[i].moniker < entries[j].moniker
		}
		return entries[i].id.Hex() < entries[j].id.Hex()
	})

	// Determine highest observed release version across self and all connected peers.
	targetVer := selfVer
	for v := range peerCounts {
		if compareReleaseVersion(v, targetVer) > 0 {
			targetVer = v
		}
	}

	valCounts := make(map[string]int)
	validators := make([]ValidatorFleetStatus, 0, len(entries))
	var totalStake, upgradedStake uint64
	upgradedVals := 0
	allSigning := len(entries) > 0 && qcWindow > 0

	for _, e := range entries {
		ver := "offline"
		connected := false
		if e.id == selfID {
			ver = selfVer
			connected = true
		} else if pv, ok := peerValVers[e.id]; ok {
			ver = pv
			connected = true
		}
		valCounts[ver]++
		totalStake += e.stake
		if ver == targetVer {
			upgradedVals++
			upgradedStake += e.stake
		}
		signed := qcSigned[e.id]
		if qcWindow > 0 && signed == 0 {
			allSigning = false
		}
		validators = append(validators, ValidatorFleetStatus{
			ValidatorID:     e.id.Hex(),
			Moniker:         e.moniker,
			SoftwareVersion: ver,
			StakeQTP:        monetary.FormatQTP(e.stake),
			Connected:       connected,
			RecentQCSigned:  signed,
			RecentQCWindow:  qcWindow,
		})
	}

	var upgradedPct float64
	if totalStake > 0 {
		upgradedPct = math.Round((float64(upgradedStake)*10000.0)/float64(totalStake)) / 100.0
	}
	quorumStake := zkpool.WeightedQuorumThreshold(totalStake)
	supermajority := totalStake > 0 && upgradedStake >= quorumStake
	allUpgraded := len(entries) > 0 && upgradedVals == len(entries) && (qcWindow == 0 || allSigning)

	return FleetUpgradeStatus{
		SelfVersion:        selfVer,
		TargetVersion:      targetVer,
		VersionCounts:      valCounts,
		PeerVersionCounts:  peerCounts,
		ActiveValidators:   len(entries),
		UpgradedValidators: upgradedVals,
		UpgradedStakePct:   upgradedPct,
		SupermajorityReady: supermajority,
		AllUpgraded:        allUpgraded,
		AllSigningQC:       allSigning,
		Validators:         validators,
	}
}

// compareReleaseVersion compares semantic version tags (e.g. "v0.14.0-testnet" > "v0.13.0-testnet" > "<=v0.13.0" > "dev").
func compareReleaseVersion(a, b string) int {
	pa, oka := parseSemverTuple(a)
	pb, okb := parseSemverTuple(b)
	if oka && !okb {
		return 1
	}
	if !oka && okb {
		return -1
	}
	if !oka && !okb {
		return strings.Compare(a, b)
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] > pb[i] {
				return 1
			}
			return -1
		}
	}
	// Exact semver match: prefer tagged non-legacy over "<=v..." sentinel.
	aLegacy := strings.HasPrefix(a, "<=")
	bLegacy := strings.HasPrefix(b, "<=")
	if aLegacy != bLegacy {
		if aLegacy {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}

func parseSemverTuple(s string) ([3]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<=")
	if !strings.HasPrefix(s, "v") {
		return [3]int{}, false
	}
	core := strings.TrimPrefix(s, "v")
	if idx := strings.IndexAny(core, "-+"); idx >= 0 {
		core = core[:idx]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < 3; i++ {
		v, err := strconv.Atoi(parts[i])
		if err != nil || v < 0 {
			return [3]int{}, false
		}
		out[i] = v
	}
	return out, true
}
