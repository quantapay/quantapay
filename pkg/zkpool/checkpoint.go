package zkpool

import (
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"pqpay/pkg/stark"
)

// WeakSubjectivityCheckpoint pins a trusted finalized (Height, StateRoot) anchor so a newly
// joining or syncing node rejects any Long-Range Attack fork created by old unbonded validator keys.
type WeakSubjectivityCheckpoint struct {
	Height uint64       `json:"height"`
	Root   stark.Digest `json:"root"`
}

// WeakSubjectivityStats exposes pinned Weak Subjectivity anchors for /api/status telemetry.
type WeakSubjectivityStats struct {
	Enabled         bool                         `json:"enabled"`
	Count           int                          `json:"count"`
	LatestHeight    uint64                       `json:"latest_height"`
	LatestRootShort string                       `json:"latest_root_short,omitempty"`
	Checkpoints     []WeakSubjectivityCheckpoint `json:"checkpoints,omitempty"`
}

// ParseWeakSubjectivityCheckpoints parses a comma-separated list of "height:64-hex-root" entries
// (e.g. from --weak-subjectivity-checkpoint / PQPAY_WS_CHECKPOINT).
func ParseWeakSubjectivityCheckpoints(spec string) ([]WeakSubjectivityCheckpoint, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, nil
	}
	parts := strings.Split(spec, ",")
	out := make([]WeakSubjectivityCheckpoint, 0, len(parts))
	for _, raw := range parts {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 || colon >= len(raw)-1 {
			return nil, fmt.Errorf("invalid weak subjectivity checkpoint %q (expected height:roothex)", raw)
		}
		h, err := strconv.ParseUint(strings.TrimSpace(raw[:colon]), 10, 64)
		if err != nil || h == 0 {
			return nil, fmt.Errorf("invalid checkpoint height in %q", raw)
		}
		hexStr := strings.TrimPrefix(strings.TrimSpace(raw[colon+1:]), "0x")
		rawBytes, err := hex.DecodeString(hexStr)
		if err != nil || len(rawBytes) != 32 {
			return nil, fmt.Errorf("invalid 32-byte root hex in checkpoint %q", raw)
		}
		var b32 [32]byte
		copy(b32[:], rawBytes)
		out = append(out, WeakSubjectivityCheckpoint{
			Height: h,
			Root:   digestFromRawBytes(b32),
		})
	}
	return out, nil
}

// AddWeakSubjectivityCheckpoint pins a trusted finalized (height, stateRoot) anchor on this pool.
// Any future block at `height` with a differing root, or any remote snapshot below `height`
// (or disagreeing at `height`), is rejected as a Long-Range Attack fork.
func (p *ZKPool) AddWeakSubjectivityCheckpoint(height uint64, root stark.Digest) error {
	if height == 0 {
		return fmt.Errorf("weak subjectivity checkpoint height must be > 0")
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.wsCheckpoints == nil {
		p.wsCheckpoints = make(map[uint64]stark.Digest)
	}
	if p.height == height && p.tree.Root() != root {
		return fmt.Errorf("local chain at height #%d root %s conflicts with weak subjectivity checkpoint %s",
			height, p.tree.Root().Short(), root.Short())
	}
	p.wsCheckpoints[height] = root
	return nil
}

// WeakSubjectivityStats returns pinned Weak Subjectivity checkpoint status for /api/status.
func (p *ZKPool) WeakSubjectivityStats() WeakSubjectivityStats {
	p.mu.RLock()
	defer p.mu.RUnlock()
	if len(p.wsCheckpoints) == 0 {
		return WeakSubjectivityStats{Enabled: false}
	}
	list := make([]WeakSubjectivityCheckpoint, 0, len(p.wsCheckpoints))
	for h, r := range p.wsCheckpoints {
		list = append(list, WeakSubjectivityCheckpoint{Height: h, Root: r})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Height < list[j].Height })
	latest := list[len(list)-1]
	return WeakSubjectivityStats{
		Enabled:         true,
		Count:           len(list),
		LatestHeight:    latest.Height,
		LatestRootShort: latest.Root.Short(),
		Checkpoints:     list,
	}
}

func (p *ZKPool) verifyWeakSubjectivityBlockLocked(height uint64, newRoot stark.Digest) error {
	if want, ok := p.wsCheckpoints[height]; ok && newRoot != want {
		return fmt.Errorf("weak subjectivity violation at height #%d: got root %s, pinned checkpoint requires %s (possible Long-Range Attack)",
			height, newRoot.Short(), want.Short())
	}
	return nil
}

func (p *ZKPool) verifyWeakSubjectivitySnapshotLocked(snap *PoolSnapshot) error {
	if snap == nil || len(p.wsCheckpoints) == 0 {
		return nil
	}
	for i, b := range snap.RecentBlocks {
		if b == nil {
			return fmt.Errorf("weak subjectivity violation: nil block at index %d", i)
		}
		if i > 0 {
			prev := snap.RecentBlocks[i-1]
			if b.Height != prev.Height+1 || b.ParentRoot != prev.NewRoot {
				return fmt.Errorf("weak subjectivity violation: non-contiguous block #%d in snapshot", b.Height)
			}
		}
	}
	for h, want := range p.wsCheckpoints {
		if snap.Height < h {
			return fmt.Errorf("weak subjectivity violation: remote snapshot height #%d is below pinned checkpoint #%d (possible Long-Range Attack)",
				snap.Height, h)
		}
		if snap.Height == h && snap.StateRoot != want {
			return fmt.Errorf("weak subjectivity violation: remote snapshot root %s != pinned checkpoint %s at height #%d",
				snap.StateRoot.Short(), want.Short(), h)
		}
		if snap.Height > h {
			found := false
			for _, b := range snap.RecentBlocks {
				if b != nil && b.Height == h {
					found = true
					if b.NewRoot != want {
						return fmt.Errorf("weak subjectivity violation: remote snapshot block #%d root %s != pinned checkpoint %s",
							h, b.NewRoot.Short(), want.Short())
					}
					break
				}
			}
			if !found {
				return fmt.Errorf("weak subjectivity violation: remote snapshot height #%d exceeds pinned checkpoint #%d without proving checkpoint block in RecentBlocks",
					snap.Height, h)
			}
		}
	}
	return nil
}
