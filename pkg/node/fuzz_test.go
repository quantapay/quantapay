package node

import (
	"encoding/binary"
	"math/bits"
	"testing"
)

func FuzzFeeMarketObserveBlock(f *testing.F) {
	f.Add(uint64(1000), 512, []byte{0, 1, 255, 128, 255, 0})
	f.Add(uint64(1)<<60, 256, []byte{255, 255, 255, 255})
	f.Add(^uint64(0), 10, []byte{255, 0, 10})
	f.Add(^uint64(0)/100+1, 2, []byte{255, 255, 0})
	f.Add(uint64(0), -1, []byte{1, 2, 3})

	f.Fuzz(func(t *testing.T, baseMinFee uint64, maxBlockTxs int, seq []byte) {
		if len(seq) > 64 {
			return
		}
		fm := newFeeMarketState(baseMinFee, maxBlockTxs)
		for i := 0; i < len(seq); i++ {
			var blockTxs int
			if i+4 <= len(seq) && (seq[i]&1) == 1 {
				blockTxs = int(int32(binary.LittleEndian.Uint32(seq[i : i+4])))
			} else {
				blockTxs = int(seq[i]) * 4
			}
			fee := fm.ObserveBlock(blockTxs, baseMinFee)
			eff := fm.EffectiveMinFee(baseMinFee)
			if eff < baseMinFee {
				t.Fatalf("EffectiveMinFee %d < baseMinFee %d", eff, baseMinFee)
			}
			if baseMinFee > 0 {
				hi, lo := bits.Mul64(baseMinFee, maxFeeMultiplier)
				wantMax := lo
				if hi != 0 {
					wantMax = ^uint64(0)
				}
				if fee > wantMax {
					t.Fatalf("ObserveBlock returned fee %d > maxFee %d (base=%d)", fee, wantMax, baseMinFee)
				}
			}
			_ = fm.Stats(baseMinFee)
		}
	})
}
