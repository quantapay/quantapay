package zkpool

import (
	"crypto/mlkem"
	"crypto/sha3"
	"encoding/binary"
	"errors"
	"fmt"

	"pqpay/pkg/pqcrypto"
	"pqpay/pkg/stark"
)

// CanonicalFounderAddress is the consensus-enforced Epoch-0 (Years 0-4) Zcash-style
// Founders' Stream destination (20% of Epoch-0 block subsidy = exact 2,100,000 QTP / 10%
// of the 21,000,000 QTP hard cap, permanently 0% from Epoch 1 onward).
// Because every spend uses a Goldilocks zk-STARK with a secret SpendKey nullifier,
// publicly verifying the incoming Founder coinbase commitment leaks zero spend privacy.
const CanonicalFounderAddress = "qtpzk189a734d2f5514d282f53750089785f778bb6748da88c18e67acf4a601af9c0ae4cc9acc97242cac21df2851222364af4d9578ef84e2e5451bec557a38a9b6c020c18bbb6a8d83d1ca3794fe798714067bdfc10914bb188f360f4c9256fe234b861379a2aa5c49bb6c37c33be217f8cccbc68506ba100d08a41ad4a46210c6574721339b21bbc1cb48e982ca8e924b4dc292173fa12089059afea64a5846c11d6232ac3a2a3eb7fb5e34813254be6b90411d95cd83abd8649b6a7c244a32636a19a5518467b76a36cddd0934aa4bbd9b3377aa6bab0007f87154f512794ee11b57f8b75be62958fc4a8ce216ec6683bc89abbb6d60fbc6bb8d8eac861b516262ac6fb4316767386382891c9a5b2e44a47daf13f876206c37c03e1d428256c5f8db40f5e6711a78813f6e0cde1f70e9637369a47a2eec11f9366ce7e770519432948d51bb2858cf8a96100aa2fd22cc1a43256259477be3069df55b34c90153080a27ed79fce3a2bcfa91c72b5a704e3222e740f1217bd3a762a7e22211f9b6351e74099bc85d77c2cdad1addbb69857848fbd75c14a39957202564b57829e49a12e620cde9b9bea393fd0514a0c70252374580dcc9bb0291d2b85631918713a940048d37712b323344aa3db29114869b9ed969c3a80882ba7963fb5b1c7b93db5c88fd675045bd27d63266c6b1961c82517092a889c127e4df89cb8dc7e89474f28f13b1fcb14f1cb491b2b0d9d93482cec500f9b795c589bbea266b392cad930779853325bf528e1c76d0df940c2c42d0ec96a5d470008d5411da905dae671ba4384953a868af5498b79c5b19a66e0720c948483aca5288e907fd7e0450c2c54c2397bac050ad14a9f98990fcb32638669add66b5a45ac3cd417758ffb3ab9fc3848a8412882c199fa91cb055ecdd569eb2ccc360aac3d487d7846c59d434ca4903159a612290c7f5e3a851084cd7872624c428694f58f680698c01a89c0b8ad4fe956f7770f8b35ba7ad873f1e602e4fa5eddb28a1a10747a484e364777e1986c16a621efd4873c8748196869feca9f8f82b738b48adb464317255ac16a7cef14c031160da1e6cae42274f921767b64ab3999624bca876e019e67613fd46cc6de324da21a617d35ae5b07b9bd3293de878bc559403cc0973fb84ad91560b615a440e14b9dd8c970110a62b81395726146079baab96ecdf8873f490bebdb32bee2b05583989869c677c9c547e6029a7c59c5b24d87304d0f7794f9347cd2e372490a971b2c8d62c198c7d760cc90b73928350fa3206bb17db058803f0ca9d048c8fe124caec1ba98da17ef651ffae30242ec60e9c72cbbfb12d9f547a841967e12497e7baa0d4015cee408f8c5b07f5b1373016a364a8cf6e61550211f16f02fbef2869b70549e92bd02f40b9afabdcebb66d3b9294307275199b55fda52aa9b8dc64597ca596436e227e9d8c967a53be4029af487a95265cb03a356fc9244ecb5208d5b91db519c41626e4f664836a01002f44e2dd87895a055d06c7c77a42a920206b685160bcbb83c55c4b400bd9cfa2fbd23480de9bfd35ca6a936a3c2c051f8785ff8314e7511916ea82f9ed420529cb0bbf0301697456c2b0ad737a6687a87e46bccf1241abea8b3c64acda8a3397179281e138ddcba2a92aac99b5b35975accc4431e8d59af7b727516b9a3b38a2733e856cab548d0ab51dc4650380a8342502ef74652c65416832cae3f27068151a19b190ef2923da7f9614b260738eb86c8cb49aed3528ea80cd8b07c48cc1b3c32a3c83409c518b8951c9a7aba76181195167c6d409226f1f83e6e15b89c39730f793be99a9009db6c4fb01955cc50788a7e951756a7f657eb7194a812b6abbb88e2fb2012615c3d9445dfa96ec95235cff814f4538ffe2966bed8b7f1e04fdfa90b1f211b3aa420c83a3abe0066830c9bc12b66edaa36f1181f98f7b2b9171a3fc9bde8d807fe26bb21fa2d69f7b03273b5572a815a35bf3e409534d8577e06b0892467aac467c764a821e0305a860145f69246a30ef5db3ca3f546a5a65e209504c72b4636025b1819b319d5c4e8129f32576754c8a7477a59c6fc03f427a8e4f0ce01aa6c2b1a7b2b60244caa4514a80685a0cbebea9050ec9e4e91543c5644a6844b00fcb00215a5a3d22162357105d4626bb5526ca85f896c7b8d3ca35ac60883da3cb4a78227a463ab98236c2e462a13bbffe2bb6bd1f03bae16e091dd50f617b93c41ea7544e8d78132a6973f2f45"

// DeterministicFounderBlinding derives two canonical Goldilocks field elements from the
// block height and parent Merkle root. Using deterministic coinbase blinding lets every
// validator verify in O(1) that FounderOutput commits to (exact Epoch-0 subsidy, canonical
// Founder OwnerPK) — preventing any malicious proposer from diverting or skipping the stream —
// while the Founder's secret SpendKey nullifier preserves full zk-STARK spend privacy.
func DeterministicFounderBlinding(height uint64, parentRoot stark.Digest) [2]stark.Elem {
	pr := parentRoot.Bytes()
	var out [2]stark.Elem
	var ctr uint32
	for slot := 0; slot < 2; {
		h := sha3.New256()
		h.Write([]byte("pqpay.founder.coinbase.blinding.v1"))
		var buf [12]byte
		binary.LittleEndian.PutUint64(buf[0:8], height)
		binary.LittleEndian.PutUint32(buf[8:12], ctr)
		h.Write(buf[:])
		h.Write(pr[:])
		var sum [32]byte
		h.Sum(sum[:0])
		v := binary.LittleEndian.Uint64(sum[0:8])
		ctr++
		if v < stark.ModP {
			out[slot] = stark.Elem(v)
			slot++
		}
	}
	return out
}

// FounderAddress returns the pool's configured canonical Founder ZKAddress (may be nil in unit tests).
func (p *ZKPool) FounderAddress() *ZKAddress {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.founderAddr
}

// verifyFounderOutputLocked cryptographically enforces that every Epoch-0 block pays the
// exact Founders' Stream subsidy to the pool's canonical Founder OwnerPK, and rejects any
// founder payout once Epoch 1 (or the 2.1M QTP founder cap) is reached.
func (p *ZKPool) verifyFounderOutputLocked(b *ZKBlock) error {
	_, expectedFndSub := p.policy.BlockSubsidySplit(b.Height, p.totalMinted, p.founderMinted)
	if p.founderAddr == nil {
		// Unconfigured founder address (unit tests without founder stream): allow 0 payout.
		if b.FounderPay == 0 && b.FounderOutput != nil {
			return errors.New("consensus violation: unexpected founder output when founder payout is 0")
		}
		return nil
	}

	if expectedFndSub == 0 {
		if b.FounderPay != 0 || b.FounderOutput != nil {
			return errors.New("consensus violation: founder payout forbidden after Epoch-0 / 2.1M cap")
		}
		return nil
	}

	if b.FounderPay != expectedFndSub {
		return fmt.Errorf("consensus violation: founder payout %d != required Epoch-0 subsidy %d", b.FounderPay, expectedFndSub)
	}
	if b.FounderOutput == nil {
		return errors.New("consensus violation: missing mandatory Epoch-0 founder output")
	}
	enc := b.FounderOutput.Encrypted
	if enc == nil || enc.KEMAlg != pqcrypto.KEMAlgMLKEM1024 || len(enc.KEMCiphertext) != mlkem.CiphertextSize1024 || len(enc.Ciphertext) < 26 {
		return errors.New("consensus violation: malformed ML-KEM-1024 encrypted founder note")
	}
	wantBlinding := DeterministicFounderBlinding(b.Height, b.ParentRoot)
	wantCM := stark.PoseidonNoteCommitment(stark.NewElem(expectedFndSub), stark.Zero, wantBlinding, p.founderAddr.OwnerPK)
	if b.FounderOutput.Commitment != wantCM {
		return errors.New("consensus violation: founder output commitment does not pay canonical Founder address")
	}
	return nil
}
