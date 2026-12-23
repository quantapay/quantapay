// Package contracts implements pqpay's deterministic, gas-bounded Note-Predicate
// smart contract VM and post-quantum contract templates (Timelock, M-of-N ML-DSA
// Multisig, HTLC Atomic Swaps, 2-of-3 Marketplace Escrow, and Covenant Vaults).
//
// Because predicates live inside shielded note commitments (Hash(Program)) and
// execute statelessly against each transaction's inputs/outputs, smart contracts
// preserve full conflict-free parallel execution and hide unspent contract logic.
package contracts

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"pqpay/pkg/pqcrypto"
)

const (
	// MaxProgramBytes bounds bytecode size to prevent DoS.
	MaxProgramBytes = 4096

	// MaxGas strictly bounds VM execution cost (guarantees sub-millisecond termination).
	MaxGas uint64 = 10_000

	// MaxStackDepth prevents stack exhaustion attacks.
	MaxStackDepth = 64

	// MaxBranchDepth bounds nested OpIf blocks.
	MaxBranchDepth = 16
)

// OpCode defines deterministic, non-looping Note-Predicate VM instructions.
type OpCode byte

const (
	OpPushBytes         OpCode = 0x01 // [len:u16][bytes...] -> pushes raw slice
	OpPushU64           OpCode = 0x02 // [val:u64] -> pushes 8-byte little-endian uint64
	OpPushWitness       OpCode = 0x03 // [idx:u16] -> pushes Witness.StackItems[idx]
	OpDup               OpCode = 0x10 // a -> a, a
	OpDrop              OpCode = 0x11 // a ->
	OpSwap              OpCode = 0x12 // a, b -> b, a
	OpEqual             OpCode = 0x20 // a, b -> 1 or 0
	OpEqualVerify       OpCode = 0x21 // a, b -> fails if a != b
	OpAddU64            OpCode = 0x22 // a, b -> a+b (overflow-checked)
	OpSubU64            OpCode = 0x23 // a, b -> a-b (underflow-checked)
	OpGTEU64            OpCode = 0x24 // a, b -> 1 if a >= b else 0
	OpSHA3              OpCode = 0x30 // x -> SHA3-256(x) (domain-separated)
	OpSHA256            OpCode = 0x31 // x -> standard NIST SHA-256(x) (EVM/Solidity sha256, Bitcoin & Zcash HTLC compatible)
	OpEd25519PubCheck   OpCode = 0x32 // scalar32 -> canonical 32-byte Ed25519 point scalar32*B (Monero XMR split-key atomic swaps)
	OpCheckHeightGTE    OpCode = 0x40 // minHeight -> 1 if ctx.BlockHeight >= minHeight else 0
	OpCheckSigMLDSA     OpCode = 0x41 // sigIdx, pkHash -> 1 if Witness.Signatures[sigIdx] is valid ML-DSA-87 for pkHash over ctx.SigHash
	OpCheckMultiSig     OpCode = 0x42 // pkHash_0..pkHash_{N-1}, N, M -> 1 if >= M distinct valid ML-DSA-87 witness sigs match the N pubkey hashes
	OpCheckOutputMin    OpCode = 0x43 // recipientPKHashOrOwner, assetID, minVal -> 1 if sum of tx outputs matching (assetID, recipient) >= minVal
	OpCheckAppDataHash  OpCode = 0x44 // expectedHash -> 1 if ctx.AppDataHash == expectedHash
	OpIf                OpCode = 0x50 // cond -> enters branch if cond != 0
	OpElse              OpCode = 0x51 // flips branch
	OpEndIf             OpCode = 0x52 // closes branch
	OpVerify            OpCode = 0x53 // cond -> fails if cond == 0
	OpReturnTrue        OpCode = 0x60 // halts immediately with success
	OpReturnFalse       OpCode = 0x61 // halts immediately with failure
)

// Program wraps deterministic Note-Predicate VM bytecode.
type Program struct {
	Version  uint8  `json:"version"`
	Bytecode []byte `json:"bytecode"`
}

// Hash computes the canonical 32-byte PredicateHash committed inside a shielded note.
func (p *Program) Hash() pqcrypto.Hash {
	if p == nil || len(p.Bytecode) == 0 {
		return pqcrypto.Hash{}
	}
	return pqcrypto.HashDomain("pqpay.predicate.v1", []byte{p.Version}, p.Bytecode)
}

// Witness carries caller-supplied arguments and post-quantum signatures needed to satisfy a Program.
type Witness struct {
	StackItems [][]byte                      `json:"stack_items,omitempty"`
	Signatures []*pqcrypto.SignatureEnvelope `json:"signatures,omitempty"`
}

// OutputSummary exposes minimal verifiable output attributes for covenant opcodes.
type OutputSummary struct {
	AssetID      pqcrypto.Hash
	Value        uint64
	StealthOwner pqcrypto.Hash
	AppDataHash  pqcrypto.Hash
}

// EvalContext provides immutable transaction & chain context to a Note-Predicate execution.
type EvalContext struct {
	BlockHeight uint64
	SigHash     pqcrypto.Hash
	AppDataHash pqcrypto.Hash
	Outputs     []OutputSummary
}

// ExecResult records deterministic VM execution outcome and gas consumed.
type ExecResult struct {
	Passed  bool
	GasUsed uint64
}

// Execute runs prog deterministically against witness and ctx with strict gas & stack bounds.
func Execute(prog *Program, witness *Witness, ctx EvalContext) (ExecResult, error) {
	if prog == nil || len(prog.Bytecode) == 0 {
		return ExecResult{}, errors.New("empty predicate program")
	}
	if prog.Version != 1 {
		return ExecResult{}, fmt.Errorf("unsupported predicate version: %d", prog.Version)
	}
	if len(prog.Bytecode) > MaxProgramBytes {
		return ExecResult{}, fmt.Errorf("program exceeds %d bytes", MaxProgramBytes)
	}
	if witness == nil {
		witness = &Witness{}
	}

	code := prog.Bytecode
	pc := 0
	var gas uint64
	stack := make([][]byte, 0, 16)

	// Each entry tracks (parentExecuting, thisBranchExecuting, seenElse).
	type branchFrame struct {
		parentExec bool
		exec       bool
		seenElse   bool
	}
	branches := make([]branchFrame, 0, MaxBranchDepth)
	executing := func() bool {
		if len(branches) == 0 {
			return true
		}
		return branches[len(branches)-1].exec
	}

	charge := func(cost uint64) error {
		gas += cost
		if gas > MaxGas {
			return fmt.Errorf("predicate out of gas (%d > %d)", gas, MaxGas)
		}
		return nil
	}
	push := func(v []byte) error {
		if len(stack) >= MaxStackDepth {
			return errors.New("predicate stack overflow")
		}
		cp := make([]byte, len(v))
		copy(cp, v)
		stack = append(stack, cp)
		return nil
	}
	pushU64 := func(v uint64) error {
		var b [8]byte
		binary.LittleEndian.PutUint64(b[:], v)
		return push(b[:])
	}
	pushBool := func(ok bool) error {
		if ok {
			return pushU64(1)
		}
		return pushU64(0)
	}
	pop := func() ([]byte, error) {
		if len(stack) == 0 {
			return nil, errors.New("predicate stack underflow")
		}
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		return top, nil
	}
	popU64 := func() (uint64, error) {
		b, err := pop()
		if err != nil {
			return 0, err
		}
		if len(b) != 8 {
			return 0, fmt.Errorf("expected 8-byte uint64 on stack, got %d bytes", len(b))
		}
		return binary.LittleEndian.Uint64(b), nil
	}
	isTruthy := func(b []byte) bool {
		for _, x := range b {
			if x != 0 {
				return true
			}
		}
		return false
	}

	// Cache verified witness signatures by index so repeated checks don't re-verify ML-DSA.
	verifiedSig := make(map[int]pqcrypto.Hash)
	verifyWitnessSig := func(sigIdx int) (pqcrypto.Hash, error) {
		if pkHash, ok := verifiedSig[sigIdx]; ok {
			return pkHash, nil
		}
		if sigIdx < 0 || sigIdx >= len(witness.Signatures) {
			return pqcrypto.Hash{}, fmt.Errorf("witness signature index %d out of bounds", sigIdx)
		}
		env := witness.Signatures[sigIdx]
		if env == nil || env.Alg != pqcrypto.SigAlgMLDSA87 {
			return pqcrypto.Hash{}, errors.New("predicate requires ML-DSA-87 signature")
		}
		if err := pqcrypto.VerifyMessage(env, pqcrypto.CtxSpendAuth, ctx.SigHash[:]); err != nil {
			return pqcrypto.Hash{}, err
		}
		pkHash := pqcrypto.PubKeyHash(env)
		verifiedSig[sigIdx] = pkHash
		return pkHash, nil
	}

	for pc < len(code) {
		op := OpCode(code[pc])
		pc++

		// Control-flow opcodes must always be parsed even inside inactive branches.
		switch op {
		case OpIf:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(branches) >= MaxBranchDepth {
				return ExecResult{GasUsed: gas}, errors.New("predicate branch nesting too deep")
			}
			parent := executing()
			cond := false
			if parent {
				top, err := pop()
				if err != nil {
					return ExecResult{GasUsed: gas}, err
				}
				cond = isTruthy(top)
			}
			branches = append(branches, branchFrame{parentExec: parent, exec: parent && cond})
			continue

		case OpElse:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(branches) == 0 {
				return ExecResult{GasUsed: gas}, errors.New("unmatched OpElse")
			}
			top := &branches[len(branches)-1]
			if top.seenElse {
				return ExecResult{GasUsed: gas}, errors.New("duplicate OpElse in same branch")
			}
			top.seenElse = true
			top.exec = top.parentExec && !top.exec
			continue

		case OpEndIf:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(branches) == 0 {
				return ExecResult{GasUsed: gas}, errors.New("unmatched OpEndIf")
			}
			branches = branches[:len(branches)-1]
			continue
		}

		// Skip immediate operands cleanly when inside an untaken branch.
		if !executing() {
			switch op {
			case OpPushBytes:
				if pc+2 > len(code) {
					return ExecResult{GasUsed: gas}, errors.New("truncated OpPushBytes length")
				}
				n := int(binary.LittleEndian.Uint16(code[pc : pc+2]))
				pc += 2
				if pc+n > len(code) {
					return ExecResult{GasUsed: gas}, errors.New("truncated OpPushBytes data")
				}
				pc += n
			case OpPushU64:
				if pc+8 > len(code) {
					return ExecResult{GasUsed: gas}, errors.New("truncated OpPushU64")
				}
				pc += 8
			case OpPushWitness:
				if pc+2 > len(code) {
					return ExecResult{GasUsed: gas}, errors.New("truncated OpPushWitness")
				}
				pc += 2
			}
			continue
		}

		switch op {
		case OpPushBytes:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if pc+2 > len(code) {
				return ExecResult{GasUsed: gas}, errors.New("truncated OpPushBytes length")
			}
			n := int(binary.LittleEndian.Uint16(code[pc : pc+2]))
			pc += 2
			if pc+n > len(code) {
				return ExecResult{GasUsed: gas}, errors.New("truncated OpPushBytes data")
			}
			if err := push(code[pc : pc+n]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			pc += n

		case OpPushU64:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if pc+8 > len(code) {
				return ExecResult{GasUsed: gas}, errors.New("truncated OpPushU64")
			}
			if err := push(code[pc : pc+8]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			pc += 8

		case OpPushWitness:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if pc+2 > len(code) {
				return ExecResult{GasUsed: gas}, errors.New("truncated OpPushWitness")
			}
			idx := int(binary.LittleEndian.Uint16(code[pc : pc+2]))
			pc += 2
			if idx >= len(witness.StackItems) {
				return ExecResult{GasUsed: gas}, fmt.Errorf("witness stack item %d missing", idx)
			}
			if err := push(witness.StackItems[idx]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpDup:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(stack) == 0 {
				return ExecResult{GasUsed: gas}, errors.New("OpDup on empty stack")
			}
			if err := push(stack[len(stack)-1]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpDrop:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if _, err := pop(); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpSwap:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(stack) < 2 {
				return ExecResult{GasUsed: gas}, errors.New("OpSwap requires 2 stack items")
			}
			stack[len(stack)-1], stack[len(stack)-2] = stack[len(stack)-2], stack[len(stack)-1]

		case OpEqual:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			b, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			a, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if err := pushBool(bytes.Equal(a, b)); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpEqualVerify:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			b, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			a, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if !bytes.Equal(a, b) {
				return ExecResult{Passed: false, GasUsed: gas}, errors.New("OpEqualVerify failed")
			}

		case OpAddU64:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			b, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			a, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			sum, carry := bits.Add64(a, b, 0)
			if carry != 0 {
				return ExecResult{GasUsed: gas}, errors.New("OpAddU64 overflow")
			}
			if err := pushU64(sum); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpSubU64:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			b, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			a, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			diff, borrow := bits.Sub64(a, b, 0)
			if borrow != 0 {
				return ExecResult{GasUsed: gas}, errors.New("OpSubU64 underflow")
			}
			if err := pushU64(diff); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpGTEU64:
			if err := charge(2); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			b, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			a, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if err := pushBool(a >= b); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpSHA3:
			if err := charge(15); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			data, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			digest := pqcrypto.HashDomain("pqpay.htlc.sha3.v1", data)
			if err := push(digest[:]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpSHA256:
			if err := charge(15); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			data, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			digest := sha256.Sum256(data)
			if err := push(digest[:]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpEd25519PubCheck:
			if err := charge(400); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			scalar, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			pub, err := pqcrypto.Ed25519ScalarBaseMult(scalar)
			if err != nil {
				return ExecResult{Passed: false, GasUsed: gas}, fmt.Errorf("OpEd25519PubCheck failed: %w", err)
			}
			if err := push(pub[:]); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpCheckHeightGTE:
			if err := charge(3); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			minHeight, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if err := pushBool(ctx.BlockHeight >= minHeight); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpCheckSigMLDSA:
			if err := charge(200); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			pkHashBytes, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			sigIdxU64, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(pkHashBytes) != 32 {
				return ExecResult{GasUsed: gas}, errors.New("OpCheckSigMLDSA expects 32-byte pkHash")
			}
			var wantPK pqcrypto.Hash
			copy(wantPK[:], pkHashBytes)

			var gotPK pqcrypto.Hash
			if sigIdxU64 >= uint64(len(witness.Signatures)) {
				err = errors.New("signature index out of range")
			} else {
				gotPK, err = verifyWitnessSig(int(sigIdxU64))
			}
			if err != nil || gotPK != wantPK {
				if err := pushBool(false); err != nil {
					return ExecResult{GasUsed: gas}, err
				}
			} else {
				if err := pushBool(true); err != nil {
					return ExecResult{GasUsed: gas}, err
				}
			}

		case OpCheckMultiSig:
			m, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			n, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if m == 0 || n == 0 || m > n || n > 16 {
				return ExecResult{GasUsed: gas}, fmt.Errorf("invalid multisig threshold %d-of-%d", m, n)
			}
			if err := charge(50 + 200*uint64(len(witness.Signatures))); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

			allowed := make(map[pqcrypto.Hash]struct{}, n)
			for i := uint64(0); i < n; i++ {
				pkb, err := pop()
				if err != nil {
					return ExecResult{GasUsed: gas}, err
				}
				if len(pkb) != 32 {
					return ExecResult{GasUsed: gas}, errors.New("OpCheckMultiSig expects 32-byte pkHashes")
				}
				var h pqcrypto.Hash
				copy(h[:], pkb)
				allowed[h] = struct{}{}
			}

			// Count distinct authorized signers across witness signatures (blocks duplicate-sig replay).
			matchedSigners := make(map[pqcrypto.Hash]struct{}, m)
			for idx := range witness.Signatures {
				pkHash, err := verifyWitnessSig(idx)
				if err != nil {
					continue
				}
				if _, ok := allowed[pkHash]; ok {
					matchedSigners[pkHash] = struct{}{}
				}
			}
			if err := pushBool(uint64(len(matchedSigners)) >= m); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpCheckOutputMin:
			if err := charge(25); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			minVal, err := popU64()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			assetBytes, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			tagBytes, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if len(assetBytes) != 32 || len(tagBytes) != 32 {
				return ExecResult{GasUsed: gas}, errors.New("OpCheckOutputMin expects 32-byte assetID and target hash")
			}
			var wantAsset, wantTag pqcrypto.Hash
			copy(wantAsset[:], assetBytes)
			copy(wantTag[:], tagBytes)

			// Match outputs paying the target covenant AppDataHash (or exact StealthOwner).
			var matchedSum uint64
			for _, o := range ctx.Outputs {
				if o.AssetID == wantAsset && (o.AppDataHash == wantTag || o.StealthOwner == wantTag) {
					var carry uint64
					matchedSum, carry = bits.Add64(matchedSum, o.Value, 0)
					if carry != 0 {
						matchedSum = ^uint64(0)
					}
				}
			}
			if err := pushBool(matchedSum >= minVal); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpCheckAppDataHash:
			if err := charge(5); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			want, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if err := pushBool(bytes.Equal(want, ctx.AppDataHash[:])); err != nil {
				return ExecResult{GasUsed: gas}, err
			}

		case OpVerify:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			top, err := pop()
			if err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			if !isTruthy(top) {
				return ExecResult{Passed: false, GasUsed: gas}, errors.New("OpVerify failed")
			}

		case OpReturnTrue:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			return ExecResult{Passed: true, GasUsed: gas}, nil

		case OpReturnFalse:
			if err := charge(1); err != nil {
				return ExecResult{GasUsed: gas}, err
			}
			return ExecResult{Passed: false, GasUsed: gas}, errors.New("predicate returned false")

		default:
			return ExecResult{GasUsed: gas}, fmt.Errorf("unknown opcode 0x%02x", byte(op))
		}
	}

	if len(branches) != 0 {
		return ExecResult{GasUsed: gas}, errors.New("unclosed OpIf block")
	}
	if len(stack) == 0 {
		return ExecResult{Passed: false, GasUsed: gas}, errors.New("predicate ended with empty stack")
	}
	passed := isTruthy(stack[len(stack)-1])
	if !passed {
		return ExecResult{Passed: false, GasUsed: gas}, errors.New("predicate evaluated to false")
	}
	return ExecResult{Passed: true, GasUsed: gas}, nil
}
