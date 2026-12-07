# QuantaPay Cross-Chain EVM HTLC (`QuantaPayHTLC.sol`)

Trustless, zero-bridge, zero-admin **Hash Time-Locked Contract (HTLC)** for atomic **QTP ⇄ USDC / USDT** swaps between **QuantaPay** and any EVM chain (**Base, Arbitrum, Polygon, Optimism, Ethereum**).

## Why NIST SHA-256 (`OpSHA256`)?

- Ethereum's `keccak256` uses pre-NIST padding (`0x01`), whereas NIST FIPS 202 `SHA3-256` uses `0x06`.
- **NIST `SHA-256`** (`sha256(abi.encodePacked(preimage))` via EVM precompile `0x02` at 60 gas) is **byte-for-byte identical** to QuantaPay's `contracts.OpSHA256 (0x31)` and Bitcoin's `OP_SHA256`, while offering **128-bit post-quantum preimage security** against Grover's algorithm.
- Built-in low-level SafeERC20 wrappers support both standard **USDC** and non-standard void-returning **Ethereum Mainnet USDT**.

## Official Stablecoin Token Addresses

| Chain | Chain ID | Asset | Official Contract Address | Decimals |
| :--- | :--- | :--- | :--- | :--- |
| **Base** *(lowest fees)* | `8453` | **USDC** | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `6` |
| **Arbitrum One** | `42161` | **USDC** | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | `6` |
| **Arbitrum One** | `42161` | **USDT** | `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` | `6` |
| **Polygon PoS** | `137` | **USDC** | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` | `6` |
| **Polygon PoS** | `137` | **USDT** | `0xc2132D05D31c914a87C6611C10748AEb04B58e8F` | `6` |
| **Ethereum Mainnet** | `1` | **USDC** | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | `6` |
| **Ethereum Mainnet** | `1` | **USDT** | `0xdAC17F958D2ee523a2206206994597C13D831ec7` | `6` |
| **Base Sepolia** *(testnet)* | `84532` | **USDC** | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `6` |

## 1-Minute Deployment (Remix or Foundry)

`QuantaPayHTLC.sol` has **zero external dependencies** and **zero constructor arguments**.

### Option A — Remix IDE (Browser + MetaMask)
1. Open [remix.ethereum.org](https://remix.ethereum.org), create `QuantaPayHTLC.sol`, and paste this contract.
2. Compile with Solidity **0.8.24** (`Optimizer: 200 runs`).
3. Switch Environment to **Injected Provider - MetaMask** (e.g. Base Sepolia or Base) and click **Deploy**.
4. Paste the deployed `0x...` address into `wallet.quantapay.org` → **Swap (USDC/USDT)** tab.

### Option B — Foundry (`forge`)
```bash
forge create contracts/evm/QuantaPayHTLC.sol:QuantaPayHTLC \
  --rpc-url https://sepolia.base.org \
  --private-key "$DEPLOYER_KEY" \
  --verify
```

## Safe Asymmetric Timelock Protocol

Never set both chains to the same refund timeout! Always keep a **2x safety margin**:

1. **Alice (QTP → USDC/USDT)** generates a secret 32-byte `preimage` and computes `hashLock = SHA-256(preimage)`.
2. **Alice** locks `QTP` on QuantaPay with `refund_height = current_height + 240` (~2 hours at 30s blocks).
3. **Bob (USDC/USDT → QTP)** verifies Alice's QuantaPay HTLC (`GET /api/swaps`) and calls `QuantaPayHTLC.lock(...)` on Base/Arbitrum/Ethereum with `refundTime = now + 3600` (1 hour).
4. **Alice** verifies Bob's EVM lock (`swaps(swapId)` / `swapByHashLock(hashLock)`) and calls `QuantaPayHTLC.claim(swapId, preimage)` to receive USDC/USDT. This permanently reveals `preimage` on-chain!
5. **Bob** reads the revealed `preimage` from the EVM `SwapClaimed` event (or `swaps(swapId).preimage`) and claims Alice's `QTP` via `POST /api/swaps/claim` (verified by QuantaPay's `OpSHA256` contracts VM) well before `refund_height`.
6. **If either side walks away**, both sides independently recover 100% of their funds after their respective timelocks expire — zero bridges, zero custodians, zero counterparty trust.
