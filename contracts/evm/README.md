# QuantaPay Unstoppable Cross-Chain EVM HTLC Contracts

Trustless, zero-bridge, zero-admin **Hash Time-Locked Contracts (HTLC)** for atomic **QTP (pure L1) ⇄ ETH / LUSD / DAI / USDC / USDT / EURC** swaps across external EVM L1/L2 rails (**Base, Arbitrum, Polygon, Optimism, and Ethereum**). QuantaPay itself remains 100% pure L1.

## Two Deployment Modes (Choose Your Censorship-Resistance Level)

| Contract | How It Works | Best For |
| :--- | :--- | :--- |
| **[`QuantaPayEphemeralEscrow.sol`](QuantaPayEphemeralEscrow.sol)** *(Recommended)* | **EIP-1167 `CREATE2` Per-Swap Factory:** deploys a brand-new unique 45-byte minimal escrow address for **every single swap** (~55k gas, <\$0.01 on external Ethereum L2s such as Base/Arbitrum). Tokens move directly from sender to that one-time address and never pool in a static contract. Includes terms-bound `lookupEscrowByTerms` and `MIN_REFUND_DELAY = 30 minutes`. | **Eliminates shared pool blacklisting** — pair with Tier-1 unfreezable assets (`ETH`, `LUSD`, `DAI`, `XMR`, `BTC`) for full issuer-freeze resistance. |
| **[`QuantaPayHTLC.sol`](QuantaPayHTLC.sol)** | Single immutable contract supporting both **native ETH/POL (`lockETH`)** and **any ERC-20 (`lock`)** including void-returning Ethereum Mainnet USDT. | Simplest 1-contract deployment & testing. |

## Why NIST SHA-256 (`OpSHA256`)?

- **NIST `SHA-256`** (`sha256(abi.encodePacked(preimage))` via EVM precompile `0x02` at 60 gas) is **byte-for-byte identical** to QuantaPay's `contracts.OpSHA256 (0x31)` AND **Bitcoin `OP_SHA256` (BIP-199)**, with 128-bit post-quantum preimage security.

## Official Asset Addresses (Unfreezable Assets First!)

### Tier 1 — Zero Issuer Blacklist Key (Uncensorable)

| Chain | Chain ID | Asset | Contract Address | Decimals | Blacklist Key? |
| :--- | :--- | :--- | :--- | :---: | :---: |
| **Any EVM Chain** | All | **Native `ETH` / `POL`** | `0x0000000000000000000000000000000000000000` (`lockETH` / `deployETHEscrow`) | `18` | **None** |
| **Ethereum** | `1` | **`LUSD`** *(Liquity)* | `0x5f98805a4e8be255a32880fdec7f6728c6568ba0` | `18` | **None (immutable)** |
| **Arbitrum One** | `42161` | **`LUSD`** | `0x93b346b6BC2548dA6A1E7d98E9a421B42541425b` | `18` | **None** |
| **Base** | `8453` | **`LUSD`** | `0x3685e100f7f3e8f819077227e85c2b2914786b8c` | `18` | **None** |
| **Polygon PoS** | `137` | **`LUSD`** | `0x230efC8f9B16C824b23C13715dfFdcF87034B36A` | `18` | **None** |
| **Ethereum** | `1` | **`DAI`** | `0x6B175474E89094C44Da98b954EedeAC495271d0F` | `18` | **None** |
| **Base** | `8453` | **`DAI`** | `0x50c5725949A6F0c72E6C4a641F24049A917DB0Cb` | `18` | **None** |
| **Arbitrum One** | `42161` | **`DAI`** | `0xDA10009cBd5D07dd0CeCc66161FC93D7c9000da1` | `18` | **None** |
| **Polygon PoS** | `137` | **`DAI`** | `0x8f3Cf7ad23Cd3CaDbD9735AFf958023239c6A063` | `18` | **None** |

### Tier 2 — Major Fiat Stablecoins (`USDC` / `USDT` / `EURC` EU MiCA)

| Chain | Chain ID | Asset | Contract Address | Decimals |
| :--- | :--- | :--- | :--- | :---: |
| **Base** *(lowest fees)* | `8453` | **USDC** | `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `6` |
| **Base** *(EU MiCA)* | `8453` | **EURC** *(Circle)* | `0x60a3E35Cc302bFA44Cb288Bc5a4F316Fdb1adb42` | `6` |
| **Arbitrum One** | `42161` | **USDC** | `0xaf88d065e77c8cC2239327C5EDb3A432268e5831` | `6` |
| **Arbitrum One** | `42161` | **USDT** | `0xFd086bC7CD5C481DCC9C85ebE478A1C0b69FCbb9` | `6` |
| **Polygon PoS** | `137` | **USDC** | `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` | `6` |
| **Polygon PoS** | `137` | **USDT** | `0xc2132D05D31c914a87C6611C10748AEb04B58e8F` | `6` |
| **Ethereum Mainnet** | `1` | **USDC** | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | `6` |
| **Ethereum Mainnet** | `1` | **USDT** | `0xdAC17F958D2ee523a2206206994597C13D831ec7` | `6` |
| **Ethereum Mainnet** *(EU MiCA)* | `1` | **EURC** *(Circle)* | `0x1aBaEA1f7C830bD89Acc67eC4af516284b1bC33c` | `6` |
| **Base Sepolia** *(testnet)* | `84532` | **USDC** | `0x036CbD53842c5426634e7929541eC2318f3dCF7e` | `6` |
| **Base Sepolia** *(testnet)* | `84532` | **EURC** *(Circle)* | `0x808456652fdb597867f38412077A9182bf77359F` | `6` |
| **Ethereum Sepolia** *(testnet)* | `11155111` | **EURC** *(Circle)* | `0x08210F9170F89Ab7658F0B5E3fF39b0E03C594D4` | `6` |

## 1-Minute Deployment (Remix or Foundry)

Both contracts have **zero external imports** and **zero constructor arguments**:

```bash
# Deploy Ephemeral Per-Swap CREATE2 Factory (recommended):
forge create contracts/evm/QuantaPayEphemeralEscrow.sol:QuantaPayEscrowFactory \
  --rpc-url https://sepolia.base.org \
  --private-key "$DEPLOYER_KEY"

# Or deploy Standard Single-Contract HTLC (supports both ETH & ERC-20):
forge create contracts/evm/QuantaPayHTLC.sol:QuantaPayHTLC \
  --rpc-url https://sepolia.base.org \
  --private-key "$DEPLOYER_KEY"
```

Paste the deployed `0x...` address into `https://wallet.quantapay.org` → **Swap** tab and select either **Ephemeral CREATE2 Factory** or **Standard HTLC**.

## Security Model & Mainnet Timelock Guidelines

- **Zero Admin / Zero Upgradeability / Reentrancy-Safe:** Neither `QuantaPayEscrowFactory`, `QuantaPaySingleSwapEscrow`, nor `QuantaPayHTLC` has owner, admin, pause, or upgrade keys. The EIP-1167 implementation template locks itself in its constructor, `claim()`/`refund()` use `nonReentrant` + checks-effects-interactions (CEI), and fee-on-transfer tokens are rejected via strict balance-delta verification.
- **Anti-Griefing Index & Terms Verification:** First-write-only `escrowByHashLock` / `swapByHashLock` plus exact-terms `lookupEscrowByTerms(hashLock, recipient, token, amount)` / `lookupSwapByTerms(...)` prevent third parties from hijacking lookup indexes with 1-wei spoofed deposits. Wallets should verify `recipient`, `token`, `amount`, and `predictEscrow(salt)` before revealing a `SHA-256` preimage.
- **Timelock Floor vs. Ethereum L2 Sequencer Downtime:** Both contracts enforce an on-chain floor of `MIN_REFUND_DELAY = 30 minutes` (`1800s`). For Mainnet swaps on external Ethereum L2s (Base/Arbitrum/Optimism), maintain an **asymmetric timelock margin of at least 6–24 hours** between the QTP leg and the EVM leg so temporary L2 sequencer downtime cannot prevent preimage claims before refund expiry.
- **Privacy & Issuer-Freeze Boundaries:** Ephemeral `CREATE2` clones eliminate any single static bridge/pool address, though factory deployments and `EphemeralEscrowDeployed` events remain publicly observable on the external EVM chain, and fiat-backed stablecoins (`USDC`, `USDT`, `EURC`) retain issuer-level freeze keys. Users requiring maximum censorship resistance should swap via **Tier-1 unfreezable assets (`ETH`, `LUSD`, `DAI`, `XMR`, `BTC`)**.
- **Cryptographic Boundary:** Hashlocks use NIST `SHA-256` (128-bit post-quantum Grover preimage security), while transaction authorization on the external EVM chain necessarily inherits standard Ethereum ECDSA signing assumptions.
