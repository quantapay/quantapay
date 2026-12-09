# QuantaPay Safe Zero-Touch Validator Bootstrap (`pqpay init-validator`)

QuantaPay rejects unsafe `curl | sudo bash` install scripts. Instead, zero-touch validator provisioning is compiled directly inside the SHA-256 + ML-DSA-87 signed `pqpay` binary.

## Security Invariants

1. **Verify Once, Run Locally**: Verify `pqpay`, `pqpayd`, and `pqpay-visor` against `SHA256SUMS.txt` / `RELEASE_MANIFEST.json` before invoking `pqpay init-validator`.
2. **Local-Only Key Generation**: `node.key` is generated strictly on the validator host (`0700` dir, `0600` key) under kernel `flock(node.key.lock)` and never leaves the host. Re-running is idempotent and never overwrites an existing key.
3. **Hot/Cold Reward Separation**: Requires an offline cold `--reward-addr=qtpzk1...` so 80% block rewards never accumulate on the hot server.
4. **Loopback-Only Admin RPC**: Refuses non-loopback `--rpc-listen` unless `--allow-public-rpc` is explicitly passed.
5. **Anti-Eclipse & Anti-Sybil Gate**: Pins multi-seed peers, native `ConstitutionHash`, and Weak Subjectivity Checkpoints (`--ws-checkpoint`, mandatory on `mainnet`). Starts in **sync-only mode** (`PQPAY_VALIDATOR_MODE=false`) — BFT voting power ALWAYS requires the operator's explicit on-chain QTP `BondTx`.
6. **Pull-Only Sovereignty**: `pqpay-visor` pulls verified signed releases over Tor/HTTPS with `--auto-upgrade=false` operator veto support.

## Option A: Native Linux Host (Tor-Only Zero-Leak Mode, Recommended)

```bash
# 1. Download & verify signed release binaries (SHA256SUMS.txt)
# 2. Install binaries to /usr/local/bin/
sudo install -m 0755 pqpayd-linux-amd64 /usr/local/bin/pqpayd
sudo install -m 0755 pqpay-linux-amd64 /usr/local/bin/pqpay
sudo install -m 0755 pqpay-visor-linux-amd64 /usr/local/bin/pqpay-visor

# 3. Safe Zero-Touch Bootstrap (generates local node.key, 0600 configs, hardened systemd, Tor v3 P2P, UFW)
sudo pqpay init-validator \
  --network=testnet \
  --moniker="my-tor-validator" \
  --reward-addr="qtpzk1..." \
  --tor \
  --visor \
  --apply \
  --ufw

# 4. Audit live security posture & Constitution match
sudo pqpay init-validator --check --network=testnet --rpc=http://127.0.0.1:8080
```

## Option B: Mainnet Bootstrap (Strict Hardening)

```bash
sudo pqpay init-validator \
  --network=mainnet \
  --moniker="mainnet-val-01" \
  --reward-addr="qtpzk1..." \
  --peers="seed1.example.org:9000,seed2.example.org:9000,<seed3>.onion:9000" \
  --ws-checkpoint="<HEIGHT>:<64-HEX-STATE-ROOT>" \
  --trusted-signers="<SIGNER1_HEX>,<SIGNER2_HEX>" \
  --tor \
  --visor \
  --apply \
  --ufw
```

## Option C: Immutable Scratch Container (Zero Shell, Non-Root UID 10001)

```bash
export PQPAY_REWARD_ADDR="qtpzk1..."
docker compose -f deploy/validator/docker-compose.yml up -d
```
