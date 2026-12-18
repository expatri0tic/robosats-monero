# RoboSats-Monero Fork (Bounty #141)

This repository is a literal AGPL-3.0 fork of `RoboSats/robosats` (base commit `3073bdda`, full upstream commit history preserved) adding native 2-of-3 Monero threshold escrow (`FROST DKG + CLSAG`).

## What Is Implemented

- **Client-side 2-of-3 FROST + CLSAG WASM Signer (`monero-signer/` & `frontend/static/xmr/`):**
  - Built on `monero-oxide` (`3c0222e`) and `modular-frost` (ABI v7, zero `wasm-bindgen`).
  - Runs inside an airgapped WebWorker (`vault-worker.js`) that deletes `fetch`, `WebSocket`, `XMLHttpRequest`, `EventSource`, and `BroadcastChannel` at boot.
  - No single participant (and never the coordinator) reconstructs the full spend key.
  - Happy-path releases are co-signed 2-of-3 by Maker + Taker (coordinator stays out of signing); disputes are resolved 2-of-3 by Winner + Coordinator.
- **Django / DRF Escrow Module (`api/xmr_escrow/`):**
  - Endpoints mounted at `/api/xmr/orders/<id>/{pin,dkg/r1,dkg/r2,propose,sign,complete,dispute,state}/`.
  - Per-order `Order.xmr_frost_state` encrypted at rest with AES-256-GCM (AAD bound to `order_id`, fail-closed on missing key).
  - Peer-to-peer DKG Round 2 shares are sealed end-to-end with NIP-44 v2 (`SECP_ECDH`); coordinator only receives edges addressed to participant 3.
  - `xmr_verify_signed_tx` (ABI v7) binds the signed Monero `Transaction::V2` prefix (`key_offsets`, outputs/view tags, `extra`, `fee`) and canonical network `txid` to the approved `SignableTransaction` before completion.
- **Frontend Wiring (`frontend/src/xmr/`):**
  - `XmrEscrowPanel.tsx` auto-runs `pin -> DKG R1 -> DKG R2 -> local DKG finalize` and verifies local deposit address parity against the coordinator.
  - `TorWasmGuard.tsx` detects NoScript/Tor Browser WASM blocks with clear instructions.
- **Standalone Stagenet Stack (`docker-compose.stagenet.yml`):**
  - Runs internal-only `monerod --stagenet --restricted-rpc` (`expose: 38081`, no host port), Redis, Django backend (with Node 20 for stateless WASM bridge), and React frontend.

## Quick Stagenet Setup

```bash
export COORDINATOR_FROST_SEED=$(openssl rand -hex 32)
export COORDINATOR_DB_AEAD_KEY=$(openssl rand -hex 32)
export COORDINATOR_DISPUTE_TOKEN=$(openssl rand -hex 24)
docker compose -f docker-compose.stagenet.yml up --build
```

## Verification Commands

```bash
# 1. Python escrow core tests
python3 -m unittest discover -s api/xmr_escrow/tests -v

# 2. Rust FROST/CLSAG + ABI v7 tests
(cd monero-signer/rust-signer && cargo test --release --features no-precomputed)

# 3. Node stateless coordinator DKG + NIP-44 R2 E2E + VERIFY_SIGNED_TX checks
(cd monero-signer && node test_coord_dkg.mjs && node test_r2_e2e.mjs)

# 4. Frontend TypeScript check
(cd frontend && npm install && npm run typecheck)
```

Rust decoy-vector tests use the external `monero-decoy-vectors` fixtures under `refs/monero-decoy-vectors/`; fetch them before running the full Rust suite if that directory is absent.

## Current Status & Remaining Phase C Items

- **Working now:** 3-party authenticated DKG, encrypted peer R2 exchange, deterministic 2-of-3 deposit address derivation, backend signing relay, dispute co-signing, ABI v7 signed-tx verification, and stagenet Compose stack.
- **In progress (Phase C):** live stagenet deposit confirmation scanner (X/10 confs), UTXO/decoy input selection wiring for the UI Release button, and full Maker-to-Taker UI stagenet trade walkthrough.

## License

AGPL-3.0 (inherited verbatim from upstream RoboSats/robosats).
