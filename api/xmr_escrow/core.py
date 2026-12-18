"""Pure logic for the RoboSats-Monero 2-of-3 FROST escrow module.

No Django imports here: everything in this file is unit-testable with the
standard library plus `cryptography` (AES-GCM). DRF views live in views.py.

State model (stored encrypted at rest in Order.xmr_frost_state):

  phase: AWAITING_PINS | DKG_R1 | DKG_R2 | ESCROW_READY |
         CLSAG_SIGNING | DISPUTE | COMPLETED
  revision: int, bumped on every mutation (CAS guard for subprocess calls)
  network: 0 mainnet, 1 stagenet, 2 testnet
  peer_pins: {"1": hex, "2": hex, "3": hex}
  pins: [p1, p2, p3]
  r1: {"1": hex, "2": hex, "3": hex}
  r2_plain: {"1->3", "2->3", "3->1", "3->2"} plaintext 100-byte packets
  r2_encrypted: {"1->2", "2->1"} opaque client-side ciphertext hex
  deposit_address, group_pub_hex
  locked_tx_digest_hex, active_attempt_hex, tx_sha256_hex, tx_proposal_hex
  signer_quorum, tx_preprocess, tx_shares
  dispute_attempts: {attempt_hex: {tx_sha256, tx_lock_digest, winner}}
  final_txid_hex, final_tx_hex, broadcast_status

Coordinator private key material (coord_keys_hex) is never persisted. It is
re-derived in memory from COORDINATOR_FROST_SEED + order_id + r1 + the two
plaintext edges addressed to participant 3.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HEX_RE = re.compile(r"^[0-9a-f]+$")

PHASES = (
    "AWAITING_PINS",
    "DKG_R1",
    "DKG_R2",
    "ESCROW_READY",
    "CLSAG_SIGNING",
    "DISPUTE",
    "COMPLETED",
)

VALID_NETWORKS = (0, 1, 2)

STATE_AEAD_VERSION = 1
R1_PACKET_BYTES = 230
R1_PACKET_HEX = R1_PACKET_BYTES * 2
R2_PACKET_BYTES = 100
R2_PACKET_HEX = R2_PACKET_BYTES * 2
MAX_TX_HEX_BYTES = 65536
MAX_FRAME_HEX_BYTES = 4096


class ConfigError(RuntimeError):
    pass


class StateError(ValueError):
    pass


class CryptoError(ValueError):
    pass


def clean_hex(
    value: Any,
    expected_bytes: Optional[int] = None,
    field_name: str = "hex",
    max_bytes: Optional[int] = None,
) -> str:
    if not isinstance(value, str) or not value:
        raise StateError(f"{field_name} must be a non-empty hex string")
    norm = value.strip().lower()
    if len(norm) % 2 or not HEX_RE.match(norm):
        raise StateError(f"{field_name} contains invalid hex characters")
    if expected_bytes is not None and len(norm) != expected_bytes * 2:
        raise StateError(f"{field_name} must be exactly {expected_bytes} bytes")
    if max_bytes is not None and len(norm) > max_bytes * 2:
        raise StateError(f"{field_name} exceeds maximum {max_bytes} bytes")
    return norm


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def master_seed_bytes(env: Optional[Dict[str, str]] = None) -> bytes:
    src = env if env is not None else os.environ
    raw = src.get("COORDINATOR_FROST_SEED", "").strip().lower()
    if len(raw) != 64 or not HEX_RE.match(raw):
        raise ConfigError(
            "COORDINATOR_FROST_SEED must be 32 bytes as 64 lowercase hex chars"
        )
    return bytes.fromhex(raw)


def derive_order_seed(master_seed: bytes, order_id: int, domain: str) -> str:
    if len(master_seed) != 32:
        raise ConfigError("master seed must be 32 bytes")
    return hmac.new(
        master_seed,
        f"robosats-xmr-v1|{domain}|{order_id}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def aead_key_bytes(env: Optional[Dict[str, str]] = None) -> bytes:
    src = env if env is not None else os.environ
    raw = src.get("COORDINATOR_DB_AEAD_KEY", "").strip()
    if not raw:
        raise ConfigError("COORDINATOR_DB_AEAD_KEY is required (32-byte key, hex or base64)")
    try:
        key = bytes.fromhex(raw) if HEX_RE.match(raw.lower()) and len(raw) == 64 else base64.b64decode(raw, validate=True)
    except Exception as exc:  # noqa: BLE001
        raise ConfigError("COORDINATOR_DB_AEAD_KEY is not valid hex/base64") from exc
    if len(key) != 32:
        raise ConfigError("COORDINATOR_DB_AEAD_KEY must decode to 32 bytes")
    return key


def _state_aad(order_id: int) -> bytes:
    return f"robosats-xmr-frost-state-v{STATE_AEAD_VERSION}|{order_id}".encode("ascii")


def wrap_state(state: Dict[str, Any], order_id: int, key: bytes) -> Dict[str, Any]:
    nonce = os.urandom(12)
    blob = json.dumps(state, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, blob, _state_aad(order_id))
    return {
        "v": STATE_AEAD_VERSION,
        "n": base64.b64encode(nonce).decode("ascii"),
        "c": base64.b64encode(ct).decode("ascii"),
    }


def unwrap_state(envelope: Any, order_id: int, key: bytes) -> Dict[str, Any]:
    if not isinstance(envelope, dict) or envelope.get("v") != STATE_AEAD_VERSION:
        raise CryptoError("Unsupported or missing state envelope")
    try:
        nonce = base64.b64decode(envelope["n"], validate=True)
        ct = base64.b64decode(envelope["c"], validate=True)
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("Malformed state envelope") from exc
    try:
        plain = AESGCM(key).decrypt(nonce, ct, _state_aad(order_id))
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("State decryption failed") from exc
    try:
        data = json.loads(plain.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise CryptoError("Decrypted state is not JSON") from exc
    if not isinstance(data, dict):
        raise CryptoError("Decrypted state is not an object")
    return data


# --- Strict Ed25519 & BIP-340 secp256k1 curve/subgroup validation ---
_ED25519_P = (1 << 255) - 19
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F

# All 8 canonical low-order torsion points on Ed25519 (order 1, 2, 4, 8):
_ED25519_SMALL_ORDER_HEX = frozenset(
    {
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    }
)


def validate_ed25519_pubkey_hex(value: Any, field_name: str = "pin_hex") -> str:
    """Validate canonical 32-byte Ed25519 point encoding and reject small-order points."""
    norm = clean_hex(value, 32, field_name)
    if norm in _ED25519_SMALL_ORDER_HEX:
        raise StateError(f"{field_name} is a small-order Ed25519 torsion point")
    raw = bytes.fromhex(norm)
    y_int = int.from_bytes(raw, "little")
    x_sign = (y_int >> 255) & 1
    y = y_int & ((1 << 255) - 1)
    if y >= _ED25519_P:
        raise StateError(f"{field_name} has non-canonical Ed25519 y coordinate")
    y2 = (y * y) % _ED25519_P
    u = (y2 - 1) % _ED25519_P
    v = (_ED25519_D * y2 + 1) % _ED25519_P
    if v == 0:
        raise StateError(f"{field_name} is not a valid Ed25519 curve point")
    # Candidate root x = u * v^3 * (u * v^7)^((p - 5) // 8) mod p
    v3 = (v * v * v) % _ED25519_P
    v7 = (v3 * v3 * v) % _ED25519_P
    x = (u * v3 * pow((u * v7) % _ED25519_P, (_ED25519_P - 5) // 8, _ED25519_P)) % _ED25519_P
    vx2 = (v * x * x) % _ED25519_P
    if vx2 == u:
        pass
    elif vx2 == (-u) % _ED25519_P:
        x = (x * pow(2, (_ED25519_P - 1) // 4, _ED25519_P)) % _ED25519_P
    else:
        raise StateError(f"{field_name} is not on the Ed25519 curve")
    if x == 0 and x_sign == 1:
        raise StateError(f"{field_name} has invalid negative zero Ed25519 x sign")
    return norm


def validate_secp_xonly_hex(value: Any, field_name: str = "secp_pub_hex") -> str:
    """Validate canonical 32-byte BIP-340 secp256k1 x-only public key (lift_x succeeds)."""
    norm = clean_hex(value, 32, field_name)
    x = int.from_bytes(bytes.fromhex(norm), "big")
    if x <= 0 or x >= _SECP256K1_P:
        raise StateError(f"{field_name} x coordinate out of secp256k1 field range")
    rhs = (pow(x, 3, _SECP256K1_P) + 7) % _SECP256K1_P
    if rhs == 0 or pow(rhs, (_SECP256K1_P - 1) // 2, _SECP256K1_P) != 1:
        raise StateError(f"{field_name} is not a valid secp256k1 x-only public key")
    return norm


def default_state(network: int = 1) -> Dict[str, Any]:
    if network not in VALID_NETWORKS:
        raise StateError("network must be 0, 1 or 2")
    return {
        "phase": "AWAITING_PINS",
        "network": network,
        "revision": 0,
        "peer_pins": {},
        "peer_secp": {},
        "pins": [],
        "r1": {},
        "r2_plain": {},
        "r2_encrypted": {},
        "deposit_address": "",
        "group_pub_hex": "",
        "locked_tx_digest_hex": "",
        "pending_tx_digest_hex": "",
        "active_attempt_hex": "",
        "tx_sha256_hex": "",
        "tx_proposal_hex": "",
        "signer_quorum": [1, 2],
        "tx_preprocess": {},
        "tx_shares": {},
        "dispute_attempts": {},
        "final_txid_hex": "",
        "final_tx_hex": "",
        "broadcast_status": "",
    }


def bump(state: Dict[str, Any]) -> int:
    state["revision"] = int(state.get("revision", 0)) + 1
    return state["revision"]


def validate_r1_package(sender: str, packet_hex: Any, expected_pin_hex: str) -> str:
    """Validate a 2-of-3 ABI v6 R1 packet header and embedded pinned Ed25519 pubkey."""
    if sender not in ("1", "2"):
        raise StateError("only Maker(1) or Taker(2) submit R1 packages")
    blob = clean_hex(packet_hex, R1_PACKET_BYTES, "r1_package_hex")
    pin = validate_ed25519_pubkey_hex(expected_pin_hex, "expected_pin_hex")
    raw = bytes.fromhex(blob)
    n_val = int.from_bytes(raw[0:2], "little")
    t_val = int.from_bytes(raw[2:4], "little")
    idx_val = int.from_bytes(raw[4:6], "little")
    if (n_val, t_val, idx_val) != (3, 2, int(sender)):
        raise StateError("R1 packet header (n, t, index) mismatch")
    # Layout: 6B header | commits (2*32B) | pok.r (32B) | pok.z (32B) | id_pub (32B) | sig (64B)
    embedded_pin = raw[134:166].hex()
    if embedded_pin != pin:
        raise StateError("R1 packet identity pubkey does not match registered pin")
    return blob


def r2_packet_fields(packet_hex: str) -> Tuple[int, int]:
    raw = bytes.fromhex(clean_hex(packet_hex, R2_PACKET_BYTES, "r2_packet"))
    return int.from_bytes(raw[0:2], "little"), int.from_bytes(raw[2:4], "little")


def validate_r2_package(sender: str, target: str, blob_hex: Any) -> Tuple[str, str]:
    """Validate one R2 edge from `sender` to `target`.

    Edge to coordinator (target == "3") must be the plaintext 100-byte ABI
    packet with matching from/to headers. Peer-to-peer edges are opaque
    client-side ciphertext; the server only checks hex and size (>= 48
    bytes, <= 4096 bytes) and never decrypts them.
    """
    blob = clean_hex(blob_hex, field_name=f"r2[{sender}->{target}]")
    if target == "3":
        if len(blob) != R2_PACKET_HEX:
            raise StateError("coordinator-bound R2 edge must be a 100-byte packet")
        frm, to = r2_packet_fields(blob)
        if frm != int(sender) or to != 3:
            raise StateError("R2 packet header does not match sender/coordinator")
        return "plain", blob
    raw_len = len(blob) // 2
    if raw_len < 48 or raw_len > 4096:
        raise StateError("peer R2 ciphertext length out of range")
    return "encrypted", blob


def store_r2_edges(state: Dict[str, Any], sender: str, packages: Dict[str, Any]) -> int:
    """Store both outgoing R2 edges for `sender` (other two participants).

    Exact target keys required; conflicting values rejected; idempotent retry
    of the identical blob is a no-op. Returns number of new edges written.
    """
    if sender not in ("1", "2"):
        raise StateError("only Maker(1) or Taker(2) submit R2 edges")
    expected = {"1", "2", "3"} - {sender}
    if not isinstance(packages, dict) or set(packages.keys()) != expected:
        raise StateError(f"packages must contain exact target keys {sorted(expected)}")
    written = 0
    pending = []
    for target in sorted(expected):
        kind, blob = validate_r2_package(sender, target, packages[target])
        edge = f"{sender}->{target}"
        bucket = state["r2_plain"] if kind == "plain" else state["r2_encrypted"]
        existing = bucket.get(edge)
        if existing is not None:
            if existing != blob:
                raise StateError(f"conflicting R2 blob on edge {edge}")
            continue
        pending.append((bucket, edge, blob))
    for bucket, edge, blob in pending:
        bucket[edge] = blob
        written += 1
    return written


def coordinator_r2_blob(state: Dict[str, Any]) -> str:
    """Concatenated plaintext R2 packets addressed to participant 3."""
    packets = []
    for edge in ("1->3", "2->3"):
        value = state["r2_plain"].get(edge)
        if value:
            packets.append(value)
    return "".join(packets)


def coordinator_dkg_inputs(state: Dict[str, Any]) -> Dict[str, str]:
    if len(state.get("r1", {})) != 3:
        raise StateError("all three R1 packages required")
    r1_hex = "".join(state["r1"][str(i)] for i in (1, 2, 3))
    pins_hex = "".join(state["pins"])
    r2_hex = coordinator_r2_blob(state)
    if not r2_hex:
        raise StateError("coordinator R2 edges missing")
    return {"r1Hex": r1_hex, "pinsHex": pins_hex, "r2ForCoord": r2_hex}


def public_state(state: Dict[str, Any], caller_pid: str) -> Dict[str, Any]:
    """Caller-scoped view: never returns coordinator keys, view scalar or
    foreign R2 edges."""
    if caller_pid not in ("1", "2"):
        raise StateError("caller must be participant 1 or 2")
    inbound_plain = {
        edge: blob
        for edge, blob in state.get("r2_plain", {}).items()
        if edge.endswith(f"->{caller_pid}")
    }
    inbound_encrypted = {
        edge: blob
        for edge, blob in state.get("r2_encrypted", {}).items()
        if edge.endswith(f"->{caller_pid}")
    }
    return {
        "phase": state.get("phase", "AWAITING_PINS"),
        "network": state.get("network", 1),
        "caller_participant_id": int(caller_pid),
        "revision": state.get("revision", 0),
        "peer_pins": state.get("peer_pins", {}),
        "peer_secp": state.get("peer_secp", {}),
        "pins": state.get("pins", []),
        "r1": state.get("r1", {}),
        "r2_plain_for_caller": inbound_plain,
        "r2_encrypted_for_caller": inbound_encrypted,
        "r2_submitted_edges": sorted(
            list(state.get("r2_plain", {}).keys())
            + list(state.get("r2_encrypted", {}).keys())
        ),
        "deposit_address": state.get("deposit_address", ""),
        "group_pub_hex": state.get("group_pub_hex", ""),
        "locked_tx_digest_hex": state.get("locked_tx_digest_hex", ""),
        "active_attempt_hex": state.get("active_attempt_hex", ""),
        "tx_sha256_hex": state.get("tx_sha256_hex", ""),
        "tx_proposal_hex": state.get("tx_proposal_hex", ""),
        "signer_quorum": state.get("signer_quorum", [1, 2]),
        "tx_preprocess": state.get("tx_preprocess", {}),
        "tx_shares": state.get("tx_shares", {}),
        "final_txid_hex": state.get("final_txid_hex", ""),
        "final_tx_hex": state.get("final_tx_hex", ""),
        "broadcast_status": state.get("broadcast_status", ""),
    }


def nonce_seed(
    master_seed: bytes,
    order_id: int,
    attempt_hex: str,
    tx_lock_digest_hex: str,
    tx_hex: str,
) -> str:
    """Deterministic CLSAG nonce seed bound to tx bytes + lock digest."""
    attempt = clean_hex(attempt_hex, 8, "attempt_hex")
    digest = clean_hex(tx_lock_digest_hex, 32, "tx_lock_digest_hex")
    tx = clean_hex(tx_hex, field_name="tx_proposal_hex", max_bytes=MAX_TX_HEX_BYTES)
    tx_hash = sha256_hex(bytes.fromhex(tx))
    msg = f"robosats-xmr-v1|clsag-nonce|{order_id}|{attempt}|{digest}|{tx_hash}"
    return hmac.new(master_seed, msg.encode("ascii"), hashlib.sha256).hexdigest()


def record_dispute_attempt(
    state: Dict[str, Any], attempt_hex: str, tx_hex: str, tx_lock_digest_hex: str, winner: int
) -> None:
    attempt = clean_hex(attempt_hex, 8, "attempt_hex")
    tx = clean_hex(tx_hex, field_name="tx_proposal_hex", max_bytes=MAX_TX_HEX_BYTES)
    digest = clean_hex(tx_lock_digest_hex, 32, "tx_lock_digest_hex")
    attempts = state.setdefault("dispute_attempts", {})
    if attempt in attempts:
        raise StateError("attempt_hex already used for a dispute co-sign; use a fresh attempt")
    if state.get("active_attempt_hex") == attempt:
        raise StateError("attempt_hex already active on this order")
    attempts[attempt] = {
        "tx_sha256": sha256_hex(bytes.fromhex(tx)),
        "tx_lock_digest": digest,
        "winner": int(winner),
    }


def check_attempt_immutability(
    state: Dict[str, Any], attempt_hex: str, tx_hex: str
) -> None:
    """Same attempt must always refer to identical tx bytes."""
    if state.get("active_attempt_hex") != attempt_hex:
        return
    expected = state.get("tx_sha256_hex", "")
    got = sha256_hex(
        bytes.fromhex(clean_hex(tx_hex, field_name="tx_proposal_hex", max_bytes=MAX_TX_HEX_BYTES))
    )
    if expected and expected != got:
        raise StateError("tx_proposal_hex mutated under active attempt")


def _read_varint(buf: bytes, off: int) -> Tuple[int, int]:
    val = 0
    shift = 0
    while True:
        if off >= len(buf) or shift > 63:
            raise StateError("malformed VarInt in transaction blob")
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            if shift > 0 and (b & 0x7F) == 0:
                raise StateError("non-canonical VarInt in transaction blob")
            return val, off
        shift += 7


def validate_final_tx_against_proposal(final_tx_hex: str, proposal_tx_hex: str) -> None:
    """Parse Monero Transaction::V2 prefix + RingCT header and check parity with SignableTransaction."""
    raw = bytes.fromhex(clean_hex(final_tx_hex, field_name="final_tx_hex", max_bytes=MAX_TX_HEX_BYTES))
    prop = bytes.fromhex(clean_hex(proposal_tx_hex, field_name="tx_proposal_hex", max_bytes=MAX_TX_HEX_BYTES))
    if len(prop) < 35 or prop[0] not in (5, 6):
        raise StateError("stored tx_proposal_hex has invalid SignableTransaction header")
    prop_rct = prop[0]
    prop_n_in, _ = _read_varint(prop, 33)

    off = 0
    version, off = _read_varint(raw, off)
    if version != 2:
        raise StateError("final_tx_hex must be a Monero v2 transaction")
    _unlock_time, off = _read_varint(raw, off)
    vin_len, off = _read_varint(raw, off)
    if vin_len != prop_n_in or vin_len == 0 or vin_len > 8:
        raise StateError("final_tx_hex input count does not match proposal")
    key_images = set()
    for _ in range(vin_len):
        if off >= len(raw) or raw[off] != 0x02:
            raise StateError("final_tx_hex input is not txin_to_key (0x02)")
        off += 1
        amt, off = _read_varint(raw, off)
        if amt != 0:
            raise StateError("RingCT v2 input amount must be 0")
        ring_len, off = _read_varint(raw, off)
        if ring_len == 0 or ring_len > 20:
            raise StateError("final_tx_hex ring length out of range")
        for _ in range(ring_len):
            _ofs, off = _read_varint(raw, off)
        if off + 32 > len(raw):
            raise StateError("truncated key image in final_tx_hex")
        ki = raw[off : off + 32]
        off += 32
        if ki in key_images:
            raise StateError("duplicate key image in final_tx_hex")
        key_images.add(ki)
    vout_len, off = _read_varint(raw, off)
    if vout_len < 2 or vout_len > 16:
        raise StateError("final_tx_hex output count out of range")
    for _ in range(vout_len):
        amt, off = _read_varint(raw, off)
        if amt != 0 or off >= len(raw):
            raise StateError("invalid RingCT output in final_tx_hex")
        tag = raw[off]
        off += 1
        key_bytes = 32 if tag == 0x02 else (33 if tag == 0x03 else 0)
        if key_bytes == 0 or off + key_bytes > len(raw):
            raise StateError("unsupported output tag in final_tx_hex")
        off += key_bytes
    extra_len, off = _read_varint(raw, off)
    if extra_len > 4096 or off + extra_len + 2 > len(raw):
        raise StateError("invalid extra field or truncated RingCT base in final_tx_hex")
    off += extra_len
    rct_type = raw[off]
    off += 1
    if rct_type != prop_rct:
        raise StateError("final_tx_hex RingCT type does not match proposal")
    txn_fee, _ = _read_varint(raw, off)
    if txn_fee <= 0:
        raise StateError("final_tx_hex miner fee must be positive")


# ---------------------------------------------------------------------------
# xmr-tx-lock-v1 parity with rust-signer/src/abi.rs
# ---------------------------------------------------------------------------

def _push_lp(h, data: bytes) -> None:
    h.update(len(data).to_bytes(4, "little"))
    h.update(data)


def input_set_hash(records: Iterable[Dict[str, Any]]) -> bytes:
    """records: iterable of {key, key_offset, commitment, amount}.
    Matches Rust input_set_hash: SHA256 over sorted per-input SHA256 records."""
    hashes: List[bytes] = []
    for rec in records:
        key = bytes.fromhex(clean_hex(rec["key"], 32, "key"))
        ko = bytes.fromhex(clean_hex(rec["key_offset"], 32, "key_offset"))
        commitment = bytes.fromhex(clean_hex(rec["commitment"], 32, "commitment"))
        amount = int(rec["amount"])
        if amount < 0 or amount >= 2**64:
            raise StateError("input amount out of u64 range")
        raw = key + ko + commitment + amount.to_bytes(8, "little")
        hashes.append(hashlib.sha256(raw).digest())
    hashes.sort()
    h = hashlib.sha256()
    h.update(b"xmr-input-set-v1")
    h.update(len(hashes).to_bytes(4, "little"))
    for item in hashes:
        h.update(item)
    return h.digest()


def effective_tip_bps(principal: int, tip: int) -> int:
    if tip == 0 or principal == 0:
        return 0
    return (tip * 10_000) // principal


def tx_lock_digest_from_parts(
    input_hash: bytes,
    recipient: str,
    principal: int,
    tip: int,
    tip_bps: int,
    miner_fee: int,
    change: str,
    ovk: bytes,
    hf: int,
    net: int,
) -> bytes:
    """Port of rust-signer tx_lock_digest_from_parts (xmr-tx-lock-v1)."""
    if len(input_hash) != 32 or len(ovk) != 32:
        raise StateError("input_hash and ovk must be 32 bytes")
    for value, name in ((principal, "principal"), (tip, "tip"), (miner_fee, "miner_fee")):
        if value < 0 or value >= 2**64:
            raise StateError(f"{name} out of u64 range")
    if tip_bps < 0 or tip_bps >= 2**32 or hf < 0 or hf >= 2**32 or net < 0 or net >= 2**32:
        raise StateError("tip_bps/hf/net out of u32 range")
    h = hashlib.sha256()
    h.update(b"xmr-tx-lock-v1")
    h.update(input_hash)
    _push_lp(h, recipient.encode("utf-8"))
    h.update(principal.to_bytes(8, "little"))
    h.update(tip.to_bytes(8, "little"))
    h.update(tip_bps.to_bytes(4, "little"))
    h.update(miner_fee.to_bytes(8, "little"))
    _push_lp(h, change.encode("utf-8"))
    h.update(hashlib.sha256(ovk).digest())
    h.update(hf.to_bytes(4, "little"))
    h.update(net.to_bytes(4, "little"))
    h.update((1).to_bytes(4, "little"))  # lock schema version
    return h.digest()


def tx_lock_digest_from_ruling(ruling: Dict[str, Any]) -> bytes:
    """Compute the digest from an approved dispute ruling tuple.

    Required ruling fields: inputs (list with key/key_offset/commitment/amount),
    recipient, principal, tip, miner_fee, change, ovk_hex, hf, net.
    """
    input_hash = input_set_hash(ruling["inputs"])
    principal = int(ruling["principal"])
    tip = int(ruling.get("tip", 0))
    tip_bps = int(ruling.get("tip_bps", effective_tip_bps(principal, tip)))
    if tip_bps != effective_tip_bps(principal, tip):
        raise StateError("tip_bps does not match tip/principal")
    return tx_lock_digest_from_parts(
        input_hash=input_hash,
        recipient=str(ruling["recipient"]),
        principal=principal,
        tip=tip,
        tip_bps=tip_bps,
        miner_fee=int(ruling["miner_fee"]),
        change=str(ruling.get("change", "")),
        ovk=bytes.fromhex(clean_hex(ruling["ovk_hex"], 32, "ovk_hex")),
        hf=int(ruling["hf"]),
        net=int(ruling["net"]),
    )
