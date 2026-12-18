"""DRF views for the RoboSats-Monero 2-of-3 FROST escrow (Bounty #141).

Thin wrappers around api/xmr_escrow/core.py. Rules enforced here:
  * Robot token auth via DRF TokenAuthentication + Robot.hash_id.
  * State encrypted at rest (AES-GCM, AAD bound to order id); fail closed.
  * No Node/WASM subprocess while a row lock is held: snapshot under lock,
    run subprocess, re-lock and CAS on revision.
  * view_scalar_hex and coordinator keys never leave the server.
  * Dispute nonces bound to tx bytes via core.nonce_seed; one open per attempt.
"""

from __future__ import annotations

import hmac
import json
import os
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from django.conf import settings
from django.db import transaction
from django.shortcuts import get_object_or_404
from django.urls import path
from rest_framework import status
from rest_framework.authentication import SessionAuthentication, TokenAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from api.models import Order
from api.xmr_escrow import core

WASM_PATH = Path(getattr(settings, "XMR_WASM_PATH", Path(settings.BASE_DIR) / "monero-signer" / "monero_2of3.wasm"))
SIGNER_SCRIPT = Path(
    getattr(settings, "XMR_SIGNER_SCRIPT", Path(settings.BASE_DIR) / "monero-signer" / "coordinator_frost_signer.mjs")
)
NODE_BIN = str(getattr(settings, "XMR_NODE_BIN", os.environ.get("XMR_NODE_BIN", "node")))
MONEROD_RPC_URL = str(
    getattr(settings, "XMR_MONEROD_RPC_URL", os.environ.get("XMR_MONEROD_RPC_URL", "http://127.0.0.1:38081"))
).rstrip("/")
PRE_BOND_OR_DEAD_STATUSES = frozenset({0, 1, 2, 3, 4, 5})


class BridgeError(RuntimeError):
    pass


def _env() -> Dict[str, str]:
    return dict(os.environ)


def _master_seed() -> bytes:
    return core.master_seed_bytes(_env())


def _aead_key() -> bytes:
    return core.aead_key_bytes(_env())


def _load_state(order: Order) -> Dict[str, Any]:
    raw = order.xmr_frost_state or {}
    if not raw:
        return core.default_state()
    if not (isinstance(raw, dict) and raw.get("v") == core.STATE_AEAD_VERSION):
        raise core.CryptoError("xmr_frost_state is not an encrypted envelope")
    return core.unwrap_state(raw, order.pk, _aead_key())


def _save_state(order: Order, state: Dict[str, Any]) -> None:
    order.xmr_frost_state = core.wrap_state(state, order.pk, _aead_key())
    order.save(update_fields=["xmr_frost_state"])


def _sanitized_node_env() -> Dict[str, str]:
    """Pass only non-secret environment variables to the Node signer child."""
    allow = ("PATH", "HOME", "LANG", "LC_ALL", "NODE_ENV", "TZ")
    return {k: os.environ[k] for k in allow if k in os.environ}


def _call_node(req: Dict[str, Any], timeout: int = 20) -> Dict[str, Any]:
    if not WASM_PATH.is_file():
        raise BridgeError(f"WASM binary not found at {WASM_PATH}")
    if not SIGNER_SCRIPT.is_file():
        raise BridgeError(f"Node signer script not found at {SIGNER_SCRIPT}")
    payload = dict(req)
    payload["wasmPath"] = str(WASM_PATH)
    try:
        proc = subprocess.run(
            [NODE_BIN, str(SIGNER_SCRIPT)],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            timeout=timeout,
            check=False,
            env=_sanitized_node_env(),
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BridgeError(f"signer subprocess failed to run: {exc}") from exc
    if proc.returncode != 0:
        raise BridgeError(proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}")
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise BridgeError("invalid JSON from signer subprocess") from exc
    if not data.get("ok"):
        raise BridgeError(str(data.get("error", "signer rejected operation")))
    return data["result"]


def _coord_seeds(order_id: int) -> Dict[str, str]:
    master = _master_seed()
    return {
        "idPrivHex": core.derive_order_seed(master, order_id, "ed25519-id"),
        "r1SeedHex": core.derive_order_seed(master, order_id, "dkg-r1"),
        "r2SeedHex": core.derive_order_seed(master, order_id, "dkg-r2"),
    }


def _coord_finalize(order_id: int, state: Dict[str, Any]) -> Dict[str, Any]:
    inputs = core.coordinator_dkg_inputs(state)
    seeds = _coord_seeds(order_id)
    return _call_node(
        {
            "op": "DKG_FINALIZE",
            "index": 3,
            "idPrivHex": seeds["idPrivHex"],
            "r1SeedHex": seeds["r1SeedHex"],
            "r2SeedHex": seeds["r2SeedHex"],
            "r1Hex": inputs["r1Hex"],
            "pinsHex": inputs["pinsHex"],
            "r2Hex": inputs["r2ForCoord"],
            "network": int(state["network"]),
        }
    )


def _coord_verify_proposal(order_id: int, state: Dict[str, Any], tx_hex: str, digest_hex: str) -> None:
    fin = _coord_finalize(order_id, state)
    _call_node(
        {
            "op": "VERIFY_PROPOSAL",
            "keysHex": fin["keysHex"],
            "txHex": tx_hex,
            "txLockDigestHex": digest_hex,
        }
    )


def _coord_verify_signed_tx(proposal_hex: str, final_tx_hex: str, expected_txid: str) -> None:
    """Bind the signed tx prefix to the stored SignableTransaction when ABI v7 is present."""
    res = _call_node(
        {
            "op": "VERIFY_SIGNED_TX",
            "proposalHex": proposal_hex,
            "signedTxHex": final_tx_hex,
        }
    )
    if res.get("supported") is False:
        return
    got_txid = str(res.get("txidHex") or "").strip().lower()
    if not got_txid:
        raise BridgeError("VERIFY_SIGNED_TX returned no txidHex")
    if got_txid != expected_txid.strip().lower():
        raise BridgeError("txid_hex does not match computed hash of final_tx_hex")


def _check_order_escrow_ready(order: Order, state: Dict[str, Any]) -> Optional[Response]:
    if not order.maker_id or not order.taker_id:
        return Response({"error": "Order requires both Maker and Taker"}, status=status.HTTP_409_CONFLICT)
    if order.maker_id == order.taker_id:
        return Response({"error": "Maker and Taker must be distinct users"}, status=status.HTTP_409_CONFLICT)
    # Block DKG setup before both bonds are locked (e.g. WFB, PUB, PAU, TAK, UCA, EXP).
    # If DKG already produced a deposit_address, still allow refund/dispute signing.
    if not state.get("deposit_address") and int(getattr(order, "status", 0)) in PRE_BOND_OR_DEAD_STATUSES:
        return Response(
            {"error": "Order bonds must be locked before starting XMR escrow ceremony"},
            status=status.HTTP_409_CONFLICT,
        )
    return None


def _participant_pid(request: Any, order: Order) -> Tuple[Optional[str], Optional[Response]]:
    user = getattr(request, "user", None)
    if user is None or not getattr(user, "is_authenticated", False):
        return None, Response({"error": "Authentication required"}, status=status.HTTP_401_UNAUTHORIZED)
    user_pk = getattr(user, "pk", None)
    if user_pk is not None:
        if order.maker_id is not None and order.maker_id == order.taker_id:
            return None, Response({"error": "Maker and Taker must differ"}, status=status.HTTP_409_CONFLICT)
        if order.maker_id is not None and user_pk == order.maker_id:
            return "1", None
        if order.taker_id is not None and user_pk == order.taker_id:
            return "2", None
    caller_hash = getattr(getattr(user, "robot", None), "hash_id", None)
    if caller_hash:
        maker_hash = getattr(getattr(order.maker, "robot", None), "hash_id", None) if order.maker_id else None
        taker_hash = getattr(getattr(order.taker, "robot", None), "hash_id", None) if order.taker_id else None
        if maker_hash and str(caller_hash) == str(maker_hash):
            return "1", None
        if taker_hash and str(caller_hash) == str(taker_hash):
            return "2", None
    return None, Response({"error": "Robot is not Maker or Taker for this order"}, status=status.HTTP_403_FORBIDDEN)


def _is_coordinator(request: Any) -> bool:
    user = getattr(request, "user", None)
    if user is not None and getattr(user, "is_authenticated", False) and getattr(user, "is_staff", False):
        return True
    secret = os.environ.get("COORDINATOR_DISPUTE_TOKEN", "").strip()
    if len(secret) < 16:
        return False
    supplied = request.META.get("HTTP_X_COORDINATOR_TOKEN", "").strip()
    if not supplied:
        return False
    return hmac.compare_digest(supplied.encode("utf-8"), secret.encode("utf-8"))


def _snapshot(order_id: int) -> Tuple[Optional[Dict[str, Any]], Optional[Response]]:
    with transaction.atomic():
        order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
        try:
            state = _load_state(order)
        except core.CryptoError as exc:
            return None, Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        return {"state": state, "revision": int(state.get("revision", 0))}, None


def _cas_commit(order_id: int, expected_revision: int, mutator) -> Tuple[Optional[Dict[str, Any]], Optional[Response]]:
    with transaction.atomic():
        order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
        try:
            state = _load_state(order)
        except (core.CryptoError, core.ConfigError) as exc:
            return None, Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        if int(state.get("revision", 0)) != int(expected_revision):
            return None, Response(
                {"error": "state changed concurrently; retry", "revision": state.get("revision", 0)},
                status=status.HTTP_409_CONFLICT,
            )
        try:
            mutator(state)
        except core.StateError as exc:
            return None, Response({"error": str(exc)}, status=status.HTTP_409_CONFLICT)
        core.bump(state)
        try:
            _save_state(order, state)
        except core.ConfigError as exc:
            return None, Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
        return state, None


class _ParticipantView(APIView):
    authentication_classes = [TokenAuthentication]
    permission_classes = [IsAuthenticated]


class XmrEscrowRegisterPinView(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                pin_hex = core.validate_ed25519_pubkey_hex(request.data.get("pin_hex"), "pin_hex")
                secp_pub_hex = core.validate_secp_xonly_hex(request.data.get("secp_pub_hex"), "secp_pub_hex")
                req_net = int(request.data.get("network", 1))
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            except (core.StateError, ValueError, TypeError) as exc:
                return Response({"error": str(exc)}, status=400)
            order_err = _check_order_escrow_ready(order, state)
            if order_err:
                return order_err
            if req_net not in core.VALID_NETWORKS:
                return Response({"error": "network must be 0, 1 or 2"}, status=400)
            if state.get("phase") not in ("AWAITING_PINS", "DKG_R1", "DKG_R2"):
                return Response({"error": f"cannot register pin in phase {state.get('phase')}"}, status=409)
            changed = False
            if state.get("peer_pins"):
                # network fixed once pins exist
                req_net = int(state.get("network", req_net))
            else:
                state["network"] = req_net
                changed = True
            existing = state["peer_pins"].get(caller_pid)
            if existing and existing != pin_hex:
                return Response({"error": "pin already locked for participant"}, status=409)
            other = "2" if caller_pid == "1" else "1"
            if state["peer_pins"].get(other) == pin_hex:
                return Response({"error": "maker and taker pins must differ"}, status=400)
            if existing != pin_hex:
                state["peer_pins"][caller_pid] = pin_hex
                changed = True
            existing_secp = state.get("peer_secp", {}).get(caller_pid)
            if existing_secp and existing_secp != secp_pub_hex:
                return Response({"error": "secp key already locked for participant"}, status=409)
            if state.get("peer_secp", {}).get(other) == secp_pub_hex:
                return Response({"error": "maker and taker secp keys must differ"}, status=400)
            if existing_secp != secp_pub_hex:
                state.setdefault("peer_secp", {})[caller_pid] = secp_pub_hex
                changed = True
            state["phase"] = state.get("phase") or "AWAITING_PINS"
            need_init = (
                "1" in state["peer_pins"]
                and "2" in state["peer_pins"]
                and not state.get("pins")
                and state.get("phase") == "AWAITING_PINS"
            )
            if changed:
                core.bump(state)
                try:
                    _save_state(order, state)
                except core.ConfigError as exc:
                    return Response({"error": str(exc)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            rev = state["revision"]
        if need_init:
            try:
                seeds = _coord_seeds(order_id)
                coord_id = _call_node({"op": "COORD_ID", "idPrivHex": seeds["idPrivHex"]})["pubkeyHex"].lower()
                r1 = _call_node(
                    {
                        "op": "DKG_R1",
                        "index": 3,
                        "seedHex": seeds["r1SeedHex"],
                        "idPrivHex": seeds["idPrivHex"],
                    }
                )["r1PackageHex"].lower()
            except (BridgeError, core.ConfigError) as exc:
                code = 500 if isinstance(exc, core.ConfigError) else 502
                return Response({"error": str(exc)}, status=code)

            def apply_init(st):
                if st.get("phase") != "AWAITING_PINS":
                    raise core.StateError(f"unexpected phase {st.get('phase')}")
                if len(st.get("peer_pins", {})) < 2:
                    raise core.StateError("pins missing")
                st["peer_pins"]["3"] = coord_id
                st["pins"] = [st["peer_pins"]["1"], st["peer_pins"]["2"], coord_id]
                st["r1"]["3"] = r1
                st["phase"] = "DKG_R1"

            final, err = _cas_commit(order_id, rev, apply_init)
            if err:
                return err
            state = final
        try:
            return Response(core.public_state(state, caller_pid))
        except core.StateError as exc:
            return Response({"error": str(exc)}, status=400)


class XmrDkgRound1View(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            order_err = _check_order_escrow_ready(order, state)
            if order_err:
                return order_err
            if state.get("phase") not in ("DKG_R1", "DKG_R2"):
                return Response({"error": f"R1 not accepted in phase {state.get('phase')}"}, status=409)
            try:
                expected_pin = state.get("peer_pins", {}).get(caller_pid, "")
                blob = core.validate_r1_package(caller_pid, request.data.get("r1_package_hex"), expected_pin)
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=400)
            existing = state["r1"].get(caller_pid)
            if existing and existing != blob:
                return Response({"error": "conflicting R1 package"}, status=409)
            if existing != blob:
                state["r1"][caller_pid] = blob
                core.bump(state)
                try:
                    _save_state(order, state)
                except core.ConfigError as exc:
                    return Response({"error": str(exc)}, status=500)
            need_coord_r2 = (
                len(state["r1"]) == 3
                and all(str(i) in state["r1"] for i in (1, 2, 3))
                and state.get("phase") == "DKG_R1"
                and "3->1" not in state["r2_plain"]
            )
            rev = state["revision"]
        if need_coord_r2:
            try:
                seeds = _coord_seeds(order_id)
                r1_hex = "".join(state["r1"][str(i)] for i in (1, 2, 3))
                pins_hex = "".join(state["pins"])
                r2 = _call_node(
                    {
                        "op": "DKG_R2",
                        "index": 3,
                        "idPrivHex": seeds["idPrivHex"],
                        "r1SeedHex": seeds["r1SeedHex"],
                        "seedHex": seeds["r2SeedHex"],
                        "r1Hex": r1_hex,
                        "pinsHex": pins_hex,
                    }
                )["r2Hex"].lower()
            except (BridgeError, core.ConfigError) as exc:
                code = 500 if isinstance(exc, core.ConfigError) else 502
                return Response({"error": str(exc)}, status=code)
            packets = [r2[i : i + core.R2_PACKET_HEX] for i in range(0, len(r2), core.R2_PACKET_HEX)]
            if len(packets) != 2:
                return Response({"error": "coordinator R2 returned unexpected packet count"}, status=502)

            def apply_r2(st):
                if st.get("phase") != "DKG_R1":
                    raise core.StateError(f"unexpected phase {st.get('phase')}")
                # packets are emitted in peer-index order j=1 then j=2
                st["r2_plain"]["3->1"] = packets[0]
                st["r2_plain"]["3->2"] = packets[1]
                st["phase"] = "DKG_R2"

            state, err = _cas_commit(order_id, rev, apply_r2)
            if err:
                return err
        try:
            return Response(core.public_state(state, caller_pid))
        except core.StateError as exc:
            return Response({"error": str(exc)}, status=400)


class XmrDkgRound2View(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            order_err = _check_order_escrow_ready(order, state)
            if order_err:
                return order_err
            if state.get("phase") not in ("DKG_R2", "ESCROW_READY"):
                return Response({"error": f"R2 not accepted in phase {state.get('phase')}"}, status=409)
            try:
                written = core.store_r2_edges(state, caller_pid, request.data.get("packages"))
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=409)
            if written > 0:
                core.bump(state)
                try:
                    _save_state(order, state)
                except core.ConfigError as exc:
                    return Response({"error": str(exc)}, status=500)
            complete = (
                all(k in state["r2_plain"] for k in ("1->3", "2->3", "3->1", "3->2"))
                and all(k in state["r2_encrypted"] for k in ("1->2", "2->1"))
                and state.get("phase") == "DKG_R2"
            )
            rev = state["revision"]
        if complete:
            try:
                fin = _coord_finalize(order_id, state)
            except (BridgeError, core.StateError, core.ConfigError) as exc:
                code = 500 if isinstance(exc, core.ConfigError) else 502
                return Response({"error": str(exc)}, status=code)

            def apply_fin(st):
                if st.get("phase") != "DKG_R2":
                    raise core.StateError(f"unexpected phase {st.get('phase')}")
                st["group_pub_hex"] = fin["groupPubHex"].lower()
                st["deposit_address"] = fin["depositAddress"]
                st["phase"] = "ESCROW_READY"

            state, err = _cas_commit(order_id, rev, apply_fin)
            if err:
                return err
        try:
            return Response(core.public_state(state, caller_pid))
        except core.StateError as exc:
            return Response({"error": str(exc)}, status=400)


class XmrProposeReleaseView(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            order_err = _check_order_escrow_ready(order, state)
            if order_err:
                return order_err
            if state.get("phase") not in ("ESCROW_READY", "CLSAG_SIGNING"):
                return Response({"error": f"cannot propose release in phase {state.get('phase')}"}, status=409)
            try:
                attempt = core.clean_hex(request.data.get("attempt_hex"), 8, "attempt_hex")
                digest = core.clean_hex(request.data.get("tx_lock_digest_hex"), 32, "tx_lock_digest_hex")
                tx_hex = core.clean_hex(
                    request.data.get("tx_proposal_hex"),
                    field_name="tx_proposal_hex",
                    max_bytes=core.MAX_TX_HEX_BYTES,
                )
                prep = core.clean_hex(
                    request.data.get("preprocess_hex"),
                    field_name="preprocess_hex",
                    max_bytes=core.MAX_FRAME_HEX_BYTES,
                )
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=400)
            if state.get("locked_tx_digest_hex") and state["locked_tx_digest_hex"] != digest:
                return Response(
                    {"error": "PAYOUT_TUPLE_CHANGED: retry mutated locked payout tuple"},
                    status=409,
                )
            if state.get("active_attempt_hex") not in ("", attempt):
                # Only block replacement when BOTH traders have already committed preprocess
                # blobs to the active attempt; a unilateral 1-of-2 proposal cannot freeze the order.
                if state.get("phase") == "CLSAG_SIGNING" and len(state.get("tx_preprocess", {})) >= 2:
                    return Response({"error": "another attempt is active"}, status=409)
            try:
                core.check_attempt_immutability(state, attempt, tx_hex)
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=409)
            rev = int(state.get("revision", 0))
            need_verify = state.get("active_attempt_hex") != attempt

        if need_verify:
            try:
                _coord_verify_proposal(order_id, state, tx_hex, digest)
            except BridgeError as exc:
                return Response({"error": f"invalid tx_proposal_hex or tx_lock_digest_hex: {exc}"}, status=400)
            except core.ConfigError as exc:
                return Response({"error": str(exc)}, status=500)

        def apply_propose(st):
            if st.get("phase") not in ("ESCROW_READY", "CLSAG_SIGNING"):
                raise core.StateError(f"cannot propose release in phase {st.get('phase')}")
            if st.get("locked_tx_digest_hex") and st["locked_tx_digest_hex"] != digest:
                raise core.StateError("PAYOUT_TUPLE_CHANGED: retry mutated locked payout tuple")
            if st.get("active_attempt_hex") != attempt:
                if st.get("phase") == "CLSAG_SIGNING" and len(st.get("tx_preprocess", {})) >= 2:
                    raise core.StateError("another attempt is active")
                st["active_attempt_hex"] = attempt
                st["pending_tx_digest_hex"] = digest
                st["tx_proposal_hex"] = tx_hex
                st["tx_sha256_hex"] = core.sha256_hex(bytes.fromhex(tx_hex))
                st["signer_quorum"] = [1, 2]
                st["tx_preprocess"] = {caller_pid: prep}
                st["tx_shares"] = {}
            else:
                if st.get("tx_proposal_hex") and st["tx_proposal_hex"] != tx_hex:
                    raise core.StateError("conflicting tx for active attempt")
                if st.get("pending_tx_digest_hex") and st["pending_tx_digest_hex"] != digest:
                    raise core.StateError("conflicting digest for active attempt")
                existing = st["tx_preprocess"].get(caller_pid)
                if existing and existing != prep:
                    raise core.StateError("conflicting preprocess for active attempt")
                st["tx_preprocess"][caller_pid] = prep
                if "1" in st["tx_preprocess"] and "2" in st["tx_preprocess"]:
                    st["locked_tx_digest_hex"] = digest
            st["phase"] = "CLSAG_SIGNING"

        state, err = _cas_commit(order_id, rev, apply_propose)
        if err:
            return err
        return Response(core.public_state(state, caller_pid))


class XmrRelaySignatureRoundView(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            order_err = _check_order_escrow_ready(order, state)
            if order_err:
                return order_err
            if state.get("phase") not in ("CLSAG_SIGNING", "DISPUTE"):
                return Response({"error": f"signing not active in phase {state.get('phase')}"}, status=409)
            quorum = [str(q) for q in state.get("signer_quorum", [1, 2])]
            if caller_pid not in quorum:
                return Response({"error": "caller not in active quorum"}, status=403)
            try:
                attempt = core.clean_hex(request.data.get("attempt_hex"), 8, "attempt_hex")
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=400)
            if attempt != state.get("active_attempt_hex"):
                return Response({"error": "stale or mismatched attempt_hex"}, status=409)
            raw_prep = request.data.get("preprocess_hex")
            raw_share = request.data.get("share_hex")
            if not raw_prep and not raw_share:
                return Response({"error": "provide preprocess_hex and/or share_hex"}, status=400)
            if raw_prep:
                try:
                    prep = core.clean_hex(
                        raw_prep, field_name="preprocess_hex", max_bytes=core.MAX_FRAME_HEX_BYTES
                    )
                except core.StateError as exc:
                    return Response({"error": str(exc)}, status=400)
                existing = state["tx_preprocess"].get(caller_pid)
                if existing and existing != prep:
                    return Response({"error": "conflicting preprocess for attempt"}, status=409)
                state["tx_preprocess"][caller_pid] = prep
                if (
                    state.get("phase") == "CLSAG_SIGNING"
                    and "1" in state["tx_preprocess"]
                    and "2" in state["tx_preprocess"]
                    and state.get("pending_tx_digest_hex")
                ):
                    state["locked_tx_digest_hex"] = state["pending_tx_digest_hex"]
            if raw_share:
                if not all(q in state["tx_preprocess"] for q in quorum):
                    return Response({"error": "all quorum preprocess blobs required first"}, status=409)
                try:
                    share = core.clean_hex(
                        raw_share, field_name="share_hex", max_bytes=core.MAX_FRAME_HEX_BYTES
                    )
                except core.StateError as exc:
                    return Response({"error": str(exc)}, status=400)
                existing = state["tx_shares"].get(caller_pid)
                if existing and existing != share:
                    return Response({"error": "conflicting share for attempt"}, status=409)
                state["tx_shares"][caller_pid] = share
            core.bump(state)
            try:
                _save_state(order, state)
            except core.ConfigError as exc:
                return Response({"error": str(exc)}, status=500)
        return Response(core.public_state(state, caller_pid))


def _monerod(method: str, payload: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    url = f"{MONEROD_RPC_URL}/{method}"
    data = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"}, method="POST")
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(req, timeout=15) as resp:
            raw_body = resp.read(4 * 1024 * 1024 + 1)
            if len(raw_body) > 4 * 1024 * 1024:
                raise BridgeError("monerod RPC response exceeded 4 MiB limit")
            return json.loads(raw_body.decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        raise BridgeError(f"monerod RPC error: {exc}") from exc


def _verify_tx(txid_hex: str, tx_hex: Optional[str] = None, broadcast: bool = False) -> None:
    if broadcast and tx_hex:
        res = _monerod("sendrawtransaction", {"tx_as_hex": tx_hex, "do_not_relay": False})
        if res.get("status") != "OK" or res.get("invalid_input") or res.get("double_spend"):
            raise BridgeError(f"monerod rejected transaction: {res}")
    res = _monerod("get_transactions", {"txs_hashes": [txid_hex], "decode_as_json": False})
    if res.get("status") != "OK":
        raise BridgeError(f"get_transactions failed: {res.get('status')}")
    missed = res.get("missed_tx") or []
    if txid_hex in missed:
        raise BridgeError("transaction not found on monerod (missed_tx)")
    txs = res.get("txs") or []
    match = None
    for entry in txs:
        if isinstance(entry, dict) and str(entry.get("tx_hash", "")).lower() == txid_hex:
            match = entry
            break
    if match is None:
        raise BridgeError("transaction not found on monerod")
    daemon_hex = str(match.get("as_hex") or "").strip().lower()
    if tx_hex and daemon_hex and daemon_hex != tx_hex.strip().lower():
        raise BridgeError("final_tx_hex does not match transaction bytes on monerod")
    if not (match.get("in_pool") is True or int(match.get("block_height", 0) or 0) > 0):
        raise BridgeError("transaction not in pool and not in a block")


class XmrCompleteReleaseView(_ParticipantView):
    def post(self, request, order_id: int):
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            caller_pid, err = _participant_pid(request, order)
            if err:
                return err
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            try:
                txid = core.clean_hex(request.data.get("txid_hex"), 32, "txid_hex")
                final_tx = core.clean_hex(
                    request.data.get("final_tx_hex"),
                    field_name="final_tx_hex",
                    max_bytes=core.MAX_TX_HEX_BYTES,
                )
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=400)
            if state.get("phase") == "COMPLETED":
                if state.get("final_txid_hex") == txid and state.get("final_tx_hex") == final_tx:
                    return Response(core.public_state(state, caller_pid))
                return Response({"error": "order already completed with a fixed transaction"}, status=409)
            if state.get("phase") != "CLSAG_SIGNING":
                return Response({"error": f"cannot complete in phase {state.get('phase')}"}, status=409)
            quorum = [str(q) for q in state.get("signer_quorum", [1, 2])]
            if not all(q in state.get("tx_preprocess", {}) and q in state.get("tx_shares", {}) for q in quorum):
                return Response(
                    {"error": "both quorum preprocess and share blobs required before completion"},
                    status=409,
                )
            try:
                core.validate_final_tx_against_proposal(final_tx, state.get("tx_proposal_hex", ""))
                proposal_for_verify = state.get("tx_proposal_hex", "")
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=400)
            broadcast = bool(request.data.get("broadcast", False))
            rev = int(state.get("revision", 0))
        try:
            _coord_verify_signed_tx(proposal_for_verify, final_tx, txid)
            _verify_tx(txid, final_tx, broadcast)
        except BridgeError as exc:
            return Response({"error": str(exc)}, status=502)

        def apply(st):
            if st.get("phase") != "CLSAG_SIGNING":
                raise core.StateError(f"unexpected phase {st.get('phase')}")
            st["final_txid_hex"] = txid
            st["final_tx_hex"] = final_tx
            st["broadcast_status"] = "OK"
            st["phase"] = "COMPLETED"

        state, err = _cas_commit(order_id, rev, apply)
        if err:
            return err
        return Response(core.public_state(state, caller_pid))


class XmrDisputeResolveView(APIView):
    authentication_classes = [TokenAuthentication, SessionAuthentication]
    permission_classes = []

    def post(self, request, order_id: int):
        if not _is_coordinator(request):
            return Response({"error": "coordinator authorization required"}, status=403)
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            action = str(request.data.get("action", "")).strip().lower()
            rev = int(state.get("revision", 0))
            if not state.get("deposit_address"):
                return Response({"error": "escrow DKG not finalized"}, status=409)

            if action == "open":
                if state.get("phase") not in ("ESCROW_READY", "CLSAG_SIGNING", "DISPUTE"):
                    return Response({"error": f"cannot open dispute in phase {state.get('phase')}"}, status=409)
                try:
                    winner = int(request.data.get("winner_participant_id", 0))
                    attempt = core.clean_hex(request.data.get("attempt_hex"), 8, "attempt_hex")
                    tx_hex = core.clean_hex(
                        request.data.get("tx_proposal_hex"),
                        field_name="tx_proposal_hex",
                        max_bytes=core.MAX_TX_HEX_BYTES,
                    )
                    ruling = request.data.get("ruling")
                    if winner not in (1, 2):
                        raise core.StateError("winner_participant_id must be 1 or 2")
                    if not isinstance(ruling, dict):
                        raise core.StateError("ruling tuple required")
                    ruling_digest = core.tx_lock_digest_from_ruling(ruling).hex()
                    if attempt in state.get("dispute_attempts", {}) or state.get("active_attempt_hex") == attempt:
                        raise core.StateError("attempt_hex already used; supply a fresh attempt_hex")
                    nseed = core.nonce_seed(_master_seed(), order_id, attempt, ruling_digest, tx_hex)
                except core.ConfigError as exc:
                    return Response({"error": str(exc)}, status=500)
                except (core.StateError, KeyError, ValueError, TypeError) as exc:
                    return Response({"error": str(exc)}, status=400)
            elif action != "finalize":
                return Response({"error": "action must be 'open' or 'finalize'"}, status=400)

        if action == "open":
            try:
                fin = _coord_finalize(order_id, state)
                prep = _call_node(
                    {
                        "op": "TX_PREPROCESS",
                        "keysHex": fin["keysHex"],
                        "txHex": tx_hex,
                        "seedHex": nseed,
                        "txLockDigestHex": ruling_digest,
                    }
                )["preprocessHex"].lower()
            except (BridgeError, core.StateError, core.ConfigError) as exc:
                code = 500 if isinstance(exc, core.ConfigError) else 502
                return Response({"error": str(exc)}, status=code)

            def apply_open(st):
                if st.get("phase") not in ("ESCROW_READY", "CLSAG_SIGNING", "DISPUTE"):
                    raise core.StateError(f"cannot open dispute in phase {st.get('phase')}")
                core.record_dispute_attempt(st, attempt, tx_hex, ruling_digest, winner)
                st["phase"] = "DISPUTE"
                st["locked_tx_digest_hex"] = ruling_digest
                st["pending_tx_digest_hex"] = ruling_digest
                st["active_attempt_hex"] = attempt
                st["tx_proposal_hex"] = tx_hex
                st["tx_sha256_hex"] = core.sha256_hex(bytes.fromhex(tx_hex))
                st["signer_quorum"] = [winner, 3]
                st["tx_preprocess"] = {"3": prep}
                st["tx_shares"] = {}

            final, err = _cas_commit(order_id, rev, apply_open)
            if err:
                return err
            return Response(
                {
                    "phase": "DISPUTE",
                    "signer_quorum": final["signer_quorum"],
                    "coord_preprocess_hex": final["tx_preprocess"]["3"],
                }
            )

        # finalize
        with transaction.atomic():
            order = get_object_or_404(Order.objects.select_for_update(), pk=order_id)
            try:
                state = _load_state(order)
            except (core.CryptoError, core.ConfigError) as exc:
                return Response({"error": str(exc)}, status=500)
            if state.get("phase") != "DISPUTE":
                return Response({"error": "order is not in DISPUTE"}, status=409)
            quorum = state.get("signer_quorum", [])
            if not (len(quorum) == 2 and quorum[1] == 3):
                return Response({"error": "invalid dispute quorum"}, status=409)
            winner = quorum[0]
            wkey = str(winner)
            try:
                attempt = core.clean_hex(state.get("active_attempt_hex"), 8, "attempt_hex")
                digest = core.clean_hex(state.get("locked_tx_digest_hex"), 32, "digest")
                tx_hex = core.clean_hex(state.get("tx_proposal_hex"), field_name="tx_proposal_hex")
            except core.StateError as exc:
                return Response({"error": str(exc)}, status=500)
            if wkey not in state["tx_preprocess"] or wkey not in state["tx_shares"]:
                return Response({"error": "winning participant preprocess/share required"}, status=409)
            try:
                nseed = core.nonce_seed(_master_seed(), order_id, attempt, digest, tx_hex)
            except core.ConfigError as exc:
                return Response({"error": str(exc)}, status=500)
            rev = int(state.get("revision", 0))
        try:
            fin = _coord_finalize(order_id, state)
            done = _call_node(
                {
                    "op": "TX_COMPLETE",
                    "keysHex": fin["keysHex"],
                    "txHex": tx_hex,
                    "seedHex": nseed,
                    "txLockDigestHex": digest,
                    "others": [{"participant": winner, "bytesHex": state["tx_preprocess"][wkey]}],
                    "shares": [{"participant": winner, "bytesHex": state["tx_shares"][wkey]}],
                }
            )
        except (BridgeError, core.StateError, core.ConfigError) as exc:
            code = 500 if isinstance(exc, core.ConfigError) else 502
            return Response({"error": str(exc)}, status=code)
        broadcast = bool(request.data.get("broadcast", False))
        try:
            _coord_verify_signed_tx(tx_hex, done["finalTxHex"], done["txidHex"])
            _verify_tx(done["txidHex"].lower(), done["finalTxHex"].lower(), broadcast)
        except BridgeError as exc:
            return Response({"error": str(exc)}, status=502)

        def apply_final(st):
            if st.get("phase") != "DISPUTE":
                raise core.StateError(f"unexpected phase {st.get('phase')}")
            st["tx_shares"]["3"] = done.get("coordShareHex", "")
            st["final_txid_hex"] = done["txidHex"].lower()
            st["final_tx_hex"] = done["finalTxHex"].lower()
            st["broadcast_status"] = "OK"
            st["phase"] = "COMPLETED"

        final, err = _cas_commit(order_id, rev, apply_final)
        if err:
            return err
        return Response(
            {
                "phase": "COMPLETED",
                "final_txid_hex": final["final_txid_hex"],
                "final_tx_hex": final["final_tx_hex"],
                "broadcast_status": final["broadcast_status"],
            }
        )


class XmrEscrowStateView(_ParticipantView):
    def get(self, request, order_id: int):
        order = get_object_or_404(Order, pk=order_id)
        caller_pid, err = _participant_pid(request, order)
        if err:
            return err
        try:
            state = _load_state(order)
        except (core.CryptoError, core.ConfigError) as exc:
            return Response({"error": str(exc)}, status=500)
        return Response(core.public_state(state, caller_pid))


urlpatterns = [
    path("orders/<int:order_id>/pin/", XmrEscrowRegisterPinView.as_view(), name="xmr-pin"),
    path("orders/<int:order_id>/dkg/r1/", XmrDkgRound1View.as_view(), name="xmr-r1"),
    path("orders/<int:order_id>/dkg/r2/", XmrDkgRound2View.as_view(), name="xmr-r2"),
    path("orders/<int:order_id>/propose/", XmrProposeReleaseView.as_view(), name="xmr-propose"),
    path("orders/<int:order_id>/sign/", XmrRelaySignatureRoundView.as_view(), name="xmr-sign"),
    path("orders/<int:order_id>/complete/", XmrCompleteReleaseView.as_view(), name="xmr-complete"),
    path("orders/<int:order_id>/dispute/", XmrDisputeResolveView.as_view(), name="xmr-dispute"),
    path("orders/<int:order_id>/state/", XmrEscrowStateView.as_view(), name="xmr-state"),
]
