"""Stdlib + cryptography unit tests for api/xmr_escrow/core.py.

Run in CT 102:
  PYTHONPATH=/home/hermes/.hermes/cache/scratch/pydeps \
  /home/hermes/.hermes/tools/python-3.14.9+20261021-linux-x64/bin/python3 \
  -m unittest discover -s api/xmr_escrow/tests -v
"""

import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from api.xmr_escrow import core  # noqa: E402

MASTER = bytes.fromhex("01" * 32)
AEAD_KEY = bytes.fromhex("02" * 32)
ORDER_ID = 7


class AeadStateTests(unittest.TestCase):
    def test_roundtrip_and_aad_binding(self):
        state = core.default_state(1)
        state["phase"] = "DKG_R1"
        env = core.wrap_state(state, ORDER_ID, AEAD_KEY)
        self.assertNotIn("phase", str(env))
        self.assertEqual(core.unwrap_state(env, ORDER_ID, AEAD_KEY), state)
        with self.assertRaises(core.CryptoError):
            core.unwrap_state(env, ORDER_ID + 1, AEAD_KEY)
        with self.assertRaises(core.CryptoError):
            core.unwrap_state(env, ORDER_ID, b"\x03" * 32)

    def test_missing_key_fails_closed(self):
        with self.assertRaises(core.ConfigError):
            core.aead_key_bytes({})
        with self.assertRaises(core.ConfigError):
            core.master_seed_bytes({})


class DigestParityTests(unittest.TestCase):
    def test_rust_vector(self):
        # Produced by rust-signer tx_lock_digest_from_parts on ABI v6.
        digest = core.tx_lock_digest_from_parts(
            input_hash=bytes.fromhex("11" * 32),
            recipient="44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
            principal=1234567890123,
            tip=2500000000,
            tip_bps=20,
            miner_fee=20000,
            change="54JGibj5x5SKNDoLUdAqz8ey1B7x1n2skYgWkx7jvXyYH8eGjRQFEM57F9xWdvMy6aGoALNkXc9vij2VjS85h6UtT1mnSvX",
            ovk=bytes.fromhex("22" * 32),
            hf=16,
            net=1,
        )
        self.assertEqual(
            digest.hex(),
            "6694598d8db95726141e6aa8c9b6a7b647e8b11000e27bad39f1ec8aa98a016f",
        )

    def test_ruling_rejects_bad_tip_bps(self):
        ruling = {
            "inputs": [
                {
                    "key": "11" * 32,
                    "key_offset": "22" * 32,
                    "commitment": "33" * 32,
                    "amount": 5,
                }
            ],
            "recipient": "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A",
            "principal": 1000,
            "tip": 10,
            "tip_bps": 99,
            "miner_fee": 1,
            "change": "",
            "ovk_hex": "44" * 32,
            "hf": 16,
            "net": 1,
        }
        with self.assertRaises(core.StateError):
            core.tx_lock_digest_from_ruling(ruling)


class NonceTests(unittest.TestCase):
    def test_nonce_bound_to_tx_bytes(self):
        a = core.nonce_seed(MASTER, ORDER_ID, "aa" * 8, "bb" * 32, "cc" * 100)
        same = core.nonce_seed(MASTER, ORDER_ID, "aa" * 8, "bb" * 32, "cc" * 100)
        other_tx = core.nonce_seed(MASTER, ORDER_ID, "aa" * 8, "bb" * 32, "cc" * 100 + "dd")
        self.assertEqual(a, same)
        self.assertNotEqual(a, other_tx)

    def test_dispute_attempt_single_use(self):
        state = core.default_state(1)
        core.record_dispute_attempt(state, "aa" * 8, "cc" * 100, "bb" * 32, 1)
        with self.assertRaises(core.StateError):
            core.record_dispute_attempt(state, "aa" * 8, "cc" * 100, "bb" * 32, 1)
        with self.assertRaises(core.StateError):
            core.record_dispute_attempt(state, "aa" * 8, "dd" * 100, "bb" * 32, 2)

    def test_active_attempt_immutable_tx(self):
        state = core.default_state(1)
        state["active_attempt_hex"] = "aa" * 8
        state["tx_proposal_hex"] = "cc" * 100
        state["tx_sha256_hex"] = core.sha256_hex(bytes.fromhex("cc" * 100))
        core.check_attempt_immutability(state, "aa" * 8, "cc" * 100)
        with self.assertRaises(core.StateError):
            core.check_attempt_immutability(state, "aa" * 8, "dd" * 100)


class R2Tests(unittest.TestCase):
    @staticmethod
    def packet(frm, to):
        raw = frm.to_bytes(2, "little") + to.to_bytes(2, "little") + bytes(96)
        return raw.hex()

    def test_edge_validation(self):
        state = core.default_state(1)
        written = core.store_r2_edges(
            state,
            "1",
            {"2": "ab" * 64, "3": self.packet(1, 3)},
        )
        self.assertEqual(written, 2)
        self.assertIn("1->3", state["r2_plain"])
        self.assertIn("1->2", state["r2_encrypted"])
        # Idempotent retry
        self.assertEqual(
            core.store_r2_edges(state, "1", {"2": "ab" * 64, "3": self.packet(1, 3)}),
            0,
        )
        with self.assertRaises(core.StateError):
            core.store_r2_edges(state, "1", {"2": "cd" * 64, "3": self.packet(1, 3)})
        with self.assertRaises(core.StateError):
            core.store_r2_edges(state, "1", {"2": "ab" * 64, "3": self.packet(3, 3)})
        with self.assertRaises(core.StateError):
            core.store_r2_edges(state, "1", {"2": "ab" * 64})

    def test_coordinator_blob_uses_only_coord_edges(self):
        state = core.default_state(1)
        core.store_r2_edges(state, "1", {"2": "ab" * 64, "3": self.packet(1, 3)})
        core.store_r2_edges(state, "2", {"1": "cd" * 64, "3": self.packet(2, 3)})
        blob = core.coordinator_r2_blob(state)
        self.assertEqual(blob, self.packet(1, 3) + self.packet(2, 3))
        self.assertNotIn("ab" * 64, blob)
        self.assertNotIn("cd" * 64, blob)

    def test_public_state_filters_foreign_r2(self):
        state = core.default_state(1)
        core.store_r2_edges(state, "1", {"2": "ab" * 64, "3": self.packet(1, 3)})
        core.store_r2_edges(state, "2", {"1": "cd" * 64, "3": self.packet(2, 3)})
        state["r2_plain"]["3->1"] = self.packet(3, 1)
        state["r2_plain"]["3->2"] = self.packet(3, 2)
        state["view_scalar_hex"] = "ee" * 32
        for caller in ("1", "2"):
            view = core.public_state(state, caller)
            self.assertNotIn("view_scalar_hex", view)
            self.assertNotIn("coord_keys_hex", view)
            blob = str(view)
            if caller == "1":
                self.assertIn("3->1", view["r2_plain_for_caller"])
                self.assertIn("2->1", view["r2_encrypted_for_caller"])
                self.assertNotIn("3->2", view["r2_plain_for_caller"])
                self.assertNotIn("1->2", view["r2_encrypted_for_caller"])
                self.assertNotIn("ab" * 64, blob)
            else:
                self.assertIn("3->2", view["r2_plain_for_caller"])
                self.assertIn("1->2", view["r2_encrypted_for_caller"])
                self.assertNotIn("cd" * 64, blob)


class R1AndTxValidationTests(unittest.TestCase):
    def test_validate_r1_package(self):
        pin = "5866666666666666666666666666666666666666666666666666666666666666"
        head = (3).to_bytes(2, "little") + (2).to_bytes(2, "little") + (1).to_bytes(2, "little")
        body = bytes(128) + bytes.fromhex(pin) + bytes(64)
        pkt = (head + body).hex()
        self.assertEqual(core.validate_r1_package("1", pkt, pin), pkt)
        with self.assertRaises(core.StateError):
            core.validate_r1_package("2", pkt, pin)
        with self.assertRaises(core.StateError):
            core.validate_r1_package(
                "1", pkt, "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"
            )
        with self.assertRaises(core.StateError):
            core.validate_r1_package("1", pkt[:-2], pin)

    def test_clean_hex_max_bytes(self):
        self.assertEqual(core.clean_hex("abcd", max_bytes=2), "abcd")
        with self.assertRaises(core.StateError):
            core.clean_hex("abcdef", max_bytes=2)

    def test_validate_final_tx_against_proposal(self):
        # Minimal SignableTransaction header: rct=6 | ovk(32B) | n_in=1 | pad
        proposal = (bytes([6]) + bytes(32) + bytes([1, 0])).hex()
        # Minimal Monero v2 tx prefix: ver=2, unlock=0, vin=1 (0x02, amt=0, ring=2, ofs=[1,2], ki=32B),
        # vout=2 (amt=0, tag=0x03, 33B each), extra_len=2 (0x00,0x00), rct=6, fee=20000 (0xa09c01), tail
        tx = (
            bytes([2, 0, 1, 0x02, 0, 2, 1, 2])
            + (b"\x11" * 32)
            + bytes([2])
            + (bytes([0, 0x03]) + b"\x22" * 33)
            + (bytes([0, 0x03]) + b"\x33" * 33)
            + bytes([2, 0, 0, 6, 0xA0, 0x9C, 0x01, 0x00])
        ).hex()
        core.validate_final_tx_against_proposal(tx, proposal)
        bad_rct_prop = (bytes([5]) + bytes(32) + bytes([1, 0])).hex()
        with self.assertRaises(core.StateError):
            core.validate_final_tx_against_proposal(tx, bad_rct_prop)


class CurvePointValidationTests(unittest.TestCase):
    def test_ed25519_rejects_small_order_and_off_curve(self):
        # Identity point (01 00..00) must be rejected
        with self.assertRaises(core.StateError):
            core.validate_ed25519_pubkey_hex("01" + "00" * 31)
        # Non-canonical y >= p (ff..ff)
        with self.assertRaises(core.StateError):
            core.validate_ed25519_pubkey_hex("ff" * 32)
        # Known valid Ed25519 basepoint B compressed: 58666666...
        basepoint = "5866666666666666666666666666666666666666666666666666666666666666"
        self.assertEqual(core.validate_ed25519_pubkey_hex(basepoint), basepoint)
        # 2 * B is also a valid prime-order point
        two_b = "c9a3f86aae465f0e56513864510f3997561fa2c9e85ea21dc2292309f3cd6022"
        self.assertEqual(core.validate_ed25519_pubkey_hex(two_b), two_b)

    def test_secp_xonly_validation(self):
        # Generator G x-coordinate on secp256k1
        gx = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
        self.assertEqual(core.validate_secp_xonly_hex(gx), gx)
        # Zero and >= p rejected
        with self.assertRaises(core.StateError):
            core.validate_secp_xonly_hex("00" * 32)
        with self.assertRaises(core.StateError):
            core.validate_secp_xonly_hex("ff" * 32)
        # x = 5 -> x^3 + 7 = 132, which is a non-residue mod secp256k1 p
        with self.assertRaises(core.StateError):
            core.validate_secp_xonly_hex("00" * 31 + "05")


if __name__ == "__main__":
    unittest.main()
