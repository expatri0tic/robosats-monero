//! ABI v6: BIP-340 Schnorr + secp256k1 ECDH (NIP-44 v2 primitives).

use sha2::{Digest as _, Sha256};
use xmr_counter_wasm_signer::abi;

const BIP340_VECTORS: &str = include_str!("fixtures/bip340.csv");

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
  let mut k = [0u8; 64];
  if key.len() > 64 {
    let h = Sha256::digest(key);
    k[.. 32].copy_from_slice(&h);
  } else {
    k[.. key.len()].copy_from_slice(key);
  }
  let mut ipad = [0x36u8; 64];
  let mut opad = [0x5cu8; 64];
  for i in 0 .. 64 {
    ipad[i] ^= k[i];
    opad[i] ^= k[i];
  }
  let mut inner = Sha256::new();
  inner.update(ipad);
  inner.update(msg);
  let inner = inner.finalize();
  let mut outer = Sha256::new();
  outer.update(opad);
  outer.update(inner);
  outer.finalize().into()
}

#[test]
fn bip340_official_vectors() {
  let mut checked = 0usize;
  let mut signed = 0usize;
  for line in BIP340_VECTORS.lines().skip(1) {
    let cols: Vec<&str> = line.splitn(8, ',').collect();
    assert!(cols.len() >= 7, "malformed vector row");
    let idx: usize = cols[0].parse().unwrap();
    // Vectors 15..18 use non-32-byte messages; this ABI is fixed 32-byte.
    if idx > 14 {
      continue;
    }
    let sk = hex::decode(cols[1]).unwrap();
    let pk = hex::decode(cols[2]).unwrap();
    let aux = hex::decode(cols[3]).unwrap();
    let msg = hex::decode(cols[4]).unwrap();
    let sig = hex::decode(cols[5]).unwrap();
    assert_eq!(pk.len(), 32);
    assert_eq!(msg.len(), 32);
    assert_eq!(sig.len(), 64);
    let want_valid = cols[6] == "TRUE";

    if !sk.is_empty() {
      let got = abi::bip340_sign(&sk, &msg, &aux).unwrap();
      assert_eq!(got, sig, "sign mismatch on BIP-340 vector {idx}");
      signed += 1;
    }
    let res = abi::bip340_verify(&pk, &msg, &sig);
    if want_valid {
      assert_eq!(res, 1, "valid vector {idx} rejected");
    } else {
      assert!(res <= 0, "invalid vector {idx} accepted ({res})");
    }
    checked += 1;
  }
  assert_eq!(checked, 15, "expected all 15 fixed-length BIP-340 vectors");
  assert_eq!(signed, 4, "vectors 0..3 carry signing keys");
}

#[test]
fn bip340_rejects_bad_lengths_and_keys() {
  let sk = [1u8; 32];
  let msg = [2u8; 32];
  let aux = [3u8; 32];
  assert_eq!(abi::bip340_sign(&sk[.. 31], &msg, &aux).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::bip340_sign(&sk, &msg[.. 31], &aux).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::bip340_sign(&sk, &msg, &aux[.. 31]).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::secp_xonly_pub(&sk[.. 31]).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::bip340_verify(&[0u8; 32], &msg, &[0u8; 64]), abi::E_FORMAT);
  assert_eq!(abi::bip340_verify(&[9u8; 31], &msg, &[0u8; 64]), abi::E_ARGS);

  let pk = abi::secp_xonly_pub(&sk).unwrap();
  assert_eq!(pk.len(), 32);
  let sig = abi::bip340_sign(&sk, &msg, &aux).unwrap();
  assert_eq!(abi::bip340_verify(&pk, &msg, &sig), 1);
  let mut tampered = sig;
  tampered[63] ^= 1;
  assert_eq!(abi::bip340_verify(&pk, &msg, &tampered), 0);
}

#[test]
fn secp256k1_ecdh_matches_nip44_conversation_keys() {
  // NIP-44 spec example: sec1=1, sec2=2 -> conversation key c41c7753...
  let one = hex::decode(
    "0000000000000000000000000000000000000000000000000000000000000001",
  )
  .unwrap();
  let two = hex::decode(
    "0000000000000000000000000000000000000000000000000000000000000002",
  )
  .unwrap();
  let pub1 = abi::secp_xonly_pub(&one).unwrap();
  let pub2 = abi::secp_xonly_pub(&two).unwrap();
  let shared12 = abi::secp_ecdh(&one, &pub2).unwrap();
  let shared21 = abi::secp_ecdh(&two, &pub1).unwrap();
  assert_eq!(shared12.len(), 32);
  assert_eq!(shared12, shared21, "ECDH must be symmetric");
  let conv = hmac_sha256(b"nip44-v2", &shared12);
  assert_eq!(
    hex::encode(conv),
    "c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d"
  );

  // Official vector with a random-looking x-only pubkey.
  let sec1 = hex::decode(
    "315e59ff51cb9209768cf7da80791ddcaae56ac9775eb25b6dee1234bc5d2268",
  )
  .unwrap();
  let peer = hex::decode(
    "c2f9d9948dc8c7c38321e4b85c8558872eafa0641cd269db76848a6073e69133",
  )
  .unwrap();
  let shared = abi::secp_ecdh(&sec1, &peer).unwrap();
  assert_eq!(
    hex::encode(hmac_sha256(b"nip44-v2", &shared)),
    "3dfef0ce2a4d80a25e7a328accf73448ef67096f65f79588e358d9a0eb9013f1"
  );

  // Fail closed on bad scalars and points.
  assert_eq!(abi::secp_ecdh(&[0u8; 32], &peer).unwrap_err(), abi::E_FORMAT);
  assert_eq!(abi::secp_ecdh(&[0xffu8; 32], &peer).unwrap_err(), abi::E_FORMAT);
  assert_eq!(abi::secp_ecdh(&sec1, &[0xffu8; 32]).unwrap_err(), abi::E_FORMAT);
  assert_eq!(abi::secp_ecdh(&sec1[.. 31], &peer).unwrap_err(), abi::E_ARGS);
}
