//! ABI v5: address encoding against the stagenet fixture, transaction builder,
//! and the transaction-level 2-of-3 signing + assembly path.

use frost::curve::Ed25519;
use frost::dkg::ThresholdKeys;
use monero_wallet::transaction::Transaction;
use monero_wallet::ringct::RctPrunable;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng as _};

use xmr_counter_wasm_signer::abi;

const FIXTURE: &str = include_str!("fixtures/stagenet_2of3_fixture.json");

fn hexs(b: &[u8]) -> String {
  b.iter().map(|x| format!("{x:02x}")).collect()
}

fn seed32(rng: &mut ChaCha20Rng) -> [u8; 32] {
  let mut out = [0u8; 32];
  rng.fill_bytes(&mut out);
  out
}

struct Dkg {
  keys: [Vec<u8>; 3],
  group_pub: Vec<u8>,
}

fn run_dkg(rng: &mut ChaCha20Rng) -> Dkg {
  let mut ids = [[0u8; 32]; 3];
  for id in ids.iter_mut() {
    *id = seed32(rng);
  }
  let mut pins = Vec::new();
  for id in ids.iter() {
    pins.extend_from_slice(&abi::dkg_id_pub(id).unwrap());
  }
  let mut r1 = Vec::new();
  let mut handles = [0u32; 3];
  for i in 0 .. 3usize {
    let out = abi::dkg_r1((i + 1) as u16, 2, 3, &seed32(rng), &ids[i]).unwrap();
    handles[i] = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
    r1.extend_from_slice(&out[4 ..]);
  }
  let mut r2 = Vec::new();
  for i in 0 .. 3usize {
    r2.extend_from_slice(&abi::dkg_r2(handles[i], &seed32(rng), &r1, &pins).unwrap());
  }
  let mut keys: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut group_pub = Vec::new();
  for i in 0 .. 3usize {
    let out = abi::dkg_finalize(handles[i], &r1, &pins, &r2).unwrap();
    group_pub = out[0 .. 32].to_vec();
    keys[i] = out[32 ..].to_vec();
  }
  Dkg { keys, group_pub }
}

#[test]
fn abi_encode_address_matches_stagenet_fixture() {
  let fx: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
  let share1 = hex::decode(fx["shares"]["1"].as_str().unwrap()).unwrap();
  let keys = ThresholdKeys::<Ed25519>::read(&mut &share1[..]).unwrap();
  let group_pub = keys.group_key().compress().to_bytes();
  let view = hex::decode(fx["view_scalar"].as_str().unwrap()).unwrap();
  let expected = fx["deposit_address"].as_str().unwrap();

  let got = abi::encode_address(1, &group_pub, &view).unwrap();
  assert_eq!(String::from_utf8(got.clone()).unwrap(), expected);

  // Different network selects a different leading byte, same keys.
  let main = abi::encode_address(0, &group_pub, &view).unwrap();
  let test = abi::encode_address(2, &group_pub, &view).unwrap();
  assert_ne!(main, got);
  assert_ne!(test, got);
  assert_ne!(main, test);

  // Fail-closed inputs.
  assert_eq!(abi::encode_address(3, &group_pub, &view).unwrap_err(), abi::E_ARGS);
  assert_eq!(abi::encode_address(1, &group_pub[..31], &view).unwrap_err(), abi::E_ARGS);
  let mut bad = group_pub;
  bad[0] ^= 0x80; // likely non-decompressible, but at minimum a different point
  let res = abi::encode_address(1, &bad, &view);
  if let Ok(addr) = &res {
    assert_ne!(String::from_utf8(addr.clone()).unwrap(), expected);
  }
}

struct Built {
  miner_fee: u64,
  principal: u64,
  tip: u64,
  txblob: Vec<u8>,
  tx_keys: Vec<[u8; 32]>,
  lock_digest: [u8; 32],
}

fn parse_build(out: &[u8]) -> Built {
  assert_eq!(out[0], 1);
  let miner_fee = u64::from_le_bytes(out[1 .. 9].try_into().unwrap());
  let principal = u64::from_le_bytes(out[9 .. 17].try_into().unwrap());
  let tip = u64::from_le_bytes(out[17 .. 25].try_into().unwrap());
  let tx_len = u32::from_le_bytes(out[25 .. 29].try_into().unwrap()) as usize;
  let txblob = out[29 .. 29 + tx_len].to_vec();
  let nkeys = u32::from_le_bytes(out[29 + tx_len .. 33 + tx_len].try_into().unwrap()) as usize;
  assert_eq!(out.len(), 33 + tx_len + nkeys * 32 + 32);
  let mut tx_keys = Vec::new();
  for i in 0 .. nkeys {
    tx_keys.push(out[33 + tx_len + i * 32 .. 33 + tx_len + (i + 1) * 32].try_into().unwrap());
  }
  let d0 = 33 + tx_len + nkeys * 32;
  let lock_digest = out[d0 .. d0 + 32].try_into().unwrap();
  Built { miner_fee, principal, tip, txblob, tx_keys, lock_digest }
}

fn sign_tx(
  keys: &[(&[u8], u16)],
  txblob: &[u8],
  rng: &mut ChaCha20Rng,
) -> Result<Vec<u8>, i32> {
  let mut handles = Vec::new();
  let mut pps: Vec<(u16, Vec<u8>)> = Vec::new();
  for (blob, id) in keys {
    let out = abi::tx_preprocess(blob, txblob, &seed32(rng), &[])?;
    handles.push((u32::from_le_bytes(out[0 .. 4].try_into().unwrap()), *id));
    pps.push((*id, out[4 ..].to_vec()));
  }
  let mut shares: Vec<(u16, Vec<u8>)> = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = pps
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| abi::frame(*peer, bytes))
      .collect();
    shares.push((id, abi::tx_share(h, &others)?));
  }
  let mut results = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = shares
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| abi::frame(*peer, bytes))
      .collect();
    results.push(abi::tx_complete(h, &others)?);
  }
  for r in &results[1 ..] {
    assert_eq!(r, &results[0], "every signer must assemble the same transaction");
  }
  Ok(results.remove(0))
}

#[test]
fn abi_v5_build_and_sign_stagenet_style_tx() {
  let fx: serde_json::Value = serde_json::from_str(FIXTURE).unwrap();
  let recipient = fx["recipient_address"].as_str().unwrap();
  let recipient_addr = monero_wallet::address::MoneroAddress::from_str(
    monero_wallet::address::Network::Stagenet,
    recipient,
  )
  .unwrap();
  assert_eq!(recipient_addr.to_string(), recipient);

  let mut rng = ChaCha20Rng::seed_from_u64(0xAB1E5);
  let d = run_dkg(&mut rng);
  let vs = abi::view_scalar(&d.group_pub).unwrap();
  let deposit = String::from_utf8(abi::encode_address(1, &d.group_pub, &vs).unwrap()).unwrap();

  let inputs = abi::test_input(&d.group_pub, 42).unwrap();
  let ovk = seed32(&mut rng);

  // Tip cap is enforced in the builder, fail-closed.
  let err = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 251, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_ARGS);
  // A tip address with 0 bps (or bps with no address) is rejected.
  let err = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 0, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap_err();
  assert_eq!(err, abi::E_ARGS);

  let out = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
  )
  .expect("builder must converge");
  let built = parse_build(&out);
  assert_eq!(built.principal, xmr_counter_wasm_signer::RING_AMOUNT);
  assert_eq!(built.tip, 0);
  assert!(built.miner_fee > 0, "miner fee must be non-zero");
  assert!(built.miner_fee < built.principal / 100, "fee must be sane");
  assert_eq!(built.tx_keys.len(), 1);
  assert_ne!(built.tx_keys[0], [0u8; 32]);
  assert_ne!(built.lock_digest, [0u8; 32], "txLockDigest must be present");

  // txLockDigest parity: matches on the right digest, rejects a mismatch.
  let pp_ok = abi::tx_preprocess(
    &d.keys[0],
    &built.txblob,
    &seed32(&mut rng),
    &built.lock_digest,
  )
  .unwrap();
  assert!(!pp_ok.is_empty());
  let mut wrong_digest = built.lock_digest;
  wrong_digest[0] ^= 0x01;
  let err = abi::tx_preprocess(&d.keys[0], &built.txblob, &seed32(&mut rng), &wrong_digest)
    .unwrap_err();
  assert_eq!(err, abi::E_CRYPTO);
  let err = abi::tx_preprocess(&d.keys[0], &built.txblob, &seed32(&mut rng), &[0u8; 31])
    .unwrap_err();
  assert_eq!(err, abi::E_ARGS);

  // Every party can preprocess the same blob; blobs are same length, distinct.
  let h0 = abi::tx_preprocess(&d.keys[0], &built.txblob, &seed32(&mut rng), &[]).unwrap();
  let h1 = abi::tx_preprocess(&d.keys[1], &built.txblob, &seed32(&mut rng), &[]).unwrap();
  assert_eq!(h0[4 ..].len(), h1[4 ..].len());
  assert_ne!(h0[4 ..], h1[4 ..], "preprocess carries per-party nonce material");
  drop((h0, h1));
  let mut rng = ChaCha20Rng::seed_from_u64(0xAB1E5);

  // 2-of-3: BUYER + SELLER.
  let signed = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2)],
    &built.txblob,
    &mut rng,
  )
  .expect("BUYER + SELLER must assemble the tx");
  let txid = signed[0 .. 32].to_vec();
  let txbytes = signed[32 ..].to_vec();
  let tx: Transaction = Transaction::read(&mut &txbytes[..]).expect("assembled bytes must parse");
  let pruned: monero_wallet::transaction::Transaction<monero_wallet::transaction::Pruned> =
    tx.clone().into();
  assert_eq!(
    pruned.hash_with_prunable_hash([0u8; 32]).unwrap()[..],
    txid[..],
    "reported txid must be the network txid (prunable excluded)"
  );
  match &tx {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.inputs.len(), 1);
      assert_eq!(prefix.outputs.len(), 2);
      let proofs = proofs.as_ref().expect("RingCT proofs present");
      assert_eq!(proofs.base.fee, built.miner_fee);
      assert!(matches!(proofs.prunable, RctPrunable::Clsag { .. }));
    }
    _ => panic!("expected a V2 transaction"),
  }

  // ABI v7: signed tx must bind to the proposal prefix (key_offsets, outputs, extra).
  let verified = abi::verify_signed_tx(&built.txblob, &txbytes).expect("signed tx verifies");
  assert_eq!(verified[..], txid[..], "verify_signed_tx returns the network txid");
  let mut tampered = tx.clone();
  if let Transaction::V2 { prefix, .. } = &mut tampered {
    prefix.outputs[0].key = prefix.outputs[1].key;
  }
  let tampered_bytes = tampered.serialize();
  assert_eq!(
    abi::verify_signed_tx(&built.txblob, &tampered_bytes).unwrap_err(),
    abi::E_CRYPTO,
    "a swapped output destination must be rejected"
  );

  // Dispute coalition [SELLER, ARBITER] over the same tx yields the same txid.
  let signed_b = sign_tx(
    &[(&d.keys[1], 2), (&d.keys[2], 3)],
    &built.txblob,
    &mut rng,
  )
  .expect("SELLER + ARBITER must assemble the tx");
  assert_eq!(signed_b[0 .. 32], txid[..], "txid is coalition-independent");
  // Prunable CLSAG bytes are randomized per signing run; the txid is not.
  assert_ne!(signed_b[32 ..], txbytes[..]);
  let txb: Transaction = Transaction::read(&mut &signed_b[32 ..]).expect("dispute tx parses");
  match &txb {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.inputs.len(), 1);
      assert_eq!(prefix.outputs.len(), 2);
      assert!(matches!(
        proofs.as_ref().unwrap().prunable,
        RctPrunable::Clsag { .. }
      ));
    }
    _ => panic!("expected V2"),
  }

  // 3-of-3 also lands on the same txid.
  let signed_c = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2), (&d.keys[2], 3)],
    &built.txblob,
    &mut rng,
  )
  .expect("3-of-3 must assemble the tx");
  assert_eq!(signed_c[0 .. 32], txid[..]);

  // 1-of-3 must fail, and a tampered tx blob must not parse.
  assert!(sign_tx(&[(&d.keys[0], 1)], &built.txblob, &mut rng).is_err());
  let bad = built.txblob[.. built.txblob.len() - 9].to_vec();
  let err = abi::tx_preprocess(&d.keys[0], &bad, &seed32(&mut rng), &[]);
  assert!(err.is_err(), "truncated SignableTransaction must fail closed");

  // Tip path: 100 bps produces a second payment address + smaller recipient net.
  let out = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), recipient.as_bytes(), 100, deposit.as_bytes(),
    20_000, 10_000,
  )
  .unwrap();
  let tipped = parse_build(&out);
  assert_eq!(tipped.tip, built.principal / 100);
  assert_eq!(tipped.tx_keys.len(), 1);
  assert_ne!(tipped.lock_digest, built.lock_digest, "payout-tier change alters lock");
  abi::tx_preprocess(&d.keys[0], &tipped.txblob, &seed32(&mut rng), &tipped.lock_digest)
    .expect("tipped tx accepts its own digest");
  assert_eq!(tipped.txblob[0], 6, "SignableTransaction begins with RctType byte");
  assert_eq!(built.txblob[0], 6);
  assert!(tipped.txblob.len() > built.txblob.len(), "extra tip output grows the tx");
  // The tipped tx signs and assembles too, with its own (different) txid.
  let signed_tip = sign_tx(
    &[(&d.keys[0], 1), (&d.keys[1], 2)],
    &tipped.txblob,
    &mut rng,
  )
  .expect("tipped tx must sign");
  assert_ne!(signed_tip[0 .. 32], txid[..]);
  let tx_tip: Transaction =
    Transaction::read(&mut &signed_tip[32 ..]).expect("signed tipped tx parses");
  match &tx_tip {
    Transaction::V2 { prefix, proofs } => {
      assert_eq!(prefix.outputs.len(), 3, "recipient + tip + change");
      let proofs = proofs.as_ref().unwrap();
      assert_eq!(proofs.base.fee, tipped.miner_fee);
    }
    _ => panic!("expected V2"),
  }

  // tx key hex is stable across rebuilds with the same OVK.
  let out_again = abi::build_tx(
    16, 1, &ovk, &inputs, recipient.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
  )
  .unwrap();
  let again = parse_build(&out_again);
  assert_eq!(again.tx_keys[0], built.tx_keys[0]);
  assert_eq!(again.lock_digest, built.lock_digest, "lock digest is deterministic");
  assert_eq!(hexs(&built.tx_keys[0]).len(), 64);

  // A different recipient changes the lock digest (and the tx payload).
  let other = fx["recipient_address_alt"].as_str().unwrap_or(recipient);
  if other != recipient {
    let alt = abi::build_tx(
      16, 1, &ovk, &inputs, other.as_bytes(), &[], 0, deposit.as_bytes(), 20_000, 10_000,
    )
    .unwrap();
    let alt = parse_build(&alt);
    assert_ne!(alt.lock_digest, built.lock_digest);
    let err = abi::tx_preprocess(&d.keys[0], &alt.txblob, &seed32(&mut rng), &built.lock_digest)
      .unwrap_err();
    assert_eq!(err, abi::E_CRYPTO);
  }
}
