//! Drives the per-party 2-of-3 C-ABI end to end: three independent DKG
//! parties, a 2-of-3 CLSAG signature (BUYER + SELLER, ARBITER offline), and
//! the rejection paths that the ABI must fail closed on.

use std::collections::HashMap;

use rand_chacha::ChaCha20Rng;
use rand_core::{RngCore, SeedableRng as _};

use xmr_counter_wasm_signer::abi::{
  self, frame,
};
use xmr_counter_wasm_signer::{
  make_ring, ARBITER, BUYER, RING_AMOUNT, RING_INDEX, SELLER,
};

fn seed(rng: &mut ChaCha20Rng, out: &mut [u8; 32]) {
  rng.fill_bytes(out);
}

fn hexs(b: &[u8]) -> String {
  b.iter().map(|x| format!("{x:02x}")).collect()
}

struct DkgOut {
  keys: [Vec<u8>; 3],
  group_pub: [Vec<u8>; 3],
  r1_all: Vec<u8>,
  r2_all: Vec<u8>,
  r2_party: Vec<Vec<u8>>,
  pins: Vec<u8>,
}

fn run_dkg(rng: &mut ChaCha20Rng) -> DkgOut {
  let mut id_privs = [[0u8; 32]; 3];
  for id in id_privs.iter_mut() {
    seed(rng, id);
  }
  let mut pins = Vec::with_capacity(96);
  for id in id_privs.iter() {
    pins.extend_from_slice(&abi::dkg_id_pub(id).unwrap());
  }

  let mut r1_seeds = [[0u8; 32]; 3];
  for s in r1_seeds.iter_mut() {
    seed(rng, s);
  }
  let mut r1 = Vec::new();
  let mut handles = [0u32; 3];
  for i in 0 .. 3usize {
    let out = abi::dkg_r1((i + 1) as u16, 2, 3, &r1_seeds[i], &id_privs[i]).unwrap();
    handles[i] = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
    r1.extend_from_slice(&out[4 ..]);
  }

  let mut r2_seeds = [[0u8; 32]; 3];
  for s in r2_seeds.iter_mut() {
    seed(rng, s);
  }
  let mut r2_all = Vec::new();
  let mut r2_party: Vec<Vec<u8>> = Vec::new();
  for i in 0 .. 3usize {
    let blob = abi::dkg_r2(handles[i], &r2_seeds[i], &r1, &pins).unwrap();
    r2_all.extend_from_slice(&blob);
    r2_party.push(blob);
  }

  let mut keys: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  let mut group_pub: [Vec<u8>; 3] = [Vec::new(), Vec::new(), Vec::new()];
  for i in 0 .. 3usize {
    let out = abi::dkg_finalize(handles[i], &r1, &pins, &r2_all).unwrap();
    group_pub[i] = out[0 .. 32].to_vec();
    keys[i] = out[32 ..].to_vec();
  }
  DkgOut { keys, group_pub, r1_all: r1, r2_all, r2_party, pins }
}

fn ring_bytes(ring: &[[monero_wallet::ed25519::Point; 2]]) -> Vec<u8> {
  let mut out = Vec::with_capacity(4 + ring.len() * 72);
  out.extend_from_slice(&(ring.len() as u32).to_le_bytes());
  for (i, pair) in ring.iter().enumerate() {
    // Strictly increasing global positions, like a real `get_outs` answer.
    let pos = 1_000u64 + (i as u64) * 37;
    out.extend_from_slice(&pos.to_le_bytes());
    out.extend_from_slice(&pair[0].compress().to_bytes());
    out.extend_from_slice(&pair[1].compress().to_bytes());
  }
  out
}

#[test]
fn abi_per_party_dkg_matches_all_three_parties() {
  let mut rng = ChaCha20Rng::seed_from_u64(0xA11CE);
  let d = run_dkg(&mut rng);
  assert_eq!(d.group_pub[0], d.group_pub[1]);
  assert_eq!(d.group_pub[1], d.group_pub[2]);
  assert_eq!(d.keys[0].len(), d.keys[1].len());
  assert_eq!(d.keys[1].len(), d.keys[2].len());
  assert!(!hexs(&d.group_pub[0]).starts_with("000000"));

  let v0 = abi::view_scalar(&d.group_pub[0]).unwrap();
  let v1 = abi::view_scalar(&d.group_pub[1]).unwrap();
  let v2 = abi::view_scalar(&d.group_pub[2]).unwrap();
  assert_eq!(v0, v1);
  assert_eq!(v1, v2);
  assert_eq!(v0.len(), 32);
}

#[test]
fn abi_dkg_rejects_wrong_pin_and_bad_r1() {
  let mut rng = ChaCha20Rng::seed_from_u64(0xBAD);
  let d = run_dkg(&mut rng);

  // Flip a pin byte: round 2 must reject the whole batch.
  let mut bad_pins = d.pins.clone();
  bad_pins[40] ^= 1;
  let out = abi::dkg_r1(1, 2, 3, &[7u8; 32], &[9u8; 32]).unwrap();
  let h = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  let err = abi::dkg_r2(h, &[8u8; 32], &d.r1_all, &bad_pins).unwrap_err();
  assert_eq!(err, abi::E_CRYPTO, "pin mismatch must fail closed");

  // Truncated R1 batch is a format error, never a silent partial DKG.
  let out = abi::dkg_r1(1, 2, 3, &[7u8; 32], &[9u8; 32]).unwrap();
  let h = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  let err = abi::dkg_r2(h, &[8u8; 32], &d.r1_all[.. d.r1_all.len() - 1], &d.pins).unwrap_err();
  assert_eq!(err, abi::E_FORMAT);

  // Re-using a finalize handle is an error, not a second key.
  let out = abi::dkg_r1(3, 2, 3, &[3u8; 32], &[4u8; 32]).unwrap();
  let h = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  let err = abi::dkg_finalize(h, &d.r1_all, &d.pins, &d.r2_party[2]).unwrap_err();
  assert_eq!(err, abi::E_FORMAT, "missing shares for peers must fail");
}

fn preprocess_and_sign(
  keys: &[(&[u8], u16)],
  ring: &[u8],
  input_mask: &[u8],
  pseudo: &[u8],
  msg: &[u8; 32],
  rng: &mut ChaCha20Rng,
) -> Result<Vec<u8>, i32> {
  // `keys` is a slice of (keys blob, participant id) for the signing coalition.
  let mut seed32 = [0u8; 32];
  let mut handles = Vec::new();
  let mut pps = Vec::new();
  for (blob, id) in keys {
    seed(rng, &mut seed32);
    let out = abi::sign_preprocess(
      blob,
      ring,
      u32::from(RING_INDEX),
      input_mask,
      RING_AMOUNT,
      pseudo,
      msg,
      &seed32,
    )?;
    let h = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
    handles.push((h, *id));
    pps.push((*id, out[4 ..].to_vec()));
  }
  let mut shares = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = pps
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| frame(*peer, bytes))
      .collect();
    let share = abi::sign_share(h, &others, msg)?;
    shares.push((id, share));
  }
  let mut sigs = Vec::new();
  for (h, id) in handles.iter().copied() {
    let others: Vec<u8> = shares
      .iter()
      .filter(|(peer, _)| *peer != id)
      .flat_map(|(peer, bytes)| frame(*peer, bytes))
      .collect();
    sigs.push(abi::sign_complete(h, &others)?);
  }
  for s in &sigs[1 ..] {
    assert_eq!(s, &sigs[0], "every signer must derive the same CLSAG");
  }
  Ok(sigs.remove(0))
}

#[test]
fn abi_2of3_clsag_sign_and_reject_paths() {
  let mut rng = ChaCha20Rng::seed_from_u64(0x515151);
  let d = run_dkg(&mut rng);
  let group = {
    let b: [u8; 32] = d.group_pub[0].as_slice().try_into().unwrap();
    dalek_ff_group::EdwardsPoint(
      curve25519_dalek::edwards::CompressedEdwardsY(b).decompress().unwrap(),
    )
  };
  let (ring, real_mask, pseudo) = make_ring(&mut rng, group);
  let ring_buf = ring_bytes(&ring);
  let dm: dalek_ff_group::Scalar = real_mask.into();
  let mask_bytes: [u8; 32] = dm.to_bytes();
  let pseudo_bytes = pseudo.to_bytes();
  let mut msg = [0u8; 32];
  seed(&mut rng, &mut msg);

  let signers = [(&d.keys[0][..], BUYER), (&d.keys[1][..], SELLER)];
  let sig = preprocess_and_sign(&signers, &ring_buf, &mask_bytes, &pseudo_bytes, &msg, &mut rng)
    .expect("BUYER + SELLER must produce a valid 2-of-3 CLSAG");
  // s[] has one scalar per ring member, then c1 and D: 16*32 + 32 + 32, plus pseudo_out.
  assert_eq!(sig.len(), 16 * 32 + 32 + 32 + 32);

  // 3-of-3 (ARBITER included) must produce the same valid signature class.
  let all = [
    (&d.keys[0][..], BUYER),
    (&d.keys[1][..], SELLER),
    (&d.keys[2][..], ARBITER),
  ];
  let sig3 = preprocess_and_sign(&all, &ring_buf, &mask_bytes, &pseudo_bytes, &msg, &mut rng)
    .expect("BUYER + SELLER + ARBITER must produce a valid 3-of-3 CLSAG");
  assert_eq!(sig3.len(), sig.len());

  // 1-of-3: a lone signer has nobody to preprocess with and must fail.
  let one = [(&d.keys[0][..], BUYER)];
  let err = preprocess_and_sign(&one, &ring_buf, &mask_bytes, &pseudo_bytes, &msg, &mut rng);
  assert!(err.is_err(), "1-of-3 must not complete a signature");

  // Wrong input mask fails closed at ClsagContext::new.
  let mut wrong_mask = mask_bytes;
  wrong_mask[0] ^= 1;
  let err = abi::sign_preprocess(
    &d.keys[0],
    &ring_buf,
    u32::from(RING_INDEX),
    &wrong_mask,
    RING_AMOUNT,
    &pseudo_bytes,
    &msg,
    &[5u8; 32],
  );
  assert_eq!(err.unwrap_err(), abi::E_CRYPTO);

  // A share computed over another message must not complete.
  let mut seed32 = [0u8; 32];
  seed(&mut rng, &mut seed32);
  let out = abi::sign_preprocess(
    &d.keys[0],
    &ring_buf,
    u32::from(RING_INDEX),
    &mask_bytes,
    RING_AMOUNT,
    &pseudo_bytes,
    &msg,
    &seed32,
  )
  .unwrap();
  let h0 = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  let pp0 = out[4 ..].to_vec();
  seed(&mut rng, &mut seed32);
  let out = abi::sign_preprocess(
    &d.keys[1],
    &ring_buf,
    u32::from(RING_INDEX),
    &mask_bytes,
    RING_AMOUNT,
    &pseudo_bytes,
    &msg,
    &seed32,
  )
  .unwrap();
  let h1 = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  let pp1 = out[4 ..].to_vec();
  let s0 = abi::sign_share(h0, &frame(SELLER, &pp1), &msg).unwrap();
  let mut other_msg = msg;
  other_msg[0] ^= 1;
  let s1 = abi::sign_share(h1, &frame(BUYER, &pp0), &other_msg).unwrap();
  let err = abi::sign_complete(h0, &frame(SELLER, &s1));
  assert!(err.is_err(), "shares over different messages must not complete");
  let _ = s0;
}

#[test]
fn abi_sign_rejects_missing_preprocess_participant() {
  let mut rng = ChaCha20Rng::seed_from_u64(0x777);
  let d = run_dkg(&mut rng);
  let group = {
    let b: [u8; 32] = d.group_pub[0].as_slice().try_into().unwrap();
    dalek_ff_group::EdwardsPoint(
      curve25519_dalek::edwards::CompressedEdwardsY(b).decompress().unwrap(),
    )
  };
  let (ring, real_mask, pseudo) = make_ring(&mut rng, group);
  let ring_buf = ring_bytes(&ring);
  let dm: dalek_ff_group::Scalar = real_mask.into();
  let mask_bytes: [u8; 32] = dm.to_bytes();
  let pseudo_bytes = pseudo.to_bytes();
  let msg = [3u8; 32];
  let out = abi::sign_preprocess(
    &d.keys[0],
    &ring_buf,
    u32::from(RING_INDEX),
    &mask_bytes,
    RING_AMOUNT,
    &pseudo_bytes,
    &msg,
    &[11u8; 32],
  )
  .unwrap();
  let h = u32::from_le_bytes(out[0 .. 4].try_into().unwrap());
  // Empty others map: 1-of-3 cannot sign.
  let err = abi::sign_share(h, &[], &msg).unwrap_err();
  assert!(err == abi::E_CRYPTO || err == abi::E_FORMAT || err == abi::E_ARGS, "got {err}");
  let _ = HashMap::<u8, u8>::new();
}
