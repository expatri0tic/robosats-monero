//! Per-party 2-of-3 DKG and CLSAG signing over a raw C-ABI.
//!
//! Each call takes input blobs, writes its result into a caller-supplied `out`
//! buffer, and returns the number of bytes written (`>= 0`) or a negative error
//! code. Session handles are `u32` indexes into an in-wasm registry; state
//! machines never leave linear memory and nothing is persisted across reloads.
//!
//! Layouts (little-endian):
//! - R1 packet:  `u16 n | u16 t | u16 index | commits[t]*32 | pok.r 32 | pok.z 32
//!                | id_pub 32 | sig.r 32 | sig.s 32`
//! - R2 packet:  `u16 from | u16 to | share 32 | sig.r 32 | sig.s 32`
//! - pins:       `n * 32` compressed Ed25519 identity public keys, index-1 order
//! - ring:       `u32 count | count * (u64 position | key 32 | commitment 32)`
//! - keys blob:  `ThresholdKeys::serialize()` (self-describing params)
//! - sign output: `u32 handle | preprocess bytes`
//! - finalize:   `group_pub 32 | ThresholdKeys::serialize()`
//! - complete:   `Clsag::write() | pseudo_out 32`
//! - build input: `u32 n | n * (u32 ring_count | ring recs | u32 real_index
//!                | key_offset 32 | mask 32 | u64 amount)`, ring recs are the
//!                usual `u64 position | key 32 | commitment 32`
//! - build output: `u8 1 | u64 miner_fee | u64 input_total | u64 tip | u32 tx_len
//!                 | SignableTransaction::serialize() | u32 nkeys | nkeys*32`
//! - tx complete: `txid 32 | Transaction::serialize()`

use std::collections::HashMap;
use std::sync::Mutex;

use dalek_ff_group::{EdwardsPoint as DPoint, Scalar as DScalar};
use frost::curve::{Ed25519, Group as _};
use k256::schnorr::{Signature as SchnorrSignature, SigningKey, VerifyingKey};
use frost::dkg::{Interpolation, Participant, ThresholdKeys, ThresholdParams};
use frost::sign::{
  AlgorithmMachine, AlgorithmSignatureMachine, AlgorithmSignMachine, Preprocess,
  PreprocessMachine as _, SignatureMachine as _, SignMachine as _, Writable as _,
};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng as _;
use sha2::{Digest as _, Sha256};
use transcript::{RecommendedTranscript, Transcript as _};
use zeroize::Zeroizing;

use monero_wallet::address::{AddressType, MoneroAddress, Network};
use monero_wallet::ed25519::{Commitment, CompressedPoint, Point, Scalar};
use monero_wallet::interface::FeeRate;
use monero_wallet::ringct::clsag::{ClsagContext, ClsagMultisig, Decoys};
use monero_wallet::ringct::RctType;
use monero_wallet::send::{
  Change, SendError, SignableTransaction, TransactionMachine, TransactionSignMachine,
  TransactionSignatureMachine,
};
use monero_wallet::OutputWithDecoys;

use crate::{
  commit_poly, ctx_msg, eval_poly, make_pok, p, scalar_bytes, shared_view_scalar, verify_id_sig,
  verify_pok, verify_share, IdSig, IdentityKey, Pok,
};

pub const ABI_VERSION: u32 = 7;

pub const E_ARGS: i32 = -1;
pub const E_FORMAT: i32 = -2;
pub const E_CRYPTO: i32 = -3;
pub const E_SESSION: i32 = -4;
pub const E_OUT: i32 = -5;

// ---------------------------------------------------------------------------
// Byte helpers
// ---------------------------------------------------------------------------

fn take<'a>(buf: &'a [u8], off: &mut usize, len: usize) -> Result<&'a [u8], i32> {
  let end = off.checked_add(len).ok_or(E_FORMAT)?;
  if end > buf.len() {
    return Err(E_FORMAT);
  }
  let slot = &buf[*off .. end];
  *off = end;
  Ok(slot)
}

fn u16_at(buf: &[u8]) -> u16 {
  u16::from_le_bytes([buf[0], buf[1]])
}

fn dpoint(bytes: &[u8]) -> Result<DPoint, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| E_FORMAT)?;
  curve25519_dalek::edwards::CompressedEdwardsY(b)
    .decompress()
    .map(DPoint)
    .ok_or(E_FORMAT)
}

fn dscalar(bytes: &[u8]) -> Result<DScalar, i32> {
  let b: [u8; 32] = bytes.try_into().map_err(|_| E_FORMAT)?;
  Ok(DScalar::from_bytes_mod_order(b))
}

fn seed_rng(seed: &[u8]) -> Result<ChaCha20Rng, i32> {
  if seed.len() != 32 {
    return Err(E_ARGS);
  }
  let b: [u8; 32] = seed.try_into().map_err(|_| E_ARGS)?;
  Ok(ChaCha20Rng::from_seed(b))
}

// ---------------------------------------------------------------------------
// DKG state
// ---------------------------------------------------------------------------

struct DkgParty {
  index: u16,
  t: u16,
  n: u16,
  coeffs: Vec<DScalar>,
  identity: DScalar,
}

static DKG_STATE: Mutex<Vec<Option<DkgParty>>> = Mutex::new(Vec::new());

fn dkg_store(state: DkgParty) -> u32 {
  let mut reg = DKG_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn dkg_take(handle: u32) -> Option<DkgParty> {
  let mut reg = DKG_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn dkg_restore(handle: u32, state: DkgParty) {
  let mut reg = DKG_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

struct R1 {
  n: u16,
  t: u16,
  index: u16,
  commits: Vec<DPoint>,
  pok_r: DPoint,
  pok_z: DScalar,
  id_pub: DPoint,
  sig_r: DPoint,
  sig_s: DScalar,
}

fn parse_r1_all(buf: &[u8], expect_n: u16, expect_t: u16) -> Result<Vec<R1>, i32> {
  let n = expect_n as usize;
  if n == 0 || n > 63 || expect_t == 0 || expect_t > expect_n {
    return Err(E_ARGS);
  }
  let mut off = 0usize;
  let mut out: Vec<R1> = Vec::with_capacity(n);
  let mut seen = [false; 64];
  for _ in 0 .. n {
    let head = take(buf, &mut off, 6)?;
    let pn = u16_at(&head[0 .. 2]);
    let pt = u16_at(&head[2 .. 4]);
    let pi = u16_at(&head[4 .. 6]);
    if pn != expect_n || pt != expect_t || pi == 0 || pi > expect_n || seen[pi as usize] {
      return Err(E_FORMAT);
    }
    seen[pi as usize] = true;

    let mut commits = Vec::with_capacity(pt as usize);
    for _ in 0 .. pt {
      commits.push(dpoint(take(buf, &mut off, 32)?)?);
    }
    let pok_r = dpoint(take(buf, &mut off, 32)?)?;
    let pok_z = dscalar(take(buf, &mut off, 32)?)?;
    let id_pub = dpoint(take(buf, &mut off, 32)?)?;
    let sig_r = dpoint(take(buf, &mut off, 32)?)?;
    let sig_s = dscalar(take(buf, &mut off, 32)?)?;
    out.push(R1 { n: pn, t: pt, index: pi, commits, pok_r, pok_z, id_pub, sig_r, sig_s });
  }
  if off != buf.len() {
    return Err(E_FORMAT);
  }
  Ok(out)
}

fn r1_message(r1: &R1) -> Vec<u8> {
  let mut cbytes: Vec<u8> = Vec::new();
  for c in &r1.commits {
    cbytes.extend_from_slice(&c.compress().to_bytes());
  }
  ctx_msg(
    b"xmr-counter-r1",
    &[
      &r1.n.to_le_bytes(),
      &r1.t.to_le_bytes(),
      &r1.index.to_le_bytes(),
      &cbytes,
      &r1.pok_r.compress().to_bytes(),
      &scalar_bytes(&r1.pok_z),
    ],
  )
}

fn check_r1(r1: &R1, pins: &[u8]) -> Result<(), i32> {
  if pins.len() != (r1.n as usize) * 32 {
    return Err(E_ARGS);
  }
  let pin_off = (r1.index as usize - 1) * 32;
  if pins[pin_off .. pin_off + 32] != r1.id_pub.compress().to_bytes()[..] {
    return Err(E_CRYPTO);
  }
  if !verify_pok(r1.index, &r1.commits[0], &Pok { r: r1.pok_r, z: r1.pok_z }) {
    return Err(E_CRYPTO);
  }
  let msg = r1_message(r1);
  let sig = IdSig { r: r1.sig_r, s: r1.sig_s };
  if !verify_id_sig(&r1.id_pub, &msg, &sig) {
    return Err(E_CRYPTO);
  }
  Ok(())
}

/// Identity public key for a 32-byte secret scalar.
pub fn dkg_id_pub(id_priv: &[u8]) -> Result<Vec<u8>, i32> {
  let s = dscalar(id_priv)?;
  Ok((DPoint::generator() * s).compress().to_bytes().to_vec())
}

/// Round 1: our polynomial commitments, Schnorr PoK and identity signature.
/// Returns `u32 handle | packet`.
pub fn dkg_r1(index: u16, t: u16, n: u16, seed: &[u8], id_priv: &[u8]) -> Result<Vec<u8>, i32> {
  if t == 0 || t > n || n > 63 || index == 0 || index > n {
    return Err(E_ARGS);
  }
  let mut rng = seed_rng(seed)?;
  let identity = dscalar(id_priv)?;
  let coeffs: Vec<DScalar> = (0 .. t).map(|_| DScalar::random(&mut rng)).collect();
  let commits = commit_poly(&coeffs);
  let pok = make_pok(&mut rng, index, coeffs[0]);

  let mut packet: Vec<u8> = Vec::with_capacity(6 + 32 * (t as usize + 5));
  packet.extend_from_slice(&n.to_le_bytes());
  packet.extend_from_slice(&t.to_le_bytes());
  packet.extend_from_slice(&index.to_le_bytes());
  for c in &commits {
    packet.extend_from_slice(&c.compress().to_bytes());
  }
  packet.extend_from_slice(&pok.r.compress().to_bytes());
  packet.extend_from_slice(&scalar_bytes(&pok.z));
  let id_pub = DPoint::generator() * identity;
  packet.extend_from_slice(&id_pub.compress().to_bytes());

  let msg = ctx_msg(
    b"xmr-counter-r1",
    &[
      &n.to_le_bytes(),
      &t.to_le_bytes(),
      &index.to_le_bytes(),
      &commits.iter().flat_map(|c| c.compress().to_bytes()).collect::<Vec<u8>>(),
      &pok.r.compress().to_bytes(),
      &scalar_bytes(&pok.z),
    ],
  );
  let sig = IdentityKey(identity).sign(&mut rng, &msg);
  packet.extend_from_slice(&sig.r.compress().to_bytes());
  packet.extend_from_slice(&scalar_bytes(&sig.s));

  let handle = dkg_store(DkgParty { index, t, n, coeffs, identity });

  let mut out = Vec::with_capacity(4 + packet.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&packet);
  Ok(out)
}

/// Round 2: verify every R1 packet against the pinned identities and emit one
/// signed share per other participant.
pub fn dkg_r2(handle: u32, seed: &[u8], r1: &[u8], pins: &[u8]) -> Result<Vec<u8>, i32> {
  let party = dkg_take(handle).ok_or(E_SESSION)?;
  let res = (|| -> Result<Vec<u8>, i32> {
    let mut rng = seed_rng(seed)?;
    let parsed = parse_r1_all(r1, party.n, party.t)?;
    for pkt in &parsed {
      check_r1(pkt, pins)?;
    }
    let id = IdentityKey(party.identity);
    let mut out = Vec::with_capacity((party.n as usize - 1) * 100);
    for j in 1 ..= party.n {
      if j == party.index {
        continue;
      }
      let x = DScalar::from(j as u64);
      let share = eval_poly(&party.coeffs, x);
      let msg = ctx_msg(
        b"xmr-counter-r2",
        &[&party.index.to_le_bytes(), &j.to_le_bytes(), &scalar_bytes(&share)],
      );
      let sig = id.sign(&mut rng, &msg);
      out.extend_from_slice(&party.index.to_le_bytes());
      out.extend_from_slice(&j.to_le_bytes());
      out.extend_from_slice(&scalar_bytes(&share));
      out.extend_from_slice(&sig.r.compress().to_bytes());
      out.extend_from_slice(&scalar_bytes(&sig.s));
    }
    Ok(out)
  })();
  dkg_restore(handle, party);
  res
}

/// Finalize: verify every R2 share and derive this participant's `ThresholdKeys`.
/// Returns `group_pub 32 | ThresholdKeys serialized`.
pub fn dkg_finalize(handle: u32, r1: &[u8], pins: &[u8], r2: &[u8]) -> Result<Vec<u8>, i32> {
  let party = dkg_take(handle).ok_or(E_SESSION)?;
  let n = party.n as usize;
  let parsed = parse_r1_all(r1, party.n, party.t)?;
  for pkt in &parsed {
    check_r1(pkt, pins)?;
  }
  let mut by_index: Vec<Option<&R1>> = vec![None; n + 1];
  for pkt in &parsed {
    by_index[pkt.index as usize] = Some(pkt);
  }

  let mut off = 0usize;
  let mut received: HashMap<u16, DScalar> = HashMap::new();
  while off < r2.len() {
    let head = take(r2, &mut off, 4)?;
    let from = u16_at(&head[0 .. 2]);
    let to = u16_at(&head[2 .. 4]);
    if to != party.index {
      // A relayed R2 packet addressed to another participant: ignore it, but
      // still consume its fixed 96-byte body so framing stays aligned.
      let _ = take(r2, &mut off, 96)?;
      continue;
    }
    if from == 0 || from > party.n || from == party.index {
      return Err(E_FORMAT);
    }
    if received.contains_key(&from) {
      return Err(E_FORMAT);
    }
    let share = dscalar(take(r2, &mut off, 32)?)?;
    let sig_r = dpoint(take(r2, &mut off, 32)?)?;
    let sig_s = dscalar(take(r2, &mut off, 32)?)?;

    let pin_off = (from as usize - 1) * 32;
    let sender = by_index[from as usize].ok_or(E_FORMAT)?;
    if pins.get(pin_off .. pin_off + 32) != Some(&sender.id_pub.compress().to_bytes()[..]) {
      return Err(E_CRYPTO);
    }
    let msg = ctx_msg(
      b"xmr-counter-r2",
      &[&from.to_le_bytes(), &party.index.to_le_bytes(), &scalar_bytes(&share)],
    );
    if !verify_id_sig(&sender.id_pub, &msg, &IdSig { r: sig_r, s: sig_s }) {
      return Err(E_CRYPTO);
    }
    let x = DScalar::from(party.index as u64);
    if !verify_share(&sender.commits, x, share) {
      return Err(E_CRYPTO);
    }
    received.insert(from, share);
  }
  if received.len() != n - 1 {
    return Err(E_FORMAT);
  }

  let mut vshares: HashMap<Participant, DPoint> = HashMap::new();
  for h in 1 ..= party.n {
    let x = DScalar::from(h as u64);
    let mut acc = DPoint::identity();
    for pkt in &parsed {
      let mut vs = DPoint::identity();
      for c in pkt.commits.iter().rev() {
        vs = vs * x + *c;
      }
      acc += vs;
    }
    vshares.insert(p(h), acc);
  }

  let x_self = DScalar::from(party.index as u64);
  let mut secret = eval_poly(&party.coeffs, x_self);
  for share in received.values() {
    secret += *share;
  }
  let params =
    ThresholdParams::new(party.t, party.n, p(party.index)).map_err(|_| E_ARGS)?;
  let keys: ThresholdKeys<Ed25519> =
    ThresholdKeys::new(params, Interpolation::Lagrange, Zeroizing::new(secret), vshares)
    .map_err(|_| E_CRYPTO)?;

  let mut out = Vec::with_capacity(32 + 256);
  out.extend_from_slice(&keys.group_key().compress().to_bytes());
  out.extend_from_slice(&keys.serialize());
  Ok(out)
}

/// Synthetic signing inputs (see `xmr_test_ring`). Deterministic from `seed`.
pub fn test_ring(group_pub: &[u8], seed: u64) -> Result<Vec<u8>, i32> {
  use rand_core::RngCore as _;

  let g = dpoint(group_pub)?;
  let mut rng = ChaCha20Rng::seed_from_u64(seed);
  let (ring, real_mask, pseudo_mask) = crate::make_ring(&mut rng, g);
  let mut msg = [0u8; 32];
  rng.fill_bytes(&mut msg);

  let mut out = Vec::with_capacity(4 + ring.len() * 72 + 96);
  out.extend_from_slice(&(ring.len() as u32).to_le_bytes());
  for (i, pair) in ring.iter().enumerate() {
    let pos = 1_000u64 + (i as u64) * 37;
    out.extend_from_slice(&pos.to_le_bytes());
    out.extend_from_slice(&pair[0].compress().to_bytes());
    out.extend_from_slice(&pair[1].compress().to_bytes());
  }
  let mask_bytes: [u8; 32] = { let d: DScalar = real_mask.into(); d.to_bytes() };
  out.extend_from_slice(&mask_bytes);
  out.extend_from_slice(&pseudo_mask.to_bytes());
  out.extend_from_slice(&msg);
  Ok(out)
}

/// Shared view scalar from the group spend public key.
pub fn view_scalar(group_pub: &[u8]) -> Result<Vec<u8>, i32> {
  let g = dpoint(group_pub)?;
  let v: [u8; 32] = <[u8; 32]>::from(shared_view_scalar(&g));
  Ok(v.to_vec())
}

// ---------------------------------------------------------------------------
// Address encoding + transaction building
// ---------------------------------------------------------------------------

fn network_of(net: u32) -> Result<Network, i32> {
  match net {
    0 => Ok(Network::Mainnet),
    1 => Ok(Network::Stagenet),
    2 => Ok(Network::Testnet),
    _ => Err(E_ARGS),
  }
}

fn parse_address(bytes: &[u8], network: Network) -> Result<MoneroAddress, i32> {
  let s = std::str::from_utf8(bytes).map_err(|_| E_FORMAT)?;
  MoneroAddress::from_str(network, s).map_err(|_| E_FORMAT)
}

/// Legacy address for `(network, spend public key, view secret scalar)`.
///
/// `net`: 0 = mainnet, 1 = stagenet, 2 = testnet. The view scalar is what the
/// DKG yields (`xmr_view_scalar`); the view public key is derived inside.
pub fn encode_address(net: u32, spend_pub: &[u8], view_scalar_b: &[u8]) -> Result<Vec<u8>, i32> {
  if spend_pub.len() != 32 || view_scalar_b.len() != 32 {
    return Err(E_ARGS);
  }
  let network = network_of(net)?;
  let spend_b: [u8; 32] = spend_pub.try_into().map_err(|_| E_ARGS)?;
  let spend = CompressedPoint::from(spend_b).decompress().ok_or(E_FORMAT)?;
  let vs = dscalar(view_scalar_b)?;
  let view_b = (DPoint::generator() * vs).compress().to_bytes();
  let view = CompressedPoint::from(view_b).decompress().ok_or(E_CRYPTO)?;
  let addr =
    MoneroAddress::new(network, AddressType::Legacy, spend, view).map_err(|_| E_CRYPTO)?;
  Ok(addr.to_string().into_bytes())
}

/// secp256k1 x-only public key (BIP-340 even-Y normalization).
pub fn secp_xonly_pub(sk: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 {
    return Err(E_ARGS);
  }
  let sk = SigningKey::from_bytes(sk).map_err(|_| E_FORMAT)?;
  Ok(sk.verifying_key().to_bytes().to_vec())
}

/// BIP-340 Schnorr signature over a 32-byte message with 32-byte aux rand.
pub fn bip340_sign(sk: &[u8], msg: &[u8], aux_rand: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 || msg.len() != 32 || aux_rand.len() != 32 {
    return Err(E_ARGS);
  }
  let sk = SigningKey::from_bytes(sk).map_err(|_| E_FORMAT)?;
  let aux: [u8; 32] = aux_rand.try_into().map_err(|_| E_ARGS)?;
  let sig = sk.sign_raw(msg, &aux).map_err(|_| E_CRYPTO)?;
  Ok(sig.to_bytes().to_vec())
}

/// BIP-340 verify: 1 valid, 0 invalid, negative = format/arg error.
pub fn bip340_verify(pub_xonly: &[u8], msg: &[u8], sig: &[u8]) -> i32 {
  if pub_xonly.len() != 32 || msg.len() != 32 || sig.len() != 64 {
    return E_ARGS;
  }
  let vk = match VerifyingKey::from_bytes(pub_xonly) {
    Ok(v) => v,
    Err(_) => return E_FORMAT,
  };
  let sig = match SchnorrSignature::try_from(sig) {
    Ok(s) => s,
    Err(_) => return E_FORMAT,
  };
  if vk.verify_raw(msg, &sig).is_ok() {
    1
  } else {
    0
  }
}

/// secp256k1 ECDH raw shared x-coordinate (unhashed, for NIP-44 v2).
pub fn secp_ecdh(sk: &[u8], peer_pub_xonly: &[u8]) -> Result<Vec<u8>, i32> {
  if sk.len() != 32 || peer_pub_xonly.len() != 32 {
    return Err(E_ARGS);
  }
  let secret = k256::SecretKey::from_slice(sk).map_err(|_| E_FORMAT)?;
  let peer = VerifyingKey::from_bytes(peer_pub_xonly).map_err(|_| E_FORMAT)?;
  let shared = k256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
  Ok(shared.raw_secret_bytes().to_vec())
}

/// Parse `u32 n | n * (u32 ring_count | ring recs | u32 real_index
/// | key_offset 32 | mask 32 | u64 amount)` into `OutputWithDecoys`.
fn parse_build_inputs(buf: &[u8]) -> Result<Vec<OutputWithDecoys>, i32> {
  let mut off = 0usize;
  let n = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap()) as usize;
  if n == 0 || n > 8 {
    return Err(E_ARGS);
  }
  let mut out = Vec::with_capacity(n);
  for _ in 0 .. n {
    let count = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap()) as usize;
    if count == 0 || count > 20 {
      return Err(E_FORMAT);
    }
    let mut positions: Vec<u64> = Vec::with_capacity(count);
    let mut ring: Vec<[Point; 2]> = Vec::with_capacity(count);
    for i in 0 .. count {
      let rec = take(buf, &mut off, 72)?;
      let pos = u64::from_le_bytes(rec[0 .. 8].try_into().unwrap());
      if i > 0 && pos <= *positions.last().unwrap() {
        return Err(E_FORMAT);
      }
      positions.push(pos);
      let key = CompressedPoint::from(<[u8; 32]>::try_from(&rec[8 .. 40]).unwrap())
        .decompress()
        .ok_or(E_FORMAT)?;
      let com = CompressedPoint::from(<[u8; 32]>::try_from(&rec[40 .. 72]).unwrap())
        .decompress()
        .ok_or(E_FORMAT)?;
      ring.push([key, com]);
    }
    let real_index = u32::from_le_bytes(take(buf, &mut off, 4)?.try_into().unwrap());
    if real_index as usize >= count {
      return Err(E_ARGS);
    }
    let ko = take(buf, &mut off, 32)?;
    let ko_ds = dscalar(ko)?;
    if ko_ds.to_bytes()[..] != ko[..] {
      return Err(E_FORMAT);
    }
    let mask_b = take(buf, &mut off, 32)?;
    let mask_ds = dscalar(mask_b)?;
    let amount = u64::from_le_bytes(take(buf, &mut off, 8)?.try_into().unwrap());

    let mut offsets: Vec<u64> = Vec::with_capacity(count);
    offsets.push(positions[0]);
    for i in 1 .. count {
      offsets.push(positions[i] - positions[i - 1]);
    }
    let decoys = Decoys::new(offsets, real_index as u8, ring.clone()).ok_or(E_ARGS)?;

    // Synthesize the `OutputWithDecoys::write` byte stream and read it back:
    // OutputData::write | Decoys::write. OutputData fields are crate-private,
    // so its published serialization is the only way to build one here.
    let mut stream = Vec::with_capacity(160 + count * 65);
    stream.extend_from_slice(&ring[real_index as usize][0].compress().to_bytes());
    stream.extend_from_slice(ko);
    Commitment::new(Scalar::from(mask_ds), amount)
      .write(&mut stream)
      .map_err(|_| E_FORMAT)?;
    decoys.write(&mut stream).map_err(|_| E_FORMAT)?;
    let mut cur = &stream[..];
    let input = OutputWithDecoys::read(&mut cur).map_err(|_| E_FORMAT)?;
    if !cur.is_empty() {
      return Err(E_FORMAT);
    }
    out.push(input);
  }
  if off != buf.len() {
    return Err(E_FORMAT);
  }
  Ok(out)
}

// ---------------------------------------------------------------------------
// txLockDigest (withheld-tx retry lock parity; lock authority lives in JS/IDB)
// ---------------------------------------------------------------------------

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  let mut h = Sha256::new();
  h.update(data);
  h.finalize().into()
}

/// Hash funding inputs only: key, key_offset, commitment and amount per input;
/// decoys are deliberately excluded so a retry with fresh decoys keeps the
/// same lock while swapped funding inputs change it.
fn input_set_hash(inputs: &[OutputWithDecoys]) -> [u8; 32] {
  let mut records: Vec<[u8; 32]> = Vec::with_capacity(inputs.len());
  for input in inputs {
    let mut rec = Vec::with_capacity(32 + 32 + 32 + 8);
    rec.extend_from_slice(&input.key().compress().to_bytes());
    let ko: DScalar = input.key_offset().into();
    rec.extend_from_slice(&ko.to_bytes());
    rec.extend_from_slice(&input.commitment().commit().compress().to_bytes());
    rec.extend_from_slice(&input.commitment().amount.to_le_bytes());
    records.push(sha256_bytes(&rec));
  }
  records.sort();
  let mut h = Sha256::new();
  h.update(b"xmr-input-set-v1");
  h.update((records.len() as u32).to_le_bytes());
  for r in records {
    h.update(r);
  }
  h.finalize().into()
}

fn push_lp(h: &mut Sha256, bytes: &[u8]) {
  h.update((bytes.len() as u32).to_le_bytes());
  h.update(bytes);
}

#[allow(clippy::too_many_arguments)]
fn tx_lock_digest_from_parts(
  input_hash: &[u8; 32],
  recipient: &str,
  principal: u64,
  tip: u64,
  tip_bps: u32,
  miner_fee: u64,
  change: &str,
  ovk: &[u8; 32],
  hf: u32,
  net: u32,
) -> [u8; 32] {
  let ovk_hash = sha256_bytes(ovk);
  let mut h = Sha256::new();
  h.update(b"xmr-tx-lock-v1");
  h.update(input_hash);
  push_lp(&mut h, recipient.as_bytes());
  h.update(principal.to_le_bytes());
  h.update(tip.to_le_bytes());
  h.update(tip_bps.to_le_bytes());
  h.update(miner_fee.to_le_bytes());
  push_lp(&mut h, change.as_bytes());
  h.update(ovk_hash);
  h.update(hf.to_le_bytes());
  h.update(net.to_le_bytes());
  h.update(1u32.to_le_bytes()); // lock schema version
  h.finalize().into()
}

fn effective_tip_bps(principal: u64, tip: u64) -> u32 {
  if tip == 0 || principal == 0 {
    0
  } else {
    ((u128::from(tip) * 10_000) / u128::from(principal)) as u32
  }
}

fn net_id(network: Network) -> u32 {
  match network {
    Network::Mainnet => 0,
    Network::Stagenet => 1,
    Network::Testnet => 2,
  }
}

/// Recompute the lock digest from a serialized `SignableTransaction`.
/// `ev` is the matching decoded tx (used only for `necessary_fee()`).
fn tx_lock_digest_from_txblob(txblob: &[u8], ev: &SignableTransaction) -> Result<[u8; 32], i32> {
  use monero_wallet::io::{read_byte, read_bytes, read_u64, read_vec, VarInt};
  let mut cur = txblob;
  let rct = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
  let hf = match rct {
    5 => 14u32,
    6 => 16u32,
    _ => return Err(E_FORMAT),
  };
  let ovk: [u8; 32] = read_bytes(&mut cur).map_err(|_| E_FORMAT)?;
  let n_in: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_in == 0 || n_in > 8 {
    return Err(E_FORMAT);
  }
  let mut inputs = Vec::with_capacity(n_in as usize);
  for _ in 0 .. n_in {
    inputs.push(OutputWithDecoys::read(&mut cur).map_err(|_| E_FORMAT)?);
  }
  let n_pay: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_pay < 2 || n_pay > 16 {
    return Err(E_FORMAT);
  }
  let mut pays: Vec<(MoneroAddress, u64)> = Vec::new();
  let mut change_addr: Option<MoneroAddress> = None;
  for _ in 0 .. n_pay {
    let kind = read_byte(&mut cur).map_err(|_| E_FORMAT)?;
    let addr_bytes = match kind {
      0 => read_vec(|r| read_byte(r), Some(256), &mut cur).map_err(|_| E_FORMAT)?,
      1 => read_vec(|r| read_byte(r), Some(256), &mut cur).map_err(|_| E_FORMAT)?,
      2 | 3 => {
        let _spend: [u8; 32] = read_bytes(&mut cur).map_err(|_| E_FORMAT)?;
        let _view: [u8; 32] = read_bytes(&mut cur).map_err(|_| E_FORMAT)?;
        read_vec(|r| read_byte(r), Some(256), &mut cur).map_err(|_| E_FORMAT)?
      }
      _ => return Err(E_FORMAT),
    };
    let s = std::str::from_utf8(&addr_bytes).map_err(|_| E_FORMAT)?;
    let addr = MoneroAddress::from_str_with_unchecked_network(s).map_err(|_| E_FORMAT)?;
    if kind == 0 {
      let amt = read_u64(&mut cur).map_err(|_| E_FORMAT)?;
      pays.push((addr, amt));
    } else {
      if change_addr.is_some() {
        return Err(E_FORMAT);
      }
      change_addr = Some(addr);
    }
  }
  // Skip arbitrary data.
  let n_data: u64 = VarInt::read(&mut cur).map_err(|_| E_FORMAT)?;
  if n_data > 256 {
    return Err(E_FORMAT);
  }
  for _ in 0 .. n_data {
    let _part = read_vec(|r| read_byte(r), Some(4096), &mut cur).map_err(|_| E_FORMAT)?;
  }
  // FeeRate: per_weight + mask (16 bytes); parsing not needed for the digest.
  if cur.len() != 16 {
    return Err(E_FORMAT);
  }
  let principal: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_FORMAT)?;
  if pays.is_empty() || pays.len() > 2 {
    return Err(E_FORMAT);
  }
  // Non-change payments: recipient is the larger, tip (if any) is the smaller.
  pays.sort_by(|a, b| b.1.cmp(&a.1));
  let (recipient, _) = &pays[0];
  let tip_amt = if pays.len() == 2 { pays[1].1 } else { 0 };
  let tip_bps = effective_tip_bps(principal, tip_amt);
  let input_hash = input_set_hash(&inputs);
  let change_str = change_addr.map(|a| a.to_string()).unwrap_or_default();
  Ok(tx_lock_digest_from_parts(
    &input_hash,
    &recipient.to_string(),
    principal,
    tip_amt,
    tip_bps,
    ev.necessary_fee(),
    &change_str,
    &ovk,
    hf,
    net_id(recipient.network()),
  ))
}

/// Build a sweep transaction paying `recipient` the escrow balance minus the
/// miner fee (and optional voluntary tip, capped at 250 bps, fail-closed).
///
/// `change` is the escrow deposit address; the builder needs a second output
/// and any remainder (normally zero) goes back there.
///
/// Returns `u8 1 | u64 miner_fee | u64 input_total | u64 tip | u32 tx_len
/// | SignableTransaction::serialize() | u32 nkeys | nkeys*32 | txLockDigest 32`
/// where the keys are the pre-sign `transaction_keys()` (primary first).
#[allow(clippy::too_many_arguments)]
pub fn build_tx(
  hf: u32,
  net: u32,
  ovk: &[u8],
  inputs_blob: &[u8],
  recipient: &[u8],
  tip: &[u8],
  tip_bps: u32,
  change: &[u8],
  fee_per_weight: u64,
  fee_mask: u64,
) -> Result<Vec<u8>, i32> {
  if tip_bps > 250 || ovk.len() != 32 {
    return Err(E_ARGS);
  }
  let network = network_of(net)?;
  let rct = match hf {
    14 => RctType::ClsagBulletproof,
    15 | 16 => RctType::ClsagBulletproofPlus,
    _ => return Err(E_ARGS),
  };
  let fee_rate = FeeRate::new(fee_per_weight, fee_mask).ok_or(E_ARGS)?;
  let inputs = parse_build_inputs(inputs_blob)?;
  let recipient_addr = parse_address(recipient, network)?;
  let tip_addr = if tip.is_empty() {
    None
  } else {
    Some(parse_address(tip, network)?)
  };
  if (tip_addr.is_some()) != (tip_bps > 0) {
    return Err(E_ARGS);
  }
  let change_addr = if change.is_empty() {
    None
  } else {
    Some(parse_address(change, network)?)
  };
  let principal: u64 = inputs
    .iter()
    .map(|i| i.commitment().amount)
    .try_fold(0u64, |a, b| a.checked_add(b))
    .ok_or(E_ARGS)?;
  let tip_amt: u64 = u64::try_from(
    (u128::from(principal) * u128::from(tip_bps)) / 10_000,
  )
  .map_err(|_| E_ARGS)?;
  let ovk_arr: [u8; 32] = ovk.try_into().map_err(|_| E_ARGS)?;

  let build = |miner: u64| -> Result<SignableTransaction, SendError> {
    let recipient_amt = principal
      .checked_sub(tip_amt)
      .and_then(|v| v.checked_sub(miner))
      .ok_or(SendError::NotEnoughFunds {
        inputs: principal,
        outputs: principal,
        necessary_fee: None,
      })?;
    let mut payments = vec![(recipient_addr, recipient_amt)];
    if let Some(a) = tip_addr {
      payments.push((a, tip_amt));
    }
    SignableTransaction::new(
      rct,
      Zeroizing::new(ovk_arr),
      inputs.clone(),
      payments,
      Change::fingerprintable(change_addr),
      Vec::new(),
      fee_rate,
    )
  };

  let mut miner: u64 = 0;
  let mut built: Option<SignableTransaction> = None;
  for _ in 0 .. 8 {
    match build(miner) {
      Ok(t) => {
        let nf = t.necessary_fee();
        if nf == miner {
          built = Some(t);
          break;
        }
        miner = nf;
      }
      Err(SendError::NotEnoughFunds { necessary_fee: Some(f), .. }) => {
        if f == miner {
          return Err(E_CRYPTO);
        }
        miner = f;
      }
      Err(_) => return Err(E_CRYPTO),
    }
  }
  let tx = built.ok_or(E_CRYPTO)?;
  let (tx_key, extra_keys) = tx.transaction_keys();
  let blob = tx.serialize();

  let input_hash = input_set_hash(&inputs);
  let canonical_hf = if hf == 14 { 14 } else { 16 };
  let change_str = change_addr.map(|a| a.to_string()).unwrap_or_default();
  let lock_digest = tx_lock_digest_from_parts(
    &input_hash,
    &recipient_addr.to_string(),
    principal,
    tip_amt,
    effective_tip_bps(principal, tip_amt),
    miner,
    &change_str,
    &ovk_arr,
    canonical_hf,
    net,
  );

  let mut out = Vec::with_capacity(37 + blob.len() + 4 + 32 * (1 + extra_keys.len()));
  out.push(1u8);
  out.extend_from_slice(&miner.to_le_bytes());
  out.extend_from_slice(&principal.to_le_bytes());
  out.extend_from_slice(&tip_amt.to_le_bytes());
  out.extend_from_slice(&(blob.len() as u32).to_le_bytes());
  out.extend_from_slice(&blob);
  let primary: [u8; 32] = <[u8; 32]>::from((*tx_key).clone());
  out.extend_from_slice(&(1 + extra_keys.len() as u32).to_le_bytes());
  out.extend_from_slice(&primary);
  for k in extra_keys {
    let kb: [u8; 32] = <[u8; 32]>::from((*k).clone());
    out.extend_from_slice(&kb);
  }
  out.extend_from_slice(&lock_digest);
  Ok(out)
}

/// Deterministic single-input funding fixture for the builder tests and the
/// local demo: a 16-ring around `group_pub` (with a non-zero key offset), the
/// real index 3, and the matching mask/amount. Output is one `build_tx` input
/// record stream (`u32 1 | ...`).
///
/// Test/demo only. Live spends take ring members and key offsets from chain
/// `get_outs` plus a local scan.
pub fn test_input(group_pub: &[u8], seed: u64) -> Result<Vec<u8>, i32> {
  let g = dpoint(group_pub)?;
  let mut rng = ChaCha20Rng::seed_from_u64(seed);
  let offset_ds = DScalar::random(&mut rng);
  let real_key = g + DPoint::generator() * offset_ds;
  let mask = Scalar::random(&mut rng);
  let mask_ds: DScalar = mask.clone().into();
  let count = crate::RING_LEN as usize;

  let mut out = Vec::with_capacity(16 + 4 + count * 72 + 4 + 32 + 32 + 8);
  out.extend_from_slice(&1u32.to_le_bytes());
  out.extend_from_slice(&(count as u32).to_le_bytes());
  for i in 0 .. count {
    let pos = 1_000u64 + (i as u64) * 37;
    out.extend_from_slice(&pos.to_le_bytes());
    if i == crate::RING_INDEX as usize {
      out.extend_from_slice(&real_key.compress().to_bytes());
    } else {
      out.extend_from_slice(&(DPoint::generator() * DScalar::random(&mut rng)).compress().to_bytes());
    }
    let m = if i == crate::RING_INDEX as usize {
      mask.clone()
    } else {
      Scalar::random(&mut rng)
    };
    out.extend_from_slice(&Commitment::new(m, crate::RING_AMOUNT).commit().compress().to_bytes());
  }
  out.extend_from_slice(&(crate::RING_INDEX as u32).to_le_bytes());
  out.extend_from_slice(&offset_ds.to_bytes());
  out.extend_from_slice(&mask_ds.to_bytes());
  out.extend_from_slice(&crate::RING_AMOUNT.to_le_bytes());
  Ok(out)
}

// ---------------------------------------------------------------------------
// Signing state
// ---------------------------------------------------------------------------

enum SignParty {
  Preprocessed(Box<AlgorithmSignMachine<Ed25519, ClsagMultisig>>),
  Signing(Box<AlgorithmSignatureMachine<Ed25519, ClsagMultisig>>),
}

static SIGN_STATE: Mutex<Vec<Option<SignParty>>> = Mutex::new(Vec::new());

fn sign_store(state: SignParty) -> u32 {
  let mut reg = SIGN_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn sign_take(handle: u32) -> Option<SignParty> {
  let mut reg = SIGN_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn sign_restore(handle: u32, state: SignParty) {
  let mut reg = SIGN_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

fn parse_ring(buf: &[u8], real_index: u32) -> Result<Decoys, i32> {
  if buf.len() < 4 {
    return Err(E_FORMAT);
  }
  let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
  if count == 0 || count > 20 || buf.len() != 4 + count * 72 {
    return Err(E_FORMAT);
  }
  let mut positions: Vec<u64> = Vec::with_capacity(count);
  let mut ring: Vec<[Point; 2]> = Vec::with_capacity(count);
  let mut off = 4usize;
  for i in 0 .. count {
    let rec = &buf[off .. off + 72];
    off += 72;
    let pos = u64::from_le_bytes(rec[0 .. 8].try_into().unwrap());
    if i > 0 && pos <= *positions.last().unwrap() {
      return Err(E_FORMAT);
    }
    positions.push(pos);
    let key = CompressedPoint::from(<[u8; 32]>::try_from(&rec[8 .. 40]).unwrap())
      .decompress()
      .ok_or(E_FORMAT)?;
    let commitment = CompressedPoint::from(<[u8; 32]>::try_from(&rec[40 .. 72]).unwrap())
      .decompress()
      .ok_or(E_FORMAT)?;
    ring.push([key, commitment]);
  }
  if real_index as usize >= count {
    return Err(E_ARGS);
  }
  let mut offsets: Vec<u64> = Vec::with_capacity(count);
  offsets.push(positions[0]);
  for i in 1 .. count {
    offsets.push(positions[i] - positions[i - 1]);
  }
  Decoys::new(offsets, real_index as u8, ring).ok_or(E_ARGS)
}

/// Preprocess: build the CLSAG context from chain data, produce our preprocess
/// message. Returns `u32 handle | preprocess bytes`.
///
/// - `ring`: `u32 count | count * (u64 position | key 32 | commitment 32)`
/// - `input_mask`: 32-byte Pedersen mask opening the real input commitment
/// - `amount`: the real input's amount in piconero
/// - `pseudo_mask`: the pseudo-out rerandomization mask
/// - `msg`: 32-byte transaction prefix hash
pub fn sign_preprocess(
  keys_blob: &[u8],
  ring_buf: &[u8],
  real_index: u32,
  input_mask: &[u8],
  amount: u64,
  pseudo_mask: &[u8],
  msg: &[u8],
  seed: &[u8],
) -> Result<Vec<u8>, i32> {
  if msg.len() != 32 || input_mask.len() != 32 || pseudo_mask.len() != 32 {
    return Err(E_ARGS);
  }
  let mut rng = seed_rng(seed)?;
  let keys = ThresholdKeys::<Ed25519>::read(&mut &keys_blob[..]).map_err(|_| E_FORMAT)?;
  let decoys = parse_ring(ring_buf, real_index)?;
  let real_mask_scalar = Scalar::from(dscalar(input_mask)?);
  let ctx = ClsagContext::new(decoys, Commitment::new(real_mask_scalar, amount))
    .map_err(|_| E_CRYPTO)?;
  let (machine, mask_send) =
    ClsagMultisig::new(RecommendedTranscript::new(b"xmr-counter clsag"), ctx);
  mask_send.send(dscalar(pseudo_mask)?);

  let (sign_machine, preprocess) =
    AlgorithmMachine::new(machine, keys).preprocess(&mut rng);
  let handle = sign_store(SignParty::Preprocessed(Box::new(sign_machine)));
  let bytes = preprocess.serialize();

  let mut out = Vec::with_capacity(4 + bytes.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&bytes);
  Ok(out)
}

fn parse_frames<'a>(buf: &'a [u8]) -> Result<Vec<(u16, &'a [u8])>, i32> {
  let mut off = 0usize;
  let mut out = Vec::new();
  while off < buf.len() {
    let head = take(buf, &mut off, 2)?;
    let id = u16_at(head);
    let len_bytes = take(buf, &mut off, 4)?;
    let len = u32::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    if len == 0 || len > 4096 {
      return Err(E_FORMAT);
    }
    let body = take(buf, &mut off, len)?;
    out.push((id, body));
  }
  Ok(out)
}

/// Frame one participant payload as `u16 id | u32 len | bytes`.
pub fn frame(participant: u16, body: &[u8]) -> Vec<u8> {
  let mut v = Vec::with_capacity(6 + body.len());
  v.extend_from_slice(&participant.to_le_bytes());
  v.extend_from_slice(&(body.len() as u32).to_le_bytes());
  v.extend_from_slice(body);
  v
}

/// Sign round: consume the other signers' preprocess messages and emit our
/// signature share. Returns the 32-byte share.
pub fn sign_share(handle: u32, others: &[u8], msg: &[u8]) -> Result<Vec<u8>, i32> {
  if msg.len() != 32 {
    return Err(E_ARGS);
  }
  let party = sign_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    SignParty::Preprocessed(m) => m,
    other => {
      sign_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(others)?;
  let mut map: HashMap<Participant, Preprocess<Ed25519, _>> = HashMap::new();
  for (id, body) in frames.drain(..) {
    let pp = machine.read_preprocess(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), pp).is_some() {
      return Err(E_FORMAT);
    }
  }
  let (sig_machine, share) = machine.sign(map, msg).map_err(|_| E_CRYPTO)?;
  sign_restore(handle, SignParty::Signing(Box::new(sig_machine)));
  Ok(share.serialize())
}

/// Complete: consume the other signers' shares and return
/// `Clsag::write() | pseudo_out 32`.
pub fn sign_complete(handle: u32, shares: &[u8]) -> Result<Vec<u8>, i32> {
  let party = sign_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    SignParty::Signing(m) => m,
    other => {
      sign_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(shares)?;
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    let share = machine.read_share(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), share).is_some() {
      return Err(E_FORMAT);
    }
  }
  let (clsag, pseudo_out) = machine.complete(map).map_err(|_| E_CRYPTO)?;
  let mut out = Vec::new();
  clsag.write(&mut out).map_err(|_| E_FORMAT)?;
  out.extend_from_slice(&pseudo_out.compress().to_bytes());
  Ok(out)
}

// ---------------------------------------------------------------------------
// Transaction-level multisig state (SignableTransaction + TransactionMachine)
// ---------------------------------------------------------------------------

enum TxParty {
  Preprocessed(Box<TransactionSignMachine>),
  Signing(Box<TransactionSignatureMachine>),
}

static TX_STATE: Mutex<Vec<Option<TxParty>>> = Mutex::new(Vec::new());

fn tx_store(state: TxParty) -> u32 {
  let mut reg = TX_STATE.lock().unwrap();
  reg.push(Some(state));
  (reg.len() - 1) as u32
}

fn tx_take(handle: u32) -> Option<TxParty> {
  let mut reg = TX_STATE.lock().unwrap();
  reg.get_mut(handle as usize).and_then(|slot| slot.take())
}

fn tx_restore(handle: u32, state: TxParty) {
  let mut reg = TX_STATE.lock().unwrap();
  if let Some(slot) = reg.get_mut(handle as usize) {
    *slot = Some(state);
  }
}

/// Preprocess from a serialized `SignableTransaction` (the output of
/// `xmr_build_tx`) and this party's `ThresholdKeys`.
/// `expected_digest` is empty to skip, or 32 bytes to enforce `txLockDigest`
/// (mismatch returns `E_CRYPTO`).
/// Returns `u32 handle | TransactionPreprocess bytes`.
pub fn tx_preprocess(
  keys_blob: &[u8],
  txblob: &[u8],
  seed: &[u8],
  expected_digest: &[u8],
) -> Result<Vec<u8>, i32> {
  let mut rng = seed_rng(seed)?;
  let keys = ThresholdKeys::<Ed25519>::read(&mut &keys_blob[..]).map_err(|_| E_FORMAT)?;
  let tx = SignableTransaction::read(&mut &txblob[..]).map_err(|_| E_FORMAT)?;
  if !expected_digest.is_empty() {
    if expected_digest.len() != 32 {
      return Err(E_ARGS);
    }
    let got = tx_lock_digest_from_txblob(txblob, &tx)?;
    if got.as_slice() != expected_digest {
      return Err(E_CRYPTO);
    }
  }
  let machine: TransactionMachine = tx.multisig(keys).map_err(|_| E_CRYPTO)?;
  let (sign_machine, preprocess) = machine.preprocess(&mut rng);
  let bytes = preprocess.serialize();
  let handle = tx_store(TxParty::Preprocessed(Box::new(sign_machine)));
  let mut out = Vec::with_capacity(4 + bytes.len());
  out.extend_from_slice(&handle.to_le_bytes());
  out.extend_from_slice(&bytes);
  Ok(out)
}

/// Sign round for a whole transaction. `others` holds the other signers'
/// preprocess frames (`u16 id | u32 len | body`). Returns the share bytes.
pub fn tx_share(handle: u32, others: &[u8]) -> Result<Vec<u8>, i32> {
  let party = tx_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    TxParty::Preprocessed(m) => m,
    other => {
      tx_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(others)?;
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    let pp = machine.read_preprocess(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), pp).is_some() {
      return Err(E_FORMAT);
    }
  }
  // TransactionMachine generates its own message and asserts it is empty.
  let (sig_machine, share) = machine.sign(map, &[]).map_err(|_| E_CRYPTO)?;
  tx_restore(handle, TxParty::Signing(Box::new(sig_machine)));
  Ok(share.serialize())
}

/// Complete a threshold transaction: returns `txid 32 | Transaction bytes`.
pub fn tx_complete(handle: u32, shares: &[u8]) -> Result<Vec<u8>, i32> {
  let party = tx_take(handle).ok_or(E_SESSION)?;
  let machine = match party {
    TxParty::Signing(m) => m,
    other => {
      tx_restore(handle, other);
      return Err(E_SESSION);
    }
  };
  let mut frames = parse_frames(shares)?;
  let mut map = HashMap::new();
  for (id, body) in frames.drain(..) {
    let share = machine.read_share(&mut &body[..]).map_err(|_| E_FORMAT)?;
    if map.insert(p(id), share).is_some() {
      return Err(E_FORMAT);
    }
  }
  let tx = machine.complete(map).map_err(|_| E_CRYPTO)?;
  let blob = tx.serialize();
  // Monero txid excludes the prunable part (BP + CLSAG), which is randomized
  // per signing run; hash with a zero prunable hash like the network does.
  let (pruned, _prunable) = tx.pruned_with_prunable();
  let txid = pruned.hash_with_prunable_hash([0u8; 32]).ok_or(E_CRYPTO)?;
  let mut out = Vec::with_capacity(32 + blob.len());
  out.extend_from_slice(&txid);
  out.extend_from_slice(&blob);
  Ok(out)
}

/// Verify a signed Monero v2 transaction against a serialized `SignableTransaction`.
/// Extracts the input key images from the signed tx, rebuilds the unsigned tx with
/// those key images, and requires the signed prefix (inputs/key_offsets, outputs
/// including view tags, extra) to match the proposal byte-for-byte.
pub fn verify_signed_tx(proposal_blob: &[u8], signed_blob: &[u8]) -> Result<[u8; 32], i32> {
  use monero_wallet::transaction::{Input, Transaction};
  let mut prop_cur = proposal_blob;
  let signable = SignableTransaction::read(&mut prop_cur).map_err(|_| E_FORMAT)?;
  if !prop_cur.is_empty() {
    return Err(E_FORMAT);
  }
  let mut tx_cur = signed_blob;
  let tx: Transaction = Transaction::read(&mut tx_cur).map_err(|_| E_FORMAT)?;
  if !tx_cur.is_empty() || tx.version() != 2 {
    return Err(E_FORMAT);
  }
  let prefix = tx.prefix();
  let mut key_images = Vec::with_capacity(prefix.inputs.len());
  for input in &prefix.inputs {
    match input {
      Input::ToKey { amount, key_image, .. } => {
        if amount.is_some() {
          return Err(E_CRYPTO);
        }
        key_images.push(*key_image);
      }
      _ => return Err(E_CRYPTO),
    }
  }
  let expected: Transaction = signable.unsigned_transaction(key_images).ok_or(E_CRYPTO)?;
  let expected_prefix = expected.prefix();
  if expected.version() != 2
    || prefix.additional_timelock != expected_prefix.additional_timelock
    || prefix.inputs != expected_prefix.inputs
    || prefix.outputs != expected_prefix.outputs
    || prefix.extra != expected_prefix.extra
  {
    return Err(E_CRYPTO);
  }
  match (&tx, &expected) {
    (
      Transaction::V2 { proofs: Some(got), .. },
      Transaction::V2 { proofs: Some(want), .. },
    ) => {
      if got.base.fee != want.base.fee {
        return Err(E_CRYPTO);
      }
    }
    _ => return Err(E_CRYPTO),
  }
  let (pruned, _prunable) = tx.pruned_with_prunable();
  pruned.hash_with_prunable_hash([0u8; 32]).ok_or(E_CRYPTO)
}

// ---------------------------------------------------------------------------
// C-ABI plumbing
// ---------------------------------------------------------------------------

fn slice<'a>(ptr: u32, len: u32) -> &'a [u8] {
  if len == 0 {
    return &[];
  }
  unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) }
}

fn emit(data: Result<Vec<u8>, i32>, out_ptr: u32, out_len: u32) -> i32 {
  match data {
    Ok(bytes) => {
      if bytes.len() > out_len as usize {
        return E_OUT;
      }
      if bytes.len() > 0 {
        unsafe {
          std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
        }
      }
      bytes.len() as i32
    }
    Err(code) => code,
  }
}

#[no_mangle]
pub extern "C" fn xmr_abi_version() -> u32 {
  ABI_VERSION
}

/// Allocate a caller buffer in linear memory. `xfree(ptr, len)` with the same
/// length releases it.
#[no_mangle]
pub extern "C" fn xalloc(len: u32) -> u32 {
  if len == 0 {
    return 0;
  }
  let layout = match std::alloc::Layout::from_size_align(len as usize, 8) {
    Ok(l) => l,
    Err(_) => return 0,
  };
  unsafe { std::alloc::alloc(layout) as u32 }
}

#[no_mangle]
pub extern "C" fn xfree(ptr: u32, len: u32) {
  if ptr == 0 || len == 0 {
    return;
  }
  if let Ok(layout) = std::alloc::Layout::from_size_align(len as usize, 8) {
    unsafe { std::alloc::dealloc(ptr as *mut u8, layout) }
  }
}

#[no_mangle]
pub extern "C" fn xmr_dkg_id_pub(id_ptr: u32, id_len: u32, out_ptr: u32, out_len: u32) -> i32 {
  emit(dkg_id_pub(slice(id_ptr, id_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_dkg_r1(
  index: u32,
  t: u32,
  n: u32,
  seed_ptr: u32,
  seed_len: u32,
  id_ptr: u32,
  id_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_r1(index as u16, t as u16, n as u16, slice(seed_ptr, seed_len), slice(id_ptr, id_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_dkg_r2(
  handle: u32,
  seed_ptr: u32,
  seed_len: u32,
  r1_ptr: u32,
  r1_len: u32,
  pins_ptr: u32,
  pins_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_r2(handle, slice(seed_ptr, seed_len), slice(r1_ptr, r1_len), slice(pins_ptr, pins_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_dkg_finalize(
  handle: u32,
  r1_ptr: u32,
  r1_len: u32,
  pins_ptr: u32,
  pins_len: u32,
  r2_ptr: u32,
  r2_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    dkg_finalize(
      handle,
      slice(r1_ptr, r1_len),
      slice(pins_ptr, pins_len),
      slice(r2_ptr, r2_len),
    ),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_view_scalar(pub_ptr: u32, pub_len: u32, out_ptr: u32, out_len: u32) -> i32 {
  emit(view_scalar(slice(pub_ptr, pub_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_sign_preprocess(
  keys_ptr: u32,
  keys_len: u32,
  ring_ptr: u32,
  ring_len: u32,
  real_index: u32,
  mask_ptr: u32,
  mask_len: u32,
  amount: u64,
  pseudo_ptr: u32,
  pseudo_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  seed_ptr: u32,
  seed_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    sign_preprocess(
      slice(keys_ptr, keys_len),
      slice(ring_ptr, ring_len),
      real_index,
      slice(mask_ptr, mask_len),
      amount,
      slice(pseudo_ptr, pseudo_len),
      slice(msg_ptr, msg_len),
      slice(seed_ptr, seed_len),
    ),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_sign_share(
  handle: u32,
  others_ptr: u32,
  others_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    sign_share(handle, slice(others_ptr, others_len), slice(msg_ptr, msg_len)),
    out_ptr,
    out_len,
  )
}

/// Synthetic signing inputs for the local trade-room integration test and the
/// in-browser demo: a valid 16-member ring around `group_pub` at `RING_INDEX`,
/// plus the matching input mask, pseudo-out point and message hash.
///
/// Output: `u32 count | count*(u64 pos | key 32 | commitment 32) | mask 32
///          | pseudo 32 | msg 32`.
///
/// Test/demo only. A real spend must take ring members from chain `get_outs`.
#[no_mangle]
pub extern "C" fn xmr_test_ring(
  group_ptr: u32,
  group_len: u32,
  seed: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(test_ring(slice(group_ptr, group_len), seed), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_sign_complete(
  handle: u32,
  shares_ptr: u32,
  shares_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(sign_complete(handle, slice(shares_ptr, shares_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_encode_address(
  net: u32,
  spend_ptr: u32,
  spend_len: u32,
  view_ptr: u32,
  view_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    encode_address(net, slice(spend_ptr, spend_len), slice(view_ptr, view_len)),
    out_ptr,
    out_len,
  )
}

#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub extern "C" fn xmr_build_tx(
  hf: u32,
  net: u32,
  ovk_ptr: u32,
  ovk_len: u32,
  inputs_ptr: u32,
  inputs_len: u32,
  recipient_ptr: u32,
  recipient_len: u32,
  tip_ptr: u32,
  tip_len: u32,
  tip_bps: u32,
  change_ptr: u32,
  change_len: u32,
  fee_per_weight: u64,
  fee_mask: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    build_tx(
      hf,
      net,
      slice(ovk_ptr, ovk_len),
      slice(inputs_ptr, inputs_len),
      slice(recipient_ptr, recipient_len),
      slice(tip_ptr, tip_len),
      tip_bps,
      slice(change_ptr, change_len),
      fee_per_weight,
      fee_mask,
    ),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_test_input(
  group_ptr: u32,
  group_len: u32,
  seed: u64,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(test_input(slice(group_ptr, group_len), seed), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_tx_preprocess(
  keys_ptr: u32,
  keys_len: u32,
  tx_ptr: u32,
  tx_len: u32,
  seed_ptr: u32,
  seed_len: u32,
  expected_ptr: u32,
  expected_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    tx_preprocess(
      slice(keys_ptr, keys_len),
      slice(tx_ptr, tx_len),
      slice(seed_ptr, seed_len),
      slice(expected_ptr, expected_len),
    ),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_verify_signed_tx(
  proposal_ptr: u32,
  proposal_len: u32,
  signed_ptr: u32,
  signed_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    verify_signed_tx(
      slice(proposal_ptr, proposal_len),
      slice(signed_ptr, signed_len),
    )
    .map(|txid| txid.to_vec()),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_tx_share(
  handle: u32,
  others_ptr: u32,
  others_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(tx_share(handle, slice(others_ptr, others_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_tx_complete(
  handle: u32,
  shares_ptr: u32,
  shares_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(tx_complete(handle, slice(shares_ptr, shares_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_secp_xonly_pub(
  sk_ptr: u32,
  sk_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(secp_xonly_pub(slice(sk_ptr, sk_len)), out_ptr, out_len)
}

#[no_mangle]
pub extern "C" fn xmr_bip340_sign(
  sk_ptr: u32,
  sk_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  aux_ptr: u32,
  aux_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    bip340_sign(slice(sk_ptr, sk_len), slice(msg_ptr, msg_len), slice(aux_ptr, aux_len)),
    out_ptr,
    out_len,
  )
}

#[no_mangle]
pub extern "C" fn xmr_bip340_verify(
  pub_ptr: u32,
  pub_len: u32,
  msg_ptr: u32,
  msg_len: u32,
  sig_ptr: u32,
  sig_len: u32,
) -> i32 {
  bip340_verify(slice(pub_ptr, pub_len), slice(msg_ptr, msg_len), slice(sig_ptr, sig_len))
}

#[no_mangle]
pub extern "C" fn xmr_secp_ecdh(
  sk_ptr: u32,
  sk_len: u32,
  peer_ptr: u32,
  peer_len: u32,
  out_ptr: u32,
  out_len: u32,
) -> i32 {
  emit(
    secp_ecdh(slice(sk_ptr, sk_len), slice(peer_ptr, peer_len)),
    out_ptr,
    out_len,
  )
}

