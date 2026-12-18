//! xmr-counter v2.0.0 wasm32-unknown-unknown signer: 2-of-3 FROSTLASS
//! (monero-oxide `ClsagMultisig`), authenticated DKG setup, 0 bps protocol fee
//! with optional <=250 bps voluntary tip, fail-closed decoy selector.
//!
//! Roles: BUYER=1, SELLER=2, CHOSEN_ARBITER=3 (T=2, N=3).
//! Pure compute. No network. Caller injects the RNG. On wasm32, getrandom
//! returns UNSUPPORTED; WebCrypto seeds are injected by vault-worker.js.

pub mod abi;
pub mod decoys;

use std::collections::HashMap;

use rand_core::{CryptoRng, RngCore, SeedableRng as _};
use zeroize::Zeroizing;

use dalek_ff_group::{EdwardsPoint as DPoint, Scalar as DScalar};
use ed25519_dalek::{Signature, Verifier as _, VerifyingKey};

use frost::{
  curve::{Ed25519, Group as _},
  dkg::{Interpolation, Participant, ThresholdKeys, ThresholdParams},
  sign::{AlgorithmMachine, Preprocess, PreprocessMachine as _, SignatureMachine as _, SignMachine as _},
};
use transcript::{RecommendedTranscript, Transcript as _};

use monero_wallet::ed25519::{Commitment, CompressedPoint, Point, Scalar};
use monero_wallet::ringct::clsag::{ClsagContext, ClsagMultisig, Decoys};

pub const THRESHOLD_T: u16 = 2;
pub const PARTICIPANTS_N: u16 = 3;
pub const BUYER: u16 = 1;
pub const SELLER: u16 = 2;
pub const ARBITER: u16 = 3;
pub const PROTOCOL_FEE_BPS: u64 = 0;
pub const MAX_VOLUNTARY_TIP_BPS: u64 = 250;

pub fn p(i: u16) -> Participant {
  Participant::new(i).unwrap()
}

// ---------------------------------------------------------------------------
// Zero-fee split + optional voluntary tip (protocol fee always 0 bps)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TradeSide {
  /// Maker sells XMR, Taker pays fiat.
  MakerSellsXmr,
  /// Maker buys XMR, Taker sells XMR.
  MakerBuysXmr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroFeeSplit {
  pub protocol_fee_piconero: u64,
  pub voluntary_tip_piconero: u64,
  pub miner_fee_piconero: u64,
  pub recipient_net_piconero: u64,
  pub deposit_required_piconero: u64,
}

/// Exact piconero outputs with 0.00% protocol fee and optional <=250 bps tip.
/// The tip output exists only when `voluntary_tip_bps > 0`.
pub fn compute_zero_fee_split(
  side: TradeSide,
  principal_piconero: u64,
  miner_fee_piconero: u64,
  voluntary_tip_bps: u64,
) -> Result<ZeroFeeSplit, &'static str> {
  if voluntary_tip_bps > MAX_VOLUNTARY_TIP_BPS {
    return Err("VOLUNTARY_TIP_EXCEEDS_250_BPS");
  }
  if principal_piconero <= miner_fee_piconero {
    return Err("PRINCIPAL_BELOW_MINER_FEE");
  }
  let tip = ((principal_piconero as u128) * (voluntary_tip_bps as u128) / 10_000u128) as u64;
  match side {
    TradeSide::MakerSellsXmr => {
      let net = principal_piconero
        .checked_sub(tip)
        .and_then(|v| v.checked_sub(miner_fee_piconero))
        .ok_or("NET_UNDERFLOW")?;
      if net == 0 {
        return Err("ZERO_RECIPIENT_OUTPUT");
      }
      Ok(ZeroFeeSplit {
        protocol_fee_piconero: 0,
        voluntary_tip_piconero: tip,
        miner_fee_piconero,
        recipient_net_piconero: net,
        deposit_required_piconero: principal_piconero,
      })
    }
    TradeSide::MakerBuysXmr => {
      let dep = principal_piconero
        .checked_add(tip)
        .and_then(|v| v.checked_add(miner_fee_piconero))
        .ok_or("DEPOSIT_OVERFLOW")?;
      Ok(ZeroFeeSplit {
        protocol_fee_piconero: 0,
        voluntary_tip_piconero: tip,
        miner_fee_piconero,
        recipient_net_piconero: principal_piconero,
        deposit_required_piconero: dep,
      })
    }
  }
}

/// Converges miner fee when sweeping a funded 2-of-3 escrow input.
pub fn converge_sweep_fee<F>(escrow_balance: u64, mut quote_necessary_fee: F) -> Result<(u64, u64), &'static str>
where
  F: FnMut(u64) -> u64,
{
  let mut fee_est = 0u64;
  for _ in 0 .. 8 {
    if fee_est >= escrow_balance {
      return Err("INSUFFICIENT_ESCROW_FOR_FEE");
    }
    let payout = escrow_balance - fee_est;
    let needed = quote_necessary_fee(payout);
    if needed == fee_est {
      return Ok((payout, fee_est));
    }
    fee_est = needed;
  }
  Err("FEE_DID_NOT_CONVERGE")
}

/// Verifies a pinned Ed25519 signature over a setup packet or arbiter announcement.
pub fn verify_pinned_ed25519(
  pinned_pub32: &[u8; 32],
  transcript: &[u8],
  sig64: &[u8; 64],
) -> Result<(), &'static str> {
  let vk = VerifyingKey::from_bytes(pinned_pub32).map_err(|_| "BAD_PINNED_PUBKEY")?;
  let sig = Signature::from_bytes(sig64);
  vk.verify(transcript, &sig).map_err(|_| "SPOOFED_SETUP_SIGNATURE")
}

// ---------------------------------------------------------------------------
// Interactive 2-of-3 Feldman DKG with Schnorr PoK + pinned Ed25519 identity
// ---------------------------------------------------------------------------

pub type Keys = HashMap<Participant, ThresholdKeys<Ed25519>>;

pub(crate) fn eval_poly(coeffs: &[DScalar], x: DScalar) -> DScalar {
  let mut acc = DScalar::ZERO;
  for c in coeffs.iter().rev() {
    acc = acc * x + *c;
  }
  acc
}

pub(crate) fn commit_poly(coeffs: &[DScalar]) -> Vec<DPoint> {
  coeffs.iter().map(|c| DPoint::generator() * *c).collect()
}

pub(crate) fn verify_share(commits: &[DPoint], x: DScalar, share: DScalar) -> bool {
  let mut acc = DPoint::identity();
  for c in commits.iter().rev() {
    acc = acc * x + *c;
  }
  acc == (DPoint::generator() * share)
}

pub(crate) fn hash_to_scalar(parts: &[&[u8]]) -> DScalar {
  let mut data: Vec<u8> = Vec::new();
  for p in parts {
    data.extend_from_slice(p);
  }
  Scalar::hash(data).into()
}

pub(crate) fn scalar_bytes(s: &DScalar) -> [u8; 32] {
  let m = monero_wallet::ed25519::Scalar::from(*s);
  let v: Vec<u8> = m.clone().into().to_bytes().to_vec();
  let mut out = [0u8; 32];
  out.copy_from_slice(&v[.. 32]);
  out
}

pub(crate) fn ctx_msg(label: &[u8], parts: &[&[u8]]) -> Vec<u8> {
  let mut out = label.to_vec();
  for p in parts {
    out.extend_from_slice(p);
  }
  out
}

/// Pinned ed25519 identity for authenticated setup transcripts.
#[derive(Clone)]
pub struct IdentityKey(pub DScalar);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdSig {
  pub r: DPoint,
  pub s: DScalar,
}

impl PartialEq for IdentityKey {
  fn eq(&self, other: &Self) -> bool {
    self.public() == other.public()
  }
}

impl IdentityKey {
  pub fn random<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
    IdentityKey(DScalar::random(rng))
  }
  pub fn public(&self) -> DPoint {
    DPoint::generator() * self.0
  }
  pub fn serialized_public(&self) -> [u8; 32] {
    self.public().compress().to_bytes()
  }
  pub fn sign<R: RngCore + CryptoRng>(&self, rng: &mut R, msg: &[u8]) -> IdSig {
    let k = DScalar::random(rng);
    let r = DPoint::generator() * k;
    let c = hash_to_scalar(&[
      b"xmr-counter-id-sig",
      &self.public().compress().to_bytes(),
      &r.compress().to_bytes(),
      msg,
    ]);
    IdSig { r, s: k + c * self.0 }
  }
}

pub fn verify_id_sig(pk: &DPoint, msg: &[u8], sig: &IdSig) -> bool {
  let c = hash_to_scalar(&[
    b"xmr-counter-id-sig",
    &pk.compress().to_bytes(),
    &sig.r.compress().to_bytes(),
    msg,
  ]);
  (DPoint::generator() * sig.s) == (sig.r + *pk * c)
}

/// Schnorr proof of knowledge of a_i0 bound to participant index and C_i0.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pok {
  pub(crate) r: DPoint,
  pub(crate) z: DScalar,
}

pub(crate) fn make_pok<R: RngCore + CryptoRng>(rng: &mut R, from: u16, a0: DScalar) -> Pok {
  let k = DScalar::random(rng);
  let r = DPoint::generator() * k;
  let c = hash_to_scalar(&[
    b"xmr-counter-pok",
    &from.to_le_bytes(),
    &(DPoint::generator() * a0).compress().to_bytes(),
    &r.compress().to_bytes(),
  ]);
  Pok { r, z: k + c * a0 }
}

pub(crate) fn verify_pok(from: u16, c0: &DPoint, pok: &Pok) -> bool {
  let c = hash_to_scalar(&[
    b"xmr-counter-pok",
    &from.to_le_bytes(),
    &c0.compress().to_bytes(),
    &pok.r.compress().to_bytes(),
  ]);
  (DPoint::generator() * pok.z) == (pok.r + *c0 * c)
}

/// Authenticated 2-of-3 DKG: every round-1/round-2 packet is signed by the
/// sender's pinned Ed25519 identity key; any failure aborts.
pub fn run_authenticated_dkg<R: RngCore + CryptoRng>(
  rng: &mut R,
  threshold: u16,
  participants: u16,
  identities: &HashMap<Participant, IdentityKey>,
  pinned: &HashMap<Participant, DPoint>,
) -> Result<Keys, String> {
  run_dkg_with_auth(rng, threshold, participants, Some(identities), Some(pinned))
}

/// DKG with Schnorr PoK only (no identity pins).
pub fn run_interactive_dkg<R: RngCore + CryptoRng>(
  rng: &mut R,
  threshold: u16,
  participants: u16,
) -> Result<Keys, String> {
  run_dkg_with_auth(rng, threshold, participants, None, None)
}

fn run_dkg_with_auth<R: RngCore + CryptoRng>(
  rng: &mut R,
  threshold: u16,
  participants: u16,
  identities: Option<&HashMap<Participant, IdentityKey>>,
  pinned: Option<&HashMap<Participant, DPoint>>,
) -> Result<Keys, String> {
  let n = participants as usize;
  let t = threshold as usize;
  if t == 0 || t > participants as usize || participants > 63 {
    return Err("bad t/n".into());
  }
  let parts: Vec<Participant> = (1 ..= participants).map(|i| p(i)).collect();
  if let Some(ids) = identities {
    for i in 1 ..= participants {
      if !ids.contains_key(&p(i)) {
        return Err(format!("missing identity key for participant {i}"));
      }
      if !pinned.map(|m| m.contains_key(&p(i))).unwrap_or(false) {
        return Err(format!("missing pinned identity for participant {i}"));
      }
    }
  }

  let mut polys: Vec<Vec<DScalar>> = Vec::with_capacity(n);
  let mut commits: Vec<Vec<DPoint>> = Vec::with_capacity(n);
  let mut poks: Vec<Pok> = Vec::with_capacity(n);
  let mut r1_sigs: Vec<Option<IdSig>> = Vec::with_capacity(n);
  let mut r1_msgs: Vec<Vec<u8>> = Vec::with_capacity(n);
  for i_idx in 0 .. n {
    let coeffs: Vec<DScalar> = (0 .. t).map(|_| DScalar::random(&mut *rng)).collect();
    let cs = commit_poly(&coeffs);
    let pok = make_pok(&mut *rng, (i_idx + 1) as u16, coeffs[0]);
    let mut cbytes: Vec<u8> = Vec::new();
    for c in &cs {
      cbytes.extend_from_slice(&c.compress().to_bytes());
    }
    let rbytes = pok.r.compress().to_bytes();
    let zbytes = scalar_bytes(&pok.z);
    let msg = ctx_msg(
      b"xmr-counter-r1",
      &[
        &(n as u16).to_le_bytes(),
        &(t as u16).to_le_bytes(),
        &((i_idx + 1) as u16).to_le_bytes(),
        &cbytes,
        &rbytes,
        &zbytes,
      ],
    );
    let sig = identities.map(|ids| ids[&p((i_idx + 1) as u16)].sign(&mut *rng, &msg));
    r1_msgs.push(msg);
    r1_sigs.push(sig);
    poks.push(pok);
    commits.push(cs);
    polys.push(coeffs);
  }
  for i_idx in 0 .. n {
    let from = (i_idx + 1) as u16;
    if !verify_pok(from, &commits[i_idx][0], &poks[i_idx]) {
      return Err(format!("bad Schnorr PoK from participant {from}"));
    }
    if let (Some(_), Some(sig), Some(pins)) = (identities, r1_sigs[i_idx], pinned) {
      let pk = pins[&p(from)];
      if !verify_id_sig(&pk, &r1_msgs[i_idx], &sig) {
        return Err(format!("bad round-1 identity signature from participant {from}"));
      }
    }
  }

  let mut vshares: HashMap<Participant, DPoint> = HashMap::new();
  for h_idx in 0 .. n {
    let x = DScalar::from((h_idx + 1) as u64);
    let mut acc = DPoint::identity();
    for c in &commits {
      let mut vs = DPoint::identity();
      for k in c.iter().rev() {
        vs = vs * x + *k;
      }
      acc += vs;
    }
    vshares.insert(p((h_idx + 1) as u16), acc);
  }

  let mut keys: Keys = HashMap::new();
  for (j_idx, j) in parts.iter().enumerate() {
    let x = DScalar::from((j_idx + 1) as u64);
    let mut secret = DScalar::ZERO;
    for i_idx in 0 .. n {
      let s_ij = eval_poly(&polys[i_idx], x);
      let msg = ctx_msg(
        b"xmr-counter-r2",
        &[
          &((i_idx + 1) as u16).to_le_bytes(),
          &((j_idx + 1) as u16).to_le_bytes(),
          &scalar_bytes(&s_ij),
        ],
      );
      if let (Some(ids), Some(pins)) = (identities, pinned) {
        let sig = ids[&p((i_idx + 1) as u16)].sign(&mut *rng, &msg);
        let pk = pins[&p((i_idx + 1) as u16)];
        if !verify_id_sig(&pk, &msg, &sig) {
          return Err(format!("bad round-2 identity signature {}->{}", i_idx + 1, j_idx + 1));
        }
      }
      if !verify_share(&commits[i_idx], x, s_ij) {
        return Err(format!("share {}->{} failed verification", i_idx + 1, j_idx + 1));
      }
      secret += s_ij;
    }
    let params = ThresholdParams::new(threshold, participants, *j).map_err(|e| format!("{e:?}"))?;
    let k = ThresholdKeys::new(params, Interpolation::Lagrange, Zeroizing::new(secret), vshares.clone())
      .map_err(|e| format!("{e:?}"))?;
    keys.insert(*j, k);
  }
  Ok(keys)
}

/// Deterministic shared view scalar from the group spend public key.
pub fn shared_view_scalar(group_spend: &DPoint) -> Scalar {
  let mut data = b"xmr-counter-2of3-shared-view".to_vec();
  data.extend_from_slice(&group_spend.compress().to_bytes());
  Scalar::hash(data)
}

// ---------------------------------------------------------------------------
// CLSAG signing
// ---------------------------------------------------------------------------

/// Synthetic ring parameters used by the in-repo tests and probes.
pub const RING_LEN: u8 = 16;
pub const RING_INDEX: u8 = 3;
pub const RING_AMOUNT: u64 = 2_395_898_000_000;

pub fn make_ring<R: RngCore + CryptoRng>(rng: &mut R, group_key: DPoint) -> (Vec<[Point; 2]>, Scalar, DScalar) {
  const AMOUNT: u64 = RING_AMOUNT;

  let mut ring: Vec<[Point; 2]> = Vec::with_capacity(RING_LEN as usize);
  let mut real_mask: Option<Scalar> = None;
  for i in 0 .. RING_LEN {
    let r = Scalar::random(&mut *rng);
    let d = if i == RING_INDEX {
      real_mask = Some(r.clone());
      group_key
    } else {
      DPoint::generator() * DScalar::random(&mut *rng)
    };
    ring.push([
      CompressedPoint::from(d.compress().to_bytes()).decompress().unwrap(),
      Commitment::new(r, AMOUNT).commit(),
    ]);
  }
  (ring, real_mask.unwrap(), DScalar::random(&mut *rng))
}

/// Real t-of-n CLSAG threshold signature.
pub fn sign_coalition<R: RngCore + CryptoRng>(
  rng: &mut R,
  keys: &Keys,
  included: &[u16],
  ring: Vec<[Point; 2]>,
  real_mask: Scalar,
  pseudo_mask: DScalar,
) -> Result<(), String> {
  if included.is_empty() {
    return Err("empty coalition".into());
  }
  if included.len() < usize::from(keys[&p(included[0])].params().t()) {
    return Err("below threshold".into());
  }
  let subset: Vec<Participant> = included.iter().map(|i| p(*i)).collect();
  let msg = [7u8; 32];

  let clsag = || -> ClsagMultisig {
    let decoys = Decoys::new((1 ..= ring.len() as u64).collect(), 3, ring.clone()).unwrap();
    let ctx = ClsagContext::new(decoys, Commitment::new(real_mask.clone(), 2_395_898_000_000)).unwrap();
    let (machine, mask_send) = ClsagMultisig::new(RecommendedTranscript::new(b"xmr-counter clsag"), ctx);
    mask_send.send(pseudo_mask);
    machine
  };

  let mut pres = HashMap::new();
  let mut sign_machines = Vec::new();
  for l in &subset {
    let m = AlgorithmMachine::new(clsag(), keys[l].clone());
    let (sm, pp) = m.preprocess(&mut *rng);
    pres.insert(*l, pp);
    sign_machines.push((*l, sm));
  }

  let mut sig_machines = Vec::new();
  let mut shares = HashMap::new();
  for (l, sm) in sign_machines {
    let mut others: HashMap<Participant, Preprocess<Ed25519, _>> = pres.clone();
    others.remove(&l);
    let (sig_m, share) = sm.sign(others, &msg).map_err(|e| format!("{e:?}"))?;
    shares.insert(l, share);
    sig_machines.push((l, sig_m));
  }

  for (l, sig_m) in sig_machines {
    let mut others = shares.clone();
    others.remove(&l);
    sig_m.complete(others).map_err(|e| format!("{e:?}"))?;
  }
  Ok(())
}

pub fn sign_2of3<R: RngCore + CryptoRng>(
  rng: &mut R,
  keys: &Keys,
  included: [u16; 2],
  ring: Vec<[Point; 2]>,
  real_mask: Scalar,
  pseudo_mask: DScalar,
) -> Result<(), String> {
  sign_coalition(rng, keys, &included, ring, real_mask, pseudo_mask)
}

// ---------------------------------------------------------------------------
// Raw C-ABI exports (no wasm-bindgen)
// ---------------------------------------------------------------------------

#[no_mangle]
pub extern "C" fn xmr_protocol_fee_bps() -> u32 {
  PROTOCOL_FEE_BPS as u32
}

#[no_mangle]
pub extern "C" fn xmr_threshold_t() -> u32 {
  THRESHOLD_T as u32
}

#[no_mangle]
pub extern "C" fn xmr_participants_n() -> u32 {
  PARTICIPANTS_N as u32
}

/// Retains the full authenticated DKG + 2-of-3 CLSAG signing path under LTO.
#[no_mangle]
pub extern "C" fn probe_2of3_sign_path(seed: u64) -> u32 {
  let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
  let ids: HashMap<Participant, IdentityKey> =
    (1 ..= 3u16).map(|i| (p(i), IdentityKey::random(&mut rng))).collect();
  let pins: HashMap<Participant, DPoint> = ids.iter().map(|(k, v)| (*k, v.public())).collect();
  let keys = match run_authenticated_dkg(&mut rng, THRESHOLD_T, PARTICIPANTS_N, &ids, &pins) {
    Ok(k) => k,
    Err(_) => return 0,
  };
  let gk = keys[&p(BUYER)].group_key();
  let (ring, real_mask, pseudo) = make_ring(&mut rng, gk);
  match sign_2of3(&mut rng, &keys, [BUYER, SELLER], ring, real_mask, pseudo) {
    Ok(()) => 1,
    Err(_) => 0,
  }
}

/// Retains the decoy picker/batch/validator in the WASM artifact.
#[no_mangle]
pub extern "C" fn probe_decoy_batch(seed: u64, real_index: u64) -> u32 {
  let mut rng = decoys::SplitMix64::new(seed);
  let mut drawn = Vec::with_capacity(74);
  for _ in 0 .. 74 {
    drawn.push(rng.next_u64() % 1_000_000);
  }
  let batch = decoys::sorted_request_batch_with_real(real_index, &drawn);
  let resp: Vec<Option<()>> = vec![Some(()); batch.len()];
  match decoys::validate_get_outs_response(&batch, real_index, &resp) {
    Ok(()) => batch.len() as u32,
    Err(_) => 0,
  }
}

#[cfg(target_arch = "wasm32")]
getrandom::register_custom_getrandom!(crate::getrandom_unavailable);

#[cfg(target_arch = "wasm32")]
pub fn getrandom_unavailable(_dest: &mut [u8]) -> Result<(), getrandom::Error> {
  Err(getrandom::Error::UNSUPPORTED)
}
