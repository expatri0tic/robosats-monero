//! 2-of-3 FROSTLASS + 0 bps fee / optional <=250 bps tip tests.
use std::collections::HashMap;
use rand_core::OsRng;
use dalek_ff_group::EdwardsPoint as DPoint;
use frost::{curve::Ed25519, dkg::{DkgError, Participant, ThresholdKeys}};
use xmr_counter_wasm_signer::{
  compute_zero_fee_split, converge_sweep_fee, make_ring, p, run_authenticated_dkg,
  run_interactive_dkg, shared_view_scalar, sign_2of3, sign_coalition, verify_pinned_ed25519,
  IdentityKey, TradeSide, ARBITER, BUYER, MAX_VOLUNTARY_TIP_BPS, PARTICIPANTS_N, SELLER,
  THRESHOLD_T,
};
type Keys = HashMap<Participant, ThresholdKeys<Ed25519>>;

fn id_set() -> (HashMap<Participant, IdentityKey>, HashMap<Participant, DPoint>) {
  let ids: HashMap<Participant, IdentityKey> =
    (1..=3u16).map(|i| (p(i), IdentityKey::random(&mut OsRng))).collect();
  let pins: HashMap<Participant, DPoint> = ids.iter().map(|(k, v)| (*k, v.public())).collect();
  (ids, pins)
}
fn keys_2of3() -> Keys {
  let (ids, pins) = id_set();
  run_authenticated_dkg(&mut OsRng, THRESHOLD_T, PARTICIPANTS_N, &ids, &pins).unwrap()
}
fn sign_with(keys: &Keys, included: &[u16]) -> Result<(), String> {
  let gk = keys[&p(included[0])].group_key();
  let (ring, r, ps) = make_ring(&mut OsRng, gk);
  if included.len() == 2 {
    sign_2of3(&mut OsRng, keys, [included[0], included[1]], ring, r, ps)
  } else {
    sign_coalition(&mut OsRng, keys, included, ring, r, ps)
  }
}

#[test]
fn zero_fee_default_and_optional_tip() {
  let s = compute_zero_fee_split(TradeSide::MakerSellsXmr, 100_000_000_000, 30_000_000, 0).unwrap();
  assert_eq!(s.protocol_fee_piconero, 0);
  assert_eq!(s.voluntary_tip_piconero, 0);
  assert_eq!(s.recipient_net_piconero, 99_970_000_000);
  assert_eq!(s.deposit_required_piconero, 100_000_000_000);

  let t = compute_zero_fee_split(TradeSide::MakerSellsXmr, 2_000_000_000_000, 30_000_000, 25).unwrap();
  assert_eq!(t.protocol_fee_piconero, 0);
  assert_eq!(t.voluntary_tip_piconero, 5_000_000_000);
  assert_eq!(t.recipient_net_piconero, 1_994_970_000_000);

  let b = compute_zero_fee_split(TradeSide::MakerBuysXmr, 2_000_000_000_000, 30_000_000, 25).unwrap();
  assert_eq!(b.recipient_net_piconero, 2_000_000_000_000);
  assert_eq!(b.deposit_required_piconero, 2_005_030_000_000);

  assert_eq!(
    compute_zero_fee_split(TradeSide::MakerSellsXmr, 100_000_000_000, 1_000, MAX_VOLUNTARY_TIP_BPS + 1),
    Err("VOLUNTARY_TIP_EXCEEDS_250_BPS")
  );
  assert!(compute_zero_fee_split(TradeSide::MakerSellsXmr, 100, 100, 0).is_err());

  // sweep convergence: 100000000000 balance, fee quoted on payout
  let (payout, fee) = converge_sweep_fee(100_000_000_000, |payout| if payout > 99_000_000_000 { 30_360_000 } else { 0 }).unwrap();
  assert_eq!(fee, 30_360_000);
  assert_eq!(payout, 99_969_640_000);
}

#[test]
fn gate2_single_rejected_pairs_sign() {
  let keys = keys_2of3();
  for a in [BUYER, SELLER, ARBITER] {
    let err = keys[&p(a)].view(vec![p(a)]).err();
    assert!(matches!(err, Some(DkgError::IncorrectAmountOfParticipants { t: 2, n: 3, amount: 1 })), "got {err:?}");
    assert!(sign_with(&keys, &[a]).is_err());
  }
  for (a, b) in [(BUYER, SELLER), (BUYER, ARBITER), (SELLER, ARBITER)] {
    assert!(sign_with(&keys, &[a, b]).is_ok(), "{a}+{b} must sign");
  }
  let gk = keys[&p(BUYER)].group_key();
  let v = shared_view_scalar(&gk);
  for i in [SELLER, ARBITER] {
    assert_eq!(keys[&p(i)].group_key(), gk);
    assert_eq!(shared_view_scalar(&keys[&p(i)].group_key()), v);
  }
}

#[test]
fn auth_setup_pins_and_pok_dkg() {
  let (ids, pins) = id_set();
  assert!(run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &pins).is_ok());
  let mut bad = pins.clone();
  bad.insert(p(SELLER), pins[&p(ARBITER)]);
  let err = run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &bad).unwrap_err();
  assert!(err.contains("identity signature"), "{err}");
  let mut miss = pins.clone();
  miss.remove(&p(ARBITER));
  let err = run_authenticated_dkg(&mut OsRng, 2, 3, &ids, &miss).unwrap_err();
  assert!(err.contains("missing pinned identity"), "{err}");
  assert_eq!(run_interactive_dkg(&mut OsRng, 2, 3).unwrap().len(), 3);

  // pinned ed25519 verify with ed25519-dalek
  use ed25519_dalek::{Signer as _, SigningKey};
  let sk = SigningKey::from_bytes(&[7u8; 32]);
  let pk = sk.verifying_key().to_bytes();
  let msg = b"xmr-counter setup transcript";
  let sig = sk.sign(msg).to_bytes();
  assert!(verify_pinned_ed25519(&pk, msg, &sig).is_ok());
  let mut bad_sig = sig;
  bad_sig[0] ^= 1;
  assert!(verify_pinned_ed25519(&pk, msg, &bad_sig).is_err());
}

#[test]
fn probe_path_works() {
  assert_eq!(xmr_counter_wasm_signer::probe_2of3_sign_path(42), 1);
  assert!(xmr_counter_wasm_signer::probe_decoy_batch(9, 12345) > 0);
}
