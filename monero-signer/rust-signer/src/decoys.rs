//! Deterministic reference implementation of wallet2's gamma decoy picker,
//! plus the caller-side single-shot fail-closed `get_outs` batch rules.
//!
//! Matches @monerostar's `monero-decoy-vectors` spec:
//!   splitmix64 -> Marsaglia polar normal -> Marsaglia-Tsang gamma(19.28, 1/1.61)
//!   x = exp(g); if x <= 1200 -> uniform in recent window [0,1800)
//!   75 candidates per input, real output first (draw order), request sorted.
//!
//! monero-oxide is used strictly as a pure-compute signer; this module is the
//! only decoy selector we allow near production (never its retry loop).

use std::collections::HashSet;

pub const GAMMA_SHAPE: f64 = 19.28;
pub const GAMMA_SCALE: f64 = 1.0 / 1.61;
pub const RECENT_SPEND_WINDOW: u64 = 15 * 120;
pub const DEFAULT_UNLOCK_TIME: f64 = 10.0 * 120.0;
pub const BLOCKS_IN_A_YEAR: usize = 86400 * 365 / 120;
pub const TARGET: u64 = 120;
pub const SPENDABLE_AGE: usize = 10;
pub const RING_LEN: usize = 16;
pub const CANDIDATES_PER_INPUT: usize = 75;

/// splitmix64 (exact spec from monero-decoy-vectors/reference.py).
#[derive(Clone, Debug)]
pub struct SplitMix64 {
  state: u64,
}

impl SplitMix64 {
  pub fn new(seed: u64) -> Self {
    SplitMix64 { state: seed }
  }
  pub fn next_u64(&mut self) -> u64 {
    self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
  /// (next >> 11) * 2^-53
  pub fn u(&mut self) -> f64 {
    ((self.next_u64() >> 11) as f64) * 2.0f64.powi(-53)
  }
  pub fn rand_idx(&mut self, n: u64) -> u64 {
    self.next_u64() % n
  }
  /// Marsaglia polar normal, pair not cached.
  pub fn normal(&mut self) -> f64 {
    loop {
      let x1 = 2.0 * self.u() - 1.0;
      let x2 = 2.0 * self.u() - 1.0;
      let s = x1 * x1 + x2 * x2;
      if s < 1.0 && s != 0.0 {
        return x1 * (-2.0 * s.ln() / s).sqrt();
      }
    }
  }
  /// Marsaglia-Tsang gamma for shape > 1, with scale applied at the end.
  pub fn gamma(&mut self) -> f64 {
    let shape = GAMMA_SHAPE;
    let d = shape - 1.0 / 3.0;
    let c = 1.0 / (9.0 * d).sqrt();
    loop {
      let v = self.normal();
      let u = self.u();
      let x = 1.0 + c * v;
      if x > 0.0 {
        let xx = x * x * x;
        if u < 1.0 - 0.0331 * (v * v) * (v * v) {
          return d * xx * GAMMA_SCALE;
        }
        if u.ln() < 0.5 * v * v + d * (1.0 - xx + xx.ln()) {
          return d * xx * GAMMA_SCALE;
        }
      }
    }
  }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Branch {
  GammaAge,
  RecentWindow,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Mapping {
  pub branch: Branch,
  pub age_seconds: f64,
  pub output_index: u64,
  pub block_height: u64,
  pub first_rct: u64,
  pub n_rct: u64,
  pub global: u64,
}

pub struct GammaPicker {
  offs: Vec<u64>,
  start_height: u64,
  end: usize,
  num_rct: u64,
  avg_time: f64,
  blocks_to_consider: usize,
}

impl GammaPicker {
  pub fn new(offs: Vec<u64>, start_height: u64) -> Self {
    let l = offs.len();
    let blocks_to_consider = l.min(BLOCKS_IN_A_YEAR);
    let base = if blocks_to_consider < l {
      offs[l - blocks_to_consider - 1]
    } else {
      0
    };
    let outputs_to_consider = offs[l - 1] - base;
    let age = SPENDABLE_AGE.max(1);
    let end = l - (age - 1);
    let num_rct = offs[end - 1];
    let avg_time =
      (TARGET as f64) * (blocks_to_consider as f64) / (outputs_to_consider as f64);
    GammaPicker {
      offs,
      start_height,
      end,
      num_rct,
      avg_time,
      blocks_to_consider,
    }
  }

  pub fn num_rct(&self) -> u64 {
    self.num_rct
  }
  pub fn avg_time(&self) -> f64 {
    self.avg_time
  }
  pub fn blocks_to_consider(&self) -> usize {
    self.blocks_to_consider
  }

  fn bisect_left(&self, target: u64) -> usize {
    self.offs[.. self.end].partition_point(|v| *v < target)
  }

  /// Pure mapping step with a supplied gamma variate and the two u64 words
  /// used by the recent-window and in-block rand_idx sites.
  pub fn pick_with(&self, g: f64, u_recent: u64, u_block: u64) -> Option<Mapping> {
    let x = g.exp();
    let (age_seconds, branch) = if x > DEFAULT_UNLOCK_TIME {
      (x - DEFAULT_UNLOCK_TIME, Branch::GammaAge)
    } else {
      ((u_recent % RECENT_SPEND_WINDOW) as f64, Branch::RecentWindow)
    };
    let oi = (age_seconds / self.avg_time) as u64;
    if oi >= self.num_rct {
      return None;
    }
    let output_index = self.num_rct - 1 - oi;
    let b = self.bisect_left(output_index);
    let first = if b == 0 { 0 } else { self.offs[b - 1] };
    let n = self.offs[b] - first;
    if n == 0 {
      return None;
    }
    Some(Mapping {
      branch,
      age_seconds,
      output_index,
      block_height: self.start_height + b as u64,
      first_rct: first,
      n_rct: n,
      global: first + (u_block % n),
    })
  }

  /// One full-range draw, consuming the RNG exactly like wallet2's pick().
  pub fn sample_candidate(&self, rng: &mut SplitMix64) -> Option<u64> {
    let g = rng.gamma();
    let x = g.exp();
    let xs = if x > DEFAULT_UNLOCK_TIME {
      x - DEFAULT_UNLOCK_TIME
    } else {
      rng.rand_idx(RECENT_SPEND_WINDOW) as f64
    };
    let oi = (xs / self.avg_time) as u64;
    if oi >= self.num_rct {
      return None;
    }
    let output_index = self.num_rct - 1 - oi;
    let b = self.bisect_left(output_index);
    let first = if b == 0 { 0 } else { self.offs[b - 1] };
    let n = self.offs[b] - first;
    if n == 0 {
      return None;
    }
    let i = first + rng.rand_idx(n);
    if i >= self.num_rct {
      return None;
    }
    Some(i)
  }

  /// Draw 75 candidates: real output first, then 74 unique gamma draws.
  /// This is draw order (`secret_picking_order`); never send it to a node.
  pub fn make_ring(&self, rng: &mut SplitMix64, real: u64, count: usize) -> Vec<u64> {
    let mut seen: HashSet<u64> = HashSet::new();
    seen.insert(real);
    let mut order = vec![real];
    while order.len() < count {
      if seen.len() as u64 == self.num_rct {
        break;
      }
      loop {
        if let Some(i) = self.sample_candidate(rng) {
          if seen.insert(i) {
            order.push(i);
            break;
          }
        }
      }
    }
    order
  }
}

/// Sort and deduplicate the request batch. This is the only reordering
/// allowed before sending `get_outs`; the real output is already inside.
pub fn sorted_request_batch(candidates: &[u64]) -> Vec<u64> {
  let mut v = candidates.to_vec();
  v.sort_unstable();
  v.dedup();
  v
}

/// Build the sorted pass-1 batch with the real output mixed in first.
pub fn sorted_request_batch_with_real(real_index: u64, drawn: &[u64]) -> Vec<u64> {
  let mut v = Vec::with_capacity(CANDIDATES_PER_INPUT);
  v.push(real_index);
  for &i in drawn {
    if v.len() >= CANDIDATES_PER_INPUT { break; }
    if !v.contains(&i) { v.push(i); }
  }
  v.sort_unstable();
  v
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GetOutsError {
  /// Node returned an empty outs array at all.
  EmptyResponse,
  /// Node returned fewer/more entries than requested.
  ShortResponse { got: usize, expected: usize },
  /// Node returned an entry that is not a valid curve point/commitment.
  InvalidCurvePoint { index: u64 },
  /// The real output vanished from the response.
  MissingRealOutput,
}

/// Single-shot, fail-closed validation of a `get_outs` response.
///
/// Caller rule: one request, zero retries on the same node. Any error here
/// means discard the entire batch, disconnect, and start fresh on a DIFFERENT
/// independent node. Never mix the real output into a later pass.
pub fn validate_get_outs_response(
  request_sorted: &[u64],
  real_index: u64,
  response: &[Option<()>],
) -> Result<(), GetOutsError> {
  if response.is_empty() {
    return Err(GetOutsError::EmptyResponse);
  }
  if response.len() != request_sorted.len() {
    return Err(GetOutsError::ShortResponse {
      got: response.len(),
      expected: request_sorted.len(),
    });
  }
  let real_pos = request_sorted
    .binary_search(&real_index)
    .map_err(|_| GetOutsError::MissingRealOutput)?;
  if response[real_pos].is_none() {
    return Err(GetOutsError::MissingRealOutput);
  }
  for (i, out) in response.iter().enumerate() {
    if out.is_none() {
      return Err(GetOutsError::InvalidCurvePoint {
        index: request_sorted[i],
      });
    }
  }
  Ok(())
}
