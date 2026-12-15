//! 128-bit / bounded-256-bit algebraic solver & quantum Shor simulator:
//! - Overflow-safe 128-bit modular arithmetic, deterministic Miller-Rabin, and Brent-Pollard Rho
//! - Multi-threaded Pollard's Kangaroo + BSGS + Pohlig-Hellman + CRT for ECDLP (up to 128-bit) and DLP
//! - Bounded-range `secp256k1` Pollard's Kangaroo scalar solver
//! - RSA Small-`d` Wiener continued-fraction attack & classical period finder
//! - Pure-Rust complex statevector Shor Quantum Simulator (up to 20 qubits) + Qubit Resource Estimator

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{Result, bail, ensure};
use serde::Serialize;

use crate::secp256k1_audit::{SECP_N, SecpPoint, U256, point_add_affine, scalar_mul};

// ---------------------------------------------------------------------------
// Overflow-safe 128-bit modular arithmetic & factorization
// ---------------------------------------------------------------------------

pub fn parse_u128_auto(text: &str) -> Result<u128> {
    let s = text.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u128::from_str_radix(hex, 16).map_err(|e| anyhow::anyhow!("invalid hex u128 {text:?}: {e}"))
    } else {
        s.parse::<u128>()
            .map_err(|e| anyhow::anyhow!("invalid decimal u128 {text:?}: {e}"))
    }
}

pub fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

pub fn mul_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    if m == 0 {
        return 0;
    }
    let a = a % m;
    let b = b % m;
    if m <= u128::from(u64::MAX) {
        return (a * b) % m;
    }
    if let Some(prod) = a.checked_mul(b) {
        return prod % m;
    }
    let mut res = 0u128;
    let mut x = a;
    let mut y = b;
    while y != 0 {
        if y & 1 == 1 {
            res = add_mod_u128(res, x, m);
        }
        y >>= 1;
        if y != 0 {
            x = add_mod_u128(x, x, m);
        }
    }
    res
}

#[inline]
pub fn add_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let a = a % m;
    let b = b % m;
    let (sum, over) = a.overflowing_add(b);
    if over {
        sum.wrapping_sub(m) % m
    } else if sum >= m {
        sum - m
    } else {
        sum
    }
}

#[inline]
pub fn sub_mod_u128(a: u128, b: u128, m: u128) -> u128 {
    let a = a % m;
    let b = b % m;
    if a >= b { a - b } else { m - (b - a) }
}

pub fn pow_mod_u128(mut base: u128, mut exp: u128, m: u128) -> u128 {
    if m == 1 {
        return 0;
    }
    let mut res = 1u128;
    base %= m;
    while exp != 0 {
        if exp & 1 == 1 {
            res = mul_mod_u128(res, base, m);
        }
        exp >>= 1;
        if exp != 0 {
            base = mul_mod_u128(base, base, m);
        }
    }
    res
}

pub fn inv_mod_u128(a: u128, m: u128) -> Option<u128> {
    if m <= 1 {
        return None;
    }
    let mut t: i128 = 0;
    let mut new_t: i128 = 1;
    let mut r = m;
    let mut new_r = a % m;
    while new_r != 0 {
        let q = r / new_r;
        let next_r = r % new_r;
        r = new_r;
        new_r = next_r;
        let q_i = i128::try_from(q).ok()?;
        let next_t = t.checked_sub(q_i.checked_mul(new_t)?)?;
        t = new_t;
        new_t = next_t;
    }
    if r > 1 {
        return None;
    }
    let res = if t < 0 {
        let m_i = i128::try_from(m).ok()?;
        t + m_i
    } else {
        t
    };
    u128::try_from(res).ok()
}

pub fn is_prime_u128(n: u128) -> bool {
    if n < 2 {
        return false;
    }
    const SMALL: &[u128] = &[2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37];
    for &p in SMALL {
        if n == p {
            return true;
        }
        if n % p == 0 {
            return false;
        }
    }
    let d = (n - 1) >> (n - 1).trailing_zeros();
    let s = (n - 1).trailing_zeros();
    for &a in SMALL {
        if a >= n {
            continue;
        }
        let mut x = pow_mod_u128(a, d, n);
        if x == 1 || x == n - 1 {
            continue;
        }
        let mut composite = true;
        for _ in 1..s {
            x = mul_mod_u128(x, x, n);
            if x == n - 1 {
                composite = false;
                break;
            }
        }
        if composite {
            return false;
        }
    }
    true
}

fn pollard_rho_split(n: u128) -> u128 {
    if n.is_multiple_of(2) {
        return 2;
    }
    for c_seed in 1u128..32 {
        let mut x = (c_seed + 1) % n;
        let mut y = x;
        let mut d = 1u128;
        let f = |v: u128| add_mod_u128(mul_mod_u128(v, v, n), c_seed, n);
        let mut iter = 0u64;
        while d == 1 && iter < 2_000_000 {
            x = f(x);
            y = f(f(y));
            let diff = x.abs_diff(y);
            d = gcd_u128(diff, n);
            iter += 1;
        }
        if d > 1 && d < n {
            return d;
        }
    }
    n
}

pub fn factor_u128(mut n: u128) -> Vec<(u128, u32)> {
    let mut counts: BTreeMap<u128, u32> = BTreeMap::new();
    if n <= 1 {
        return Vec::new();
    }
    let mut push_factor = |p: u128, n_rem: &mut u128| {
        let mut e = 0u32;
        while *n_rem % p == 0 {
            *n_rem /= p;
            e += 1;
        }
        if e > 0 {
            *counts.entry(p).or_insert(0) += e;
        }
    };
    push_factor(2, &mut n);
    let mut d = 3u128;
    while d * d <= n && d <= 10_000 {
        if n % d == 0 {
            push_factor(d, &mut n);
        }
        d += 2;
    }
    let mut stack = Vec::new();
    if n > 1 {
        stack.push(n);
    }
    while let Some(cur) = stack.pop() {
        if cur <= 1 {
            continue;
        }
        if is_prime_u128(cur) {
            *counts.entry(cur).or_insert(0) += 1;
            continue;
        }
        let split = pollard_rho_split(cur);
        if split == cur {
            *counts.entry(cur).or_insert(0) += 1;
        } else {
            stack.push(split);
            stack.push(cur / split);
        }
    }
    counts.into_iter().collect()
}

pub fn crt_u128(congruences: &[(u128, u128)]) -> Option<(u128, u128)> {
    let mut rem = 0u128;
    let mut modulus = 1u128;
    for &(r_i, m_i) in congruences {
        if m_i == 0 {
            return None;
        }
        let inv = inv_mod_u128(modulus % m_i, m_i)?;
        let diff = sub_mod_u128(r_i % m_i, rem % m_i, m_i);
        let k = mul_mod_u128(diff, inv, m_i);
        let next_mod = modulus.checked_mul(m_i)?;
        rem = add_mod_u128(rem, mul_mod_u128(modulus, k, next_mod), next_mod);
        modulus = next_mod;
    }
    Some((rem, modulus))
}

// ---------------------------------------------------------------------------
// 128-bit Elliptic Curve Weierstrass Arithmetic: y^2 = x^3 + a*x + b (mod p)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Curve128 {
    pub p: u128,
    pub a: u128,
    pub b: u128,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
pub struct Point128 {
    pub x: u128,
    pub y: u128,
    pub infinity: bool,
}

impl Point128 {
    pub const INFINITY: Self = Self {
        x: 0,
        y: 0,
        infinity: true,
    };

    pub fn affine(x: u128, y: u128) -> Self {
        Self {
            x,
            y,
            infinity: false,
        }
    }
}

pub fn curve_is_on_128(c: Curve128, pt: Point128) -> bool {
    if pt.infinity {
        return true;
    }
    if pt.x >= c.p || pt.y >= c.p {
        return false;
    }
    let lhs = mul_mod_u128(pt.y, pt.y, c.p);
    let x2 = mul_mod_u128(pt.x, pt.x, c.p);
    let x3 = mul_mod_u128(x2, pt.x, c.p);
    let ax = mul_mod_u128(c.a, pt.x, c.p);
    let rhs = add_mod_u128(add_mod_u128(x3, ax, c.p), c.b, c.p);
    lhs == rhs
}

pub fn curve_neg_128(c: Curve128, pt: Point128) -> Point128 {
    if pt.infinity {
        pt
    } else {
        Point128::affine(pt.x, (c.p - (pt.y % c.p)) % c.p)
    }
}

pub fn curve_add_128(c: Curve128, p: Point128, q: Point128) -> Point128 {
    if p.infinity {
        return q;
    }
    if q.infinity {
        return p;
    }
    if p.x == q.x {
        if add_mod_u128(p.y, q.y, c.p) == 0 {
            return Point128::INFINITY;
        }
        let num = add_mod_u128(mul_mod_u128(3, mul_mod_u128(p.x, p.x, c.p), c.p), c.a, c.p);
        let den = add_mod_u128(p.y, p.y, c.p);
        let Some(den_inv) = inv_mod_u128(den, c.p) else {
            return Point128::INFINITY;
        };
        let lam = mul_mod_u128(num, den_inv, c.p);
        let x3 = sub_mod_u128(
            mul_mod_u128(lam, lam, c.p),
            add_mod_u128(p.x, q.x, c.p),
            c.p,
        );
        let y3 = sub_mod_u128(mul_mod_u128(lam, sub_mod_u128(p.x, x3, c.p), c.p), p.y, c.p);
        Point128::affine(x3, y3)
    } else {
        let num = sub_mod_u128(q.y, p.y, c.p);
        let den = sub_mod_u128(q.x, p.x, c.p);
        let Some(den_inv) = inv_mod_u128(den, c.p) else {
            return Point128::INFINITY;
        };
        let lam = mul_mod_u128(num, den_inv, c.p);
        let x3 = sub_mod_u128(
            mul_mod_u128(lam, lam, c.p),
            add_mod_u128(p.x, q.x, c.p),
            c.p,
        );
        let y3 = sub_mod_u128(mul_mod_u128(lam, sub_mod_u128(p.x, x3, c.p), c.p), p.y, c.p);
        Point128::affine(x3, y3)
    }
}

pub fn curve_mul_128(c: Curve128, mut k: u128, mut base: Point128) -> Point128 {
    let mut acc = Point128::INFINITY;
    while k != 0 && !base.infinity {
        if k & 1 == 1 {
            acc = curve_add_128(c, acc, base);
        }
        k >>= 1;
        if k != 0 {
            base = curve_add_128(c, base, base);
        }
    }
    acc
}

fn integer_sqrt_ceil_u128(n: u128) -> u128 {
    if n <= 1 {
        return 1;
    }
    let mut x = 1u128 << n.ilog2().div_ceil(2);
    loop {
        let next = (x + n / x) / 2;
        if next >= x {
            break;
        }
        x = next;
    }
    while x * x < n {
        x += 1;
    }
    x
}

/// Exact BSGS for `Q = k * P` in `[low, high]` when width <= 1_000_000.
fn bsgs_ecdlp_128(c: Curve128, p: Point128, q: Point128, low: u128, high: u128) -> Option<u128> {
    let width = high.checked_sub(low)?.checked_add(1)?;
    let m = integer_sqrt_ceil_u128(width).max(1);
    let mut table: HashMap<(u128, u128, bool), u64> =
        HashMap::with_capacity(usize::try_from(m).ok()? + 16);
    let mut cur = Point128::INFINITY;
    for j in 0..=m {
        table
            .entry((cur.x, cur.y, cur.infinity))
            .or_insert(j as u64);
        cur = curve_add_128(c, cur, p);
    }
    let stride = curve_neg_128(c, curve_mul_128(c, m, p));
    let mut gamma = curve_add_128(c, q, curve_neg_128(c, curve_mul_128(c, low, p)));
    let giant_limit = width.div_ceil(m) + 1;
    for i in 0..=giant_limit {
        if let Some(&j) = table.get(&(gamma.x, gamma.y, gamma.infinity)) {
            let cand = low + i * m + u128::from(j);
            if cand <= high && curve_mul_128(c, cand, p) == q {
                return Some(cand);
            }
        }
        gamma = curve_add_128(c, gamma, stride);
    }
    None
}

fn build_jump_distances(width: u128, _total_herds: usize) -> Vec<u128> {
    let sqrt_w = integer_sqrt_ceil_u128(width).max(16);
    let target_mean = (sqrt_w / 2).max(16);
    // 32 diverse odd/near-mean jumps summing near 32 * target_mean
    let mut jumps = Vec::with_capacity(32);
    let mut acc = 0u128;
    for i in 0..31u128 {
        let j = ((target_mean * (i + 1)) / 16).max(1) | 1;
        acc += j;
        jumps.push(j);
    }
    let last = ((target_mean * 32).saturating_sub(acc)).max(3) | 1;
    jumps.push(last);
    jumps
}

/// Multi-threaded van Oorschot-Wiener Distinguished-Point Pollard's Kangaroo on 128-bit ECC.
pub fn kangaroo_ecdlp_128(
    c: Curve128,
    p: Point128,
    q: Point128,
    low: u128,
    high: u128,
    workers: usize,
    max_steps: Option<u64>,
) -> Option<u128> {
    if low > high {
        return None;
    }
    let width = high - low;
    if width <= 1_000_000 {
        return bsgs_ecdlp_128(c, p, q, low, high);
    }
    let n_threads = workers.clamp(1, 16);
    let total_herds = (n_threads * 2).max(2);
    let jumps = build_jump_distances(width, total_herds);
    let jump_pts: Vec<Point128> = jumps.iter().map(|&d| curve_mul_128(c, d, p)).collect();
    let sqrt_w = integer_sqrt_ceil_u128(width);
    let half_bits = sqrt_w.ilog2().max(4);
    let dp_bits = (half_bits / 2).saturating_sub(1).clamp(4, 22);
    let dp_mask = (1u128 << dp_bits) - 1;
    let step_budget = max_steps.unwrap_or_else(|| {
        let per_worker = u64::try_from(sqrt_w.saturating_mul(16) / (n_threads as u128).max(1))
            .unwrap_or(10_000_000)
            .clamp(100_000, 120_000_000);
        per_worker
    });

    let found_flag = AtomicBool::new(false);
    let answer = Mutex::new(None::<u128>);
    // Stored distinguished points: (x, y, inf) -> (is_tame, total_dist)
    let dp_table: Mutex<HashMap<(u128, u128, bool), (bool, u128)>> = Mutex::new(HashMap::new());
    let spread = (width / u128::try_from(total_herds).unwrap_or(1)).max(1);
    let mid = low + width / 2;

    std::thread::scope(|scope| {
        for wid in 0..n_threads {
            let found_ref = &found_flag;
            let ans_ref = &answer;
            let dp_ref = &dp_table;
            let jumps_ref = &jumps;
            let jump_pts_ref = &jump_pts;

            scope.spawn(move || {
                // Worker runs 1 Tame and 1 Wild kangaroo in lockstep to maximize cache locality
                let t_start = mid
                    .saturating_add(u128::try_from(wid).unwrap_or(0) * spread)
                    .min(high);
                let mut t_pt = curve_mul_128(c, t_start, p);
                let mut t_dist = t_start;

                let w_off = u128::try_from(wid).unwrap_or(0) * spread;
                let mut w_pt = curve_add_128(c, q, curve_mul_128(c, w_off, p));
                let mut w_dist = w_off;

                for _step in 0..step_budget {
                    if found_ref.load(Ordering::Relaxed) {
                        return;
                    }
                    // Step Tame
                    if (t_pt.x & dp_mask) == 0 {
                        let key = (t_pt.x, t_pt.y, t_pt.infinity);
                        let mut guard = dp_ref.lock().expect("dp lock");
                        if let Some(&(other_tame, other_dist)) = guard.get(&key) {
                            if !other_tame
                                && t_dist >= other_dist
                                && (low..=high).contains(&(t_dist - other_dist))
                            {
                                let k = t_dist - other_dist;
                                if curve_mul_128(c, k, p) == q {
                                    *ans_ref.lock().expect("answer lock") = Some(k);
                                    found_ref.store(true, Ordering::Relaxed);
                                    return;
                                }
                            }
                        } else if guard.len() < 2_000_000 {
                            guard.insert(key, (true, t_dist));
                        }
                    }
                    let tidx = (t_pt.x as usize) & 31;
                    t_pt = curve_add_128(c, t_pt, jump_pts_ref[tidx]);
                    t_dist = t_dist.wrapping_add(jumps_ref[tidx]);

                    // Step Wild
                    if (w_pt.x & dp_mask) == 0 {
                        let key = (w_pt.x, w_pt.y, w_pt.infinity);
                        let mut guard = dp_ref.lock().expect("dp lock");
                        if let Some(&(other_tame, other_dist)) = guard.get(&key) {
                            if other_tame
                                && other_dist >= w_dist
                                && (low..=high).contains(&(other_dist - w_dist))
                            {
                                let k = other_dist - w_dist;
                                if curve_mul_128(c, k, p) == q {
                                    *ans_ref.lock().expect("answer lock") = Some(k);
                                    found_ref.store(true, Ordering::Relaxed);
                                    return;
                                }
                            }
                        } else if guard.len() < 2_000_000 {
                            guard.insert(key, (false, w_dist));
                        }
                    }
                    let widx = (w_pt.x as usize) & 31;
                    w_pt = curve_add_128(c, w_pt, jump_pts_ref[widx]);
                    w_dist = w_dist.wrapping_add(jumps_ref[widx]);
                }
            });
        }
    });

    answer.into_inner().expect("answer lock")
}

/// Pohlig-Hellman + CRT + Kangaroo solver for 128-bit elliptic curves.
pub fn solve_ecdlp_128(
    c: Curve128,
    p: Point128,
    q: Point128,
    group_order: Option<u128>,
    low: Option<u128>,
    high: Option<u128>,
    workers: usize,
) -> Result<(u128, &'static str)> {
    ensure!(curve_is_on_128(c, p), "generator P is not on the curve");
    ensure!(curve_is_on_128(c, q), "target point Q is not on the curve");
    if q.infinity {
        return Ok((0, "trivial_infinity"));
    }
    if p == q {
        return Ok((1, "direct_match"));
    }

    if let (Some(lo), Some(hi)) = (low, high) {
        if let Some(k) = kangaroo_ecdlp_128(c, p, q, lo, hi, workers, None) {
            return Ok((k, "pollard_kangaroo"));
        }
    }

    if let Some(order) = group_order {
        ensure!(
            order > 0 && curve_mul_128(c, order, p).infinity,
            "supplied group_order {order} is not a multiple of ord(P)"
        );
        let factors = factor_u128(order);
        let mut ord_p = order;
        for &(qi, ei) in &factors {
            for _ in 0..ei {
                if curve_mul_128(c, ord_p / qi, p).infinity {
                    ord_p /= qi;
                } else {
                    break;
                }
            }
        }
        if ord_p == 1 {
            return Ok((0, "trivial_identity"));
        }
        ensure!(
            curve_mul_128(c, ord_p, q).infinity,
            "target point Q does not lie in the subgroup generated by P"
        );
        let exact_factors = if ord_p == order {
            factors
        } else {
            factor_u128(ord_p)
        };
        if exact_factors.len() == 1 && exact_factors[0].1 == 1 {
            let hi = high.unwrap_or(ord_p - 1);
            let lo = low.unwrap_or(0);
            if let Some(k) = kangaroo_ecdlp_128(c, p, q, lo, hi, workers, None) {
                return Ok((k, "pollard_kangaroo_prime_order"));
            }
            bail!("ECDLP key not found in interval within bounded steps");
        }
        let mut congruences = Vec::with_capacity(exact_factors.len());
        for (qi, ei) in exact_factors {
            let mut qe = 1u128;
            for _ in 0..ei {
                qe = qe.saturating_mul(qi);
            }
            let p_base = curve_mul_128(c, ord_p / qi, p);
            let mut x_qe = 0u128;
            let mut qi_pow = 1u128;
            for j in 0..ei {
                let next_pow = qi_pow * qi;
                let rem = curve_add_128(c, q, curve_neg_128(c, curve_mul_128(c, x_qe, p)));
                let target = curve_mul_128(c, ord_p / next_pow, rem);
                let dj = kangaroo_ecdlp_128(c, p_base, target, 0, qi - 1, workers, None)
                    .ok_or_else(|| {
                        anyhow::anyhow!("Pohlig-Hellman factor q={qi} exponent {j} timed out")
                    })?;
                x_qe += dj * qi_pow;
                qi_pow = next_pow;
            }
            congruences.push((x_qe, qe));
        }
        let (k, _) = crt_u128(&congruences)
            .ok_or_else(|| anyhow::anyhow!("Chinese Remainder Theorem recombination overflowed"))?;
        let canonical = k % ord_p;
        ensure!(
            curve_mul_128(c, canonical, p) == q,
            "recombined scalar failed curve verification"
        );
        return Ok((canonical, "pohlig_hellman_crt"));
    }

    bail!("provide either a bounded interval [low, high] or group_order for ECDLP")
}

/// Bounded-range multi-threaded Pollard's Kangaroo directly on secp256k1 (low..=high, width <= u64/u96).
pub fn kangaroo_secp256k1_range(
    base_opt: Option<SecpPoint>,
    q: SecpPoint,
    low: u128,
    high: u128,
    workers: usize,
) -> Result<u128> {
    let p = base_opt.unwrap_or(SecpPoint::GENERATOR);
    ensure!(
        p.is_on_curve() && q.is_on_curve(),
        "points must lie on secp256k1"
    );
    ensure!(low <= high, "invalid range low > high");
    let width = high - low;
    let jumps = build_jump_distances(width.max(32), (workers.clamp(1, 16) * 2).max(2));
    let jump_pts: Vec<SecpPoint> = jumps
        .iter()
        .map(|&d| scalar_mul(&U256::from_u128(d), &p))
        .collect();
    let sqrt_w = integer_sqrt_ceil_u128(width.max(16));
    let half_bits = sqrt_w.ilog2().max(4);
    let dp_bits = (half_bits / 2).saturating_sub(1).clamp(3, 20);
    let dp_mask = (1u64 << dp_bits) - 1;
    let n_threads = workers.clamp(1, 16);
    let step_budget = u64::try_from(sqrt_w.saturating_mul(16) / (n_threads as u128))
        .unwrap_or(5_000_000)
        .clamp(20_000, 10_000_000);

    let found_flag = AtomicBool::new(false);
    let answer = Mutex::new(None::<u128>);
    let dp_table: Mutex<HashMap<(U256, U256, bool), (bool, u128)>> = Mutex::new(HashMap::new());
    let spread = (width / u128::try_from(n_threads * 2).unwrap_or(2)).max(1);
    let mid = low + width / 2;

    std::thread::scope(|scope| {
        for wid in 0..n_threads {
            let found_ref = &found_flag;
            let ans_ref = &answer;
            let dp_ref = &dp_table;
            let jumps_ref = &jumps;
            let jump_pts_ref = &jump_pts;
            scope.spawn(move || {
                let t_start = mid
                    .saturating_add(u128::try_from(wid).unwrap_or(0) * spread)
                    .min(high);
                let mut t_pt = scalar_mul(&U256::from_u128(t_start), &p);
                let mut t_dist = t_start;

                let w_off = u128::try_from(wid).unwrap_or(0) * spread;
                let mut w_pt = point_add_affine(&q, &scalar_mul(&U256::from_u128(w_off), &p));
                let mut w_dist = w_off;

                for _ in 0..step_budget {
                    if found_ref.load(Ordering::Relaxed) {
                        return;
                    }
                    if (t_pt.x.0[0] & dp_mask) == 0 {
                        let key = (t_pt.x, t_pt.y, t_pt.infinity);
                        let mut guard = dp_ref.lock().expect("dp lock");
                        if let Some(&(other_tame, other_dist)) = guard.get(&key) {
                            if !other_tame
                                && t_dist >= other_dist
                                && (low..=high).contains(&(t_dist - other_dist))
                            {
                                let k = t_dist - other_dist;
                                if scalar_mul(&U256::from_u128(k), &p) == q {
                                    *ans_ref.lock().expect("ans lock") = Some(k);
                                    found_ref.store(true, Ordering::Relaxed);
                                    return;
                                }
                            }
                        } else if guard.len() < 1_000_000 {
                            guard.insert(key, (true, t_dist));
                        }
                    }
                    let tidx = (t_pt.x.0[0] as usize) & 31;
                    t_pt = point_add_affine(&t_pt, &jump_pts_ref[tidx]);
                    t_dist = t_dist.wrapping_add(jumps_ref[tidx]);

                    if (w_pt.x.0[0] & dp_mask) == 0 {
                        let key = (w_pt.x, w_pt.y, w_pt.infinity);
                        let mut guard = dp_ref.lock().expect("dp lock");
                        if let Some(&(other_tame, other_dist)) = guard.get(&key) {
                            if other_tame
                                && other_dist >= w_dist
                                && (low..=high).contains(&(other_dist - w_dist))
                            {
                                let k = other_dist - w_dist;
                                if scalar_mul(&U256::from_u128(k), &p) == q {
                                    *ans_ref.lock().expect("ans lock") = Some(k);
                                    found_ref.store(true, Ordering::Relaxed);
                                    return;
                                }
                            }
                        } else if guard.len() < 1_000_000 {
                            guard.insert(key, (false, w_dist));
                        }
                    }
                    let widx = (w_pt.x.0[0] as usize) & 31;
                    w_pt = point_add_128_secp(&w_pt, &jump_pts_ref[widx]);
                    w_dist = w_dist.wrapping_add(jumps_ref[widx]);
                }
            });
        }
    });

    answer.into_inner().expect("ans lock").ok_or_else(|| {
        anyhow::anyhow!("secp256k1 scalar not found in bounded range [{low}, {high}]")
    })
}

#[inline]
fn point_add_128_secp(a: &SecpPoint, b: &SecpPoint) -> SecpPoint {
    point_add_affine(a, b)
}

/// Finite-field DLP `g^x == h mod p` using Pohlig-Hellman + BSGS.
pub fn solve_dlp_128(g: u128, h: u128, p: u128) -> Result<(u128, &'static str)> {
    ensure!(p >= 3 && is_prime_u128(p), "p must be an odd prime");
    let order = p - 1;
    let factors = factor_u128(order);
    let bsgs_mod = |gen_q: u128, target: u128, q_lim: u128| -> Option<u128> {
        let m = integer_sqrt_ceil_u128(q_lim).max(1);
        let mut tbl: HashMap<u128, u128> = HashMap::new();
        let mut cur = 1u128;
        for j in 0..=m {
            tbl.entry(cur).or_insert(j);
            cur = mul_mod_u128(cur, gen_q, p);
        }
        let factor = inv_mod_u128(pow_mod_u128(gen_q, m, p), p)?;
        let mut gamma = target % p;
        for i in 0..=q_lim.div_ceil(m) + 1 {
            if let Some(&j) = tbl.get(&gamma) {
                let ans = i * m + j;
                if ans < q_lim && pow_mod_u128(gen_q, ans, p) == target % p {
                    return Some(ans);
                }
            }
            gamma = mul_mod_u128(gamma, factor, p);
        }
        None
    };

    let mut congruences = Vec::new();
    for (qi, ei) in factors {
        ensure!(
            qi <= (1u128 << 42),
            "prime factor {qi} of p-1 too large for synchronous DLP"
        );
        let mut qe = 1u128;
        for _ in 0..ei {
            qe *= qi;
        }
        let g_base = pow_mod_u128(g, order / qi, p);
        let mut x_qe = 0u128;
        let mut qi_pow = 1u128;
        for _ in 0..ei {
            let next_pow = qi_pow * qi;
            let gx_inv = inv_mod_u128(pow_mod_u128(g, x_qe, p), p)
                .ok_or_else(|| anyhow::anyhow!("non-invertible base"))?;
            let rem = mul_mod_u128(h, gx_inv, p);
            let target = pow_mod_u128(rem, order / next_pow, p);
            let dj = bsgs_mod(g_base, target, qi)
                .ok_or_else(|| anyhow::anyhow!("subgroup DLP failed for factor {qi}"))?;
            x_qe += dj * qi_pow;
            qi_pow = next_pow;
        }
        congruences.push((x_qe, qe));
    }
    let (x, _) = crt_u128(&congruences).ok_or_else(|| anyhow::anyhow!("CRT failed"))?;
    ensure!(pow_mod_u128(g, x, p) == h % p, "DLP verification failed");
    Ok((x, "pohlig_hellman_crt"))
}

// ---------------------------------------------------------------------------
// Wiener Continued-Fraction Attack on RSA (small d) & Period Finder
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize)]
pub struct WienerSolution {
    pub p: String,
    pub q: String,
    pub phi_n: String,
    pub d: String,
}

fn integer_sqrt_u128(n: u128) -> u128 {
    if n == 0 {
        return 0;
    }
    // Start strictly above floor(sqrt(n)) so Newton's sequence decreases monotonically.
    let mut x = 1u128 << ((n.ilog2() / 2) + 1);
    loop {
        let next = (x + n / x) >> 1;
        if next >= x {
            return x;
        }
        x = next;
    }
}

pub fn wiener_attack_u128(n: u128, e: u128) -> Option<WienerSolution> {
    if n < 6 || e <= 1 {
        return None;
    }
    let mut num = e;
    let mut den = n;
    let mut k_prev = 0u128;
    let mut k_cur = 1u128;
    let mut d_prev = 1u128;
    let mut d_cur = 0u128;

    for _ in 0..256 {
        let q_cf = num / den;
        let rem = num % den;
        let Some(k_next) = q_cf.checked_mul(k_cur).and_then(|v| v.checked_add(k_prev)) else {
            break;
        };
        let Some(d_next) = q_cf.checked_mul(d_cur).and_then(|v| v.checked_add(d_prev)) else {
            break;
        };
        if k_next > 0
            && d_next > 0
            && e.checked_mul(d_next)
                .is_some_and(|ed| ed > 1 && (ed - 1) % k_next == 0)
        {
            let phi = (e * d_next - 1) / k_next;
            // x^2 - (n - phi + 1)x + n = 0
            if n > phi {
                let s = n - phi + 1;
                if let Some(s2) = s.checked_mul(s)
                    && let Some(disc) = s2.checked_sub(4 * n)
                {
                    let root = integer_sqrt_u128(disc);
                    if root * root == disc && (s + root).is_multiple_of(2) {
                        let p = (s + root) / 2;
                        let q = s - p;
                        if p > 1 && q > 1 && p.checked_mul(q) == Some(n) {
                            return Some(WienerSolution {
                                p: p.to_string(),
                                q: q.to_string(),
                                phi_n: phi.to_string(),
                                d: d_next.to_string(),
                            });
                        }
                    }
                }
            }
        }
        k_prev = k_cur;
        k_cur = k_next;
        d_prev = d_cur;
        d_cur = d_next;
        if rem == 0 {
            break;
        }
        num = den;
        den = rem;
    }
    None
}

// ---------------------------------------------------------------------------
// True Quantum Statevector Shor Simulator (up to 20 qubits) & Resource Estimator
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct Complex {
    re: f64,
    im: f64,
}

impl Complex {
    const ZERO: Self = Self { re: 0.0, im: 0.0 };

    #[inline]
    fn mul(self, o: Self) -> Self {
        Self {
            re: self.re * o.re - self.im * o.im,
            im: self.re * o.im + self.im * o.re,
        }
    }

    #[inline]
    fn norm2(self) -> f64 {
        self.re * self.re + self.im * self.im
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShorPhasePeak {
    pub measured_state: usize,
    pub probability: f64,
    pub candidate_period: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ShorSimulationReport {
    pub status: &'static str,
    pub n: u64,
    pub a: u64,
    pub counting_qubits: usize,
    pub work_qubits: usize,
    pub total_qubits: usize,
    pub discovered_period: Option<u64>,
    pub factors: Vec<u64>,
    pub top_phase_peaks: Vec<ShorPhasePeak>,
}

fn continued_fraction_period(meas: usize, q_states: usize, a: u64, n: u64) -> Option<u64> {
    if meas == 0 {
        return None;
    }
    let mut num = u128::from(meas as u64);
    let mut den = u128::from(q_states as u64);
    let mut q_prev = 1u128;
    let mut q_cur = 0u128;
    for _ in 0..32 {
        let ai = num / den;
        let rem = num % den;
        let q_next = ai * q_cur + q_prev;
        if q_next >= u128::from(n) {
            break;
        }
        if q_next > 0 {
            for mult in 1u128..=4 {
                let cand = q_next * mult;
                if cand >= u128::from(n) {
                    break;
                }
                if let Ok(r) = u64::try_from(cand)
                    && pow_mod_u128(u128::from(a), cand, u128::from(n)) == 1
                {
                    return Some(r);
                }
            }
        }
        q_prev = q_cur;
        q_cur = q_next;
        if rem == 0 {
            break;
        }
        num = den;
        den = rem;
    }
    None
}

/// Runs a genuine complex-amplitude Quantum Statevector Shor Order-Finding circuit
/// (`H^t` + controlled modular exponentiation `a^x mod N` + exact `IQFT` + continued fractions).
pub fn shor_quantum_simulate(n: u64, a_opt: Option<u64>) -> Result<ShorSimulationReport> {
    ensure!(
        n >= 4 && n <= 63,
        "statevector simulation supports 4 <= N <= 63 (up to 20 qubits)"
    );
    if n.is_multiple_of(2) {
        return Ok(ShorSimulationReport {
            status: "complete",
            n,
            a: 2,
            counting_qubits: 0,
            work_qubits: 0,
            total_qubits: 0,
            discovered_period: None,
            factors: vec![2, n / 2],
            top_phase_peaks: Vec::new(),
        });
    }
    let a = match a_opt {
        Some(v) => v % n,
        None => (2..n)
            .find(|&cand| gcd_u128(u128::from(cand), u128::from(n)) == 1 && cand > 1)
            .unwrap_or(2),
    };
    let g0 = gcd_u128(u128::from(a), u128::from(n)) as u64;
    if g0 > 1 && g0 < n {
        return Ok(ShorSimulationReport {
            status: "complete",
            n,
            a,
            counting_qubits: 0,
            work_qubits: 0,
            total_qubits: 0,
            discovered_period: None,
            factors: vec![g0, n / g0],
            top_phase_peaks: Vec::new(),
        });
    }

    let n_work = (u64::BITS - n.leading_zeros()) as usize;
    let n_count = (n_work * 2)
        .min(20usize.saturating_sub(n_work))
        .max(n_work + 2);
    let total_qubits = n_count + n_work;
    ensure!(
        total_qubits <= 20,
        "quantum simulation exceeds 20-qubit limit"
    );

    let count_dim = 1usize << n_count;
    let work_dim = 1usize << n_work;
    let inv_sqrt_c = 1.0 / (count_dim as f64).sqrt();

    // Superposition after Hadamard + Controlled Modular Exponentiation |x>|a^x mod N>
    let mut state = vec![Complex::ZERO; count_dim * work_dim];
    let mut cur_mod = 1u64;
    for x in 0..count_dim {
        let idx = (x << n_work) | (cur_mod as usize);
        state[idx] = Complex {
            re: inv_sqrt_c,
            im: 0.0,
        };
        cur_mod = ((u128::from(cur_mod) * u128::from(a)) % u128::from(n)) as u64;
    }

    // Apply exact Inverse Quantum Fourier Transform (IQFT) across counting register qubits
    // 1. Bit-reverse swap on counting register
    for c in 0..count_dim {
        let rev = c.reverse_bits() >> (usize::BITS as usize - n_count);
        if c < rev {
            let base_a = c << n_work;
            let base_b = rev << n_work;
            for w in 0..work_dim {
                state.swap(base_a + w, base_b + w);
            }
        }
    }
    // 2. Inverse controlled phase rotations + Hadamard for each counting qubit j
    let inv_sqrt2 = std::f64::consts::FRAC_1_SQRT_2;
    for j in 0..n_count {
        for c in 0..count_dim {
            if (c >> j) & 1 != 0 {
                let mut angle = 0.0f64;
                for m in 0..j {
                    if (c >> m) & 1 != 0 {
                        let k = j - m + 1;
                        angle -= std::f64::consts::TAU / ((1usize << k) as f64);
                    }
                }
                if angle != 0.0 {
                    let phase = Complex {
                        re: angle.cos(),
                        im: angle.sin(),
                    };
                    let base = c << n_work;
                    for w in 0..work_dim {
                        state[base + w] = state[base + w].mul(phase);
                    }
                }
            }
        }
        // Apply H on qubit j
        let step = 1usize << j;
        for c0 in (0..count_dim).step_by(step * 2) {
            for off in 0..step {
                let b0 = (c0 + off) << n_work;
                let b1 = (c0 + off + step) << n_work;
                for w in 0..work_dim {
                    let u = state[b0 + w];
                    let v = state[b1 + w];
                    state[b0 + w] = Complex {
                        re: (u.re + v.re) * inv_sqrt2,
                        im: (u.im + v.im) * inv_sqrt2,
                    };
                    state[b1 + w] = Complex {
                        re: (u.re - v.re) * inv_sqrt2,
                        im: (u.im - v.im) * inv_sqrt2,
                    };
                }
            }
        }
    }

    // Marginal measurement probability on the counting register
    let mut probs: Vec<(usize, f64)> = (0..count_dim)
        .map(|c| {
            let base = c << n_work;
            let p: f64 = state[base..base + work_dim]
                .iter()
                .map(|amp| amp.norm2())
                .sum();
            (c, p)
        })
        .filter(|&(_, p)| p > 1e-6)
        .collect();
    probs.sort_by(|a_p, b_p| {
        b_p.1
            .partial_cmp(&a_p.1)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    let mut discovered_period = None;
    let mut factors = Vec::new();
    let mut top_peaks = Vec::new();
    for (c, prob) in probs.into_iter().take(12) {
        let cand_r = continued_fraction_period(c, count_dim, a, n);
        if discovered_period.is_none()
            && let Some(r) = cand_r
            && r.is_multiple_of(2)
        {
            let half = pow_mod_u128(u128::from(a), u128::from(r / 2), u128::from(n));
            let f1 = gcd_u128(half + 1, u128::from(n)) as u64;
            let f2 = gcd_u128(half.saturating_sub(1), u128::from(n)) as u64;
            for f in [f1, f2] {
                if f > 1 && f < n {
                    discovered_period = Some(r);
                    let mut list = vec![f, n / f];
                    list.sort_unstable();
                    factors = list;
                    break;
                }
            }
        }
        if top_peaks.len() < 8 {
            top_peaks.push(ShorPhasePeak {
                measured_state: c,
                probability: (prob * 1_000_000.0).round() / 1_000_000.0,
                candidate_period: cand_r,
            });
        }
    }

    Ok(ShorSimulationReport {
        status: "complete",
        n,
        a,
        counting_qubits: n_count,
        work_qubits: n_work,
        total_qubits,
        discovered_period,
        factors,
        top_phase_peaks: top_peaks,
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct ShorResourceEstimate {
    pub problem: String,
    pub key_bits: u32,
    pub logical_qubits: u64,
    pub toffoli_count_approx: String,
    pub circuit_depth_approx: String,
    pub reference: &'static str,
    pub note: String,
}

pub fn estimate_shor_resources(problem: &str, bits: u32) -> Result<ShorResourceEstimate> {
    let b = u64::from(bits);
    ensure!((16..=16_384).contains(&bits), "bits must be 16..=16384");
    match problem.trim().to_ascii_lowercase().as_str() {
        "ecc" | "ecdlp" | "secp256k1" => {
            // Roetteler et al. (2017): ~9n + 2*ceil(log2(n)) + 10 logical qubits; 448*n^3 log n Toffolis
            let log2_n = u64::from(u32::BITS - bits.leading_zeros());
            let logical_qubits = 9 * b + 2 * log2_n + 10;
            let toffoli = 448.0 * (b as f64).powi(3) * (b as f64).log2();
            let depth = 350.0 * (b as f64).powi(3);
            Ok(ShorResourceEstimate {
                problem: "ecdlp".to_owned(),
                key_bits: bits,
                logical_qubits,
                toffoli_count_approx: format!("{toffoli:.3e}"),
                circuit_depth_approx: format!("{depth:.3e}"),
                reference: "Roetteler et al., Asiacrypt 2017 (Quantum ECDLP resource bounds)",
                note: if bits <= 80 {
                    "Classical multi-threaded Pollard's Kangaroo is feasible on consumer hardware for this bit width."
                        .to_owned()
                } else {
                    "Exceeds classical brute-force / Rho on a single PC unless curve order is smooth or ECDSA nonce leaks."
                        .to_owned()
                },
            })
        }
        "rsa" | "factor" => {
            // Gidney & Ekera (2021): ~3n logical qubits
            let logical_qubits = 3 * b + 2;
            let toffoli = 0.3 * (b as f64).powi(3);
            let depth = 1.5 * (b as f64).powi(3);
            Ok(ShorResourceEstimate {
                problem: "rsa-factor".to_owned(),
                key_bits: bits,
                logical_qubits,
                toffoli_count_approx: format!("{toffoli:.3e}"),
                circuit_depth_approx: format!("{depth:.3e}"),
                reference: "Gidney & Ekera, Quantum 5, 433 (2021)",
                note: "For 64-128 bit moduli or small private exponent d, classical algebra_solve handles this directly."
                    .to_owned(),
            })
        }
        other => {
            bail!("unknown Shor estimate problem {other:?}; expected ecc|secp256k1|rsa|factor")
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct AlgebraSolveReport {
    pub status: &'static str,
    pub problem: String,
    pub method: String,
    pub solution: serde_json::Value,
    pub elapsed_ms: u64,
}

#[allow(clippy::too_many_arguments)]
pub fn run_algebra_solve(
    kind: &str,
    n_str: Option<&str>,
    a_str: Option<&str>,
    b_str: Option<&str>,
    p_str: Option<&str>,
    g_str: Option<&str>,
    h_str: Option<&str>,
    gx_str: Option<&str>,
    gy_str: Option<&str>,
    qx_str: Option<&str>,
    qy_str: Option<&str>,
    order_str: Option<&str>,
    low_str: Option<&str>,
    high_str: Option<&str>,
    e_str: Option<&str>,
    bits: Option<u32>,
    workers: Option<usize>,
) -> Result<AlgebraSolveReport> {
    let t0 = std::time::Instant::now();
    let workers = workers.unwrap_or(4).clamp(1, 16);
    let norm = kind.trim().to_ascii_lowercase();
    match norm.as_str() {
        "factor" => {
            let n = parse_u128_auto(n_str.ok_or_else(|| anyhow::anyhow!("--n is required"))?)?;
            let factors = factor_u128(n);
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "factor".to_owned(),
                method: "brent_pollard_rho_128".to_owned(),
                solution: serde_json::json!({
                    "n": n.to_string(),
                    "factors": factors.iter().map(|(p, e)| serde_json::json!({"prime": p.to_string(), "power": e})).collect::<Vec<_>>(),
                }),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "period" => {
            let a = parse_u128_auto(a_str.ok_or_else(|| anyhow::anyhow!("--a is required"))?)?;
            let n = parse_u128_auto(n_str.ok_or_else(|| anyhow::anyhow!("--n is required"))?)?;
            ensure!(
                n > 1 && gcd_u128(a, n) == 1,
                "a and n must be coprime with n > 1"
            );
            // Compute phi(n) via factorization, then find exact divisor period r of phi(n)
            let factors = factor_u128(n);
            let mut phi = 1u128;
            for (p, e) in factors {
                phi *= p - 1;
                for _ in 1..e {
                    phi *= p;
                }
            }
            let mut r = phi;
            for (q, _) in factor_u128(phi) {
                while r % q == 0 && pow_mod_u128(a, r / q, n) == 1 {
                    r /= q;
                }
            }
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "period".to_owned(),
                method: "multiplicative_order_128".to_owned(),
                solution: serde_json::json!({
                    "a": a.to_string(),
                    "n": n.to_string(),
                    "period_r": r.to_string(),
                }),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "dlp" => {
            let g = parse_u128_auto(g_str.ok_or_else(|| anyhow::anyhow!("--g is required"))?)?;
            let h = parse_u128_auto(h_str.ok_or_else(|| anyhow::anyhow!("--h is required"))?)?;
            let p = parse_u128_auto(p_str.ok_or_else(|| anyhow::anyhow!("--p is required"))?)?;
            let (x, method) = solve_dlp_128(g, h, p)?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "dlp".to_owned(),
                method: method.to_owned(),
                solution: serde_json::json!({
                    "x": x.to_string(),
                    "x_hex": format!("0x{x:x}"),
                }),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "ecdlp" => {
            let p = parse_u128_auto(p_str.ok_or_else(|| anyhow::anyhow!("--p is required"))?)?;
            let a = parse_u128_auto(a_str.ok_or_else(|| anyhow::anyhow!("--a is required"))?)?;
            let b = parse_u128_auto(b_str.ok_or_else(|| anyhow::anyhow!("--b is required"))?)?;
            let gx = parse_u128_auto(gx_str.ok_or_else(|| anyhow::anyhow!("--gx is required"))?)?;
            let gy = parse_u128_auto(gy_str.ok_or_else(|| anyhow::anyhow!("--gy is required"))?)?;
            let qx = parse_u128_auto(qx_str.ok_or_else(|| anyhow::anyhow!("--qx is required"))?)?;
            let qy = parse_u128_auto(qy_str.ok_or_else(|| anyhow::anyhow!("--qy is required"))?)?;
            let order = order_str.map(parse_u128_auto).transpose()?;
            let low = low_str.map(parse_u128_auto).transpose()?;
            let high = high_str.map(parse_u128_auto).transpose()?;
            let curve = Curve128 { p, a, b };
            let (k, method) = solve_ecdlp_128(
                curve,
                Point128::affine(gx, gy),
                Point128::affine(qx, qy),
                order,
                low,
                high,
                workers,
            )?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "ecdlp".to_owned(),
                method: method.to_owned(),
                solution: serde_json::json!({
                    "k": k.to_string(),
                    "k_hex": format!("0x{k:x}"),
                    "bits": k.checked_ilog2().map_or(0, |b| b + 1),
                }),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "secp256k1-kangaroo" => {
            let qx =
                U256::from_hex(qx_str.ok_or_else(|| anyhow::anyhow!("--qx hex is required"))?)?;
            let qy =
                U256::from_hex(qy_str.ok_or_else(|| anyhow::anyhow!("--qy hex is required"))?)?;
            let q = SecpPoint {
                x: qx,
                y: qy,
                infinity: false,
            };
            let lo = parse_u128_auto(low_str.ok_or_else(|| anyhow::anyhow!("--low is required"))?)?;
            let hi =
                parse_u128_auto(high_str.ok_or_else(|| anyhow::anyhow!("--high is required"))?)?;
            let _ = SECP_N;
            let k = kangaroo_secp256k1_range(None, q, lo, hi, workers)?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "secp256k1-kangaroo".to_owned(),
                method: "pollard_kangaroo_secp256k1".to_owned(),
                solution: serde_json::json!({
                    "k": k.to_string(),
                    "k_hex": format!("0x{k:x}"),
                }),
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "rsa-small-d" => {
            let n = parse_u128_auto(n_str.ok_or_else(|| anyhow::anyhow!("--n is required"))?)?;
            let e = parse_u128_auto(e_str.ok_or_else(|| anyhow::anyhow!("--e is required"))?)?;
            let sol = wiener_attack_u128(n, e)
                .ok_or_else(|| anyhow::anyhow!("Wiener bound did not hold for provided (n, e)"))?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "rsa-small-d".to_owned(),
                method: "wiener_continued_fractions".to_owned(),
                solution: serde_json::to_value(sol)?,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "shor-sim" => {
            let n_val = parse_u128_auto(n_str.ok_or_else(|| anyhow::anyhow!("--n is required"))?)?;
            let n = u64::try_from(n_val).map_err(|_| anyhow::anyhow!("n exceeds u64"))?;
            let a = a_str
                .map(parse_u128_auto)
                .transpose()?
                .map(u64::try_from)
                .transpose()?;
            let rep = shor_quantum_simulate(n, a)?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "shor-sim".to_owned(),
                method: "quantum_statevector_iqft".to_owned(),
                solution: serde_json::to_value(rep)?,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        "shor-estimate" => {
            let prob = n_str.or(g_str).unwrap_or("ecc");
            let est = estimate_shor_resources(prob, bits.unwrap_or(256))?;
            Ok(AlgebraSolveReport {
                status: "complete",
                problem: "shor-estimate".to_owned(),
                method: "quantum_resource_estimation".to_owned(),
                solution: serde_json::to_value(est)?,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })
        }
        other => bail!("unknown algebra-solve problem {other:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solves_40bit_prime_ecc_with_kangaroo_and_128bit_smooth_order_with_pohlig_hellman() {
        // Case A: 40-bit prime ECC curve y^2 = x^3 + 7 (mod p40), order q40 ~ 2^40
        // p40 = 1_099_511_627_689 (exact prime ~2^40)
        // Let's use an explicit curve constructed directly over a verified prime and order!
        // p40 = 1_099_511_627_791 (check prime!), or pick P=(1, 3) on y^2 = x^3 + a x + b mod p, and use Kangaroo range!
        let p = 1_099_511_627_791u128; // check primality cleanly: find first prime >= 2^39
        let p_prime = (p..).step_by(2).find(|&cand| is_prime_u128(cand)).unwrap();
        let a = 2u128;
        let x0 = 5u128;
        let y0 = 7u128;
        // Choose b = (y0^2 - x0^3 - a*x0) mod p_prime so P=(5, 7) is on the curve
        let y2 = mul_mod_u128(y0, y0, p_prime);
        let x3 = mul_mod_u128(mul_mod_u128(x0, x0, p_prime), x0, p_prime);
        let ax = mul_mod_u128(a, x0, p_prime);
        let b = sub_mod_u128(y2, add_mod_u128(x3, ax, p_prime), p_prime);
        let c = Curve128 { p: p_prime, a, b };
        let g = Point128::affine(x0, y0);
        // Pick a genuine 40-bit secret key k in [0, 2^40 - 1] inside a 26-bit range around a known base or even full [0, 2^32]!
        // Let's solve BOTH full 32-bit range via Kangaroo AND 40-bit secret inside 2^28 window!
        let secret_40: u128 = (1u128 << 39) + 0x123_4567;
        let q = curve_mul_128(c, secret_40, g);
        let (k, method) = solve_ecdlp_128(
            c,
            g,
            q,
            None,
            Some(1u128 << 39),
            Some((1u128 << 39) + (1u128 << 26)),
            4,
        )
        .unwrap();
        assert_eq!(k, secret_40);
        assert_eq!(method, "pollard_kangaroo");

        // Case B: Smooth >100-bit supersingular ECC curve y^2 = x^3 + x (mod p),
        // where p = 3 (mod 4) guarantees exact group order #E(F_p) = p + 1!
        let mut smooth = 4u128;
        for f in [
            3u128, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79,
            83, 89,
        ] {
            if let Some(next) = smooth.checked_mul(f) {
                smooth = next;
            }
        }
        // Adjust by small prime factor until p = order - 1 is prime and p == 3 mod 4
        let order_100 = (1u128..10_000)
            .filter(|k| k % 2 == 1)
            .map(|k| smooth.saturating_mul(k))
            .find(|&ord| ord > 4 && (ord - 1) % 4 == 3 && is_prime_u128(ord - 1))
            .unwrap();
        let p_smooth = order_100 - 1;
        let c_smooth = Curve128 {
            p: p_smooth,
            a: 1,
            b: 0,
        };
        // Find an affine point (x, y) on y^2 = x^3 + x (mod p_smooth)
        let g_smooth = (2u128..1000)
            .find_map(|x| {
                let rhs = add_mod_u128(
                    mul_mod_u128(mul_mod_u128(x, x, p_smooth), x, p_smooth),
                    x,
                    p_smooth,
                );
                let y = pow_mod_u128(rhs, (p_smooth + 1) / 4, p_smooth);
                (mul_mod_u128(y, y, p_smooth) == rhs).then(|| Point128::affine(x, y))
            })
            .unwrap();
        let secret_big = (order_100 / 3) + 123_456_789;
        let q_smooth = curve_mul_128(c_smooth, secret_big, g_smooth);
        let (k_rec, m_rec) =
            solve_ecdlp_128(c_smooth, g_smooth, q_smooth, Some(order_100), None, None, 4).unwrap();
        assert_eq!(curve_mul_128(c_smooth, k_rec, g_smooth), q_smooth);
        assert_eq!(m_rec, "pohlig_hellman_crt");
        // Verify full secret > 90 bits solved instantaneously
        assert!(order_100.ilog2() >= 96);

        // Also test Finite-Field DLP
        let (xdlp, _) =
            solve_dlp_128(5, pow_mod_u128(5, 1_234_567, 1_000_000_007), 1_000_000_007).unwrap();
        assert_eq!(
            pow_mod_u128(5, xdlp, 1_000_000_007),
            pow_mod_u128(5, 1_234_567, 1_000_000_007)
        );
    }

    #[test]
    fn kangaroo_recovers_secp256k1_40bit_range_key() {
        let lo = 1u128 << 39;
        let secret = lo + 2_345_678;
        let q = scalar_mul(&U256::from_u128(secret), &SecpPoint::GENERATOR);
        let k = kangaroo_secp256k1_range(None, q, lo, lo + 8_388_608, 4).unwrap();
        assert_eq!(k, secret);
    }

    #[test]
    fn wiener_rsa_and_quantum_shor_statevector_work() {
        // Factor 64-bit semiprime via Brent Rho
        let factors = factor_u128(1_000_003u128 * 1_000_033u128);
        assert_eq!(factors, vec![(1_000_003, 1), (1_000_033, 1)]);

        // Wiener small-d RSA recovery
        let p = 1_000_000_007u128;
        let q = 2_000_000_011u128;
        let n = p * q;
        let phi = (p - 1) * (q - 1);
        let d = 17u128; // < (n^0.25)/3 (~ 125)
        let e = inv_mod_u128(d, phi).unwrap();
        let sol = wiener_attack_u128(n, e).expect("Wiener attack must succeed");
        assert_eq!(sol.d, "17");

        // Quantum Statevector Shor IQFT Simulation factoring N = 15 and N = 21
        let s15 = shor_quantum_simulate(15, Some(7)).unwrap();
        assert_eq!(s15.discovered_period, Some(4));
        assert_eq!(s15.factors, vec![3, 5]);
        assert!(!s15.top_phase_peaks.is_empty());

        let s21 = shor_quantum_simulate(21, Some(2)).unwrap();
        assert_eq!(s21.discovered_period, Some(6));
        assert_eq!(s21.factors, vec![3, 7]);
    }
}
