//! T01 — a tiny, dependency-free robustness harness for parsers of untrusted bytes.
//!
//! cargo-fuzz/libFuzzer needs nightly and a new dependency, so neither is available (stable 1.78, no new
//! dependencies). This is the in-repo substitute: a seeded xorshift64* generator feeds random, mutated
//! (bit flips, byte overwrites, insertions, deletions, truncation, duplication, splices, "interesting"
//! values) and structure-preserving variants of valid seed inputs to a target, asserting
//!   * no panic (each input runs under `catch_unwind`), and
//!   * no hang (a watchdog fails the run if one input does not return within `HANG_SECS`).
//!
//! Knobs (environment):
//!   CREDMGR_ROBUST_SECS   time budget per target in seconds (default 4)
//!   CREDMGR_ROBUST_ITERS  minimum iterations per target regardless of the budget (default 3000)
//!   CREDMGR_ROBUST_LONG=1 long run: 120 s budget and 2,000,000 iterations per target, seeds from the clock
//!   CREDMGR_ROBUST_SEED   fix the seed (default: a constant, so a failure reproduces; printed on failure)
//! A failing input is printed in hex together with the seed and iteration, ready to paste into a regression
//! test. Defaults keep every harness well under a minute in CI.
#![allow(dead_code)]

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const HANG_SECS: u64 = 20;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
    pub fn byte(&mut self) -> u8 {
        (self.next_u64() >> 24) as u8
    }
}

const INTERESTING: &[u8] = &[
    0x00, 0x01, 0x7f, 0x80, 0xff, b'\n', b'\r', b':', b'=', b'"', b'\\', b'#', 0xc3, 0xe2, 0xf0,
];

/// One mutated input derived from `seeds` (or fully random when `seeds` is empty).
pub fn mutate(rng: &mut Rng, seeds: &[Vec<u8>]) -> Vec<u8> {
    if seeds.is_empty() || rng.below(8) == 0 {
        let n = rng.below(512);
        return (0..n).map(|_| rng.byte()).collect();
    }
    let mut v = seeds[rng.below(seeds.len())].clone();
    for _ in 0..1 + rng.below(6) {
        match rng.below(9) {
            0 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] ^= 1 << rng.below(8);
            }
            1 if !v.is_empty() => {
                let i = rng.below(v.len());
                v[i] = rng.byte();
            }
            2 => {
                let i = rng.below(v.len() + 1);
                v.insert(i, INTERESTING[rng.below(INTERESTING.len())]);
            }
            3 if !v.is_empty() => {
                let i = rng.below(v.len());
                v.remove(i);
            }
            4 => {
                let n = rng.below(v.len() + 1);
                v.truncate(n);
            }
            5 if !v.is_empty() => {
                let a = rng.below(v.len());
                let b = a + rng.below(v.len() - a + 1);
                let chunk = v[a..b].to_vec();
                let at = rng.below(v.len() + 1);
                for (k, c) in chunk.into_iter().enumerate() {
                    v.insert(at + k, c);
                }
            }
            6 => {
                let other = &seeds[rng.below(seeds.len())];
                if !other.is_empty() {
                    let a = rng.below(other.len());
                    let b = a + rng.below(other.len() - a + 1);
                    let at = rng.below(v.len() + 1);
                    let tail = v.split_off(at);
                    v.extend_from_slice(&other[a..b]);
                    v.extend(tail);
                }
            }
            7 if v.len() >= 4 => {
                // Overwrite a 4- or 8-byte window with an extreme integer (length-field attacks).
                let i = rng.below(v.len() - 3);
                let big: [u8; 4] = [
                    [0xff; 4],
                    [0x7f, 0xff, 0xff, 0xff],
                    [0x80, 0, 0, 0],
                    [0, 0, 0, 0],
                ][rng.below(4)];
                v[i..i + 4].copy_from_slice(&big);
            }
            _ => {
                let n = rng.below(16);
                for _ in 0..n {
                    v.push(rng.byte());
                }
            }
        }
        if v.len() > 1 << 20 {
            v.truncate(1 << 20);
        }
    }
    v
}

fn hex(bytes: &[u8]) -> String {
    let cut = bytes.len().min(512);
    let mut s = String::new();
    for b in &bytes[..cut] {
        s.push_str(&format!("{b:02x}"));
    }
    if bytes.len() > cut {
        s.push_str(&format!("... (+{} bytes)", bytes.len() - cut));
    }
    s
}

struct Budget {
    secs: u64,
    iters: u64,
    seed: u64,
}

fn budget() -> Budget {
    let env = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u64>().ok());
    let long = std::env::var("CREDMGR_ROBUST_LONG").is_ok_and(|v| v == "1");
    let clock = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64);
    Budget {
        secs: env("CREDMGR_ROBUST_SECS").unwrap_or(if long { 120 } else { 4 }),
        iters: env("CREDMGR_ROBUST_ITERS").unwrap_or(if long { 2_000_000 } else { 3000 }),
        seed: env("CREDMGR_ROBUST_SEED").unwrap_or(if long {
            clock
        } else {
            0x5EED_1234_ABCD_0001
        }),
    }
}

/// Feed `target` mutated inputs until the time budget and the iteration floor are both met. Panics (failing
/// the test) on the first input that panics or hangs, printing it in hex.
pub fn run<F>(name: &str, seeds: &[Vec<u8>], target: F)
where
    F: Fn(&[u8]) + Send + Sync + 'static,
{
    let b = budget();
    let seeds = seeds.to_vec();
    let target = Arc::new(target);
    let current = Arc::new(Mutex::new(Vec::<u8>::new()));
    let beat = Arc::new(AtomicU64::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let failure = Arc::new(Mutex::new(None::<String>));

    let worker = {
        let (current, beat, done, failure, target) = (
            current.clone(),
            beat.clone(),
            done.clone(),
            failure.clone(),
            target.clone(),
        );
        let name = name.to_string();
        let seed = b.seed;
        let (secs, iters) = (b.secs, b.iters);
        std::thread::spawn(move || {
            let mut rng = Rng::new(seed);
            let start = Instant::now();
            let mut i = 0u64;
            // The seeds themselves first: a valid input must never be the one that panics.
            let mut queue: Vec<Vec<u8>> = seeds.clone();
            loop {
                let elapsed = start.elapsed();
                if i >= iters && elapsed >= Duration::from_secs(secs) {
                    break;
                }
                // Hard stop at 3x budget even if the iteration floor is not met (a slow target).
                if elapsed >= Duration::from_secs(secs * 3 + 1) {
                    break;
                }
                let input = queue.pop().unwrap_or_else(|| mutate(&mut rng, &seeds));
                current.lock().unwrap().clone_from(&input);
                let r = catch_unwind(AssertUnwindSafe(|| target(&input)));
                beat.fetch_add(1, Ordering::SeqCst);
                if r.is_err() {
                    *failure.lock().unwrap() = Some(format!(
                        "{name}: PANIC on input #{i} (seed {seed:#x}); hex = {}",
                        hex(&input)
                    ));
                    break;
                }
                i += 1;
            }
            eprintln!(
                "robust[{name}]: {i} inputs in {:?}, seed {seed:#x}",
                start.elapsed()
            );
            done.store(true, Ordering::SeqCst);
        })
    };

    let mut last = 0u64;
    let mut last_change = Instant::now();
    while !done.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
        let now = beat.load(Ordering::SeqCst);
        if now != last {
            last = now;
            last_change = Instant::now();
        } else if last_change.elapsed() > Duration::from_secs(HANG_SECS) {
            let input = current.lock().unwrap().clone();
            panic!(
                "{name}: HANG (no return for {HANG_SECS}s, seed {:#x}); hex = {}",
                b.seed,
                hex(&input)
            );
        }
    }
    let _ = worker.join();
    let failed = failure.lock().unwrap().take();
    if let Some(msg) = failed {
        panic!("{msg}");
    }
}

/// Lossy text view for `&str` parsers (invalid UTF-8 becomes U+FFFD, which is still a legal input).
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
