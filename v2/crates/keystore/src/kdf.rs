//! The one Argon2id policy for this crate. [`crate::software`] and
//! [`crate::backup_passphrase`] both derive with [`argon2id_params`], so the two
//! cannot drift apart.
//!
//! Shipped builds use `16 §4.4`'s parameters: m = 256 MiB, t = 3, p = 4.
//!
//! The `test-fast-kdf` feature swaps in m = 8 MiB, t = 1, p = 1 so that
//! `cargo test --workspace` stops spending most of its time inside Argon2id
//! (measured 30 Nov 2026: 23.1 min down to 5.2 min on 4 cores, all 1460 tests
//! passing; about 69 min on the self-hosted runner before). It is turned on only
//! through `[dev-dependencies]` (`credmgr-brokerd`'s `test-utils`, and
//! `credmgr-mcp`'s dev-dependency on this crate), so `cargo build` and the
//! release scripts never see it. Three guards keep it out of anything shipped:
//!
//! 1. A build with the feature and without debug assertions (any `--release`
//!    build) does not compile, by the `compile_error!` below.
//! 2. [`tests::shipped_parameters_are_pinned`] fails if the default parameters
//!    ever move off `16 §4.4`; the self-hosted gates run it with the feature
//!    off (`cargo test -p credmgr-keystore --lib -- kdf::tests`).
//! 3. Blobs do not record their parameters, so a vault made by a test-strength
//!    debug binary does not open in a shipped one, and the other way round.
//!    Nothing weak can be carried silently into a real vault.

use argon2::Params;

#[cfg(all(feature = "test-fast-kdf", not(debug_assertions)))]
compile_error!(
    "credmgr-keystore's `test-fast-kdf` weakens Argon2id for test runs only; \
     it must never be enabled in a release build"
);

/// `16 §4.4`: "Argon2id (m=256 MiB, t=3, p=4)". Memory is in KiB.
#[cfg_attr(feature = "test-fast-kdf", allow(dead_code))]
const SHIPPED: (u32, u32, u32) = (256 * 1024, 3, 4);

/// Test runs only (see the module doc). Memory is in KiB.
#[cfg(feature = "test-fast-kdf")]
const TEST_ONLY: (u32, u32, u32) = (8 * 1024, 1, 1);

#[cfg(not(feature = "test-fast-kdf"))]
const ACTIVE: (u32, u32, u32) = SHIPPED;
#[cfg(feature = "test-fast-kdf")]
const ACTIVE: (u32, u32, u32) = TEST_ONLY;

/// Test runs only: set once a test binary has called [`use_shipped_parameters_in_this_process`].
#[cfg(feature = "test-fast-kdf")]
static SHIPPED_IN_THIS_PROCESS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Test runs only. Makes every later derivation in this process use the shipped parameters
/// again, for a test binary that opens vaults made by real older builds (T12's upgrade
/// fixtures). Guard 3 above means those vaults open only with the parameters they were made
/// with, so the test-strength swap would turn every fixture into a "wrong passphrase". The
/// switch exists only with `test-fast-kdf`, which guard 1 keeps out of every release build, so
/// shipped binaries have no such switch at all. It never weakens anything: it can only move a
/// test run back up to the shipped strength.
#[cfg(feature = "test-fast-kdf")]
pub fn use_shipped_parameters_in_this_process() {
    SHIPPED_IN_THIS_PROCESS.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// The Argon2id parameters every derivation in this crate uses, with a 32-byte output.
pub(crate) fn argon2id_params() -> Params {
    #[cfg(feature = "test-fast-kdf")]
    let (m, t, p) = if SHIPPED_IN_THIS_PROCESS.load(std::sync::atomic::Ordering::SeqCst) {
        SHIPPED
    } else {
        ACTIVE
    };
    #[cfg(not(feature = "test-fast-kdf"))]
    let (m, t, p) = ACTIVE;
    Params::new(m, t, p, Some(32)).expect("static Argon2id parameters are valid")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_parameters_are_pinned() {
        assert_eq!(SHIPPED, (262_144, 3, 4), "16 §4.4 parameters changed");
    }

    #[cfg(not(feature = "test-fast-kdf"))]
    #[test]
    fn default_build_derives_with_shipped_parameters() {
        let p = argon2id_params();
        assert_eq!((p.m_cost(), p.t_cost(), p.p_cost()), SHIPPED);
        assert_eq!(p.output_len(), Some(32));
    }
}
