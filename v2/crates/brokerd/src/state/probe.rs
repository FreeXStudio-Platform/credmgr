//! The start-up probe (design 29 §3.5 R18), held in memory for `keystore.status`.
//!
//! `credmgrd` runs it once before it listens ([`BrokerState::run_startup_probe`]), and only that kept report
//! decides that a failing backend is not used. A state built by a test that never ran it answers a fresh,
//! unkept report ([`BrokerState::probe_report`]), so a status read in a test changes nothing. It never prompts
//! and never changes a tier (R19): binding, enrolling and creating an anchor stay owner actions.

use credmgr_keystore::device::Tier;
use credmgr_keystore::machine_seal::{FileMachineSeal, MachineSeal, SealBackend};
use credmgr_keystore::probe::{self, ProbeReport};

use super::BrokerState;

impl BrokerState {
    /// Probe every backend this build has, keep the report, and answer it.
    pub fn run_startup_probe(&self) -> ProbeReport {
        let report = self.probe_now();
        *self.probe_report.write().expect("probe report poisoned") = Some(report.clone());
        report
    }

    fn probe_now(&self) -> ProbeReport {
        let device = self
            .device_key_candidate()
            .map(|d| vec![probe::probe_device(d.as_ref())])
            .unwrap_or_default();
        let loaded = FileMachineSeal::load(&self.device_key_path());
        let seal = vec![probe::probe_seal(
            SealBackend::File,
            Tier::File,
            loaded
                .as_ref()
                .map(|s| s.as_ref().map(|s| s as &dyn MachineSeal)),
        )];
        // No production counter anchor exists in this build (ADR-183): the list is empty, so `unavailable`.
        ProbeReport {
            device,
            seal,
            anchor: Vec::new(),
        }
    }

    /// What the start-up probe found; when it has not run in this process, a fresh report that is not kept.
    pub fn probe_report(&self) -> ProbeReport {
        if let Some(r) = self
            .probe_report
            .read()
            .expect("probe report poisoned")
            .as_ref()
        {
            return r.clone();
        }
        self.probe_now()
    }
}
