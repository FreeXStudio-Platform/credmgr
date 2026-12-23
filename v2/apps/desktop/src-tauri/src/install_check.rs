//! Part A of the check-up (`docs/25_VAULT_HYGIENE.md` §2, ADR-194 item 2): the desktop shell's side.
//!
//! What to look at and what it means is [`credmgr_paths::install`], the module the command line uses too. This file adds
//! what only this client knows (its own build, and how the service answers it) and the two repairs that need no broker.
//! Local: no login, no vault data, and the page never names a path.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use credmgr_paths::install::{self, Broker, Build, Places, Repaired, Report};
use serde_json::{json, Value};

use crate::error::BridgeError;
use crate::transport;

/// The leftovers the last report listed. `remove_leftovers` takes exactly what the person was shown, and the page is not
/// a source of paths, so the shell remembers them itself.
#[derive(Debug, Clone, Default)]
pub struct Listed(Arc<Mutex<Vec<PathBuf>>>);

impl Listed {
    fn set(&self, report: &Report) {
        let paths = report
            .findings
            .iter()
            .filter(|f| f.id == "leftovers")
            .flat_map(|f| f.items.iter().map(|i| i.path.clone()))
            .collect();
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = paths;
    }

    fn take(&self) -> Vec<PathBuf> {
        std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

/// Timed calls of `vault.status`, without the login: a check of the service is not use of the vault.
fn ask_the_service(socket: &std::path::Path) -> Broker {
    install::ask_the_service(|| {
        let status = transport::call(socket, "vault.status", None, json!({})).ok()?;
        Some(status["broker"]["version"].as_str().map(|version| Build {
            version: version.to_string(),
            commit: status["broker"]["commit"].as_str().map(str::to_string),
        }))
    })
}

/// This app's build.
fn own_build(broker: &Broker) -> Build {
    install::own_build(
        env!("CARGO_PKG_VERSION"),
        option_env!("CREDMGR_BUILD_COMMIT"),
        broker,
    )
}

fn repaired_json(repaired: &Repaired) -> Value {
    json!({
        "done": repaired.done.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
        "failed": repaired.failed.iter()
            .map(|(p, why)| json!({ "path": p.display().to_string(), "reason": why }))
            .collect::<Vec<_>>(),
    })
}

fn run(
    listed: &Listed,
    socket: PathBuf,
    places: &Places,
    repair: Option<&str>,
) -> Result<Value, BridgeError> {
    let repaired = match repair {
        None => None,
        Some("permissions") => Some(install::fix_permissions(places)),
        Some("leftovers") => Some(install::remove_leftovers(
            places,
            &listed.take(),
            SystemTime::now(),
        )),
        Some(_) => {
            return Err(BridgeError::bridge(
                "unknown_repair",
                "install_check repairs permissions or leftovers",
            ))
        }
    };
    let broker = ask_the_service(&socket);
    let own = own_build(&broker);
    let report = install::judge(&install::read(places, own, broker, SystemTime::now()));
    listed.set(&report);
    let mut answer: Value = serde_json::from_str(&report.to_json()).map_err(|e| {
        BridgeError::protocol(format!("the installation report was not readable: {e}"))
    })?;
    if let Some(repaired) = &repaired {
        answer["repaired"] = repaired_json(repaired);
    }
    Ok(answer)
}

/// Core of the `install_check` command, with the places and the socket given.
pub async fn install_check_at(
    listed: Listed,
    socket: PathBuf,
    places: Places,
    repair: Option<String>,
) -> Result<Value, BridgeError> {
    tauri::async_runtime::spawn_blocking(move || run(&listed, socket, &places, repair.as_deref()))
        .await
        .map_err(|e| {
            BridgeError::bridge("worker_failed", format!("the check did not complete: {e}"))
        })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_build_that_does_not_know_its_commit_claims_no_difference() {
        let theirs = Broker::Answered {
            build: Some(Build {
                version: "0.0.1".into(),
                commit: Some("0123456789ab".into()),
            }),
            round_trips: vec![],
        };
        let own = own_build(&theirs);
        assert_eq!(own.version, env!("CARGO_PKG_VERSION"));
        if option_env!("CREDMGR_BUILD_COMMIT").is_none() {
            assert_eq!(own.commit.as_deref(), Some("0123456789ab"));
        }
        assert_eq!(own_build(&Broker::Silent).version, own.version);
    }

    #[test]
    fn leftovers_can_be_removed_once_and_only_after_a_report_listed_them() {
        let listed = Listed::default();
        assert!(listed.take().is_empty());
        *listed.0.lock().unwrap() = vec![PathBuf::from("/x")];
        assert_eq!(listed.take(), vec![PathBuf::from("/x")]);
        assert!(listed.take().is_empty());
    }

    #[test]
    fn a_service_that_does_not_answer_is_silent() {
        assert!(matches!(
            ask_the_service(std::path::Path::new("/nonexistent/broker.sock")),
            Broker::Silent
        ));
    }
}
