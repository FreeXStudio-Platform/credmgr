//! The owner login, bound to the process that asked for it (`30_TOKENS_AND_AGENT_SCOPE.md` §4.4, X08):
//! `credmgr unlock` mints no login; `credmgr unlock --export` prints one bound to this terminal (`terminal`, 8 h);
//! `credmgr session [--touch-id] [--] [cmd …]` mints one bound to itself (`wrapper`) and runs the command with it.
//! `CREDMGR_LEGACY_UNLOCK=1` keeps the old `eval "$(credmgr unlock)"` output through every 2.x release (M-1, ADR-189 rule 4).

use std::io::IsTerminal;

use serde_json::{json, Value};

/// M-1: the variable that makes plain `credmgr unlock` behave as `--export` through every 2.x release (ADR-189 rule 4).
pub(crate) const LEGACY_UNLOCK_VAR: &str = "CREDMGR_LEGACY_UNLOCK";

/// M-1's stderr line, word for word.
pub(crate) const LEGACY_UNLOCK_WARNING: &str = "credmgr: CREDMGR_LEGACY_UNLOCK=1 is deprecated and is removed in 3.0.0; use \"credmgr unlock --export\" or \"credmgr session -- <command>\". The login below works only in this terminal session.";

/// §4.4: what `credmgr unlock` says when it printed no login (stderr).
pub(crate) const NO_LOGIN_NOTE: &str = "# The vault is unlocked. No login was printed: since 2.0.0 `credmgr unlock` does not export CREDMGR_TOKEN.\n\
# For owner commands run them in a session:  credmgr session -- <command>   (or `credmgr session` for a shell)\n\
# To keep the old idiom in this terminal:    eval \"$(credmgr unlock --export)\"";

/// §4.4: what `credmgr unlock --export` says under the login it printed (stderr).
pub(crate) const TERMINAL_LOGIN_NOTE: &str = "# This login works only in this terminal session, for at most 8 hours, and a program other than a shell that tries to\n\
# use it - an AI agent you start here included - needs your Touch ID first. It ends when the terminal closes or the\n\
# vault locks.";

/// B-1: a broker that minted a login without saying how it is bound does not bind logins (an older broker); the
/// CLI never claims a protection it was not given.
pub(crate) const UNBOUND_LOGIN_NOTE: &str =
    "# this broker does not bind logins; the login below works from any process that holds it";

/// How `credmgr unlock` and `credmgr gate verify` ask for a login (§4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LoginAsk {
    /// The default since 2.0.0: unlock, mint nothing (`login: false`).
    Nothing,
    /// `--export`, or the M-1 switch: a `terminal` login, printed as `export CREDMGR_TOKEN=…`.
    Export { legacy: bool },
}

impl LoginAsk {
    /// `--export` taken from `args`; else the M-1 switch from the environment.
    pub(crate) fn from_args(args: &mut Vec<String>) -> LoginAsk {
        if crate::take_bool_flag(args, "--export") {
            return LoginAsk::Export { legacy: false };
        }
        if std::env::var(LEGACY_UNLOCK_VAR).as_deref() == Ok("1") {
            return LoginAsk::Export { legacy: true };
        }
        LoginAsk::Nothing
    }

    /// The request's `params` with what this asks for added (B-1: `login: false`, or `bind: "terminal"`).
    pub(crate) fn apply(self, mut params: Value) -> Value {
        match self {
            LoginAsk::Nothing => params["login"] = json!(false),
            LoginAsk::Export { legacy } => {
                if legacy {
                    eprintln!("{LEGACY_UNLOCK_WARNING}");
                }
                params["bind"] = json!("terminal");
            }
        }
        params
    }
}

/// Prints what an unlock (or a second-factor verify) answered: `locked:` on stdout, then the login as
/// `export CREDMGR_TOKEN=…` when one was minted, and §4.4's notes on stderr.
pub(crate) fn print_unlock_result(value: &Value, ask: LoginAsk) {
    println!("locked: {}", value["locked"].as_bool().unwrap_or(true));
    // ADR-085: a step-up mints no login — it opens a window.
    let elevated = value["elevated"].as_bool() == Some(true);
    if elevated {
        println!(
            "second factor accepted for {} seconds",
            value["expiresIn"].as_u64().unwrap_or(0)
        );
    }
    match value["token"].as_str() {
        Some(token) => {
            let bound = value.get("binding").and_then(Value::as_str).is_some();
            if !bound {
                eprintln!("{UNBOUND_LOGIN_NOTE}");
            }
            println!("export CREDMGR_TOKEN={token}");
            if bound {
                eprintln!("{TERMINAL_LOGIN_NOTE}");
            }
        }
        None if ask == LoginAsk::Nothing
            && !elevated
            && value["locked"].as_bool() == Some(false) =>
        {
            eprintln!("{NO_LOGIN_NOTE}");
        }
        None => {}
    }
}

/// A request with no login presented: minting one never rides on another (a login inherited from an outer
/// session is not this process's).
fn send_tokenless(op: &str, params: Value) -> Result<Value, String> {
    let response = crate::transport::call(op, None, params)
        .map_err(|e: crate::transport::TransportError| e.to_string())?;
    crate::unwrap_ok(response)
}

const SESSION_USAGE: &str =
    "usage: credmgr session [--touch-id] [--] [command [args …]]   (the passphrase is \
                             one stdin line without --touch-id; the command defaults to $SHELL)";

/// `credmgr session [--touch-id] [--] [cmd …]` (§4.4): unlock if needed and mint a login bound to this process
/// (`wrapper`), run the command with `CREDMGR_TOKEN` and `CREDMGR_SESSION=<public id>` in its environment only,
/// pass SIGINT, SIGTERM and SIGHUP on to it, and exit with its status (128 + the signal when a signal ended it).
/// The login ends when this process does (B-3).
pub(crate) fn cmd_session(args: Vec<String>) -> Result<(), String> {
    let (touch, command) = parse_session_args(args)?;
    let token = mint_wrapper_login(touch)?;
    let (program, rest) = match command.split_first() {
        Some((program, rest)) => (program.clone(), rest.to_vec()),
        None => (
            std::env::var("SHELL")
                .ok()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "/bin/sh".to_string()),
            Vec::new(),
        ),
    };
    let mut child = std::process::Command::new(&program)
        .args(&rest)
        .env("CREDMGR_TOKEN", token.bearer.as_str())
        .env("CREDMGR_SESSION", &token.public_id)
        .spawn()
        .map_err(|e| format!("cannot start {program}: {e}"))?;
    drop(token);
    // Windows has no such signals before 2.1; there the console delivers Ctrl-C to both processes.
    let _ = credmgr_ipc::forward_signals(&child);
    let status = child
        .wait()
        .map_err(|e| format!("waiting for {program}: {e}"))?;
    std::process::exit(exit_code(status));
}

fn parse_session_args(mut args: Vec<String>) -> Result<(bool, Vec<String>), String> {
    let mut touch = false;
    while let Some(first) = args.first() {
        match first.as_str() {
            "--" => {
                args.remove(0);
                break;
            }
            "--touch-id" => {
                touch = true;
                args.remove(0);
            }
            "-h" | "--help" => return Err(SESSION_USAGE.to_string()),
            flag if flag.starts_with('-') => {
                return Err(format!("unknown flag {flag}\n{SESSION_USAGE}"))
            }
            _ => break,
        }
    }
    Ok((touch, args))
}

/// The minted login: wiped when dropped.
struct WrapperLogin {
    bearer: secrecy::zeroize::Zeroizing<String>,
    public_id: String,
}

/// B-1 `wrapper`: the passphrase (one stdin line) or Touch ID, then the second factor when the vault asks for it.
fn mint_wrapper_login(touch: bool) -> Result<WrapperLogin, String> {
    let answer = if touch {
        send_tokenless(
            "vault.unlock",
            json!({ "method": "device", "bind": "wrapper" }),
        )
        .map_err(crate::explain_touch_id_unlock_error)
    } else {
        if std::io::stdin().is_terminal() {
            eprint!("Vault passphrase: ");
            std::io::Write::flush(&mut std::io::stderr()).ok();
        }
        let passphrase = secrecy::zeroize::Zeroizing::new(crate::read_stdin_line()?);
        if passphrase.is_empty() {
            return Err(format!(
                "no passphrase was given (type it at the prompt, or pipe it in as one line)\n{SESSION_USAGE}"
            ));
        }
        send_tokenless(
            "vault.unlock",
            json!({ "passphrase": passphrase.as_str(), "bind": "wrapper" }),
        )
    };
    let mut answer = match answer {
        Err(e) if e.starts_with("two_factor_required") => {
            let code = crate::read_authenticator_code()?;
            send_tokenless(
                "vault.gate_verify",
                json!({ "code": code, "bind": "wrapper" }),
            )?
        }
        other => other?,
    };
    let bearer = secrecy::zeroize::Zeroizing::new(
        answer["token"]
            .as_str()
            .ok_or("the vault is unlocked, but the broker minted no login for this session")?
            .to_string(),
    );
    if let Some(t) = answer.get_mut("token") {
        *t = Value::Null;
    }
    if answer.get("binding").and_then(Value::as_str) != Some("wrapper") {
        eprintln!("{UNBOUND_LOGIN_NOTE}");
    }
    Ok(WrapperLogin {
        bearer,
        public_id: answer["session"].as_str().unwrap_or_default().to_string(),
    })
}

/// The child's exit status, or 128 + the signal that ended it.
fn exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_flags_stop_at_the_command_or_at_the_double_dash() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_session_args(v(&["--touch-id", "--", "ls", "-l"])).unwrap(),
            (true, v(&["ls", "-l"]))
        );
        assert_eq!(
            parse_session_args(v(&["make", "--touch-id"])).unwrap(),
            (false, v(&["make", "--touch-id"]))
        );
        assert_eq!(parse_session_args(v(&[])).unwrap(), (false, v(&[])));
        assert!(parse_session_args(v(&["--bogus"])).is_err());
    }

    #[test]
    fn plain_unlock_asks_for_no_login_and_export_for_a_terminal_one() {
        assert_eq!(
            LoginAsk::Nothing.apply(json!({ "passphrase": "p" })),
            json!({ "passphrase": "p", "login": false })
        );
        assert_eq!(
            LoginAsk::Export { legacy: false }.apply(json!({})),
            json!({ "bind": "terminal" })
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_child_killed_by_a_signal_exits_128_plus_the_signal() {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(exit_code(std::process::ExitStatus::from_raw(3 << 8)), 3);
        assert_eq!(exit_code(std::process::ExitStatus::from_raw(15)), 143);
    }
}
