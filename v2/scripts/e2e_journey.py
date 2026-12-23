#!/usr/bin/env python3
"""CredMgr V2 - the real-binary journey (the cross-OS harness of register row X13).

Runs the REAL `credmgrd` and `credmgr` against a throwaway vault and checks the path a user takes:
init -> unlock -> projects and workdirs -> restart -> a locked write that survives a restart -> seal,
restart, restore (ADR-079) -> two-factor -> the last door -> a second daemon -> no plaintext on disk.

    python3 scripts/e2e_journey.py                       uses target/debug (cargo build --workspace first)
    python3 scripts/e2e_journey.py --bin target/release
    BIN=target/release python3 scripts/e2e_journey.py    the same, as the bash script took it

Why this exists (BUILD_LOG Session 27): 406 green tests hid that the shipped daemon could not open a vault
it had created - every test built its own keyed state. Run this before calling a release real.

This is the port of `scripts/e2e-journey.sh` (docs/32_PLATFORM_SEAMS_AND_CI_MATRIX.md section 5.3): the
same 74 checks, one for one, in the same order and with the same names, in the Python standard library
only, so it runs where no Rust toolchain and no bash exist (a packaged build on a test machine; Windows
once the broker runs there, 2.1). `e2e-journey.sh` is now a one-line wrapper that runs this file.

Exit status: 0 every check passed; 1 a check failed, or fewer or more checks ran than the 80 this harness
has (the 74 above and 6 of 2.12.0; a check that never ran has not passed); 2 the journey could not run (a binary is missing).

Every check runs even after an earlier one failed, as in the bash script. The test passphrase and values
are generated fixtures, never real secrets. Needs Unix sockets (macOS / Linux) until the Windows port.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import select
import shlex
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable, Optional

V2 = Path(__file__).resolve().parent.parent

# The number of checks this harness makes: the 74 `expect` lines of the bash script it replaced, and the 6 of 2.12.0. A run that
# makes another number fails, so a check cannot be dropped (or skipped by an exception) without a red.
EXPECTED_CHECKS = 80

PW = "correct horse battery staple"  # a generated test fixture, never a real passphrase
CLI_TIMEOUT = 120  # seconds for one CLI call; a hung call fails its check instead of hanging the run
EXE = ".exe" if os.name == "nt" else ""


def login_shell() -> Optional[str]:
    """The first POSIX shell `/etc/shells` lists that exists here (doc 30 B-5: a full path, read from that
    file). `None` where there is no such file (Windows), where a login is not bound to a terminal."""
    try:
        listed = Path("/etc/shells").read_text().splitlines()
    except OSError:
        return None
    paths = [ln.strip() for ln in listed if ln.strip().startswith("/")]
    for name in ("sh", "bash", "dash", "zsh"):
        for path in paths:
            if Path(path).name == name and os.access(path, os.X_OK):
                return path
    return None


class OwnerShell:
    """The owner at a terminal (doc 30 section 4.3, X08). `credmgr unlock --export` binds the login it prints to
    the session leader that asked for it, which must be a shell, and every program between a later caller and
    that shell must be a shell, a trusted `credmgr` or approved with Touch ID (B-4, B-5, B-6). This harness is a
    Python program, so a login it minted itself would need Touch ID for every call. Instead it does what a user
    does: it opens a shell in a session of its own, and the owner's commands (the ones that mint a login and the
    ones that present it) run as that shell's direct children. Tokenless calls (`j.agent`, `j.run`) still run
    straight from Python, so the binding is exercised from both sides."""

    MARK = "__credmgr_journey__"

    def __init__(self, path: str, env: dict, scratch: Path) -> None:
        self.scratch = scratch
        self.scratch.mkdir(mode=0o700, exist_ok=True)
        self.n = 0
        self.p = subprocess.Popen(
            [path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env=env,
            text=True,
            bufsize=1,
            start_new_session=True,  # setsid: this shell is the session leader the login binds to
        )

    def _send(self, line: str) -> None:
        assert self.p.stdin is not None
        self.p.stdin.write(line + "\n")
        self.p.stdin.flush()

    def _read_mark(self, kind: str, deadline: float) -> Optional[str]:
        """The value of the next `MARK<kind> <value>` line the shell prints, or `None` past the deadline."""
        assert self.p.stdout is not None
        prefix = f"{self.MARK}{kind} "
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            ready, _, _ = select.select([self.p.stdout], [], [], left)
            if not ready:
                return None
            line = self.p.stdout.readline()
            if line == "":
                return None
            if line.startswith(prefix):
                return line[len(prefix):].strip()

    def _command(self, cli: str, args: tuple, token: Optional[str], cwd: Path, stdin_path: str, out_path: str,
                 merge: bool) -> str:
        words = [shlex.quote(cli), *(shlex.quote(a) for a in args)]
        assign = f"CREDMGR_TOKEN={shlex.quote(token)} " if token else ""
        err = "2>&1" if merge else "2>/dev/null"
        # `&` and `wait`: credmgr is still this shell's own child, and its pid is known for the timeout.
        return (
            f"cd {shlex.quote(str(cwd))} && {{ {assign}{' '.join(words)} <{shlex.quote(stdin_path)} "
            f">{shlex.quote(out_path)} {err} & printf '{self.MARK}pid %s\\n' \"$!\"; wait $!; "
            f"printf '{self.MARK}rc %s\\n' \"$?\"; }}"
        )

    def _finish(self, pid_text: Optional[str], deadline: float) -> int:
        rc = self._read_mark("rc", deadline)
        if rc is None:
            if pid_text and pid_text.isdigit():
                try:
                    os.kill(int(pid_text), signal.SIGKILL)
                except OSError:
                    pass
            self._read_mark("rc", time.monotonic() + 10)
            return 124
        return int(rc)

    def run(self, cli: str, args: tuple, stdin: Optional[str], token: Optional[str], cwd: Path,
            merge: bool) -> tuple[int, str]:
        self.n += 1
        out_path = self.scratch / f"out{self.n}"
        stdin_path = "/dev/null"
        if stdin is not None:
            in_file = self.scratch / f"in{self.n}"
            in_file.write_text(stdin)
            stdin_path = str(in_file)
        deadline = time.monotonic() + CLI_TIMEOUT
        self._send(self._command(cli, args, token, cwd, stdin_path, str(out_path), merge))
        rc = self._finish(self._read_mark("pid", deadline), deadline)
        try:
            text = out_path.read_text()
        except OSError:
            text = ""
        for leftover in (out_path, self.scratch / f"in{self.n}"):
            try:
                leftover.unlink()
            except OSError:
                pass
        if rc == 124:
            text = f"(timed out after {CLI_TIMEOUT}s: credmgr {' '.join(args)})"
        return rc, text.rstrip("\n")

    def converse(self, cli: str, args: tuple, token: Optional[str], cwd: Path, first: Optional[str],
                 answer: Callable[[str], Optional[str]]) -> None:
        """`Journey.converse` through the shell: two FIFOs stand in for the coproc's pipes."""
        self.n += 1
        to_cli = self.scratch / f"to{self.n}"
        from_cli = self.scratch / f"from{self.n}"
        os.mkfifo(to_cli, 0o600)
        os.mkfifo(from_cli, 0o600)
        deadline = time.monotonic() + CLI_TIMEOUT
        self._send(self._command(cli, args, token, cwd, str(to_cli), str(from_cli), True))
        pid_text = self._read_mark("pid", deadline)
        killer = threading.Timer(
            CLI_TIMEOUT,
            lambda: os.kill(int(pid_text), signal.SIGKILL) if pid_text and pid_text.isdigit() else None,
        )
        killer.start()
        try:
            # The shell opens the command's stdin first, then its stdout: open them in the same order.
            with open(to_cli, "w", buffering=1) as w, open(from_cli, "r") as r:
                if first is not None:
                    write_line(w, first)
                for line in r:
                    reply = answer(line.rstrip("\n"))
                    if reply is not None:
                        write_line(w, reply)
        finally:
            killer.cancel()
        self._finish(pid_text, time.monotonic() + 10)
        for fifo in (to_cli, from_cli):
            try:
                fifo.unlink()
            except OSError:
                pass

    def close(self) -> None:
        try:
            self._send("exit 0")
            self.p.wait(timeout=10)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            self.p.kill()
            self.p.wait()


class Journey:
    def __init__(self, bin_dir: Path) -> None:
        self.bin = bin_dir
        self.cli_path = str(bin_dir / f"credmgr{EXE}")
        self.daemon_path = str(bin_dir / f"credmgrd{EXE}")
        # Short: a Unix socket path must stay under ~104 bytes, and macOS's $TMPDIR is long.
        base = "/tmp" if os.path.isdir("/tmp") else None
        self.e = Path(tempfile.mkdtemp(prefix="cme2e.", dir=base))
        for d in ("v", "s", "h", "work/acme/src"):
            (self.e / d).mkdir(parents=True, exist_ok=True)
        env = dict(os.environ)
        env.update(
            CREDMGR_VAULT_DIR=str(self.e / "v"),
            CREDMGR_STATE_DIR=str(self.e / "s"),
            HOME=str(self.e / "h"),
        )
        env.pop("CREDMGR_TOKEN", None)
        self.env = env
        shell = login_shell()
        self.shell: Optional[OwnerShell] = OwnerShell(shell, env, self.e / "sh") if shell else None
        self.daemon: Optional[subprocess.Popen] = None
        self.daemon_log = None
        self.token = ""
        self.last_unlock = ""
        self.passed = 0
        self.failed = 0

    # ---- reporting ------------------------------------------------------------------------------------

    def expect(self, what: str, check: Callable[[], bool]) -> None:
        """One check: PASS or FAIL, never an exception that skips the rest of the journey."""
        try:
            held = bool(check())
        except Exception as e:  # a crash in a check is that check failing, loudly
            held = False
            what = f"{what} [{type(e).__name__}: {e}]"
        if held:
            self.passed += 1
            print(f"  PASS  {what}", flush=True)
        else:
            self.failed += 1
            print(f"  FAIL  {what}", flush=True)

    # ---- processes ------------------------------------------------------------------------------------

    def run(
        self,
        *args: str,
        stdin: Optional[str] = None,
        token: bool = False,
        cwd: Optional[Path] = None,
        merge: bool = True,
        devnull_stdin: bool = False,
        shell: bool = False,
    ) -> tuple[int, str]:
        """`credmgr ARGS`: (exit code, output). `merge` folds stderr into the output (`2>&1`); otherwise
        stderr is dropped (`2>/dev/null`). Trailing newlines are stripped, as `$(...)` does. A call that
        presents the owner's login (`token`) or mints one (`shell`) runs in the owner's shell (`OwnerShell`)."""
        if (token or shell) and self.shell is not None:
            return self.shell.run(
                self.cli_path, args, stdin, self.token if token else None, cwd or self.e, merge
            )
        env = dict(self.env)
        if token:
            env["CREDMGR_TOKEN"] = self.token
        try:
            p = subprocess.run(
                [self.cli_path, *args],
                input=stdin,
                stdin=subprocess.DEVNULL if devnull_stdin else None,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT if merge else subprocess.DEVNULL,
                env=env,
                cwd=str(cwd) if cwd else None,
                text=True,
                timeout=CLI_TIMEOUT,
            )
        except subprocess.TimeoutExpired:
            return 124, f"(timed out after {CLI_TIMEOUT}s: credmgr {' '.join(args)})"
        return p.returncode, p.stdout.rstrip("\n")

    def out(self, *args: str, **kw) -> str:
        return self.run(*args, **kw)[1]

    def owner(self, *args: str, **kw) -> tuple[int, str]:
        """`CREDMGR_TOKEN=$TOKEN credmgr ARGS`."""
        return self.run(*args, token=True, **kw)

    def agent(self, *args: str, **kw) -> tuple[int, str]:
        """A tokenless process inside the acme workdir."""
        return self.run(*args, cwd=self.e / "work/acme/src", **kw)

    def start(self, name: str) -> None:
        self.daemon_log = open(self.e / f"{name}.log", "wb")
        self.daemon = subprocess.Popen(
            [self.daemon_path], stdout=self.daemon_log, stderr=subprocess.STDOUT, env=self.env
        )
        time.sleep(2)

    def stop(self) -> None:
        if self.daemon is not None:
            if self.daemon.poll() is None:
                self.daemon.send_signal(signal.SIGTERM)
                try:
                    self.daemon.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    self.daemon.kill()
                    self.daemon.wait()
            self.daemon = None
        if self.daemon_log is not None:
            self.daemon_log.close()
            self.daemon_log = None

    def login(self) -> None:
        # Doc 30 §4.4 (2.0.0): `credmgr unlock` prints no login; `--export` prints one bound to this terminal.
        out = self.out("unlock", "--export", stdin=PW + "\n", shell=True)
        self.token = token_of(out)
        self.last_unlock = out

    def converse(
        self, args: list[str], first: Optional[str], answer: Callable[[str], Optional[str]], token: bool
    ) -> None:
        """An interactive command (bash's coproc): write `first`, then for every line it prints, write what
        `answer` returns for it (if anything), until it exits."""
        if token and self.shell is not None:
            self.shell.converse(self.cli_path, tuple(args), self.token, self.e, first, answer)
            return
        env = dict(self.env)
        if token:
            env["CREDMGR_TOKEN"] = self.token
        p = subprocess.Popen(
            [self.cli_path, *args],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            text=True,
            bufsize=1,
        )
        killer = threading.Timer(CLI_TIMEOUT, p.kill)
        killer.start()
        try:
            assert p.stdin is not None and p.stdout is not None
            if first is not None:
                write_line(p.stdin, first)
            for line in p.stdout:
                reply = answer(line.rstrip("\n"))
                if reply is not None:
                    write_line(p.stdin, reply)
            try:
                p.stdin.close()
            except OSError:
                pass
            p.wait()
        finally:
            killer.cancel()


def write_line(pipe, text: str) -> None:
    try:
        pipe.write(text + "\n")
        pipe.flush()
    except (BrokenPipeError, OSError):
        pass


def token_of(output: str) -> str:
    """`sed -n 's/^export CREDMGR_TOKEN=//p'`."""
    return "\n".join(
        line[len("export CREDMGR_TOKEN="):]
        for line in output.split("\n")
        if line.startswith("export CREDMGR_TOKEN=")
    )


def totp(uri: str, offset: int = 0) -> str:
    """RFC 6238 SHA-1 / 6 digits / 30 s for the secret in an otpauth:// URI (the bash script's helper)."""
    secret = urllib.parse.parse_qs(urllib.parse.urlparse(uri).query)["secret"][0]
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    counter = int(time.time() // 30) + offset
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 15
    return "%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def lines(text: str) -> list[str]:
    return text.split("\n")


def has_line(text: str, exact: str) -> bool:
    """`grep -qx EXACT`."""
    return exact in lines(text)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def files_containing(root: Path, match: Callable[[bytes], bool]) -> int:
    """`grep -rl --exclude=broker.sock ... ROOT | wc -l`: regular files only, symlinks not followed."""
    n = 0
    for dirpath, _dirs, names in os.walk(root):
        for name in names:
            if name == "broker.sock":
                continue
            path = Path(dirpath) / name
            try:
                if not stat.S_ISREG(os.lstat(path).st_mode):
                    continue
                data = path.read_bytes()
            except OSError:
                continue
            if match(data):
                n += 1
    return n


def journey(j: Journey) -> None:
    e = j.e
    workdir = e / "work/acme"

    print("== versions", flush=True)
    print(j.out("--version"), flush=True)
    subprocess.run([j.daemon_path, "--version"], env=j.env, timeout=CLI_TIMEOUT)

    print("== 1. init + unlock on the same daemon", flush=True)
    j.start("d1")
    recovery = {"code": ""}

    def init_answer(line: str) -> Optional[str]:
        if line.startswith("RECOVERY_CODE="):
            recovery["code"] = line[len("RECOVERY_CODE="):]
            return recovery["code"]
        return None

    j.converse(["init"], PW, init_answer, token=False)
    rc_code = recovery["code"]
    j.expect("init printed a root recovery code", lambda: len(rc_code) > 20)
    j.login()
    j.expect("unlock with the init passphrase", lambda: j.token != "")
    j.expect(
        "unlock --export says the login is bound to this terminal",
        lambda: "works only in this terminal session" in j.last_unlock,
    )

    print("== 2. a project bound to a directory; a global secret and a project secret", flush=True)
    rc, _ = j.owner("node", "create", "acme", "--parent", "global", "--label", "Acme", "--workdir", str(workdir))
    # The bash script tested `$?` after `local` and `shift` inside its `expect`, so this check could never
    # fail there; here it tests the exit code of `node create` itself.
    j.expect("node create with --workdir", lambda: rc == 0)
    j.owner("set", "SHARED", "--node", "global", stdin="global-value")
    j.owner("set", "DEPLOY", "--node", "acme", stdin="acme-deploy-value")
    j.expect(
        "the owner reads the project secret",
        lambda: j.owner("get", "DEPLOY", "--node", "acme")[1] == "acme-deploy-value",
    )
    agent_who = lines(j.agent("whoami")[1])[0]
    j.expect(
        f"a tokenless process inside the workdir is scoped to acme ({agent_who})",
        lambda: "acme" in agent_who,
    )
    j.stop()

    print("== 3. restart: everything survives", flush=True)
    j.start("d2")
    j.expect("status reports locked after restart", lambda: "locked: true" in j.out("status"))
    j.expect(
        "a passphrase-less unlock is refused",
        lambda: j.run("unlock", devnull_stdin=True)[0] != 0,
    )
    j.login()
    j.expect("unlock after restart", lambda: j.token != "")
    j.expect(
        "project secret survived the restart",
        lambda: j.owner("get", "DEPLOY", "--node", "acme")[1] == "acme-deploy-value",
    )
    j.expect(
        "global secret survived the restart",
        lambda: j.owner("get", "SHARED", "--node", "global")[1] == "global-value",
    )

    print("== 3b. an agent writes while locked; the write survives a restart and is accepted (ADR-069)", flush=True)
    j.owner("lock")
    out = j.agent("set", "AGENT_KEY", "--node", "acme", stdin="agent-value")[1]
    j.expect("a locked write from inside the workdir goes to the tray", lambda: "credmgr pending" in out)
    j.stop()
    j.start("d2b")
    j.login()
    pending = j.owner("pending")[1]
    j.expect("after a restart the tray still holds it", lambda: "AGENT_KEY" in pending)
    entry = "\n".join(
        (line.split() + ["", ""])[1] for line in lines(pending) if "AGENT_KEY" in line
    )
    j.owner("pending", "accept", entry, "--node", "acme")
    j.expect(
        "accepted, it reads back",
        lambda: j.owner("get", "AGENT_KEY", "--node", "acme")[1] == "agent-value",
    )
    j.expect(
        "verify is clean — every envelope matches its digest (ADR-067)",
        lambda: "ok: true" in j.owner("verify")[1],
    )

    print("== 3c. import, rename, policy and notes through the CLI (ADR-071, ADR-072, ADR-073)", flush=True)
    import_env = e / "import.env"
    import_env.write_text(
        "# journey env\nexport IMP_ONE=imp-one-value\nIMP_TWO=\"imp two value\"\nIMP_EMPTY=\n"
    )
    out = j.owner("import", str(import_env), "--node", "acme")[1]
    j.expect("import creates the entries and says so", lambda: "imported 2 of 2 entries into acme" in out)
    j.expect("import never prints a value", lambda: not re.search(r"imp-one-value|imp two value", out))
    j.expect(
        "an imported value reads back",
        lambda: j.owner("get", "IMP_TWO", "--node", "acme")[1] == "imp two value",
    )
    j.expect(
        "importing the same names again is refused",
        lambda: j.owner("import", str(import_env), "--node", "acme")[0] != 0,
    )
    out = j.owner("node", "rename", "acme", "Acme Inc")[1]
    j.expect("node rename changes the label", lambda: re.search(r"label is now .Acme Inc.", out) is not None)
    out = j.owner("node", "policy", "acme", "--reason", "journey", "--private-names")[1]
    j.expect(
        "node policy applies a patch; nothing is left un-enforced (ADR-083, ADR-085)",
        lambda: "policy updated on acme" in out and "not enforced yet" not in out,
    )
    # ADR-083: with privateNames on, a process inside the workdir is not the owner - it sees a count, never a name.
    out = j.agent("get", "DEPLOY", "--node", "acme")[1]
    j.expect(
        "privateNames: an agent inside the workdir cannot find an entry by name",
        lambda: "no entry named" in out,
    )
    j.expect(
        "privateNames: and the owner still can",
        lambda: j.owner("get", "DEPLOY", "--node", "acme")[1] == "acme-deploy-value",
    )
    out = j.owner("node", "policy", "acme", "--reason", "journey", "--descendant-read")[1]
    j.expect("widening reach is refused for want of presence", lambda: "presence_required" in out)
    j.owner("notes", "set", "acme", stdin="# acme notes\nrunbook line\n")
    j.expect("a note round-trips", lambda: "runbook line" in j.owner("notes", "show", "acme")[1])
    # A failed upstream pipe hands `notes set` an empty stdin. It must refuse, not delete.
    rc3, out = j.owner("notes", "set", "acme", stdin="")
    j.expect(
        "notes set with empty input is refused, naming notes clear",
        lambda: rc3 != 0 and "notes clear acme" in out,
    )
    j.expect(
        "the refused empty set left the note intact",
        lambda: "runbook line" in j.owner("notes", "show", "acme")[1],
    )
    # A flag where the reason belongs would be recorded as the reason and dropped from the patch.
    rc3, out = j.owner("node", "policy", "acme", "--no-private-names", "--reason", "--descendant-read")
    j.expect(
        "a --reason with no text is refused rather than swallowing the next option",
        lambda: rc3 != 0 and "needs its text" in out,
    )
    # A forgotten closing quote must not fold the next assignment into the value.
    unbalanced = e / "unbalanced.env"
    unbalanced.write_text("FIRST_OK=first-ok\nUNCLOSED=\"never-closed\nAFTER=after\"\n")
    rc3, out = j.owner("import", str(unbalanced), "--node", "acme")
    j.expect(
        "an unbalanced quote is refused with line numbers",
        lambda: rc3 != 0 and "line 2" in out and "line 3" in out,
    )
    j.expect(
        "the refused file created nothing",
        lambda: j.owner("get", "FIRST_OK", "--node", "acme")[0] != 0,
    )

    print("== 3d. seal a project, restart, restore it (ADR-079, K-7: sealing now works in a vault init made)", flush=True)
    j.owner("node", "create", "beta", "--parent", "global", "--label", "Beta")
    j.owner("set", "SEALME", "--node", "beta", stdin="beta-sealed-value")
    j.expect(
        "the project secret reads back before the seal",
        lambda: j.owner("get", "SEALME", "--node", "beta")[1] == "beta-sealed-value",
    )
    beta_entries = e / "v/nodes/beta/entries"
    names = sorted(os.listdir(beta_entries)) if beta_entries.is_dir() else []
    beta_env = names[0] if names else ""
    beta_sum = sha256_file(beta_entries / beta_env) if beta_env else ""
    out = j.owner("node", "seal", "beta")[1]
    j.expect("node seal works in a vault credmgr init made", lambda: '"sealed":true' in out)
    j.expect("the sealed project left the graph", lambda: not has_line(j.owner("node", "ls")[1], "beta"))
    j.expect(
        "its value is not readable through the product",
        lambda: j.owner("get", "SEALME", "--node", "beta")[0] != 0,
    )
    orphan = e / "v/keys/cold/orphan.key"
    j.expect(
        "the orphan cold key exists, owner-only",
        lambda: orphan.is_file() and stat.S_IMODE(orphan.stat().st_mode) == 0o600,
    )
    j.expect(
        "no orphan private key was written under keys/nodes",
        lambda: not os.path.lexists(e / "v/keys/nodes/orphan.key"),
    )
    j.expect(
        "the sealed node's files moved into the archive",
        lambda: not os.path.lexists(e / "v/nodes/beta") and (e / "v/archive/beta/node.key").is_file(),
    )
    j.stop()
    j.start("d2c")
    j.login()
    j.expect("the seal survived a daemon restart", lambda: not has_line(j.owner("node", "ls")[1], "beta"))
    j.expect("verify is clean while a node is sealed", lambda: "ok: true" in j.owner("verify")[1])
    out = j.owner("node", "restore", "beta")[1]
    j.expect("node restore brings it back after the restart", lambda: '"restored":true' in out)
    j.expect(
        "the restored value reads back byte-identical",
        lambda: j.owner("get", "SEALME", "--node", "beta")[1] == "beta-sealed-value",
    )
    j.expect(
        "the restored envelope file is byte-identical to the one that was sealed",
        lambda: beta_env != "" and sha256_file(beta_entries / beta_env) == beta_sum,
    )
    j.expect("verify is clean after the restore", lambda: "ok: true" in j.owner("verify")[1])
    j.expect(
        "a second restore finds nothing sealed",
        lambda: j.owner("node", "restore", "beta")[0] != 0,
    )
    j.stop()
    j.start("d2d")
    j.login()
    j.expect(
        "restored, then restarted again: still there",
        lambda: j.owner("get", "SEALME", "--node", "beta")[1] == "beta-sealed-value",
    )
    j.expect("and the archive is gone", lambda: not os.path.lexists(e / "v/archive/beta"))

    print("== 4. two-factor: enrol, lock, unlock needs the code", flush=True)
    enrol = {"uri": "", "codes": 0}
    enroll_log = open(e / "enroll.log", "w")

    def enrol_answer(line: str) -> Optional[str]:
        enroll_log.write(line + "\n")
        if line.startswith("OTPAUTH_URI="):
            enrol["uri"] = line[len("OTPAUTH_URI="):]
            return totp(enrol["uri"])
        if line.startswith("GATE_RECOVERY_CODE="):
            enrol["codes"] += 1
        return None

    try:
        j.converse(["gate", "enroll"], None, enrol_answer, token=True)
    finally:
        enroll_log.close()
    uri, gcodes = enrol["uri"], enrol["codes"]
    if gcodes != 10:
        print("  gate enroll said:")
        for line in (e / "enroll.log").read_text().splitlines():
            print("    " + line)
    j.expect("gate enroll issued 10 recovery codes", lambda: gcodes == 10)
    j.owner("lock")
    out = j.owner("get", "DEPLOY", "--node", "acme")[1]
    j.expect("the login locked away is refused as session_expired (ADR-068)", lambda: "session_expired" in out)
    out = j.out("unlock", stdin=PW + "\n")
    j.expect("unlock now answers two_factor_required", lambda: "two_factor_required" in out)
    time.sleep(31)  # the enrolment consumed this TOTP step; use the next one
    out = j.out("gate", "verify", "--export", stdin=(totp(uri) if uri else "") + "\n", shell=True)
    j.token = token_of(out)
    j.expect("gate verify completes the login", lambda: j.token != "")
    j.stop()

    print("== 5. restart: the gate is still in force; the last door resets it", flush=True)
    j.start("d3")
    out = j.out("unlock", stdin=PW + "\n")
    j.expect("after restart the gate still gates", lambda: "two_factor_required" in out)
    out = j.out("gate", "recover", stdin=f"{PW}\n0000-0000\n")
    j.expect("gate recover with a wrong root code is refused", lambda: "wrong_passphrase" in out)
    out = j.out("gate", "recover", stdin=f"{PW}\n{rc_code}\n")
    j.expect("gate recover with passphrase + root recovery code resets the gate", lambda: "gate reset" in out)
    j.login()
    j.expect("the passphrase alone unlocks after the reset", lambda: j.token != "")
    j.expect(
        "an imported value survived the restarts (ADR-063 write-through)",
        lambda: j.owner("get", "IMP_ONE", "--node", "acme")[1] == "imp-one-value",
    )
    j.expect(
        "the sealed note survived the restarts",
        lambda: "runbook line" in j.owner("notes", "show", "acme")[1],
    )
    print(
        "== 5b. generate, and an agent's waiting request decided with the passphrase while the vault stays "
        "locked (ADR-087, ADR-088)",
        flush=True,
    )
    out = j.owner("node", "policy", "acme", "--reason", "journey: names visible again", "--no-private-names")[1]
    j.expect("names are made visible to agents again for this stage", lambda: "policy updated on acme" in out)
    gen = j.owner("generate", merge=False)[1]
    j.expect("generate prints a 20-character password", lambda: len(gen) == 20)
    gen2 = j.owner("generate", "--length", "32", "--no-symbols", merge=False)[1]
    j.expect(
        "generate honours --length and --no-symbols",
        lambda: len(gen2) == 32 and re.search(r"[^A-Za-z0-9]", gen2) is None,
    )
    j.owner("lock")
    out = j.agent("get", "DEPLOY", "--node", "acme")[1]
    j.expect(
        "a reveal on the wholly locked vault waits for a person (approval_pending)",
        lambda: "approval_pending" in out,
    )
    found = [m.group(1) for m in (re.match(r".*request: (rq_[0-9a-f]*)", line) for line in lines(out)) if m]
    req = found[0] if found else ""
    j.expect("the waiting request has an id to decide", lambda: len(req) == 35)
    out = j.out("approve", req, stdin="not the passphrase\n")
    j.expect("approve with the wrong passphrase decides nothing", lambda: "wrong_passphrase" in out)
    out = j.out("approve", req, stdin=PW + "\n")
    j.expect("approve with the passphrase releases that one request", lambda: "approved request" in out)
    j.expect("the vault is still locked afterwards", lambda: "locked: true" in j.out("status"))
    out = j.agent("get", "DEPLOY", "--node", "acme")[1]
    j.expect("the agent reads exactly the approved value", lambda: out == "acme-deploy-value")
    out = j.agent("get", "DEPLOY", "--node", "acme")[1]
    j.expect("and asking again is a new request, not a second release", lambda: "approval_pending" in out)
    j.login()
    j.expect("the owner logs in again", lambda: j.token != "")
    out = j.owner("notes", "clear", "acme")[1]
    j.expect("notes clear is the one way to delete it", lambda: "cleared the note on acme" in out)
    j.expect(
        "after the clear there is no note",
        lambda: not any(line for line in lines(j.owner("notes", "show", "acme", merge=False)[1])),
    )
    out = j.owner("notes", "clear", "acme")[1]
    j.expect("clearing again says there is nothing to clear", lambda: "nothing to clear" in out)

    print("== 5c. about an entry, the check-up and a backup check (ADR-193, ADR-194)", flush=True)
    change = '{"description":"journey-described","note":"journey-about-note","favourite":true}'
    rc, out = j.owner("about", "DEPLOY", "--node", "acme", "--stdin-json", stdin=change)
    j.expect("about writes description, note and favourite from stdin", lambda: rc == 0)
    out = j.owner("about", "DEPLOY", "--node", "acme")[1]
    j.expect("and shows them", lambda: "journey-described" in out and "journey-about-note" in out)
    out = j.owner("search", "--favourites")[1]
    j.expect("the favourite is found by the filter alone", lambda: "DEPLOY" in out)
    rc, out = j.owner("doctor", "--check", "--json", merge=False)
    j.expect(
        f"doctor --check runs every part and reports (exit {rc})",
        lambda: rc in (0, 1) and json.loads(out)["skipped"] is not None and "journey-about-note" not in out,
    )
    rc, _ = j.owner("backup", stdin="journey backup passphrase\n")
    j.expect("backup writes an archive", lambda: rc == 0)
    rc, out = j.owner("backup", "--check", stdin="journey backup passphrase\n")
    j.expect(
        "backup --check says it is complete and names what it did not try",
        lambda: rc == 0 and "complete and undamaged" in out and "was tried" in out,
    )
    j.stop()

    print("== 6. a second daemon refuses a live socket", flush=True)
    j.start("d4")
    with open(e / "d5.log", "wb") as log:
        try:
            rc2 = subprocess.run(
                [j.daemon_path], stdout=log, stderr=subprocess.STDOUT, env=j.env, timeout=CLI_TIMEOUT
            ).returncode
        except subprocess.TimeoutExpired:
            rc2 = 0  # a second daemon that kept running did not refuse
    j.expect("second credmgrd exits non-zero", lambda: rc2 != 0)
    d5 = (e / "d5.log").read_text(errors="replace")
    j.expect(
        "and says why",
        lambda: re.search(r"another credmgrd is already serving|server error \(another_broker_serving\)", d5)
        is not None,
    )
    j.stop()

    print("== 7. no plaintext value anywhere under the vault directory", flush=True)
    values = [
        b"acme-deploy-value",
        b"global-value",
        b"agent-value",
        b"imp-one-value",
        b"imp two value",
        b"runbook line",
        b"beta-sealed-value",
        b"journey-described",
        b"journey-about-note",
    ]
    n = files_containing(e / "v", lambda data: any(v in data for v in values))
    j.expect(f"plaintext appears in 0 files (found {n})", lambda: n == 0)
    # ADR-077: a session token is a bearer secret. It used to be written, as the audit record's actor, into
    # the plaintext audit log. Shape-based, so it covers every login this journey made, not just the last.
    token_shape = re.compile(rb"cmt_[0-9a-fA-F]{8,}")
    n = files_containing(e / "v", lambda data: token_shape.search(data) is not None)
    j.expect(
        f"no session token (cmt_...) is written anywhere under the vault directory (found in {n} files)",
        lambda: n == 0,
    )


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description="CredMgr V2 real-binary journey (cross-OS harness).")
    ap.add_argument(
        "--bin",
        default=os.environ.get("BIN", "target/debug"),
        help="directory holding credmgr and credmgrd (default: $BIN, else target/debug; relative to v2/)",
    )
    args = ap.parse_args(argv)
    bin_dir = Path(args.bin)
    if not bin_dir.is_absolute():
        bin_dir = V2 / bin_dir
    missing = [n for n in ("credmgr", "credmgrd") if not (bin_dir / f"{n}{EXE}").is_file()]
    if missing:
        print(f"e2e_journey: cannot run: {', '.join(missing)} not found in {bin_dir} "
              "(run `cargo build --workspace` first)", file=sys.stderr)
        return 2

    j = Journey(bin_dir)
    try:
        journey(j)
    except Exception as e:  # a crash outside a check: the remaining checks did not run, which the count shows
        print(f"  FAIL  the journey stopped: {type(e).__name__}: {e}", flush=True)
        j.failed += 1
    finally:
        j.stop()
        if j.shell is not None:
            j.shell.close()
        shutil.rmtree(j.e, ignore_errors=True)

    ran = j.passed + j.failed
    print()
    print(f"checks: {j.passed} passed, {j.failed} failed, {ran} of {EXPECTED_CHECKS} ran")
    if j.failed == 0 and ran == EXPECTED_CHECKS:
        print("E2E: ALL PASSED")
        return 0
    if ran != EXPECTED_CHECKS:
        print(f"E2E: {ran} checks ran, not {EXPECTED_CHECKS}: a check that never ran has not passed")
    print("E2E: FAILURES ABOVE")
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
