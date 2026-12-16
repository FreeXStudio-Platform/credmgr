#!/usr/bin/env python3
"""Make one upgrade-fixture vault with a real older CredMgr build (T12, design 31 §10.1).

    python3 scripts/make-vault-fixture.py <release> --repo <git dir> --work <scratch dir>
                                          [--bin <prebuilt credmgrd>] [--out <dir>]

<release> is one of the keys of RELEASES below. The script

1. adds a detached git worktree of the release's commit under --work (the commit must be in
   --repo; see RELEASES for where each one comes from),
2. builds that tree's `credmgrd` with the toolchain its own `rust-toolchain.toml` names
   (`cargo build --locked --release -p credmgr-brokerd --bin credmgrd`, into CARGO_TARGET_DIR when
   set, else <work>/target; LTO is switched off and codegen units raised through
   CARGO_PROFILE_RELEASE_* to save build time, neither of which changes what the binary writes),
   unless --bin hands it a binary already built that way,
3. starts that broker on empty temporary vault and state folders with the software keystore
   (HOME, XDG_*, CREDMGR_STATE_DIR and CREDMGR_LOG_DIR all point into the temporary folder, so
   nothing of the machine it runs on is read or written),
4. drives the scenario below over the broker's own socket (newline-delimited JSON, the wire every
   client uses), locks the vault and stops the broker,
5. copies `vault/` (without `run/`) and `state/` to v2/fixtures/vaults/<release>/ and writes
   `fixture.json` beside them: the commit, the toolchain, the passphrase and recovery code (in
   clear: they protect nothing but this fixture), what each scenario step did, and every value the
   current build must read back; and refuses the result if git would ignore any of its files.

Salts, keys, nonces and entry ids are random, so the bytes differ on every run; the committed
bytes are the canonical copy and the test suite never regenerates them. Every value is synthetic
and says so (`fx-<release>-<n>-not-a-secret`).

The script refuses to write a fixture in which any file holds the temporary folder's path, the
user name, the home folder or the host name.
"""

import argparse
import getpass
import json
import os
import pathlib
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

# credmgr-allow: a synthetic passphrase that protects nothing but the committed test fixtures.
PASSPHRASE = "fixture passphrase, not a secret"

RELEASES = {
    # Public repository, tag v2.0.0-beta.1 (published 2026-11-01); its commit is not in the
    # private history, fetch it from the public repository's tag.
    "beta1": {
        "version": "2.0.0-beta.1",
        "commit": "bc507aa67ec46ae6d0ef426ca6c256acf5e2e6c1",
        "source": "public repository, tag v2.0.0-beta.1",
    },
    # Never tagged or published. The commit whose version line first said 2.0.0-rc.1
    # ("release: 2.0.0-rc.1 candidate", 2026-11-07); the line kept that name until the rc.2
    # release commit renamed it on 2026-11-20 (v2/CHANGELOG.md, rc.2 section).
    "rc1": {
        "version": "2.0.0-rc.1",
        "commit": "07fe3d0f9c2c8729416338c27eac1d80509f732f",
        "source": "private repository, commit 'release: 2.0.0-rc.1 candidate' (never tagged)",
    },
    "rc2": {
        "version": "2.0.0-rc.2",
        "commit": "8a789b98a246aa22de898728c0f25f4e83311d0f",
        "source": "private repository, tag v2.0.0-rc.2",
    },
    "rc3": {
        "version": "2.0.0-rc.3",
        "commit": "80108c0282aec4627141a20da9d43617e927fe06",
        "source": "private repository, tag v2.0.0-rc.3",
    },
}


class Broker:
    def __init__(self, binary, root):
        self.root = root
        self.vault = root / "vault"
        self.state = root / "state"
        home = root / "home"
        for d in (self.vault / "run", self.state, home, root / "logs"):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(self.vault / "run", 0o700)
        env = {
            "PATH": "/usr/bin:/bin",
            "HOME": str(home),
            "XDG_STATE_HOME": str(home / "state"),
            "XDG_CONFIG_HOME": str(home / "config"),
            "XDG_DATA_HOME": str(home / "data"),
            "CREDMGR_VAULT_DIR": str(self.vault),
            "CREDMGR_STATE_DIR": str(self.state),
            "CREDMGR_LOG_DIR": str(root / "logs"),
        }
        self.proc = subprocess.Popen(
            [str(binary)],
            env=env,
            cwd=str(home),
            stdout=subprocess.DEVNULL,
            stderr=open(root / "logs" / "broker.stderr", "wb"),
        )
        self.sock = self.vault / "run" / "broker.sock"
        for _ in range(500):
            if self.sock.exists():
                try:
                    self.call("vault.status", {})
                    return
                except OSError:
                    pass
            if self.proc.poll() is not None:
                raise SystemExit("the broker exited at start; see logs/broker.stderr")
            time.sleep(0.02)
        raise SystemExit("the broker never opened its socket")

    def call(self, op, params, token=None):
        req = {"id": "fx", "op": op, "params": params}
        if token:
            req["token"] = token
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(str(self.sock))
            s.sendall((json.dumps(req) + "\n").encode())
            buf = b""
            while not buf.endswith(b"\n"):
                chunk = s.recv(65536)
                if not chunk:
                    break
                buf += chunk
        return json.loads(buf)

    def stop(self):
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()


class Scenario:
    def __init__(self, broker, release):
        self.b = broker
        self.release = release
        self.n = 0
        self.token = None
        self.steps = []
        self.gen = {}
        self.entries = {}  # (node, name) -> {"id", "fields": [{"label","value"}]}

    def value(self):
        self.n += 1
        return f"fx-{self.release}-{self.n}-not-a-secret"

    def op(self, step, op, params, optional=False):
        answer = self.b.call(op, params, self.token)
        if answer.get("ok"):
            self.steps.append({"step": step, "op": op, "result": "done"})
            value = answer["value"]
            if isinstance(value, dict) and "generation" in value and "node" in value:
                self.gen[value["node"]] = value["generation"]
            return value
        err = answer.get("error")
        # Optional steps record what the release could not do: an op it does not have yet
        # ("unknown op"), or one that needs presence, which this keystore cannot give.
        unknown_op = err == "malformed_request" and str(answer.get("message", "")).startswith(
            "unknown op"
        )
        if optional and (unknown_op or err == "presence_required"):
            self.steps.append(
                {"step": step, "op": op, "result": "absent", "error": err}
            )
            return None
        raise SystemExit(f"step {step} ({op}) failed: {json.dumps(answer)}")

    def generation(self, node):
        if node not in self.gen:
            listed = self.b.call("entry.list", {"node": node}, self.token)
            self.gen[node] = listed["value"]["generation"]
        return self.gen[node]

    def create(self, node, name, fields):
        params = {"node": node, "name": name, "fields": fields}
        created = self.op(f"create {name}", "entry.create", params)
        self.entries[(node, name)] = {
            "id": created["entry"],
            "fields": [{"label": f["label"], "value": f["value"]} for f in fields],
        }
        return created["entry"]

    def run(self):
        begin = self.op("init", "vault.init_begin", {"passphrase": PASSPHRASE})
        recovery = begin["recoveryCode"]
        self.op("init", "vault.init_confirm", {"recoveryCode": recovery})
        self.token = self.op("unlock", "vault.unlock", {"passphrase": PASSPHRASE})["token"]

        for node, label in (
            ("fxproj", "Fixture project"),
            ("fxother", "Fixture other"),
            ("fxseal", "Fixture sealed"),
        ):
            self.op(
                f"node {node}",
                "node.create",
                {"id": node, "label": label, "parentId": "global"},
            )

        self.create("fxproj", "FX_SINGLE", [{"label": "value", "value": self.value()}])
        self.create(
            "fxproj",
            "FX_MULTI",
            [
                {"label": "username", "value": self.value()},
                {"label": "password", "value": self.value(), "masked": True},
            ],
        )
        single = self.entries[("fxproj", "FX_SINGLE")]
        extra = {"label": "extra", "value": self.value()}
        self.op(
            "field.add",
            "field.add",
            {
                "node": "fxproj",
                "entry": single["id"],
                "generation": self.generation("fxproj"),
                "fields": [extra],
            },
        )
        single["fields"].append(extra)

        rotated = self.create("fxproj", "FX_ROTATED", [{"label": "value", "value": self.value()}])
        new_value = self.value()
        self.op(
            "entry.rotate",
            "entry.rotate",
            {
                "node": "fxproj",
                "entry": rotated,
                "generation": self.generation("fxproj"),
                "value": new_value,
            },
        )
        self.entries[("fxproj", "FX_ROTATED")]["fields"] = [
            {"label": "value", "value": new_value}
        ]

        removed = self.create("fxproj", "FX_REMOVED", [{"label": "value", "value": self.value()}])
        self.op(
            "entry.remove",
            "entry.remove",
            {"node": "fxproj", "entry": removed, "generation": self.generation("fxproj")},
        )
        removed_entry = self.entries.pop(("fxproj", "FX_REMOVED"))

        note = f"Fixture note for {self.release}, not a secret."
        self.op(
            "notes.write",
            "notes.write",
            {"node": "fxproj", "markdown": note, "generation": self.generation("fxproj")},
        )

        tagged = self.entries[("fxproj", "FX_MULTI")]
        tags = self.op(
            "entry.tag_set",
            "entry.tag_set",
            {
                "node": "fxproj",
                "entry": tagged["id"],
                "generation": self.generation("fxproj"),
                "tags": ["fixture"],
            },
            optional=True,
        )
        if tags is not None:
            tagged["tags"] = ["fixture"]
        aliases = self.op(
            "entry.alias",
            "entry.alias",
            {
                "node": "fxproj",
                "entry": tagged["id"],
                "generation": self.generation("fxproj"),
                "aliases": ["FX_MULTI_ALIAS"],
            },
            optional=True,
        )
        if aliases is not None:
            tagged["aliases"] = ["FX_MULTI_ALIAS"]

        self.create("fxother", "FX_OTHER", [{"label": "value", "value": self.value()}])
        # A grant needs presence (Touch ID) in every release so far; with the software keystore
        # and no presence helper it is refused, and the fixture records it as absent.
        grant = self.op(
            "grant.create",
            "grant.create",
            {
                "from": "fxother",
                "to": {"kind": "node", "nodeId": "fxproj"},
                "scope": ["read"],
                "reason": "fixture grant, not a real one",
            },
            optional=True,
        )

        self.create("fxseal", "FX_SEALED", [{"label": "value", "value": self.value()}])
        sealed_entry = self.entries.pop(("fxseal", "FX_SEALED"))
        self.op("node.seal", "node.seal", {"node": "fxseal"})

        self.op("lock", "vault.lock", {})
        self.token = None
        return {
            "recoveryCode": recovery,
            "note": {"node": "fxproj", "markdown": note},
            "removed": {"node": "fxproj", "name": "FX_REMOVED", **removed_entry},
            "sealed": {"node": "fxseal", "name": "FX_SEALED", **sealed_entry},
            "grant": None
            if grant is None
            else {"from": "fxother", "to": "fxproj", "scope": ["read"]},
        }


def toolchain_of(tree):
    for line in (tree / "v2" / "rust-toolchain.toml").read_text().splitlines():
        if line.strip().startswith("channel"):
            return line.split("=", 1)[1].strip().strip('"')
    raise SystemExit("no channel in rust-toolchain.toml")


def build(tree, target_dir):
    env = dict(os.environ)
    env.update(
        {
            "CARGO_TARGET_DIR": str(target_dir),
            "CARGO_INCREMENTAL": "0",
            "CARGO_PROFILE_RELEASE_LTO": "false",
            "CARGO_PROFILE_RELEASE_CODEGEN_UNITS": "16",
        }
    )
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "credmgr-brokerd", "--bin", "credmgrd"],
        cwd=tree / "v2",
        env=env,
        check=True,
    )
    return target_dir / "release" / "credmgrd"


def leaks(root, needles):
    found = []
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        data = path.read_bytes()
        for needle in needles:
            if needle and needle.encode() in data:
                found.append(f"{path.relative_to(root)}: {needle!r}")
    return found


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("release", choices=sorted(RELEASES))
    ap.add_argument("--repo", required=True, help="a git dir that holds the release's commit")
    ap.add_argument("--work", required=True, help="a scratch folder for the worktree and build")
    ap.add_argument("--bin", help="a credmgrd already built from the release's commit")
    ap.add_argument(
        "--out",
        default=str(pathlib.Path(__file__).resolve().parent.parent / "fixtures" / "vaults"),
    )
    args = ap.parse_args()
    rel = RELEASES[args.release]
    work = pathlib.Path(args.work).resolve()
    tree = work / f"src-{args.release}"
    if not tree.exists():
        subprocess.run(
            ["git", "-C", args.repo, "worktree", "add", "--detach", str(tree), rel["commit"]],
            check=True,
        )
    head = subprocess.run(
        ["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True, check=True
    ).stdout.strip()
    if head != rel["commit"]:
        raise SystemExit(f"{tree} is at {head}, not {rel['commit']}")
    toolchain = toolchain_of(tree)
    target_dir = pathlib.Path(os.environ.get("CARGO_TARGET_DIR") or work / "target")
    binary = pathlib.Path(args.bin) if args.bin else build(tree, target_dir)

    out = pathlib.Path(args.out) / args.release
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        root = pathlib.Path(tmp)
        broker = Broker(binary, root)
        created = int(time.time())
        try:
            scenario = Scenario(broker, args.release)
            extra = scenario.run()
        finally:
            broker.stop()
        shutil.rmtree(broker.vault / "run", ignore_errors=True)
        # A user name like "root" is also an ordinary word in these files; it is checked
        # only when it could not be one.
        user = getpass.getuser()
        needles = [str(root), str(work), os.path.expanduser("~")]
        if user not in ("root", "user", "admin"):
            needles.append(user)
        # A very short host name would match random ciphertext bytes; it is checked from four.
        if len(socket.gethostname()) >= 4:
            needles.append(socket.gethostname())
        bad = leaks(broker.vault, needles) + leaks(broker.state, needles)
        if bad:
            raise SystemExit("machine-specific text in the fixture:\n" + "\n".join(bad))
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        shutil.copytree(broker.vault, out / "vault")
        shutil.copytree(broker.state, out / "state")

    entries = [
        {"node": node, "name": name, **body}
        for (node, name), body in sorted(scenario.entries.items())
    ]
    files = sorted(
        str(p.relative_to(out)) for p in out.rglob("*") if p.is_file()
    )
    fixture = {
        "release": rel["version"],
        "commit": rel["commit"],
        "source": rel["source"],
        "toolchain": toolchain,
        "build": "cargo build --locked --release -p credmgr-brokerd --bin credmgrd "
        "(CARGO_PROFILE_RELEASE_LTO=false, CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16)",
        "keystore": "software",
        "createdAt": created,
        "passphrase": PASSPHRASE,
        "steps": scenario.steps,
        "entries": entries,
        **extra,
        "files": files,
    }
    (out / "fixture.json").write_text(json.dumps(fixture, indent=2) + "\n")
    # A fixture with a file git will not commit is a broken fixture (v2/.gitignore keeps `*.key`,
    # `*.log` and `archive/` out everywhere else; v2/fixtures/.gitignore lets them in here).
    ignored = subprocess.run(
        ["git", "-C", str(out), "check-ignore", "--no-index", "--stdin"],
        input="\n".join(str(out / f) for f in files),
        capture_output=True,
        text=True,
    )
    if ignored.returncode == 0:
        raise SystemExit("git would ignore these fixture files:\n" + ignored.stdout)
    if ignored.returncode != 1:
        raise SystemExit("git check-ignore failed: " + ignored.stderr)
    print(f"wrote {out} ({len(files)} files)")


if __name__ == "__main__":
    sys.exit(main())
