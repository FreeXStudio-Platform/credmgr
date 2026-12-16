<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-176 and ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Tokens and agent scope — agent tokens first, the owner login bound to its process

## Status

**Built today:** an agent with no token gets its scope from its working directory (a folder registered to a node,
ADR-066); agent tokens exist (ADR-164) but live in the broker's memory only, die at every broker restart, expire within
7 days and need Touch ID to issue; every agent client is wired by one global, token-less MCP entry (ADR-020). The owner
login is a bearer token that `credmgr unlock` prints as `export CREDMGR_TOKEN=…`; a login minted from inside a project
folder reaches that project only and only from its folders (ADR-174 item 4, closing K-6); any other login reaches the
whole vault from any process that holds the string.

**This document decides two rule changes that must land before 2.0.0** (ADR-177 items 1 and 3; register rows M07, X07,
X08): (a) agent tokens become the primary way an agent's scope is known — durable, longer-lived, carried by a
per-project MCP entry that names the token without containing it — and the working directory becomes a hint that may
narrow or recognise but never widens, except through one deprecated, switchable fallback; (b) every login is bound to
a process: honoured only from the process that minted it or, for the two explicit CLI forms, from its process tree,
and never through a program other than a shell or `credmgr` without a fresh presence proof.

**Left open** (§10): whether the folder-scope fallback is removed in 2.1, whether `credmgr unlock --export` stays after
2.1, and the agent-token lifetime ceiling.

## 1. Scope and non-goals

In scope: how the broker decides *who* a request speaks for — agent token, folder, or owner login — and the CLI,
MCP and desktop surfaces that carry those credentials.

Not in scope: the transport and the peer-identity types (`28_IPC_AND_PEER_IDENTITY.md`, which this document builds
on: `PeerIdentity`, `ProcRef`, `ProcessTable`); what a `use` capability and `credmgr run` do with secrets
(`33_USE_WITHOUT_REVEAL.md`); the registry format version (`31_FORMAT_VERSIONING_AND_UPGRADE.md`); Windows and Linux
ports (2.1, ADR-147 item 3, ADR-177 item 7). Nothing here is promised for Windows or Linux in 2.0.0.

## 2. Today in code

Read on 2026-11-27 at base `ab1b878`.

### 2.1 Scope resolution

| Step | Code |
|---|---|
| 1a. An agent bearer (`cma_` prefix): live → its one node, its capabilities cut to the node's `agentAccess` ceiling, `Origin::Agent`; from a folder registered to another node → anomaly only | `crates/brokerd/src/scope.rs:187-221`, ceiling `:158-173` |
| 1. A login (`cmt_`): its node, capabilities and origin win; a **project login** presented from outside its project's folders is not honoured (`ProjectLoginWrongFolder`); a bound-folder mismatch is an anomaly | `scope.rs:225-282`, `is_project_login` `:111-117`, `cwd_within_node_workdirs` `:99-105` |
| 2. No token, cwd inside a registered folder (longest match) → that node, `agentAccess`-derived capabilities, `Origin::Agent` | `scope.rs:285-302`, `match_workdir` `:85-96`, capabilities `:67-80` |
| 3. No token, no match → Global, `list` only | `scope.rs:305-315` |
| A presented token that names no scope → `session_expired`, except `TOKENLESS_OK_OPS` | `crates/brokerd/src/server.rs:583-593`, `:712-714`, `:755` |
| "Is this an agent" (ADR-148 §P1-5, K-21): an agent token, or no token with a cwd inside a registered folder | `crates/brokerd/src/state.rs:759-770`; used to refuse the Touch ID unlock before any prompt, `crates/brokerd/src/ops.rs:2916-2930` |

### 2.2 Agent tokens (ADR-164)

| Fact | Code |
|---|---|
| Bearer `cma_` + 64 hex (256 bits); public id `a_` + 16 hex, drawn separately | `crates/brokerd/src/token.rs:147-149`, `:179-191`, `:206-214` |
| Stored as `SHA-256("credmgr-agent-token-v1\0" ‖ bearer)`, compared in constant time against every live record | `token.rs:171-177`, `:179-186`, `:315-324` |
| Default life 24 h, max 7 days, min 60 s, at most 32 live, 256 tombstones | `token.rs:150-160` |
| **Memory only**: "a broker restart revokes every agent token" | `token.rs:134-145` (module comment), `TokenStore.agents` `:343-347` |
| Wall-clock and monotonic expiry | `token.rs:196-204`, `:307-317` |
| Ops `agent.token_issue|status|rotate|revoke`, owner login only; issue and rotate need a fresh second factor and a presence proof, no passphrase fallback | `crates/brokerd/src/ops/agent_tokens.rs:258`, `:315`, `:369`; lifetimes `:104-115` |
| CLI `credmgr agent token issue|ls|rotate|revoke`; the bearer alone on stdout | `crates/cli/src/agent_tokens.rs:20-109` |
| MCP presents only `CREDMGR_AGENT_TOKEN`, only a well-formed `cma_`, refuses a login, never reads `CREDMGR_TOKEN` | `crates/mcp/src/transport.rs:59-117` |
| Desktop: the bearer goes to the concealed clipboard, never to the webview | ADR-164 decision 13 (`apps/desktop/src-tauri`, `agent_token_issue` command) |

### 2.3 Wiring agents (ADR-141, ADR-142)

`agent connect` and `--print-config` write or print one **user-level** entry `{"command": <binary>, "args": ["mcp"]}`
with no token (`crates/core/src/agentcfg.rs:104-112`, `:136-156`); the config file is the client's user file under the
home directory (`agentcfg.rs:75-86`, `crates/cli/src/agent.rs:94`); for Claude Code the command is
`claude mcp add --scope user credmgr -- <binary> mcp` (`agentcfg.rs:159-164`). The agent's scope therefore comes from
the folder the client was started in.

### 2.4 The owner login

| Fact | Code |
|---|---|
| `vault.unlock` / `vault.gate_verify` mint a login; from inside a registered folder (no token, cwd matches) a **project login** (`Origin::Cli`, that node, list/read/reveal/create/update, folder recorded), otherwise the owner's (`Origin::HumanUi`, Global, every capability) | `ops.rs:2540-2549` (`project_login_node`), `:2574-2597` (`mint_session_token`), `:2955-2958` |
| Logins are kept in the clear in a `HashMap` keyed by the bearer; registered so `lock()` revokes them; idle-revoked after `vault_idle_seconds` (15 min default) | `token.rs:343-388`, `state.rs:793-842` |
| `credmgr unlock` prints `export CREDMGR_TOKEN=<cmt_…>` and a `#` warning line; the help text teaches `eval "$(credmgr unlock <<< "$pw")"` | `crates/cli/src/main.rs:1029-1056`, `:1058-1074`, `:264-268` |
| Every CLI call presents `CREDMGR_TOKEN` when set | `main.rs:749` |
| The real-binary scripts mint in one `credmgr` process and present the token from later, sibling processes | `scripts/e2e-journey.sh` (`login()`), `scripts/e2e-fields.sh:48-49`, `scripts/e2e-presence.sh:29` |
| The desktop holds its login in Rust, the page never sees it (ADR-057); it removes `CREDMGR_TOKEN` from the `credmgr restore` child | `apps/desktop/src-tauri/src/restore.rs:90-99` |
| The project-login folder check reads `peer.cwd`; with no readable cwd the login is **not** honoured (fail closed) | `scope.rs:236-240` (`is_some_and`) |
| Test of ADR-174 item 4 | `crates/brokerd/tests/adr174_k6.rs` (4 tests, `:78`, `:137`, `:195`, `:225`) |

### 2.5 Corrections to the briefed facts

- The ADR is "ADR-174 item 4" (`14_DECISIONS.md`, ADR-174, "Agents and secrets" (4)); code comments call it
  "ADR-174 (3)" (`scope.rs:98`, `:109`, `:134`, `:220`; `state.rs:788`; `ops.rs:2537`, `:2564`). The comments should be corrected when this is built.
- Agent tokens are not merely "short-lived": they do not survive a broker restart (`token.rs:144-145`). That, more than
  the 7-day cap, is what stops them being the primary scope today.
- `peer.rs:233-238` names the end of the process chain `launchd`/`init` for display; `28_IPC_AND_PEER_IDENTITY.md §6.4`
  specifies its per-OS form. No rule below decides anything from a process reaching a named root.

## 3. Part (a) — agent tokens are the primary scope

### 3.1 Principle

- **A-0.** An agent's scope is known from an **agent token** on every OS. The working directory is a **hint**: it may
  (i) recognise a probable agent so owner-only prompts are refused (ADR-148 §P1-5, K-21), (ii) narrow a login (ADR-174
  item 4, kept, §3.6) or refuse an agent token presented from another project's folder (A-15), (iii) feed anomaly records and the who-asked text, (iv) choose convenience defaults in the CLI
  and app (which node to suggest). It never **widens** what a caller holds — with the single exception of the
  folder-scope fallback of §3.5, which is switchable, deprecated and absent where cwd cannot be read.

### 3.2 Token format and storage

- **A-1. Format unchanged.** `cma_` + 64 hex, public id `a_` + 16 hex, domain-separated SHA-256, constant-time scan
  (`token.rs:147-191`). An agent token names exactly one node and a capability subset of
  `list, read, reveal, create, update` (and `use` when `33_USE_WITHOUT_REVEAL.md` lands), checked at issue and
  intersected with the node's ceiling at every request (ADR-164 decisions 2–3, unchanged).
- **A-2. Durable records.** The registry gains a signed list (HMAC-protected with the rest of the registry, written by
  the crash-safe order of `04_CRYPTO_AND_KEYS.md §2.3`):

  ```jsonc
  "agentTokens": [
    { "id": "a_0f1e2d3c4b5a6978", "hash": "<64 hex>", "node": "acme",
      "caps": ["list","read","reveal"], "label": "cursor acme",
      "createdAt": 1764200000, "expiresAt": 1766792000, "rotatedAt": null }
  ],
  "agentTokenTombstones": [ { "hash": "<64 hex>", "id": "a_…", "why": "revoked" } ]   // at most 256, oldest dropped
  ```

  No bearer is ever written; a copied vault folder carries hashes of 256-bit secrets, which give nothing back. ADR-164
  rejected "storing tokens on disk" because a stolen copy "then carries live bearers"; storing the **hash** does not,
  so this supersedes ADR-164 decision 6 without contradicting its reason. `lastUsedAt` stays in memory (reported since
  the broker started) so a request never writes the registry. `agent.token_issue`, `agent.token_rotate`,
  `agent.token_revoke` join `PERSISTED_OPS` (`ops.rs:2779`). This is a registry format change and is part of vault
  format 3 (`31_FORMAT_VERSIONING_AND_UPGRADE.md §3.3`; the upgrade writes both lists empty). The two members sit
  beside `29_DEVICE_KEY_AND_COUNTER_ANCHOR.md`'s `keystore` record at the top level of `registry.json`; the names do
  not collide. Issue, rotate and revoke each advance the rollback epoch (29 R12), so a restored older copy cannot
  bring a revoked token back on a machine with a hardware anchor; on macOS in 2.0.0 that is K-8 (29 §5.2).
- **A-3. Lifetime.** Default **30 days**, maximum **180 days**, minimum 60 s; still no "never" (ADR-164 decision 4 is
  amended for the numbers only). The monotonic deadline still applies within one broker run; after a restart only the
  wall clock exists, so a token is also dead when `now < createdAt − 86 400` (a clock moved back by more than a day).
  At most **256** live tokens (was 32: one per project and client is the expected use).
- **A-4. Before the first unlock after a restart** the registry is not loaded (`crates/brokerd/src/main.rs:211-216`),
  so no agent token can be resolved. A presented agent bearer then answers **`vault_locked`**, not `session_expired`,
  so a client does not discard a token that is merely unreadable. Today such a request answers `session_expired`
  (`server.rs:712-714`).
- **A-5. Sealing, revocation, rotation, expiry, `node_gone`** end a token exactly as ADR-164 and its review addendum
  say; the tombstone that names a dead token is now durable too, so a replay after a restart is still audited as
  `Agent:a_…(revoked)`.

### 3.3 Issue, list, revoke

Unchanged ops, gates and audit (ADR-164 decisions 7–10): owner login only; issue and rotate need a fresh second factor
where a gate is enrolled and a presence proof for that exact request; revoke needs neither. On 2.0.0's only platform
(macOS on Apple Silicon) a Secure Enclave always exists and presence can be proved with Touch ID or the device
password, so "issuing needs an enrolled presence key" never makes issuing unreachable; `agent connect` enrols one when
none exists (`credmgr presence enrol`, ADR-098). How Windows and Linux prove presence for issuing is a 2.1 decision
(Windows Hello; on Linux possibly the passphrase at a TTY) and is not settled here.

`agent.token_status` adds `durable: true` to each row (additive).

### 3.4 Where the token lives on the client, and the per-project MCP entry

- **A-6. The token file.** `credmgr agent connect` and the app write the bearer to
  `<state>/agents/<public id>.token` (folder `0700`, file `0600`, written by temporary file + rename,
  `O_NOFOLLOW` on open), where `<state>` is `credmgr_paths::default_state_dir()`. Never inside the vault folder (a
  backup must not carry it), never inside a git working tree (`paths::is_inside_git_working_tree`, refused), never in a
  client configuration file. The desktop shell writes it from Rust; the page never sees it (ADR-057, ADR-164 decision
  13), so the clipboard hand-off of ADR-164 is no longer needed for this flow (it stays for "issue a token to paste
  somewhere").
- **A-7. `credmgr mcp --agent <public id>`** reads that file, checks it holds a well-formed `cma_` value (the same
  check as `transport.rs:78-97`), and presents it. A missing, unreadable, malformed or `cmt_` file refuses to start
  with a message naming the public id and `credmgr agent connect`, never the value; no fall-back to the folder scope.
  `CREDMGR_AGENT_TOKEN` keeps working; if both it and `--agent` are given the server refuses to start (ambiguous).
- **A-7a. `credmgr run --agent <public id>`** (`33_USE_WITHOUT_REVEAL.md` RUN-6) is accepted under exactly A-7's
  rules, by the same code: it reads only the file `credmgr_paths::StatePaths` names for `agents/<public id>.token`
  (never a path built from its arguments) and refuses one inside a git working tree
  (`paths::is_inside_git_working_tree`, the check A-6 applies when writing); it checks a well-formed `cma_` value; a
  missing, unreadable, malformed or `cmt_` file stops the run (exit 125) with a message naming the public id and
  `credmgr agent connect`, never the value, and with no fall-back to `CREDMGR_TOKEN` or to the folder scope;
  `--agent` together with `CREDMGR_AGENT_TOKEN` is refused as ambiguous. With `--agent`, a `CREDMGR_TOKEN` in the
  environment is not presented. Who may read the file does not change: any process of the same account (AR-8), so
  `run --agent` gives nothing that reading the file does not. The broker cannot tell `run --agent` from `mcp --agent`
  and does not try: the request is audited as every request made with that token (`Agent:a_…`, the op `entry.use`)
  and is subject to A-15; `run` passes the bearer to no child (33 RUN-9). No security reason makes the two differ:
  both present one token their caller could already read.
- **A-8. The entry carries the public id, not the secret:**

  ```jsonc
  // Cursor  <project>/.cursor/mcp.json      VS Code  <project>/.vscode/mcp.json  ("servers", "type": "stdio")
  { "mcpServers": { "credmgr": {
      "command": "/Applications/CredMgr.app/Contents/MacOS/credmgr",
      "args": ["mcp", "--agent", "a_0f1e2d3c4b5a6978"] } } }
  ```

  The file can be committed without leaking anything: on another machine it fails with "no token a_… on this Mac".
  Per client: Cursor and VS Code get the project-level file in the chosen folder, written under ADR-142's rules (diff,
  backup, explicit `--yes` or click). Claude Code gets a printed command run from the project folder,
  `claude mcp add --scope local credmgr -- <binary> mcp --agent a_…` (local scope is per-project and kept out of the
  repository by the client; CredMgr still never writes `~/.claude.json`, ADR-142). Claude Desktop and Windsurf have
  no project scope; they get a user-level entry named `credmgr-<node id>`.
- **A-9. CLI surface.** `credmgr agent connect <client> --project <node> [--folder <dir>] [--caps …] [--expires …]
  [--yes]` issues the token (presence), writes the token file, then writes or prints the entry.
  `credmgr mcp --print-config [<client>] --agent <public id>` prints the project form; `credmgr run --agent <public
  id>` (A-7a) lets an agent connected this way use `credmgr run` from its shell, which holds no token. Without `--project`,
  `agent connect` keeps writing today's global entry and prints on stderr that it is the folder-scoped fallback (§3.5).
  `credmgr agent token revoke` also deletes the matching token file when it exists on this machine.

### 3.5 The fate of ADR-020's single global registration

**Recommended: keep it as a fallback behind a switchboard setting, default off for new vaults, and supersede ADR-020.**
Reason: an rc user's working setup (one global entry, folders registered) keeps working through every 2.x release (ADR-189 rule 4), while every new
vault starts token-first and Windows (no cwd) needs nothing different. Rejected: deleting it in 2.0.0 (breaks every
existing agent setup at once, and the "changing later breaks setups" argument of ADR-176 cuts both ways); keeping it as
the default (leaves cwd as the authority on the platforms where it exists, which is what ADR-177 re-opened).

- **A-10. Setting `vault.folderScope`** (ADR-155 registry; stored in Global's signed policy; scope vault):
  `scope` — today's behaviour, step 2 of §2.1 gives the folder's node and `agentAccess` capabilities;
  `recognise` — a token-less caller in a registered folder gets Global with `list` only, and is still recognised as an
  agent for A-0 (i). Weaker direction: `recognise` → `scope` (an agent asking for it becomes a request the owner
  decides, ADR-155). The format-3 upgrade (`31_FORMAT_VERSIONING_AND_UPGRADE.md §6.6`) writes `scope` explicitly into
  every vault it upgrades, so behaviour is preserved; `vault.init_confirm` writes `recognise` for every new vault; a
  format-3 registry **without** the field reads as `recognise` (the stronger value — absence can no longer mean "old
  vault", because the upgrade always writes it).
- **A-11.** With `scope`, every token-less folder-scoped answer to `whoami` (and `credmgr_whoami`) carries the warning
  `folder_scope_deprecated` and the remedy "connect this project with an agent token: `credmgr agent connect <client>
  --project <node>`"; `credmgr mcp` started without a token prints the same line once on stderr; Settings → Agents
  shows it as a notice. No other response changes.
- **A-12.** Where cwd cannot be read (Windows, 2.1; a sandboxed peer), the setting has no effect: a token-less caller is
  Global / `list` and is not recognised.

**Supersession text for the ADR that accepts this document:**

> **ADR-020 is superseded.** An agent's scope is its agent token (ADR-164 as amended here): a per-project MCP entry
> runs `credmgr mcp --agent <public id>` and the broker scopes it to that token's node. The single global, token-less
> registration remains only as a fallback on platforms where the broker can read a peer's working directory, and only
> while the vault setting `vault.folderScope` is `scope` (the value read for vaults created before 2.0.0; new vaults
> are created with `recognise`). Its rejected alternative ("N configs to drift") is answered by `credmgr agent connect`
> writing each entry, and its consequence ("cwd is spoofable, so the token is the authority") now holds on every path
> but the fallback. Whether `scope` is removed in 2.1 is decided by a later ADR.

### 3.6 K-6 stays closed: the project-login folder rule is kept

ADR-174 item 4 closed K-6 by making a login minted from inside a project folder a project login that is honoured
**only** from a working directory inside that project's registered folders (`scope.rs:236-251`). "The working directory
becomes a hint" must not undo that, and it does not: the folder rule only ever **narrows** (A-0 (ii)).

- **A-13. Kept, enforced, on every platform where the broker reads cwd (macOS, Linux):** a login whose origin is
  `Cli`, whose node is not Global and which carries a bound folder is honoured only when the presenting peer's cwd is
  readable **and** inside one of that node's registered folders; otherwise the request answers `session_expired` and
  writes `anomaly.project_login_wrong_folder`. A peer with no readable cwd is refused (today's `is_some_and`). Part (b)
  adds its process binding **on top of** this rule; neither replaces the other.
- **A-14. Where cwd cannot be read (Windows, 2.1):** no project login is ever minted (minting needs a cwd inside a
  folder, `ops.rs:2540-2549`), so every CLI login there is an owner login. What protects it from the agent that
  inherited it is part (b)'s binding and its presence check for a non-shell program (§4.3 B-6), which on Windows are
  the replacement for the folder rule. That is a narrower guarantee than A-13 (B-6 is a prompt a person can approve
  by habit; A-13 is a hard refusal), and the Windows design must say so when it is written.
- **A-15. An agent token presented from another project's folder is refused** (the same narrowing as A-13, applied
  to agent tokens; it supersedes ADR-164's review decision P2-10, under which "the request still proceeds").
  Numbered so each clause is one test (I-39e):
  1. **When.** The presenting peer's cwd is readable, its longest-match registered folder (`match_workdir`) belongs to
     node F, and the **project** of F differs from the project of the token's node T — a node's project is the node
     itself at depth 1 and its depth-1 ancestor at depth 2.
  2. **Answer.** `node_access_denied` (existing wire code, no new one), before dispatch, for every op; the
     `TOKENLESS_OK_OPS` answer as for a caller with no token (as B-8 does for a refused login). Not
     `session_expired`: the token is live, and a client that reads `session_expired` discards it (the A-4 reasoning).
     The message names the token's public id and says the folder belongs to another project and that project needs
     its own connection (`credmgr agent connect <client> --project <node>`); it names neither F nor the folder.
  3. **Audit.** The existing `anomaly.agent_token_workdir_mismatch` record, filed under T and naming the token's public
     id but neither F nor the folder (ADR-164 review N-4), now with `decision: "deny"`; it counts as a cross-node
     denial in the existing limiter (`rate_limit.rs`, `record_denial`; `33_USE_WITHOUT_REVEAL.md` RUN-16).
  4. **Unreadable cwd** (Windows in 2.1, a sandboxed peer): the token is honoured. Its authority is the token and no
     mismatch can be shown; a project login fails closed instead (A-13) because a folder is what defines it.
  5. **Not refused:** a cwd outside every registered folder; a cwd in a folder of T itself; a cwd in a folder of
     another node of T's own project (T's parent, child or depth-2 sibling), which keeps today's behaviour — the token
     reaches T only, and the same anomaly is written with `decision: "allow"`.
  6. **Independent of** `vault.folderScope` (both values; that setting governs token-less callers only) and of how the
     token arrived (`credmgr mcp --agent`, `credmgr run --agent`, `CREDMGR_AGENT_TOKEN`): the broker sees only the
     bearer and the peer.
  Cost, and why it is asked (§10 Q-6): an agent that works across two project folders with one token breaks and must
  be connected per project.
- **Invariant (testable).** *A project login is honoured only if (1) the peer's cwd is readable and inside the
  project's registered folders, and (2) the login's process binding holds; a project login presented with no readable
  cwd is refused.* Tests: the four in `adr174_k6.rs`, plus new
  `a_project_login_presented_with_no_readable_cwd_is_refused` and
  `a_project_login_inside_its_folder_but_outside_its_process_tree_is_refused` (I-37, §8), and I-39 across every
  binding kind and both `vault.folderScope` values.

### 3.7 Compatibility for rc.3 users whose agents rely on folders

| Version | Folder scope | What the user sees |
|---|---|---|
| rc.3 vault, upgraded to 2.0.0 | `scope` (field absent) | agents keep working; `whoami` warns (A-11); Settings → Agents offers "Connect each project with a token" |
| new 2.0.0 vault | `recognise` | `agent connect` produces per-project entries; a token-less agent sees Global / `list` and is told how to connect |
| 2.1 | decided by a later ADR (§13 Q-1) | — |

## 4. Part (b) — the owner login is bound to the process that asked for it

### 4.1 What "bound" can mean — analysis

The main case: the owner runs `eval "$(credmgr unlock)"` in a terminal, later starts a coding agent in that terminal,
and the agent inherits `CREDMGR_TOKEN` — Admin over every project. Second case: any process of the same account reads
the variable from another process (`KERN_PROCARGS2` on macOS, `/proc/<pid>/environ` on Linux) and uses it from
anywhere.

| Option | Resists | Does not resist | Scripts / CI | Desktop (ADR-057) | Failure modes |
|---|---|---|---|---|---|
| 1. Peer pid + start time (the minting process only) | every copy of the string, the inheriting agent included | nothing about the minting process itself | breaks every multi-command use (each `credmgr` call is a new process; the e2e scripts mint in one process and use in siblings) | works unchanged (one long-lived process) | none beyond unusability for the CLI |
| 2. Process-tree ancestry (`proc_pidinfo` parent links + start times; the audit token's pid version at connect) | use from another terminal, a launchd job, cron, a double-forked or detached process | an agent started inside the tree | works when the tree root outlives the commands | works | a root that exits early (a `$( … )` subshell) kills the login; unreadable table → refuse |
| 3. Session id / controlling terminal | use from another terminal tab or a daemon | an agent started in the same terminal; agents that type into the user's terminal | works for terminal scripts; tty-less contexts need care | n/a | tmux panes are separate sessions (fine); a session leader of pid 1 must never be an anchor |
| 4. A child-only handle instead of an environment variable (`credmgr session -- cmd`) | a token left in a long-lived login shell; readers of *other* processes' environments only partly (the child's environment is still readable) | an agent the owner starts *as* or *inside* the child | explicit and scriptable | n/a | the child must be the thing that needs the login |
| 5. Presence (Touch ID) on first use from a new process tree | the inheriting agent, *if* the person notices the prompt naming it | habituation; same-account malware that waits for an approved process | CI has no sensor | the app is its own tree: no prompt | names in the dialog come from the process table (a hint, K-21) |

None alone is enough: (1) is unusable for scripts, (2)–(4) do not stop the agent started in the tree, (5) alone is a
prompt on every command. The recommendation combines them so that the hard checks are (1)/(2) and the prompt is
spent only on the one case they cannot decide.

### 4.2 Recommended design

**Every login carries a binding to a process (`ProcRef` = pid + start time, `28_IPC_AND_PEER_IDENTITY.md §6.1`). The
broker honours it only from that process — or, for the two explicit CLI forms, from its descendants — while that
process lives; and a descendant path that passes through a program other than a shell or `credmgr` needs a fresh
presence proof for that program.** Fallback, wherever the process table cannot be read (the Mac App Store sandbox if
it denies the reads, Linux with a restricted `/proc`, Windows until 2.1): only the strict form `self` can be minted,
so the CLI works one command per login and the desktop app is unaffected.

**Short-lived owner token — considered and decided.** A short absolute lifetime does not stop the main case (the agent
uses the inherited token within minutes) and adds a renewal step to every script. It is therefore **not** the fallback.
It is used as a backstop on the one weak form: a `terminal` binding (§4.3 B-1) has an absolute life of **8 hours** and
is not renewable (run `credmgr unlock --export` again; with Touch ID that is one touch). `self` and `wrapper` bindings
live as long as their anchor process. The existing idle expiry (ADR-065, `vault_idle_seconds`, 15 minutes) and the
end at lock apply to all three, unchanged.

### 4.3 Rules the broker enforces

**Minting.**

- **B-1.** `vault.unlock`, `vault.gate_verify` and `vault.recover` accept `params.bind`:
  - `"self"` (default when absent): anchor = the minting peer; honoured only from that exact process.
  - `"wrapper"`: anchor = the minting peer; honoured from its descendants; the anchor's direct child on the path is
    pre-approved (it is the command the owner named, §4.4).
  - `"terminal"`: anchor = the minting peer's session leader (`ProcessTable::session_leader`); honoured from its
    descendants; nothing pre-approved; absolute life 8 h. Refused (`malformed_request`, "this process has no terminal
    session to bind to; use `credmgr session`") when the leader is unreadable, has pid ≤ 1, belongs to another owner,
    is not a shell by B-5's `/etc/shells` rule (so an agent that is its own session leader cannot anchor a
    `terminal` login to itself), or is the minting peer's own pid with no descendants possible. Refused when `vault.loginBinding` is `strict`
    (B-9).
  The binding is computed **before** any key work; a binding that cannot be computed (no start time for the anchor,
  table unreadable for `wrapper`/`terminal`) refuses the request with `malformed_request` and leaves the vault as it
  was. `params.login: false` unlocks without minting (additive): the answer is `{locked: false}` with no `token`.
  A minted answer carries `binding: "<kind>"` (additive). A 2.0.0 CLI that asked for a binding and gets an answer
  with a `token` but no `binding` is talking to an older broker: it prints *"this broker does not bind logins; the
  login below works from any process that holds it"* instead of the B-1 sentence of §4.4, so it never claims a
  protection the broker does not give. (Whether an rc.3 broker ignores unknown params such as `login` and `bind`, or
  refuses them, is **unverified — check before building**; either way it mints an unbound login or refuses.)
- **B-2.** The binding is stored with the login in memory: `Binding { kind, anchor: ProcRef, anchor_exe: PathBuf,
  minted_at }`, where `anchor_exe` is the anchor's `exe_path` at mint. It is never returned (beyond its kind, B-1),
  never written to disk, and named in audit records only by kind and anchor pid.

**Use** — in `scope::resolve_scope_at`, step 1 (§2.1), after the login is found and before the ADR-174 folder check;
agent tokens are not affected.

- **B-3. Anchor alive and unchanged.** `table.start_of(anchor.pid) == Some(anchor.start)` **and**
  `table.exe_path(anchor) == Some(anchor_exe)`, else the login is revoked now (as if its idle clock ran out) and the
  request answers `session_expired`. The second half closes `exec`: a terminal's shell that runs `exec <agent>` keeps
  its pid and start time but changes its executable, which ends the login. The 30-second auto-lock tick
  (`server.rs:956`) also revokes logins whose anchor is gone or changed.
- **B-4. On the path.** `self`: `peer.proc_ref() == Some(anchor)`. `wrapper`/`terminal`: walking parents from the peer
  (at most 64 steps, every step start-time checked, every step owned by the broker's owner) reaches the anchor. A walk
  that ends first — pid ≤ 1, a subreaper, a vanished or reused pid, another owner, the step cap — fails. A peer that
  is the anchor itself reaches it in zero steps (so `credmgr session`'s own requests, and a `terminal` login presented
  by the session-leader shell, pass B-4 and leave B-5 nothing to check). Failure: the
  login is not honoured; the server answers `session_expired` (the ADR-068 path: a presented token that names no
  scope); audit `anomaly.login_outside_its_process` with the session's public id, the binding kind, the peer pid and
  the who-asked text of `describe` **without the folder**. The login itself is not revoked (its holder still works).
- **B-5. Allowed programs on the path.** For `wrapper` and `terminal`, the peer and every process strictly between the
  peer and the anchor must each be one of:
  - **a shell**: its `ProcessTable::exe_path` is listed in `/etc/shells` (root-owned on macOS and Linux; read once at
    broker start). A basename match is **not** enough: any process can be a file named `zsh` (review 2026-11-27). A
    shell installed elsewhere and not listed there is treated as a program (B-6 asks once per process);
  - **a trusted `credmgr`**: its `exe_path` equals the `credmgr` in the broker's own executable directory or the
    bundle's `Contents/MacOS/credmgr` (a debug build also accepts `CREDMGR_CLI_PATH`). As the **peer**, a trusted
    `credmgr` passes whatever its subcommand: `credmgr run`'s own request and `credmgr session`'s own requests pass
    like any other `credmgr` invocation, and `credmgr run` resolves its references under the login of its own caller
    (the `CREDMGR_TOKEN` it inherited), honoured only if the processes above it pass this rule. Above the peer, a
    trusted `credmgr` passes unless it is a `credmgr run` process (next paragraph);
  - the pre-approved child (B-1 `wrapper`); or
  - approved under B-6, **or a descendant of a process approved under B-6** (approving a program approves what it
    starts: it could do the same work itself).

  **The `credmgr run` barrier.** A trusted `credmgr` process whose `arg1` is `run` and that lies strictly between the
  peer and the anchor is a **barrier**: the walk fails (B-4), whatever lies above it and whatever was approved under
  B-6. The barrier applies to processes **below** a `credmgr run` process — its children and their descendants — and
  not to `credmgr run`'s own request: nothing started by `credmgr run` has standing for an owner login, even a shell.
  A `credmgr` process above the peer whose argv cannot be read (no `arg1`) counts as `run`: a barrier (fail closed).
  Coordination with `33_USE_WITHOUT_REVEAL.md` (RUN-6, RUN-7).

  The peer is included in the check: a program other than a shell or a trusted `credmgr` that speaks to the socket
  itself is a program on the path.
- **B-6. Presence for any other program.** If the topmost (closest to the anchor) disallowed process P has no
  approval, the request answers **`presence_required`** (existing wire code; `operation` = the requested op) and is
  audited as `anomaly.login_through_unapproved_program` naming P's executable name and pid. The client's existing
  presence flow (`crates/cli/src/main.rs`, the `presence_required` arm after `:772`) asks `presence.challenge`, whose
  Touch ID sentence the broker writes as *"Allow ‹P name› (pid ‹n›, ‹P's full path, home shown as ~›) ← ‹chain› to
  use your CredMgr login until it exits?"*, and retries with the proof. The full path is shown because the name is
  the program's own choice (AR-9): `/tmp/zsh` reads differently from `zsh`. A valid proof records the approval `(session public id, P's ProcRef)` until P
  exits, the login ends or the vault locks (in memory, at most 16 per login), audited as `session.program_allowed`.
  `presence.challenge` itself is answered under a pending B-6 (it is the way out); nothing else is. Without an enrolled
  presence key the request stays refused and the remedy says "start ‹P name› with `credmgr session -- ‹command›`".
- **B-7. ADR-174 is unchanged after B-3…B-6** (A-13): a project login must pass both.
- **B-8. Unaffected:** token-less requests (the passive polls of ADR-090/ADR-175, folder scope), agent tokens, and the
  `TOKENLESS_OK_OPS` (`server.rs:583-593`), which answer for a login that B-4 refuses exactly as for a dead one.
- **B-9. Setting `vault.loginBinding`**: `standard` (all three kinds) or `strict` (`self` and `wrapper` only; no
  `--export`). Default `standard`. `strict` → `standard` is the weaker direction (ADR-155: an agent's request waits for
  the owner).

**Children of `credmgr run` (coordination with `33_USE_WITHOUT_REVEAL.md`).** A process started by `credmgr run`
inherits **nothing** of an owner login: `credmgr run` removes `CREDMGR_TOKEN` from the child's environment, and
independently the broker gives such a child no standing — a `credmgr run` process is a barrier for every binding
kind (B-5), so a login string the child obtains anyway (for example by reading its parent's environment) is refused
with `session_expired` even when the child is itself a shell, which the first draft's rule would have let through.
The barrier applies to processes below `credmgr run`, not to `credmgr run`'s own request: `run` as the peer passes
as a trusted `credmgr` (B-5), so `credmgr session -- credmgr run -- cmd` and `credmgr run` typed at a shell prompt in
a bound terminal work. `33_USE_WITHOUT_REVEAL.md` owns what `credmgr run` puts into the child; this document only
fixes that an owner login is not part of it. **A child of `credmgr session`** is the opposite case by design: it holds
the `wrapper` login in its environment, its direct child is pre-approved, its shells pass, and any other program below
it meets B-6.

**The desktop app.** It mints with `bind: "self"`: every call comes from the app process itself, so B-4 holds and B-5
has nothing to check. ADR-057's custody (bearer only in Rust, the page never sees it) is unchanged. A child the app
starts (`credmgr restore`, the presence helper) gets no login, as today (`restore.rs:99`).

### 4.4 CLI surface

Naming: `credmgr run` belongs to `33_USE_WITHOUT_REVEAL.md` (secrets into a child). The owner-login wrapper defined
here is **`credmgr session`**; this document defines no semantics of `credmgr run`.

```
credmgr unlock [--touch-id]                 unlock the vault; mints no login (bind/login: false)
credmgr unlock [--touch-id] --export        the eval idiom: prints export CREDMGR_TOKEN=… bound "terminal" (8 h)
credmgr session [--touch-id] [--] [cmd …]   unlock if needed, mint bound "wrapper", run cmd (default $SHELL)
                                            with CREDMGR_TOKEN and CREDMGR_SESSION=<public id> in its environment
                                            only; forward SIGINT/SIGTERM/SIGHUP; exit with cmd's status
                                            (128+signal if it was killed); the login ends when this process exits
```

Exact output of `credmgr unlock` (2.0.0), stdout then stderr:

```
locked: false
# The vault is unlocked. No login was printed: since 2.0.0 `credmgr unlock` does not export CREDMGR_TOKEN.
# For owner commands run them in a session:  credmgr session -- <command>   (or `credmgr session` for a shell)
# To keep the old idiom in this terminal:    eval "$(credmgr unlock --export)"
```

`credmgr unlock --export`:

```
locked: false
export CREDMGR_TOKEN=cmt_…
# This login works only in this terminal session, for at most 8 hours, and a program other than a shell that tries to
# use it - an AI agent you start here included - needs your Touch ID first. It ends when the terminal closes or the
# vault locks.
```

`credmgr gate verify` follows the same rule with the same flags. `credmgr mcp` is unchanged: it never reads
`CREDMGR_TOKEN`.

### 4.5 Migration for existing scripts

- **M-1.** `eval "$(credmgr unlock …)"` in rc.3 scripts prints no token in 2.0.0. **Compatibility switch:** with
  `CREDMGR_LEGACY_UNLOCK=1` in the environment, plain `credmgr unlock` behaves as `--export` and prints on stderr:
  `credmgr: CREDMGR_LEGACY_UNLOCK=1 is deprecated and is removed in 3.0.0; use "credmgr unlock --export" or "credmgr session -- <command>". The login below works only in this terminal session.`
  Honoured through every 2.x release; removed in 3.0.0 (ADR-189 rule 4). It is **not** a bypass: it changes only what plain `credmgr unlock`
  prints; the login is `terminal`-bound with every rule of §4.3, and with `vault.loginBinding = strict` the broker
  refuses the `terminal` kind, so the variable then fails exactly as `--export` does.
- **M-2.** A script that mints in a `$( … )` subshell and uses the token in later commands works with `--export`
  (the anchor is the terminal's session leader, not the subshell) as long as every program between `credmgr` and the
  leader is a shell. Scripts run from CI or from a launchd job, where a non-shell (a runner agent) sits on the path,
  move to `credmgr session -- ./script.sh`.
- **M-3.** The repository's own scripts change in the same commit: `scripts/e2e-journey.sh`, `e2e-fields.sh` and
  `e2e-presence.sh` run under `credmgr session --` (their `login()` helpers go). `scripts/endpoint-matrix.py` speaks the
  socket from one Python process, so its logins are `self`-bound to that process and need no change.
- **M-4.** An rc.3 `credmgr` against a 2.0.0 broker sends no `bind`, so its exported login is `self`-bound to the
  `credmgr unlock` process, which has exited: the next command answers `session_expired`. The app bundles matching
  binaries; the release notes say to replace any other `credmgr` on `PATH`.

## 5. Per-OS status

| Rule | macOS | Linux | Windows |
|---|---|---|---|
| Agent tokens (ADR-164, memory-only) | `built` | `built` (compiles; same code) | — |
| Durable tokens, 30 d / 180 d, token file, `mcp --agent`, per-project entries | `planned` (2.0.0) | `planned` (2.1) | `planned` (2.1) |
| `vault.folderScope` and the fallback | `planned` (2.0.0) | `planned` (2.1) | not applicable (no cwd) |
| Project-login folder rule (ADR-174 item 4) | `built` | `built` (compiles) | never minted (A-14) |
| Login binding B-1…B-9 | `planned` (2.0.0) | `planned` (2.1; `/proc` stat fields 4, 6, 22, `/proc/<pid>/exe`) | `planned` (2.1; Toolhelp parent links + `GetProcessTimes`; no session id, so no `terminal` kind) |
| Presence for a program on the path (B-6) | `planned` (2.0.0; Secure Enclave) | `planned` (2.1; presence mechanism undecided) | `planned` (2.1; Windows Hello) |
| Fallback (`self` only) when the table cannot be read | `planned` (2.0.0; the Mac App Store edition if its sandbox denies the reads) | `planned` | `planned` |

## 6. Security analysis

### 6.1 Threat-model deltas (to paste into `05_THREAT_MODEL.md`)

For **§4 (attack → control matrix)**, replace the row "Malware as the user, vault unlocked" and add four rows:

| Attack | V1 outcome | V2 control | V2 outcome | Status · evidence |
|---|---|---|---|---|
| An agent started from a terminal where the owner exported a login inherits `CREDMGR_TOKEN` | everything | The login is bound to the terminal's session leader (`--export`) or to a `credmgr session` wrapper; a program other than a shell or `credmgr` on the path between the requester and that anchor needs a fresh presence proof naming it (`30_TOKENS_AND_AGENT_SCOPE.md` B-5, B-6) | A Touch ID prompt names the agent; refused if declined or if no presence key exists | `planned` — I-38 |
| A login string copied to another terminal, a launchd job, cron, or a detached process | everything | The binding's anchor must be the requester or its ancestor, start time checked at every step | `session_expired`, `anomaly.login_outside_its_process` | `planned` — I-37 |
| A same-account process reads the login from another process's environment and uses it from inside the anchor's tree, through an approved program | everything | — | **Not stopped** (A6) | accepted, AR-7 |
| An agent token file or MCP entry read by another project's agent | n/a | The entry carries only the public id; the token file is `0600` but readable by any same-account process; presented (by `credmgr mcp --agent`, `credmgr run --agent` or directly) from a folder registered to another project it is refused (A-15) | The reader gets one node's reach from outside that other project's folders, the same bound as one registered folder (AR-5) | accepted, AR-8; refusal `planned` — I-39e |
| Malware as the user, vault unlocked | everything | With `vault.folderScope = recognise` (new vaults) a `chdir` into a project folder gives Global / `list`; with `scope` (vaults made before 2.0.0) it gives that node's `agentAccess` capabilities; a token-less caller never gets more | Not stopped for agent tokens it can read (AR-8) | `planned` — I-35 |

For **§5 point 4**, replace "A leaked login token is the exception …" with: *A leaked login is bound to the process
tree it was minted in (or, for the desktop app and one-shot logins, to one process): outside that tree it is refused,
and inside it any program other than a shell or `credmgr` must first be approved with a presence proof.*

For **§7**, amend **AR-5**: *Working-directory-derived scope is spoofable by `chdir`. Since 2.0.0 it applies only while
`vault.folderScope` is `scope` (the value of vaults created before 2.0.0); otherwise the folder only recognises an
agent and narrows a project login, and never widens a caller's reach.* Add:

- **AR-7 — Same-account code can use an exported login from inside its tree.** Bound: needs code execution as the owner
  and a path to the anchor through shells, `credmgr` or a program the owner approved with a presence proof; the
  login still ends with its anchor, at lock, after 15 idle minutes and, for `--export`, after 8 hours. Owner: CredMgr
  agent. Resolution: none for 2.0.0; a trusted-UI path (logins only through the desktop app) would close it.
- **AR-8 — An agent token readable on disk.** Bound: one node, the capabilities on the token cut to the node's ceiling,
  ≤ 180 days, revocable at once, audited by public id; a copied vault folder holds only hashes. Owner: CredMgr agent.
  Resolution: a token sealed to the Secure Enclave and released per client is a later design.
- **AR-9 — The presence prompt is a hint.** The program named in B-6's sentence comes from the process table (as in
  K-21). Bound: the named program is the topmost non-shell process on the path, which a process below it cannot
  remove without detaching — and detaching breaks B-4. Owner: the user at the dialog.

### 6.2 What these rules do not do

They do not stop code running as the owner that waits for an approved program and injects into it (A6); they do not
make the inherited-environment case a hard refusal on platforms without presence (B-6 refuses there instead, which is
stricter); they do not protect a login typed into the user's own terminal by an agent that drives that terminal
(an agent that sends keystrokes to the shell is, to the broker, the shell) — the `--export` warning line and
`vault.loginBinding = strict` are the answers there.

**Probes run in review (2026-11-27), and where each ends:**

| Probe | Outcome |
|---|---|
| pid reuse | start time compared at every step (28 §6.1); Linux tick resolution is a 2.1 residual |
| a helper the agent starts, named `zsh` | not a shell (B-5 uses `/etc/shells` full paths); and the agent itself is still on the path above it, so B-6 names the agent |
| the terminal's shell runs `exec <agent>` | the anchor's executable changed: login revoked (B-3) |
| terminal closed; process re-parented to launchd | anchor gone: login revoked (B-3); a detached process cannot reach the anchor (B-4) |
| tmux / screen | a login exported **inside** a pane anchors to that pane's shell and works there; one exported in the outer terminal before starting the server is inherited by a server whose parent is launchd, so it is refused in every pane (fails closed; the message says to export inside the pane) |
| ssh into the Mac | a login minted in one session does not reach another; B-6's Touch ID dialog appears on the Mac's own screen, not to the remote user |
| the 8-hour `--export` form | bounded by the anchor's life, the idle timer, the lock and 8 hours; inside the tree only shells pass |
| `CREDMGR_LEGACY_UNLOCK=1` | not a bypass (M-1) |
| the program name in the B-6 dialog | chosen by the program; the dialog now also shows its full path; still a hint (AR-9) |
| K-6 under every identity row | holds: a project login is minted only from inside a registered folder and is checked against the folder at every use whatever `vault.folderScope` says (it only narrows); with `recognise` a token-less folder caller gets Global/`list`; on Windows no project login exists (A-14). Pinned by I-39 (§8) |
| a child of `credmgr run` | barrier (B-5); I-38e. `credmgr run`'s own request is not below the barrier and passes as a trusted `credmgr`; I-38h |

## 7. Compatibility and migration — summary

| Who | 2.0.0 | 2.0.x | 2.1 |
|---|---|---|---|
| Agent set up with the global entry and folders | works (`scope`), warned | works, warned | per Q-1 |
| Agent with `CREDMGR_AGENT_TOKEN` in its config | works; its token now survives restarts if issued on 2.0.0 (an rc.3 memory-only token dies at the upgrade restart, as before) | works | works |
| Script using `eval "$(credmgr unlock)"` | prints no token; `CREDMGR_LEGACY_UNLOCK=1` or `--export` | same | switch removed |
| Desktop app | unchanged | unchanged | unchanged |

## 8. Test plan

Isolation tests continue the numbering after I-32. The foundation documents own I-33…I-39
(`28_IPC_AND_PEER_IDENTITY.md` takes I-33, this document I-34…I-39); the product-set documents 33–35 own I-40…I-49.
I-26 stays unused and I-31 (in `isolation.rs`, missing from `13_TEST_PLAN.md §4`) is unchanged. They drive
`handle_request` in-process with a fake `ProcessTable` (`28_IPC_AND_PEER_IDENTITY.md §6.1`), so a process tree is a
fixture, not a spawned shell.

| ID / name | Claim | File | Gate |
|---|---|---|---|
| **I-34** `i34a_a_durable_agent_token_survives_a_restart_and_still_reaches_only_its_node`, `i34b_a_revoked_token_stays_refused_after_a_restart_and_is_audited_by_name`, `i34c_before_the_first_unlock_a_token_answers_vault_locked_never_session_expired_or_folder_scope` | A-2, A-4, A-5 | `crates/brokerd/tests/isolation.rs` | isolation suite (every push) |
| **I-35** `i35a_with_recognise_a_folder_gives_global_list_only`, `i35b_with_recognise_a_folder_caller_is_still_refused_the_touch_id_unlock`, `i35c_an_agent_asking_for_scope_files_a_request` | A-10, A-0 (i) | `isolation.rs` | isolation suite |
| **I-36** `i36_a_token_that_is_expired_or_older_than_a_moved_back_clock_is_refused` | A-3 | `isolation.rs` | isolation suite |
| **I-37** `i37a_a_self_login_is_refused_from_any_other_process`, `i37b_a_terminal_login_is_refused_outside_its_session_tree_and_after_a_detach`, `i37c_a_login_dies_with_its_anchor`, `i37d_a_project_login_inside_its_folder_but_outside_its_process_tree_is_refused` | B-3, B-4, B-7 | `isolation.rs` | isolation suite |
| **I-38** `i38a_a_program_between_requester_and_anchor_needs_presence`, `i38b_an_approval_lasts_for_that_process_only`, `i38c_the_wrapper_child_is_preapproved_and_its_children_are_not`, `i38d_without_a_presence_key_the_request_stays_refused`, `i38e_a_child_of_credmgr_run_has_no_standing`, `i38h_credmgr_run_and_credmgr_session_requests_of_their_own_pass` (the trusted `credmgr run` peer passes; a shell or any process below it fails, and a `credmgr` above the peer with an unreadable argv fails) | B-4, B-5, B-6, the `credmgr run` barrier | `isolation.rs` | isolation suite |
| **I-39** `i39a_k6_holds_for_every_binding_kind`, `i39b_k6_holds_under_scope_and_recognise`, `i39c_a_project_login_with_no_readable_cwd_is_refused`, `i39d_a_session_minted_in_a_project_folder_is_a_project_login`, `i39e_an_agent_token_from_another_projects_folder_is_refused` (A-15 1–6: `node_access_denied` and the anomaly with `decision: "deny"` under both `vault.folderScope` values; honoured with an unreadable cwd, outside every folder and in another folder of its own project) | A-13, A-15, B-7, the K-6 invariant of §3.6 (promoted from the workspace suite to the isolation suite: it is the one rule this document must not break) | `isolation.rs` | isolation suite |
| `i38f_a_file_named_like_a_shell_is_not_a_shell`, `i38g_exec_in_the_anchor_revokes_the_login` | B-5 (`/etc/shells`), B-3 (`anchor_exe`) | `isolation.rs` (inside I-38) | isolation suite |
| `the_binding_is_computed_before_any_key_work` (a refused `bind` leaves the vault locked) | B-1 | `crates/brokerd/tests/login_binding.rs` | workspace suite |
| `unlock_with_login_false_mints_nothing` | B-1 | `login_binding.rs` | workspace suite |
| `the_desktop_login_still_never_reaches_the_page` (existing sweep, re-run with `bind: "self"`) | §4.3 desktop | `apps/desktop/src-tauri/tests/bridge_ops.rs` | shell suite |
| `mcp_agent_flag_reads_only_its_token_file`, `mcp_refuses_a_missing_file_a_login_or_both_sources` | A-7 | `crates/mcp/src/transport.rs`, `crates/cli/tests/mcp_integration.rs` | workspace suite |
| `run_agent_flag_follows_the_mcp_agent_rules` (missing, malformed, `cmt_`, git-tree file and `--agent` with `CREDMGR_AGENT_TOKEN` each exit 125; `CREDMGR_TOKEN` not presented; shared with doc 33) | A-7a | `crates/cli/tests/run.rs` | workspace suite |
| `connect_never_writes_a_bearer_into_a_config_or_a_git_tree` | A-6, A-8 | `crates/cli/tests/agent_connect.rs` | workspace suite |
| `credmgr_run_removes_credmgr_token_from_the_child` (shared with doc 33) | §4.3 | `crates/cli/tests/run.rs` | workspace suite |

**Endpoint-matrix rows** (`scripts/endpoint-matrix.py`): `vault.unlock {login:false}` → no `token`;
`vault.unlock {bind:"self"}` then a request presented by a spawned helper process → `session_expired`;
`vault.unlock {bind:"bogus"}` → `malformed_request`; `agent.token_issue {expiresIn: 15552000}` accepted and
`15552001` refused (behind `presence_required` on this transport, as today); `agent.token_status` rows carry
`durable: true`; `settings.get vault.folderScope` and `vault.loginBinding` answer their defaults.

**e2e journey steps** (`scripts/e2e-journey.sh`, `e2e-presence.sh` where a presence key can be enrolled — debug
builds honour `CREDMGR_PRESENCE_HELPER`, K-23 (a)): (1) `credmgr unlock` prints no `export` line; (2)
`credmgr session -- sh -c 'credmgr status'` works and the login is dead after the session exits; (3) a login exported
with `--export` and presented from `setsid`-detached process is refused; (4) issue an agent token, restart `credmgrd`,
unlock, and `credmgr mcp --agent a_…` still lists its node; (5) revoke, restart, refused.

## 9. Work breakdown

| Item | Register | Size | Blocks / needs |
|---|---|---|---|
| Durable agent tokens (registry field, persisted ops, lifetimes, A-4) | X07 | M | needs `31_FORMAT_VERSIONING_AND_UPGRADE.md`'s registry version rule |
| Token file, `mcp --agent`, `agent connect --project`, per-client entries (CLI and app) | X07 | M | needs `credmgr-paths` (X04) |
| `vault.folderScope`, warning, init default | X07 | S | — |
| Process table in `credmgr-ipc` with start times (`28_IPC_AND_PEER_IDENTITY.md §6.1`) | X03 | S (part of X03) | blocks X08 |
| Login binding B-1…B-9 in the broker | X08 | M | needs X03 |
| `credmgr unlock` / `--export` / `credmgr session`, compatibility switch, scripts | X08 | S | blocks R22 (release) |
| Tests I-34…I-39 and the rows above | X07, X08 | M | — |
| Corpus corrections (§11) | M07 | S | in the same change |

**Sizes against the register (review 2026-11-27).** X07 here is M + M + S plus its share of the tests ≈ **M–L**, against
the register's S–M; X08 is M + S plus tests ≈ **M**, against the register's L (the process table it needs is counted
in X03). Together they match the register's total (S–M + L ≈ M–L + M), but X07 is the one that grew. **Minimal
variant of X07 for 2.0.0**, if the operator wants it smaller: durable tokens, `credmgr mcp --agent`, the token file and
`agent connect --project` for Claude Code and Cursor only (the two project-scoped clients), with `vault.folderScope`;
VS Code, Claude Desktop, Windsurf and the app's Settings → Agents flow move to 2.0.x. It saves about one session.

## 10. Open questions for the operator

- **Q-0. From 2.0.0, should `credmgr unlock` stop printing a login, with `credmgr session -- <command>` and
  `credmgr unlock --export` as the two ways to get one?** (A decision the first draft made without asking.) Today
  `eval "$(credmgr unlock)"` hands a login to everything started later in that terminal, coding agents included.
  Recommended: **yes**, with `CREDMGR_LEGACY_UNLOCK=1` keeping the old output through 2.0.x. Cost: every script that
  uses the eval idiom changes once (the repository's own three scripts change in the same commit). If no: plain
  `credmgr unlock` keeps printing a login, now `terminal`-bound (same protection as `--export`), and `--export`
  becomes an alias.
- **Q-1. Remove the folder-scope fallback (`scope`) in 2.1?** Recommended: **yes, with 2.0.x's warning as notice** —
  every agent that can hold a token should. If no: AR-5 stays an accepted risk for upgraded vaults indefinitely and
  Linux 2.1 inherits it.
- **Q-2. Keep `credmgr unlock --export` after 2.1?** Recommended: **yes, bound as `terminal`**, because it is the only
  form that fits existing shell habits and B-5/B-6 neutralise the inheriting agent on macOS. If no: `vault.loginBinding`
  loses its `standard` value and every owner use from a shell goes through `credmgr session`.
- **Q-3. Agent-token lifetime: 30 days default, 180 maximum, at most 256 live?** Recommended as stated: long enough
  that per-project entries are not re-made monthly by force, short enough that a forgotten token dies. If shorter
  (ADR-164's 7 days): per-project setups need a renewal path (`agent connect` re-issuing), which this document does not
  specify — add about half a session.
- **Q-4. Which programs count as a shell?** Recommended: **exactly those listed in `/etc/shells`** (B-5) — a shell
  installed elsewhere (for example by Homebrew, unless you added it there) asks for Touch ID once per process. If
  answered "by name, as drafted": an agent that runs a copy of any program named `zsh` passes without a prompt.
- **Q-5. Build X07 in full for 2.0.0, or the minimal variant of §9** (Claude Code and Cursor only; the other clients
  and the app's flow in 2.0.x)? Recommended: **in full**, because the app is how most owners will connect an agent.
  The minimal variant saves about one agent session.
- **Q-6. Refuse an agent token presented from a folder registered to another project (A-15)**, rather than only
  record it as ADR-164's review decided (P2-10)? (Asked by `33_USE_WITHOUT_REVEAL.md` Q-6; decided here because it
  changes every op.) Recommended: **yes, refuse** with `node_access_denied`; the token still works from its own
  project's folders, from outside every registered folder and where cwd cannot be read. Cost: an agent working across
  two project folders with one token breaks and must be connected per project. If no: A-15 is dropped, the request
  proceeds with the anomaly as today, and I-39e asserts that instead.

## 11. Corpus sections that become wrong when this is built

| Document | Section | What changes |
|---|---|---|
| `02_ARCHITECTURE.md` | §3 | cwd is no longer "directly authoritative" unless `vault.folderScope = scope`; logins are bound |
| `05_THREAT_MODEL.md` | §4, §5, §7 | the deltas of §6.1 |
| `06_ACCESS_GRAPH.md` | §4 | step 1 gains the binding check; step 2 depends on `vault.folderScope`; agent tokens are durable |
| `10_API_AND_MCP.md` | §1.4 | the cwd invariant row and the login rows |
| `10_API_AND_MCP.md` | §2.1 | `credmgr unlock`, `--export`, `credmgr session`, `agent connect --project`, `mcp --agent` |
| `10_API_AND_MCP.md` | §3.4 | registration: per-project entry first, global entry as fallback |
| `10_API_AND_MCP.md` | §4.2e | agent-token lifetimes, durability, `durable` field |
| `16_CROSS_PLATFORM.md` | §5.2, §5.3 | cwd's role; Windows relies on tokens and binding, not session tokens alone |
| `17_AIRLOCK_AND_LLM.md` | §3, §4.1, §5.2 | the wired-agent walk-through, Connect, the prompt's "Where you are" |
| `03_DATA_MODEL.md` | §2 | the registry gains `agentTokens` and `agentTokenTombstones` |
| `13_TEST_PLAN.md` | §4 | I-34…I-39 (and I-31, which is in `isolation.rs:2767-2937` (`i31a`…`i31c`) but missing from the plan) |
| `18_ENDPOINT_INDEX.md` | §1.7 | agent rows: durability and lifetimes |
| `14_DECISIONS.md` | ADR-020 | superseded (§3.5 text) |
| `14_DECISIONS.md` | ADR-164 | decisions 4 and 6 amended (A-2, A-3); decision 13's clipboard path no longer used by `agent connect`; review decision P2-10 superseded (A-15) |
| `10_API_AND_MCP.md` | §4.2e | a token presented from another project's folder is refused, no longer "still works" (A-15) |
| `13_TEST_PLAN.md` | §4 | I-30f's "still reaches only its own node" becomes a refusal from another project's folder (A-15, I-39e) |
| `14_DECISIONS.md` | ADR-056, ADR-065 | logins carry a binding; `credmgr unlock` mints none by default |
| `PHASE8_AUDIT_REPORT.md` | K-6, K-21 | K-6's resolution gains the binding; K-21 notes that recognition is only a hint where `recognise` applies |
| `LLM_KB.md` | (generated) | the two new settings |
| `SECURITY.md` (repository root of `v2/`) | login guidance | `credmgr session` replaces the eval idiom |

## 12. Connections

| Document / ADR | Why it matters here |
|---|---|
| ADR-020 | the single global registration this document supersedes |
| ADR-056, ADR-057, ADR-065, ADR-068 | the login, its custody in the app, its idle expiry, the `session_expired` answer reused by B-4 |
| ADR-066 | folders bound to nodes — the fallback's source |
| ADR-090, ADR-175 | passive polls, untouched (B-8) |
| ADR-098, ADR-148 §P1-5 | presence proofs reused by B-6; agent recognition (K-21) kept as a hint |
| ADR-142, ADR-141 | how another application's file is written; the pure config renderer gains the `--agent` form |
| ADR-155 | the two new settings and their weaker directions |
| ADR-164 | agent tokens, amended (durability, lifetimes) |
| ADR-174 item 4 | the project-login folder rule, kept (§3.6) |
| ADR-176, ADR-177 | why both changes land before 2.0.0 |
| `28_IPC_AND_PEER_IDENTITY.md` | `PeerIdentity`, `ProcRef`, `ProcessTable`, the per-OS process-tree root |
| `33_USE_WITHOUT_REVEAL.md` | `credmgr run`; its children carry no owner login (§4.3) |
| `31_FORMAT_VERSIONING_AND_UPGRADE.md` | the registry change of A-2 |
| `06_ACCESS_GRAPH.md §4` | the resolution order this document changes |
| `05_THREAT_MODEL.md §5` | where scope resolution stops — revised by §6.1 |

## 13. Source

`crates/brokerd/src/{scope.rs, token.rs, server.rs, state.rs, ops.rs (vault.unlock, mint_session_token,
project_login_node, is_identified_agent, PERSISTED_OPS), ops/agent_tokens.rs, peer.rs, main.rs}`;
`crates/brokerd/tests/{adr174_k6.rs, isolation.rs (I-30…I-32 names)}`; `crates/cli/src/{main.rs (unlock, call_audited,
help), agent.rs, agent_tokens.rs}`; `crates/mcp/src/transport.rs`; `crates/core/src/agentcfg.rs`;
`apps/desktop/src-tauri/src/restore.rs`; `scripts/{e2e-journey.sh, e2e-fields.sh, e2e-presence.sh,
endpoint-matrix.py}` (headers and login helpers); `docs/{02_ARCHITECTURE.md §3, 05_THREAT_MODEL.md §2–§7,
06_ACCESS_GRAPH.md §4, 10_API_AND_MCP.md §1.4 and §3.4, 13_TEST_PLAN.md §4, 16_CROSS_PLATFORM.md §5,
PHASE8_AUDIT_REPORT.md K-21}`; `14_DECISIONS.md` ADR-020, ADR-057, ADR-090, ADR-147, ADR-153, ADR-155, ADR-164 (with
addendum and ADR-174 amendment), ADR-174, ADR-175, ADR-176, ADR-177; `OPEN_WORK_REGISTER.md` rows X03, X07, X08,
M07 and section B. No code was built or run for this document.

## Review record (2026-11-27)

| Challenged | Found | Changed |
|---|---|---|
| Citations (14 sampled at `97ae7d3`: `scope.rs:85`, `:101`, `:112`, `:136`, `:176`, `:239` (`is_some_and`); `token.rs:134-146`, `:152-163`; `ops.rs:2540`, `:2574`, `:2779`; `state.rs:759`; `server.rs:583-593`, `:712-714`; `main.rs:198-216`) | All hold (the memory-only module comment, the 24 h / 7 d / 60 s / 32 / 256 constants, `TOKENLESS_OK_OPS`, the dead-token rule) | none needed |
| B-5's shell allow-list by executable basename | Defeated by renaming: any file named `zsh` passed. The agent itself still sits on the path above its children, so the inherited-agent case was not open, but a hostile program that is its own session leader, or an agent that `exec`s, could pass | Shells by full path in `/etc/shells`; trusted `credmgr` by path; B-3 also compares the anchor's executable (closes `exec`); a `terminal` anchor must be a shell; Q-4 |
| Children of `credmgr run` and of `credmgr session` (contradiction e) | A child of `credmgr run` that is a shell and reads the login from its parent's environment passed B-5 | A `credmgr run` process is a barrier (via `ProcessTable::arg1`, fail closed); both cases now stated; I-38e covers it |
| Approval scope in B-6 | Unstated whether processes **below** an approved program need their own approval | Approval covers the approved program's descendants (it could do their work itself) |
| `CREDMGR_LEGACY_UNLOCK=1` as a permanent bypass | Not a bypass of binding, but undefined under `strict` | M-1: changes output only; `strict` refuses it |
| A 2.0.0 CLI against an older broker | The CLI would print "works only in this terminal session" for an unbound login | Minted answers carry `binding`; the CLI warns when it is missing; rc.3's handling of unknown params marked unverified |
| K-6 in every row, `recognise`, Windows | Holds; but its invariant test sat in the workspace suite, not the isolation suite | I-39 added (four functions); probe table in §6.2 |
| Agent tokens in the registry (contradiction f) | Not in 31's format inventory; no collision with 29's `keystore` record; a rollback could revive a revoked token | A-2 names format 3 and the epoch (29 R12 lists token ops); 31 §3.3 and F3 updated |
| `vault.folderScope` absent = `scope` | After the format-3 upgrade "absent" can only mean damage, and `scope` is the weaker value | The upgrade writes `scope` explicitly; absent in format 3 reads `recognise` |
| Isolation-test numbers (contradiction d) | 28 and 30 used I-33…I-38; 33 also used I-33…I-40 | Foundation owns I-33…I-39 (I-39 new here); 33–35 own I-40…I-49 |
| Sizes | X07 grew to M–L (register S–M); X08 is M (register L); the total is unchanged | §9 states it and gives a minimal X07 variant; Q-5 |
| Open questions | The draft decided, unasked, that `credmgr unlock` stops printing a login (a breaking change) | Q-0 added; Q-3 gains the token cap; Q-4 and Q-5 added |
| Reconciliation: B-5's `credmgr run` barrier (33 Q-9) | Read literally, B-5 included the peer and allowed only `credmgr` processes whose `arg1` is not `run`, so `credmgr run`'s own request under an owner login was refused | B-5: a trusted `credmgr` peer passes whatever its subcommand; the barrier is a `credmgr run` process strictly between peer and anchor (unreadable argv counts as one); B-4 states the zero-step walk (`credmgr session`'s own requests); §4.3 paragraph and §6.2 probe row in 33's words; I-38h |
| Reconciliation: `credmgr run --agent` (33 RUN-6) | 33 needs an agent connected per A-8 to use `credmgr run` from a shell that holds no token; 30 did not mention `run --agent` | A-7a: exactly A-7's rules (state-path file only, git-tree refusal, exit 125, no fall-back, ambiguity refused), audited as any request with that token; AR-8 kept; A-9 and the §8 row `run_agent_flag_follows_the_mcp_agent_rules` |
| Reconciliation: a token presented from another project's folder (33 Q-6) | ADR-164 P2-10 only records it; 33 recommends refusing | A-15 (six numbered clauses: `node_access_denied`, the existing anomaly with `decision: "deny"`, honoured with an unreadable cwd and within its own project, independent of `vault.folderScope`); A-0 (ii); §6.1 row; I-39e; §10 Q-6; §11 rows for ADR-164, `10_API_AND_MCP.md`, `13_TEST_PLAN.md` |
