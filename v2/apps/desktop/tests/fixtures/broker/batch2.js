/* FIXTURE BROKER - an entry's details, the search filters, the check-up and the rare project changes (ADR-193, ADR-194, ADR-195, register F35).
   Loaded late: it extends handlers the earlier files define.

   It answers the way the real broker does (crates/brokerd/src/ops/node_memory.rs, doctor_ops.rs, stable_ops.rs) for what a screen has to show:
     - entry.about_set changes only the keys given, "" or null clears, refuses unknown keys, long texts, an address that is not http(s) and a stale
       generation; a change of nothing writes nothing.  `S.aboutUnreadable = { atlas: true }` is a project whose details cannot be read;
     - search and entry.search take `tag`, `type`, `favourite` and `unused`; `S.usageUnknown` is a log that cannot say what is unused;
     - vault.doctor_scan also reports what a spec puts in `S.scanExtra` (whole findings), and one `undescribed` finding per project;
     - vault.doctor_apply answers the moves that put everything back;
     - install_check (the shell's) answers `S.install`, and its two repairs take their finding away;
     - a project's work folders, parent, key and own second factor. */
(function (B) {
  "use strict";
  var H = B.handlers;
  var E = B.examples;
  var OPEN = { locked: false };
  var GEN = function () { return B.S.generation.atlas || 1; };

  var baseReset = B.reset;
  B.reset = function (options) {
    baseReset(options);
    var o = options || {};
    B.S.aboutUnreadable = {};
    B.S.scanExtra = [];
    B.S.usageUnknown = false;
    B.S.backupPassphrase = "fixture backup passphrase";
    B.S.newestBackup = { newestAt: B.now() - 3 * 86400, count: 4 };
    B.S.install = o.install || { findings: [], skipped: [] };
    B.S.nodeEnrolling = {};
  };

  function list(node) { return B.S.entries[node] || []; }
  function find(node, id) { return list(node).filter(function (e) { return e.id === id; })[0] || null; }
  function aboutOf(e) {
    var a = e.about || {};
    return { description: a.description || null, url: a.url || null, note: a.note || null, favourite: a.favourite === true };
  }
  function bump(node) { B.S.generation[node] = (B.S.generation[node] || 1) + 1; return B.S.generation[node]; }
  function fresh(a) {
    var current = B.S.generation[a.node] || 1;
    if (typeof a.generation !== "number") throw B.error("malformed_request", "params.generation is required");
    if (a.generation !== current) throw B.error("conflict", "the node changed since it was read", { node: a.node, expectedGeneration: a.generation, currentGeneration: current });
  }

  // ───────────────────────────── details ─────────────────────────────
  var LIMIT = { description: 200, url: 2000, note: 4000 };
  H.entry_about_set = function (a) {
    B.requireLogin();
    B.requireNodeOpen(a.node);
    var e = find(a.node, a.entry);
    if (!e) throw B.error("not_found", "no such entry", { node: a.node, entry: a.entry });
    fresh(a);
    if (B.S.aboutUnreadable[a.node]) throw B.error("integrity_failure", "the project's descriptions cannot be read", { node: a.node });
    var next = aboutOf(e), before = JSON.stringify(next);
    Object.keys(LIMIT).forEach(function (k) {
      if (!(k in a) || a[k] === undefined) return;
      var v = a[k] === null ? "" : a[k];
      if (typeof v !== "string" || Array.from(v).length > LIMIT[k]) throw B.error("malformed_request", "params." + k + " is at most " + LIMIT[k] + " characters");
      v = v.trim();
      if (k !== "note" && /[\u0000-\u001f]/.test(v)) throw B.error("malformed_request", "params." + k + " is one line");
      if (k === "url" && v && !/^https?:\/\/[^\s@/]+(\/\S*)?$/i.test(v)) throw B.error("malformed_request", "params.url is an http or https address without a password in it");
      next[k] = v || null;
    });
    if (typeof a.favourite === "boolean") next.favourite = a.favourite;
    if (JSON.stringify(next) !== before) {
      e.about = next;
      bump(a.node);
      B.audit("entry.about_set", a.node, e.id);
    }
    return { node: a.node, entry: e.id, about: aboutOf(e), generation: B.S.generation[a.node] || 1 };
  };

  var entryList = H.entry_list;
  H.entry_list = function (a) {
    var out = entryList(a);
    if (B.S.aboutUnreadable[a.node]) { out.aboutUnreadable = true; return out; }
    if (B.node(a.node).gate.locked) return out;
    out.entries.forEach(function (row) {
      var ab = aboutOf(find(a.node, row.id));
      row.description = ab.description;
      row.favourite = ab.favourite;
      row.hasNote = ab.note !== null;
    });
    return out;
  };
  var entryGet = H.entry_get;
  H.entry_get = function (a) {
    var out = entryGet(a);
    if (B.S.aboutUnreadable[a.node]) { out.about = null; out.aboutUnreadable = true; } else out.about = aboutOf(find(a.node, a.entry));
    return out;
  };

  // ───────────────────────────── search ─────────────────────────────
  var USES = ["reveal", "entry.reveal", "totp", "copy"];
  function usesOf(node, id) {
    return B.S.audit.filter(function (r) { return r.node === node && r.entry === id && r.decision === "allow" && USES.indexOf(r.action) >= 0; });
  }
  function filters(a) {
    var any = !!a.tag || !!a.type || a.favourite === true || a.unused === true;
    var term = typeof a.term === "string" ? a.term : "";
    if (Array.from(term).length > 200 || (!term && !any)) throw B.error("malformed_request", "params.term is 1 to 200 characters");
    return any;
  }
  function hits(a, node, e) {
    if (a.tag && (e.tags || []).indexOf(String(a.tag).toLowerCase()) < 0) return null;
    if (a.type && e.type !== a.type) return null;
    if (a.favourite === true && !aboutOf(e).favourite) return null;
    if (a.unused === true && (B.S.usageUnknown || usesOf(node, e.id).length)) return null;
    var t = String(a.term || "").trim().toLowerCase();
    if (!t) return a.tag ? { matched: "tag" } : {};
    if (e.name.toLowerCase().indexOf(t) >= 0) return { matched: "name" };
    var al = (e.aliases || []).filter(function (x) { return x.toLowerCase().indexOf(t) >= 0; })[0];
    if (al !== undefined) return { matched: "alias", alias: al };
    if ((aboutOf(e).description || "").toLowerCase().indexOf(t) >= 0) return { matched: "description" };
    return null;
  }
  H.search = function (a) {
    B.requireLogin();
    filters(a);
    var out = [];
    B.S.nodes.forEach(function (n) {
      if (n.kind === "orphan") return;
      list(n.id).forEach(function (e) {
        var h = hits(a, n.id, e);
        if (h) { var row = { node: n.id, id: e.id, name: e.name }; if (h.matched) row.matched = h.matched; out.push(row); }
      });
    });
    var r = { results: out };
    if (a.unused === true && B.S.usageUnknown) r.usageUnknown = true;
    return r;
  };
  H.entry_search = function (a) {
    B.requireLogin();
    B.requireNodeOpen(a.node);
    filters(a);
    var out = [];
    list(a.node).forEach(function (e) {
      var h = hits(a, a.node, e);
      if (h) { var row = { id: e.id, name: e.name }; if (h.alias) row.alias = h.alias; if (h.matched) row.matched = h.matched; out.push(row); }
    });
    var r = { node: a.node, results: out };
    if (a.unused === true && B.S.usageUnknown) r.usageUnknown = true;
    return r;
  };
  H.entry_expiring = function (a) {
    B.requireLogin();
    var days = a.days === undefined ? 30 : a.days, now = B.now(), out = [];
    B.S.nodes.forEach(function (n) {
      if (n.kind === "orphan" || n.gate.locked || (a.node && a.node !== n.id)) return;
      list(n.id).forEach(function (e, i) {
        if (typeof e.expiresAt === "number" && e.expiresAt <= now + days * 86400) out.push({ node: n.id, id: e.id, name: e.name, ref: e.ref || i + 1, expiresAt: e.expiresAt, rotatedAt: e.rotatedAt, expired: e.expiresAt <= now });
      });
    });
    return { days: days, now: now, entries: out.sort(function (x, y) { return x.expiresAt - y.expiresAt; }) };
  };
  var auditReport = H.audit_report;
  H.audit_report = function (a) {
    var r = auditReport(a);
    if (a.usage === true) {
      var rows = [];
      B.S.nodes.forEach(function (n) {
        if (a.node && a.node !== n.id) return;
        list(n.id).forEach(function (e) {
          var u = usesOf(n.id, e.id);
          if (u.length) rows.push({ node: n.id, entry: e.id, uses: u.length, lastUsedAt: u[u.length - 1].timestamp });
        });
      });
      r.usage = { since: Math.max(a.from, 1760000000), truncated: false, entries: rows };
    }
    return r;
  };

  // ───────────────────────────── the generator, the import that updates ─────────────────────────────
  var generate = H.util_generate;
  H.util_generate = function (a) {
    if (a.base64url === true && (a.symbols === true || a.pronounceable || a.hex)) throw B.error("malformed_request", "params.base64url goes alone");
    if (typeof a.length === "number" && (a.length < 8 || a.length > 1024)) throw B.error("malformed_request", "params.length must be 8 to 1024");
    var n = a.length === undefined || a.length === null ? 20 : a.length;
    var r = generate({ length: Math.min(n, 60), symbols: a.base64url === true ? false : a.symbols, pronounceable: a.pronounceable });
    while (r.value.length < n) r.value = (r.value + "-" + r.value).slice(0, n);
    r.length = n;
    r.base64url = a.base64url === true;
    return r;
  };

  var importEnv = H.entry_import_env;
  H.entry_import_env = function (a) {
    if (a.onConflict !== "update") return importEnv(a);
    B.requireLogin();
    var plan = importEnv({ node: a.node, entries: a.entries, dryRun: true });
    var used = {};
    plan.items.forEach(function (it, i) {
      if (it.status !== "exists") return;
      var e = list(a.node).filter(function (x) { return [x.name].concat(x.aliases || []).some(function (n) { return n.toLowerCase() === it.name.toLowerCase(); }); })[0];
      if (!e) return; // it waits in the tray
      if (used[e.id]) { it.status = "duplicate"; return; }
      used[e.id] = true;
      var fs = B.fieldsOf(e);
      it.status = fs.length > 1 ? "several_fields" : fs[0].value === a.entries[i].value ? "unchanged" : "updated";
      it.id = e.id;
    });
    var counts = { new: 0, exists: 0, duplicate: 0, empty: 0, invalid: 0, updated: 0, unchanged: 0, several_fields: 0 };
    plan.items.forEach(function (it) { counts[it.status] += 1; });
    if (a.dryRun) {
      plan.items.forEach(function (it) { delete it.id; });
      plan.counts = counts;
      return plan;
    }
    var fresh = a.entries.filter(function (p, i) { return plan.items[i].status === "new"; });
    var made = fresh.length ? importEnv({ node: a.node, entries: fresh, onConflict: "skip" }) : { created: [] };
    var updated = [];
    plan.items.forEach(function (it, i) {
      if (it.status !== "updated") return;
      var f = B.fieldsOf(find(a.node, it.id))[0];
      H.field_update({ node: a.node, entry: it.id, field: f.id, patch: { value: a.entries[i].value }, generation: B.S.generation[a.node] || 1 });
      updated.push({ name: it.name, entry: it.id, undo: B.S.audit[B.S.audit.length - 1].id });
    });
    return {
      node: a.node, created: made.created, updated: updated, complete: true, failed: null, total: a.entries.length, counts: counts, generation: B.S.generation[a.node] || null,
      skipped: plan.items.filter(function (it) { return it.status !== "new" && it.status !== "updated"; }).map(function (it) { return { name: it.name, status: it.status }; }),
    };
  };

  // ───────────────────────────── the check-up ─────────────────────────────
  var scan = H.vault_doctor_scan;
  var KINDS = ["duplicate_value", "same_seed", "misfiled", "similar_names", "weak", "mistyped", "placeholder", "note_as_secret", "empty", "incomplete_wallet", "expired", "expiring", "stale", "never_used", "unused_agent_token", "undescribed"];
  H.vault_doctor_scan = function (a) {
    var r = scan(a);
    B.S.nodes.forEach(function (n) {
      if (n.kind === "orphan" || n.gate.locked) return;
      if (B.S.aboutUnreadable[n.id]) { r.skipped.push({ node: n.id, nodeLabel: n.label, reason: "about_unreadable", what: "descriptions" }); return; }
      var bare = list(n.id).filter(function (e) { var ab = aboutOf(e); return !ab.description && !ab.note; });
      if (bare.length) {
        r.findings.push({ kind: "undescribed", node: n.id, nodeLabel: n.label, count: bare.length, entries: bare.slice(0, 20).map(function (e) { return { node: n.id, nodeLabel: n.label, entry: e.id, ref: e.ref || 1, name: e.name, generation: B.S.generation[n.id] || 1 }; }) });
      }
    });
    r.findings = r.findings.concat(B.clone(B.S.scanExtra || []));
    r.counts = {};
    KINDS.forEach(function (k) { r.counts[k] = r.findings.filter(function (f) { return f.kind === k; }).length; });
    r.findings.sort(function (x, y) { return KINDS.indexOf(x.kind) - KINDS.indexOf(y.kind); });
    r.truncatedPhases = { metadata: false, values: false, names: false, usage: false };
    r.cachedProjects = 0;
    return r;
  };
  var apply = H.vault_doctor_apply;
  H.vault_doctor_apply = function (a) {
    var r = apply(a);
    r.undo = { moves: r.applied.slice().reverse().map(function (m) { return { node: m.node, entry: m.entry, to: m.from, generation: B.S.generation[m.node] || 1 }; }) };
    return r;
  };

  var doctor = H.maintenance_doctor;
  H.maintenance_doctor = function (a) {
    if (a.setAsideMemory !== undefined) {
      B.requireLogin();
      if (typeof a.apply !== "boolean" || a.rebuildRegistry) throw B.error("malformed_request", "params.apply is required with setAsideMemory");
      B.requireNodeOpen(a.setAsideMemory);
      if (!B.S.aboutUnreadable[a.setAsideMemory]) throw B.error("malformed_request", "that project's descriptions can be read");
      var fix = { node: a.setAsideMemory, type: a.apply ? "memory-set-aside" : "would-set-aside-memory" };
      if (a.apply) { fix.files = ["merge.env"]; delete B.S.aboutUnreadable[a.setAsideMemory]; list(a.setAsideMemory).forEach(function (e) { delete e.about; }); bump(a.setAsideMemory); }
      return { applied: a.apply, fixCount: 1, fixes: [fix], unfixable: [], warnings: [], nodesChecked: B.S.nodes.length, healthy: a.apply, backup: B.clone(B.S.newestBackup) };
    }
    var r = doctor(a);
    var bad = Object.keys(B.S.aboutUnreadable).filter(function (k) { return B.S.aboutUnreadable[k]; });
    bad.forEach(function (n) { r.unfixable.push({ node: n, type: "about_unreadable", detail: "the project's descriptions do not match their record" }); });
    if (bad.length) r.healthy = false;
    r.backup = B.clone(B.S.newestBackup);
    return r;
  };
  var backup = H.maintenance_backup;
  H.maintenance_backup = function (a) {
    var r = backup(a);
    B.S.backupPassphrase = a.passphrase;
    B.S.newestBackup = { newestAt: B.now(), count: B.S.newestBackup.count + 1 };
    return r;
  };
  H.maintenance_backup_check = function (a) {
    B.requireLogin();
    if (typeof a.passphrase !== "string" || !a.passphrase) throw B.error("malformed_request", "params.passphrase must not be empty");
    if (!B.S.newestBackup.count) throw B.error("not_found", "there is no backup to check");
    var ok = a.passphrase === B.S.backupPassphrase;
    var entries = 0;
    B.S.nodes.forEach(function (n) { entries += list(n.id).length; });
    return {
      file: a.file || "credmgr-backup-1760000001.enc", createdAt: B.S.newestBackup.newestAt, restorable: ok, problems: ok ? [] : ["the backup does not open with this passphrase"],
      complete: ok, projects: ok ? B.S.nodes.length : 0, entries: ok ? entries : 0, needsVaultPassphrase: true,
    };
  };

  H.install_check = function (a) {
    if (a.repair !== undefined && a.repair !== "permissions" && a.repair !== "leftovers") throw B.error("unknown_repair", "install_check repairs permissions or leftovers", undefined, "bridge");
    var S = B.S.install, done = [];
    if (a.repair) {
      S.findings = S.findings.filter(function (f) { if (f.id !== a.repair) return true; f.items.forEach(function (i) { done.push(i.path); }); return false; });
    }
    var r = B.clone(S);
    if (a.repair) r.repaired = { done: done, failed: [] };
    return r;
  };

  // ───────────────────────────── the rare project changes ─────────────────────────────
  function project(id) {
    B.requireLogin();
    var n = B.requireNode(id);
    if (n.kind === "orphan" || n.id === "global") throw B.error("malformed_request", id + " cannot be changed this way");
    return n;
  }
  H.node_set_workdirs = function (a) {
    var n = project(a.node);
    if (!Array.isArray(a.workdirs)) throw B.error("malformed_request", "params.workdirs must be an array of absolute directory paths");
    a.workdirs.forEach(function (w) { if (typeof w !== "string" || w.charAt(0) !== "/") throw B.error("malformed_request", "workdir " + JSON.stringify(w) + " is not absolute"); });
    n.workdirs = a.workdirs.slice();
    B.audit("node.set_workdirs", n.id);
    return { node: n.id, workdirs: n.workdirs.slice() };
  };
  H.node_reparent = function (a) {
    var n = project(a.node), parent = B.requireNode(a.newParent);
    if (typeof a.reason !== "string" || a.reason.length < 8) throw B.error("malformed_request", "params.reason must be at least 8 characters");
    if (parent.id === n.id || parent.parentId === n.id) throw B.error("malformed_request", "a node cannot be moved under itself or one of its own descendants");
    if (parent.depth >= 2 || (parent.depth === 1 && B.S.nodes.some(function (x) { return x.parentId === n.id; }))) throw B.error("malformed_request", "the depth cap is 2");
    n.parentId = parent.id;
    n.depth = parent.depth + 1;
    n.kind = n.depth === 1 ? "project" : "sub";
    B.audit("node.reparent", n.id);
    return { node: n.id, newParent: parent.id };
  };
  H.node_rekey = function (a) {
    var n = project(a.node);
    B.requireNodeOpen(n.id);
    if (B.S.gateEnrolled && !B.S.elevated) throw B.error("two_factor_required", "a fresh second factor is required", { challenge: "totp", scope: "global", expiresIn: 0 });
    bump(n.id);
    B.audit("node.rekey", n.id);
    return { node: n.id, publicKey: "fixture-public-key", entries: list(n.id).length, note: !!B.S.notes[n.id], history: 0, removed: 0 };
  };
  H.node_gate_enroll_begin = function (a) {
    var n = project(a.node);
    B.S.nodeEnrolling[n.id] = true;
    return { node: n.id, otpauthUri: "otpauth://totp/CredMgr:" + n.id + "?secret=FIXTFIXTFIXTFIXT&issuer=CredMgr&period=30&digits=6" };
  };
  H.node_gate_enroll_confirm = function (a) {
    var n = project(a.node);
    if (!B.S.nodeEnrolling[n.id]) throw B.error("gate_not_enrolling", "no enrolment is in progress");
    if (a.code !== B.S.enrollCode) throw B.error("gate_verification_failed", "that code was not accepted");
    delete B.S.nodeEnrolling[n.id];
    B.S.nodeGates = Object.assign({}, B.S.nodeGates, { [n.id]: a.code });
    n.gate.twofa = "enrolled";
    var codes = [];
    for (var i = 1; i <= 10; i++) codes.push("FIXT-NODE-RC" + (i < 10 ? "0" : "") + i);
    return { node: n.id, recoveryCodes: codes };
  };
  H.node_gate_remove = function (a) {
    var n = project(a.node);
    if (!(B.S.nodeGates || {})[n.id]) throw B.error("malformed_request", "the project has no second factor of its own");
    if (!(B.S.nodeElevated || {})[n.id]) throw B.error("two_factor_required", "the project's own code is required", { challenge: "totp", scope: n.id, expiresIn: 0 });
    var gates = Object.assign({}, B.S.nodeGates);
    delete gates[n.id];
    B.S.nodeGates = gates;
    n.gate.twofa = "none";
    return { node: n.id, removed: true };
  };

  // The shell asks for the owner's setting at every copy; the receipt says what was used.
  function clipboardSecs() { var v = B.S.settings["app.clipboardClearSecs"]; return typeof v === "number" ? v : 30; }
  ["entry_copy", "agent_token_issue", "agent_token_rotate"].forEach(function (cmd) {
    var base = H[cmd];
    H[cmd] = function (a) {
      var r = base(a);
      if (r && r.copied === true) r.clearAfterSeconds = clipboardSecs();
      return r;
    };
  });

  // Examples for tests/unit/fixture-shape.test.ts (see core.js).
  E.entry_about_set = [
    { reset: OPEN, args: function () { return { node: "atlas", entry: "e-a1", generation: GEN(), description: "Takes the payments", url: "https://pay.example.test/keys", note: "ask before rotating", favourite: true }; } },
    { reset: OPEN, args: function () { return { node: "atlas", entry: "e-a1", generation: GEN(), url: "" }; } },
    { reset: OPEN, args: function () { return { node: "atlas", entry: "e-a1", generation: GEN(), url: "ftp://x" }; }, error: "malformed_request" },
    { reset: OPEN, args: { node: "atlas", entry: "e-a1", generation: 99, favourite: true }, error: "conflict" },
    { reset: OPEN, args: { node: "cobalt", entry: "e-c1", generation: 1, favourite: true }, error: "node_locked" },
  ];
  E.entry_list = (E.entry_list || []).concat([{ reset: OPEN, setup: function () { B.S.aboutUnreadable.atlas = true; }, args: { node: "atlas" } }]);
  E.entry_get = (E.entry_get || []).concat([{ reset: OPEN, setup: function () { B.S.aboutUnreadable.atlas = true; }, args: { node: "atlas", entry: "e-a1" } }]);
  E.search = (E.search || []).concat([
    { reset: OPEN, setup: function () { list("atlas")[0].about = { favourite: true }; }, args: { term: "", favourite: true } },
    { reset: OPEN, args: { term: "", unused: true } },
    { reset: OPEN, setup: function () { B.S.usageUnknown = true; }, args: { term: "", unused: true } },
  ]);
  E.entry_search = (E.entry_search || []).concat([{ reset: OPEN, args: { node: "atlas", term: "", type: "api" } }]);
  E.entry_expiring = [
    { reset: OPEN, setup: function () { list("atlas")[0].expiresAt = B.now() + 86400; }, args: {} },
    { reset: { locked: true }, args: {}, error: "vault_locked" },
  ];
  E.audit_report = E.audit_report.concat([{ reset: OPEN, setup: function () { B.audit("reveal", "atlas", "e-a1"); }, args: function () { return { from: B.now() - 86400, to: B.now() + 1, usage: true }; } }]);
  E.util_generate = E.util_generate.concat([
    { reset: OPEN, args: { length: 1024, base64url: true } },
    { reset: OPEN, args: { base64url: true, pronounceable: true }, error: "malformed_request" },
  ]);
  E.entry_import_env = E.entry_import_env.concat([
    { reset: OPEN, args: { node: "atlas", entries: [{ name: "FIX_ONE", value: "fixture-value-one" }, { name: "stripe-live", value: "fixture-value-two" }, { name: "pg-main", value: "fixture-value-x" }], dryRun: true, onConflict: "update" } },
    { reset: OPEN, args: { node: "atlas", entries: [{ name: "FIX_ONE", value: "fixture-value-one" }, { name: "stripe-live", value: "fixture-value-two" }], onConflict: "update" } },
  ]);
  E.vault_doctor_scan = E.vault_doctor_scan.concat([
    { reset: OPEN, setup: function () {
        B.S.aboutUnreadable.beacon = true;
        B.S.scanExtra = [{ kind: "unused_agent_token", entries: [], token: { id: "a_00000000000000a1", node: "atlas", nodeLabel: "atlas", label: "ci", createdAt: 1760000000, lastUsedAt: null, expiresAt: null }, proposal: { action: "revoke", op: "agent.token_revoke" } }];
      }, args: { fresh: true } },
  ]);
  E.maintenance_doctor = E.maintenance_doctor.concat([
    { reset: OPEN, setup: function () { B.S.aboutUnreadable.atlas = true; }, args: { apply: false } },
    { reset: OPEN, setup: function () { B.S.aboutUnreadable.atlas = true; }, args: { apply: true, setAsideMemory: "atlas" } },
    { reset: OPEN, args: { apply: true, setAsideMemory: "atlas" }, error: "malformed_request" },
  ]);
  E.maintenance_backup_check = [
    { reset: OPEN, args: function () { return { passphrase: B.S.backupPassphrase }; } },
    { reset: OPEN, args: { passphrase: "not that one" } },
    { reset: OPEN, args: { passphrase: "" }, error: "malformed_request" },
  ];
  var LOOSE = { findings: [{ id: "permissions", severity: "error", text: "other users of this computer may reach files that are only yours", items: [{ path: "/opt/fixture/.credmgr", note: "755" }], repair: "permissions" }], skipped: [{ id: "service_slow", reason: "no_answer" }] };
  E.install_check = [
    { reset: OPEN, args: {} },
    { reset: { locked: false, install: LOOSE }, args: {} },
    { reset: { locked: false, install: LOOSE }, args: { repair: "permissions" } },
    { reset: OPEN, args: { repair: "everything" }, error: "unknown_repair" },
  ];
  E.node_set_workdirs = [
    { reset: OPEN, args: { node: "atlas", workdirs: ["/opt/fixture/projects/atlas"] } },
    { reset: OPEN, args: { node: "atlas", workdirs: ["atlas"] }, error: "malformed_request" },
  ];
  E.node_reparent = [
    { reset: OPEN, args: { node: "beacon", newParent: "atlas", reason: "fixture move" } },
    { reset: OPEN, args: { node: "atlas", newParent: "staging", reason: "fixture move" }, error: "malformed_request" },
  ];
  E.node_rekey = [
    { reset: OPEN, args: { node: "beacon" } },
    { reset: { locked: false, gate: true }, args: { node: "beacon" }, error: "two_factor_required" },
  ];
  E.node_gate_enroll_begin = [{ reset: OPEN, args: { node: "beacon" } }];
  E.node_gate_enroll_confirm = [
    { reset: OPEN, setup: function () { H.node_gate_enroll_begin({ node: "beacon" }); }, args: function () { return { node: "beacon", code: B.S.enrollCode }; } },
    { reset: OPEN, args: { node: "beacon", code: "000000" }, error: "gate_not_enrolling" },
  ];
  E.node_gate_remove = [
    { reset: OPEN, setup: function () { B.S.nodeGates = { beacon: "654321" }; B.S.nodeElevated = { beacon: true }; }, args: { node: "beacon" } },
    { reset: OPEN, setup: function () { B.S.nodeGates = { beacon: "654321" }; }, args: { node: "beacon" }, error: "two_factor_required" },
  ];
})((window.__brokerFixture = window.__brokerFixture || {}));
