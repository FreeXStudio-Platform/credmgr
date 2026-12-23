/* FIXTURE BROKER - session: status, unlock, second factor, lock, first-run bootstrap.  See core.js. */
(function (B) {
  "use strict";
  var H = B.handlers;

  function auth() {
    var S = B.S;
    return { locked: S.locked, authenticated: S.authenticated, initialized: S.initialized };
  }

  H.vault_status = function () {
    var out = auth();
    // ADR-090: a bare count of the requests waiting for a person, left out when 0 (as the shell does).
    var waiting = Object.keys(B.S.approvals || {}).length;
    if (waiting > 0) out.pendingApprovals = waiting;
    // ADR-156: the unseen cross-node alarm count, to the owner's login only, left out when 0 (broker.set({ anomaliesUnseen: 2 })).
    if (B.S.authenticated && !B.S.locked && B.S.anomaliesUnseen > 0) out.anomaliesUnseen = B.S.anomaliesUnseen;
    // ADR-163: the vault can be opened with its recovery code (its recovery wrap exists), left out when not.
    if (B.S.initialized && B.S.recoveryUnlock) out.recoveryUnlock = true;
    // X09 (docs/32 §4.5-4.6, crates/brokerd/src/session_watch.rs): always present on the broker's answer, token-less too.
    out.sessionLock = B.S.sessionLock;
    out.lastLock = B.S.lastLock;
    // ADR-192: which build answers; broker.set({ brokerVersion: "2.9.1" }) is one an update left running.
    out.brokerVersion = B.S.brokerVersion || H["plugin:app|version"]();
    return out;
  };

  // ADR-163, "Forgot passphrase?" (crates/brokerd/src/ops.rs "vault.recover", ops::recover_response): a LOCKED vault, the root recovery code
  // alone, a new passphrase; an enrolled second factor is still asked for (two_factor_required, then `code`: the TOTP code or a gate recovery
  // code, burned).  Then the root rotation of vault_set_passphrase: the passphrase and the root recovery code both move on (the used code and the
  // old passphrase stop working) and the login opens, its token kept by the shell.  S.recoveries counts the successes for a spec.
  H.vault_recover = function (a) {
    var S = B.S;
    if (typeof a.recoveryCode !== "string" || typeof a.newPassphrase !== "string") throw B.error("malformed_request", "params.recoveryCode and params.newPassphrase are required");
    if (!a.recoveryCode.trim() || !a.newPassphrase) throw B.error("malformed_request", "params.recoveryCode and params.newPassphrase must not be empty");
    if (a.code !== undefined && a.code !== null && typeof a.code !== "string") throw B.error("malformed_request", "params.code must be a string");
    if (!S.locked) throw B.error("malformed_request", "the vault is already unlocked - change the passphrase with vault.set_passphrase instead");
    if (!S.initialized || !S.recoveryUnlock) throw B.error("not_found", "this vault has no recovery-code unlock yet");
    if (a.recoveryCode.trim() !== S.rootRecoveryCode) {
      B.audit("vault.recover", null, null, "deny");
      throw B.error("recovery_code_mismatch", "the recovery code does not open this vault");
    }
    if (S.gateEnrolled) {
      if (!a.code) throw B.error("two_factor_required", "a second factor is required", { challenge: "totp", scope: "vault", expiresIn: 0 });
      var codes = S.gateRecoveryCodes || [], i = codes.indexOf(String(a.code).toUpperCase());
      if (i >= 0) codes.splice(i, 1);
      else if (String(a.code) !== String(S.gateCode)) {
        B.audit("vault.recover", null, null, "deny");
        throw B.error("gate_verification_failed", "that code was not accepted");
      }
    }
    S.passphrase = a.newPassphrase;
    S.recoveries = (S.recoveries || 0) + 1;
    var code = "FIXTURE-RECOVERED-ROOT-" + S.recoveries;
    S.rootRecoveryCode = code;
    S.pendingLogin = false;
    S.locked = false;
    S.authenticated = true;
    B.audit("vault.recover");
    return { rotated: true, recoveryCode: code, nodesRewrapped: S.nodes.length, vaultGeneration: 2, filesReplaced: 3, artifactsResigned: 1, completionPending: false, notResigned: [], passphraseChanged: true, recovered: true, locked: false };
  };

  // Rejects two_factor_required when a gate is enrolled; the login completes with vault_gate_verify.
  H.vault_unlock = function (a) {
    var S = B.S;
    if (!S.initialized) throw B.error("internal", "there is no vault to unlock");
    if (typeof a.passphrase !== "string" || a.passphrase !== S.passphrase) {
      B.audit("unlock", null, null, "deny");
      throw B.error("wrong_passphrase", "wrong passphrase");
    }
    if (S.gateEnrolled) {
      S.pendingLogin = true;
      throw B.error("two_factor_required", "a second factor is required");
    }
    S.locked = false;
    S.authenticated = true;
    B.audit("unlock");
    return auth();
  };

  H.vault_gate_verify = function (a) {
    var S = B.S;
    if (!S.pendingLogin || a.code !== S.gateCode) {
      B.audit("gate_verify", null, null, "deny");
      throw B.error("gate_verification_failed", "that code was not accepted");
    }
    S.pendingLogin = false;
    S.locked = false;
    S.authenticated = true;
    B.audit("unlock");
    return auth();
  };

  // ADR-135: one project's own second factor; it opens that project only.
  H.node_gate_verify = function (a) {
    B.requireLogin();
    B.requireNode(a.node);
    if (!(B.S.nodeGates || {})[a.node] || String(a.code) !== B.S.nodeGates[a.node]) throw B.error("gate_verification_failed", "that code was not accepted");
    B.S.nodeElevated = Object.assign({}, B.S.nodeElevated, { [a.node]: true });
    B.audit("gate_verify", a.node);
    return { node: a.node, elevated: true, expiresIn: 300 };
  };

  // The bridge drops its login whatever the broker says.
  H.vault_lock = function () {
    var S = B.S;
    // X09: lastLock records `owner` only when this call locked an unlocked vault (a second lock keeps the first reason).
    if (!S.locked) S.lastLock = { reason: "owner", at: Math.floor(Date.now() / 1000) };
    S.locked = true;
    S.authenticated = false;
    S.pendingLogin = false;
    S.elevated = false;
    S.machineLockPending = null; // ADR-165 review N1: a lock forgets a prepared machine-lock bind
    return auth();
  };

  H.whoami = function () {
    B.requireLogin();
    return { node: "global", capabilities: ["list", "read", "reveal", "create", "update", "notes", "admin"], reachable: B.S.nodes.filter(function (n) { return n.kind !== "orphan"; }).map(function (n) { return n.id; }) };
  };

  // First run (ADR-061): begin shows the recovery code once; confirm needs it retyped.
  H.vault_init_begin = function (a) {
    var S = B.S;
    if (S.initialized) throw B.error("vault_already_initialized", "a vault already exists");
    if (typeof a.passphrase !== "string" || a.passphrase.length < 1) throw B.error("malformed_request", "passphrase too short");
    S.initPending = { passphrase: a.passphrase, recoveryCode: "FIXT-URE0-CODE-0001" };
    return { recoveryCode: S.initPending.recoveryCode };
  };
  H.vault_init_confirm = function (a) {
    var S = B.S;
    if (!S.initPending) throw B.error("vault_init_not_pending", "no vault creation is in progress");
    if (a.recoveryCode !== S.initPending.recoveryCode) throw B.error("recovery_code_mismatch", "the recovery code does not match");
    S.passphrase = S.initPending.passphrase;
    S.initPending = null;
    S.initialized = true;
    S.locked = true;
    return { initialized: true };
  };

  // Gate enrolment (07 section 4).  Over a gate already in force it needs the elevation a login's second factor opens; a spec turns
  // that on with broker.set({ elevated: true }), as the real broker does for five minutes after vault_gate_verify.
  var OTP_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
  H.vault_gate_enroll_begin = function () {
    var S = B.S;
    B.requireLogin();
    if (S.gateEnrolled && !S.elevated) throw B.error("two_factor_required", "a fresh second factor is required", { challenge: "totp", scope: "global", expiresIn: 0 });
    S.enrolling = { secret: OTP_SECRET };
    return { otpauthUri: "otpauth://totp/CredMgr:global?secret=" + OTP_SECRET + "&issuer=CredMgr&period=30&digits=6" };
  };
  H.vault_gate_enroll_confirm = function (a) {
    var S = B.S;
    B.requireLogin();
    if (S.gateEnrolled && !S.elevated) throw B.error("two_factor_required", "a fresh second factor is required", { challenge: "totp", scope: "global", expiresIn: 0 });
    if (!S.enrolling) throw B.error("gate_not_enrolling", "no enrolment is in progress");
    if (a.code !== S.enrollCode) {
      B.audit("gate_enroll_confirm", null, null, "deny");
      throw B.error("gate_verification_failed", "that code was not accepted");
    }
    S.enrolling = null;
    S.gateEnrolled = true;
    S.gateCode = S.enrollCode;
    S.gateRecoveryCodes = [];
    for (var i = 1; i <= 10; i++) S.gateRecoveryCodes.push("FIXT-GATE-RC" + (i < 10 ? "0" : "") + i + "-0000-0000-0000-0000-0000-0000");
    B.audit("gate_enroll_confirm");
    return { recoveryCodes: S.gateRecoveryCodes.slice() };
  };
  // ADR-191: the owner turns the second factor off, inside a fresh step-up.
  H.vault_gate_remove = function () {
    var S = B.S;
    B.requireLogin();
    if (!S.gateEnrolled) throw B.error("malformed_request", "no second factor is enrolled");
    if (!S.elevated) throw B.error("two_factor_required", "a fresh second factor is required", { challenge: "totp", scope: "global", expiresIn: 0 });
    S.gateEnrolled = false;
    S.elevated = false;
    B.audit("gate_remove");
    return { removed: true };
  };
  // The last door (ADR-064): passphrase + the root recovery code reset the gate.  Does not log in.  Never says which factor was wrong.
  H.vault_gate_recover = function (a) {
    var S = B.S;
    if (a.passphrase !== S.passphrase || a.recoveryCode !== S.rootRecoveryCode) {
      B.audit("gate_recover", null, null, "deny");
      throw B.error("wrong_passphrase", "wrong passphrase");
    }
    var had = S.gateEnrolled;
    S.gateEnrolled = false;
    S.pendingLogin = false;
    B.audit("gate_recover");
    return { gateReset: had };
  };
  // The last door for a lost presence key (ADR-192).  broker.set({ presenceKeys: 1 }) is a vault with a key enrolled.
  H.presence_recover = function (a) {
    B.requireLogin();
    var S = B.S;
    if (a.passphrase !== S.passphrase || a.recoveryCode !== S.rootRecoveryCode) {
      B.audit("presence_recover", null, null, "deny");
      throw B.error("wrong_passphrase", "wrong passphrase");
    }
    if (!S.presenceKeys && !S.touchId) throw B.error("malformed_request", "no presence key is enrolled");
    var had = S.presenceKeys || 1;
    S.presenceKeys = 0;
    S.touchId = false;
    B.audit("presence_recover");
    return { removed: had, touchIdUnlock: false };
  };
  // A recovery code satisfies the login's second factor once, then is burned.
  var verify = H.vault_gate_verify;
  H.vault_gate_verify = function (a) {
    var S = B.S, codes = S.gateRecoveryCodes || [];
    var i = S.pendingLogin ? codes.indexOf(String(a.code).toUpperCase()) : -1;
    if (i >= 0) {
      codes.splice(i, 1);
      S.pendingLogin = false;
      S.locked = false;
      S.authenticated = true;
      S.elevated = true;
      B.audit("unlock");
      return auth();
    }
    // The step-up (ADR-085): from a logged-in session the owner's code opens a five-minute elevation and changes nothing else (no token, no new login).
    if (!S.locked && S.authenticated && !S.pendingLogin) {
      var backup = codes.indexOf(String(a.code).toUpperCase()); // a backup code steps up too, and is used up
      if (backup >= 0) codes.splice(backup, 1);
      else if (!S.gateEnrolled || String(a.code) !== String(S.gateCode)) {
        B.audit("gate_verify", null, null, "deny");
        throw B.error("gate_verification_failed", "that code was not accepted");
      }
      S.elevated = true;
      B.audit("gate_verify");
      return auth();
    }
    var r = verify(a);
    S.elevated = true;
    return r;
  };

  // A decision on an agent's waiting request (ADR-088).  With a passphrase it is authorised by the unlock factors and works ONLY while the vault is
  // locked (malformed_request otherwise): wrong passphrase, a confirmed gate with no code (two_factor_required) or a wrong one, a recovery code
  // refused, a request that names nothing (not_found).  Without a passphrase it is the logged-in session's decision.  A spec seeds a waiting
  // request with broker.set({ approvals: { "rq_fixture0001": { node: "atlas", entry: "e-a1" } } }).
  H.vault_approval_decide = function (a) {
    var S = B.S;
    if (typeof a.request !== "string" || !a.request) throw B.error("malformed_request", "params.request is required");
    if (typeof a.approved !== "boolean") throw B.error("malformed_request", "params.approved must be true or false");
    var viaFactors = typeof a.passphrase === "string";
    if (viaFactors) {
      if (!S.locked) throw B.error("malformed_request", "the vault is unlocked: decide with the session");
      if (a.passphrase !== S.passphrase) { B.audit("vault.approval_decide", null, null, "deny"); throw B.error("wrong_passphrase", "wrong passphrase"); }
      if (S.gateEnrolled) {
        if (!a.code) throw B.error("two_factor_required", "a second factor is required", { challenge: "totp", scope: "global", expiresIn: 300 });
        if (String(a.code) !== String(S.gateCode)) { B.audit("vault.approval_decide", null, null, "deny"); throw B.error("gate_verification_failed", "that code was not accepted"); }
      }
    } else {
      B.requireLogin();
      // ADR-173: from a login, approving needs a presence proof once a key is enrolled (the real shell attaches it; here `touchId` is that proof).  Deny never does.
      if (a.approved && S.presenceKey && !S.touchId) throw B.error("presence_required", "presence is required", { operation: "vault.approval_decide" });
    }
    var req = (S.approvals || {})[a.request];
    if (!req) throw B.error("not_found", "no such waiting request");
    delete S.approvals[a.request];
    S.decisions = (S.decisions || []).concat([{ request: a.request, approved: a.approved, viaFactors: viaFactors }]);
    B.audit("vault.approval_decide", req.node, req.entry);
    if (viaFactors) S.audit[S.audit.length - 1].actor = "Factors";
    var out = { request: a.request, node: req.node, entry: req.entry, approved: a.approved };
    if (viaFactors) out.authorisedBy = "factors";
    return out;
  };

  // What the waiting request(s) ask for (ADR-090).  Read-only, answered on a locked vault; unlocked, only the logged-in session may ask.  Names come from
  // the fixture's own nodes and entries; a node with privateNames has them withheld while the vault is locked (nobody is the owner's session then).
  H.vault_approval_get = function (a) {
    var S = B.S;
    if (!S.locked) B.requireLogin();
    var all = S.approvals || {};
    function view(id) {
      var req = all[id];
      var node = B.node(req.node);
      var entry = (S.entries[req.node] || []).filter(function (e) { return e.id === req.entry; })[0];
      var hidden = !!(node && node.policy && node.policy.privateNames && S.locked);
      var out = {
        request: id, node: req.node, entry: req.entry,
        nodeLabel: hidden || !node ? null : node.label,
        entryName: hidden || !entry ? null : entry.name,
        command: "entry.reveal", state: "pending",
        expiresIn: req.expiresIn || 100, requestedAt: req.requestedAt || 1800000000,
      };
      if (hidden) out.nameHidden = true;
      return out;
    }
    if (a.request !== undefined && a.request !== null) {
      if (typeof a.request !== "string") throw B.error("malformed_request", "params.request must be a string");
      if (!all[a.request]) throw B.error("not_found", "no pending approval " + a.request);
      return view(a.request);
    }
    return { pending: Object.keys(all).map(view) };
  };

  // The first project(s) a first run offers.  (The write package's fixture defines its own node_create; that one is loaded later and wins.)
  if (!H.node_create) {
    H.node_create = function (a) {
      var S = B.S;
      B.requireLogin();
      if (a.id === "global" || a.id === "orphan") throw B.error("malformed_request", a.id + " is a reserved node id");
      if (B.node(a.id)) throw B.error("malformed_request", "that node already exists");
      var parent = B.requireNode(a.parentId);
      S.nodes.push({ id: a.id, label: a.label, kind: "project", depth: parent.depth + 1, parentId: parent.id, gate: { locked: false, twofa: "none" } });
      S.entries[a.id] = [];
      B.audit("node_create", a.id);
      return B.nameWarnings({ node: a.id, created: true }, [a.label]);
    };
  }
  // Examples for tests/unit/fixture-shape.test.ts (see core.js).
  var E = B.examples;
  var WAITING_ONE = function () { B.S.approvals = { rq_fixture0009: { node: "atlas", entry: "e-a1" } }; };
  var PASS = function () { return { passphrase: B.S.passphrase }; };
  E.vault_status = [{ args: {} }, { reset: { locked: false }, setup: function () { B.S.anomaliesUnseen = 2; }, args: {} }, { reset: { initialized: false }, args: {} }, { reset: { locked: true }, setup: WAITING_ONE, args: {} },
    // X09: a broker started outside a desktop session, after the vault locked on sleep.
    { reset: { locked: true, sessionLock: { state: "degraded", mechanism: "credmgr-session-watch", missing: ["screen_lock", "console"], reason: "no_gui_session", restarts: 0 }, lastLock: { reason: "sleep", at: 1760000000 } }, args: {} }];
  // ADR-090.  The list, one request, an unknown one, and the owner-only refusal on an unlocked vault is the bridge's `vault_locked`-style login check.
  E.vault_approval_get = [
    { reset: { locked: true }, setup: WAITING_ONE, args: {} },
    { reset: { locked: true }, setup: WAITING_ONE, args: { request: "rq_fixture0009" } },
    { reset: { locked: true }, args: { request: "rq_nope" }, error: "not_found" },
  ];
  E.vault_unlock = [
    { reset: { locked: true }, args: PASS },
    { reset: { locked: true }, args: { passphrase: "not-the-passphrase" }, error: "wrong_passphrase" },
    { reset: { locked: true, gate: true }, args: PASS, error: "two_factor_required" },
  ];
  E.node_gate_verify = [
    { reset: { locked: false }, setup: function () { B.S.nodeGates = { beacon: "654321" }; }, args: { node: "beacon", code: "654321" } },
    { reset: { locked: false }, args: { node: "beacon", code: "000000" }, error: "gate_verification_failed" },
  ];
  E.vault_gate_verify = [
    { reset: { locked: true, gate: true }, setup: function () { B.S.pendingLogin = true; }, args: function () { return { code: B.S.gateCode }; } },
    { reset: { locked: true, gate: true }, args: { code: "000000" }, error: "gate_verification_failed" },
  ];
  // The step-up: a logged-in session proves the factor; a wrong code, or no gate, is refused.
  E.vault_gate_verify.push(
    { reset: { locked: false, gate: true }, args: function () { return { code: B.S.gateCode }; } },
    { reset: { locked: false, gate: true }, args: { code: "000000" }, error: "gate_verification_failed" }
  );
  var WAITING = function () { B.S.approvals = { rq_fixture0001: { node: "atlas", entry: "e-a1" } }; };
  E.vault_approval_decide = [
    { reset: { locked: true }, setup: WAITING, args: function () { return { request: "rq_fixture0001", approved: true, passphrase: B.S.passphrase }; } },
    { reset: { locked: true, gate: true }, setup: WAITING, args: function () { return { request: "rq_fixture0001", approved: false, passphrase: B.S.passphrase, code: B.S.gateCode }; } },
    { reset: { locked: true, gate: true }, setup: WAITING, args: function () { return { request: "rq_fixture0001", approved: true, passphrase: B.S.passphrase }; }, error: "two_factor_required" },
    { reset: { locked: true }, setup: WAITING, args: { request: "rq_fixture0001", approved: true, passphrase: "not-the-passphrase" }, error: "wrong_passphrase" },
    { reset: { locked: true }, args: function () { return { request: "rq_nothing", approved: true, passphrase: B.S.passphrase }; }, error: "not_found" },
    { reset: { locked: false }, setup: WAITING, args: function () { return { request: "rq_fixture0001", approved: true, passphrase: B.S.passphrase }; }, error: "malformed_request" },
    { reset: { locked: false }, setup: WAITING, args: { request: "rq_fixture0001", approved: true } },
    // ADR-173: a presence key is enrolled: approving from a login is presence_required, denying is not, and an attested proof approves.
    { reset: { locked: false, presenceKey: true }, setup: WAITING, args: { request: "rq_fixture0001", approved: true }, error: "presence_required" },
    { reset: { locked: false, presenceKey: true }, setup: WAITING, args: { request: "rq_fixture0001", approved: false } },
    { reset: { locked: false, presenceKey: true, touchId: true }, setup: WAITING, args: { request: "rq_fixture0001", approved: true } },
  ];
  E.vault_lock = [{ reset: { locked: false }, args: {} }];
  E.whoami = [{ reset: { locked: false }, args: {} }, { reset: { locked: true }, args: {}, error: "vault_locked" }];
  E.vault_init_begin = [
    { reset: { initialized: false }, args: { passphrase: "a-long-enough-passphrase" } },
    { reset: { initialized: true }, args: { passphrase: "a-long-enough-passphrase" }, error: "vault_already_initialized" },
  ];
  E.vault_init_confirm = [
    { reset: { initialized: false }, setup: function () { H.vault_init_begin({ passphrase: "a-long-enough-passphrase" }); }, args: function () { return { recoveryCode: B.S.initPending.recoveryCode }; } },
    { reset: { initialized: false }, args: { recoveryCode: "x" }, error: "vault_init_not_pending" },
  ];
  var OPEN = { locked: false };
  var BEGUN = function () { H.vault_gate_enroll_begin({}); };
  E.vault_gate_enroll_begin = [{ reset: OPEN, args: {} }, { reset: { locked: true }, args: {}, error: "vault_locked" }];
  E.vault_gate_remove = [
    { reset: { locked: false, gate: true }, setup: function () { B.S.elevated = true; }, args: {} },
    { reset: { locked: false, gate: true }, args: {}, error: "two_factor_required" },
    { reset: { locked: false }, args: {}, error: "malformed_request" },
  ];
  E.vault_gate_enroll_confirm = [
    { reset: OPEN, setup: BEGUN, args: function () { return { code: B.S.enrollCode }; } },
    { reset: OPEN, setup: BEGUN, args: { code: "000000" }, error: "gate_verification_failed" },
    { reset: OPEN, args: { code: "654321" }, error: "gate_not_enrolling" },
  ];
  // ADR-163: a recovery, one through the second factor, a wrong code, a gated vault with no factor, an open vault, a vault with no wrap.
  var ROOT = function () { return { recoveryCode: B.S.rootRecoveryCode, newPassphrase: "a recovered fixture passphrase" }; };
  E.vault_recover = [
    { reset: { locked: true }, args: ROOT },
    { reset: { locked: true, gate: true }, args: function () { return { recoveryCode: B.S.rootRecoveryCode, newPassphrase: "another recovered one", code: B.S.gateCode }; } },
    { reset: { locked: true }, args: { recoveryCode: "not-the-recovery-code", newPassphrase: "x" }, error: "recovery_code_mismatch" },
    { reset: { locked: true, gate: true }, args: ROOT, error: "two_factor_required" },
    { reset: { locked: false }, args: ROOT, error: "malformed_request" },
    { reset: { locked: true, recoveryUnlock: false }, args: ROOT, error: "not_found" },
  ];
  E.vault_gate_recover = [
    { reset: { locked: true, gate: true }, args: function () { return { passphrase: B.S.passphrase, recoveryCode: B.S.rootRecoveryCode }; } },
    { reset: { locked: true, gate: true }, args: function () { return { passphrase: B.S.passphrase, recoveryCode: "not-the-recovery-code" }; }, error: "wrong_passphrase" },
  ];
  E.presence_recover = [
    { reset: OPEN, setup: function () { B.S.presenceKeys = 1; }, args: function () { return { passphrase: B.S.passphrase, recoveryCode: B.S.rootRecoveryCode }; } },
    { reset: OPEN, args: function () { return { passphrase: B.S.passphrase, recoveryCode: "not-the-recovery-code" }; }, error: "wrong_passphrase" },
  ];
  E.node_create = [
    { reset: OPEN, args: { id: "newproj", label: "New project", parentId: "global" } },
    { reset: OPEN, args: { id: "atlas", label: "Again", parentId: "global" }, error: "malformed_request" },
  ];

  // The shell's own commands.
  H["plugin:app|version"] = function () {
    return "2.12.0";
  };

  // Events: @tauri-apps/api/event's listen() registers a callback with the shell and gets an event id back.  B.emit(event, payload)
  // is what the shell would do: call every callback registered for that event with { event, id, payload }.
  B.listeners = {};
  var nextListener = 1;
  H["plugin:event|listen"] = function (a) {
    var id = nextListener++;
    B.listeners[id] = { event: a.event, handler: a.handler };
    return id;
  };
  H["plugin:event|unlisten"] = function (a) {
    delete B.listeners[a.eventId];
    return null;
  };
  B.emit = function (event, payload) {
    var n = 0;
    Object.keys(B.listeners).forEach(function (id) {
      var l = B.listeners[id];
      if (l.event === event && B.callbacks[l.handler]) {
        B.callbacks[l.handler]({ event: event, id: Number(id), payload: payload });
        n++;
      }
    });
    return n;
  };
})((window.__brokerFixture = window.__brokerFixture || {}));
