// The one check-up (docs/25 §7): three parts in turn, one that fails does not stop the others, what was not looked at is never called in
// order, and nothing changes before its own button.  Runs through the real bridge client against the fixture broker.
import { afterEach, describe, expect, it } from "vitest";

import Component from "../../src/design/logic/core.js";
import { backupFinding, backupTestText } from "../../src/design/logic/checkup.js";
import { TIDY_KINDS, tidyDismissPlan, tidyLine, undoLoss, walletTag } from "../../src/design/logic/tidy.js";
import { brokerScript } from "../fixtures/broker/script.mjs";

const g = globalThis as unknown as { window?: any };
const flush = async (n = 30) => {
  for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0));
};

async function booted(prepare: (S: any) => void = () => {}) {
  const win: any = {};
  g.window = win;
  new Function("window", brokerScript({ locked: false }))(win);
  const S = win.__brokerFixture.S;
  prepare(S);
  const calls: { cmd: string; args: any }[] = [];
  const fail: Record<string, string> = {};
  const answer: Record<string, any> = {};
  const inner = win.__TAURI_INTERNALS__.invoke;
  win.__TAURI_INTERNALS__.invoke = async (cmd: string, args: any = {}) => {
    calls.push({ cmd, args: JSON.parse(JSON.stringify(args)) });
    if (fail[cmd]) throw { source: "broker", code: fail[cmd], message: fail[cmd] };
    if (answer[cmd]) return JSON.parse(JSON.stringify(answer[cmd]));
    return inner(cmd, args);
  };
  const logic: any = new (Component as any)({ mode: "pro" });
  logic.__host = {
    setLogicState(update: any, cb?: () => void) {
      const patch = typeof update === "function" ? update(logic.state) : update;
      if (patch) logic.state = { ...logic.state, ...patch };
      cb?.();
    },
    forceUpdate() {},
  };
  const notes: [string, string][] = [];
  logic.notify = (k: string, t: string) => notes.push([k, t]);
  logic.buildEntryNodes = () => {};
  logic.renderGraph = () => {};
  await logic.model.boot();
  logic.state = { ...logic.state, screen: "app", selected: "atlas", dialog: null };
  logic.renderVals();
  await flush(8);
  return { logic, calls, fail, answer, notes, S };
}
const sent = (calls: { cmd: string; args: any }[], cmd: string) => calls.filter((c) => c.cmd === cmd).map((c) => c.args);
const CLEAN_SCAN = { scannedEntries: 3, skipped: [], truncated: false, dismissed: 0, cachedProjects: 0, truncatedPhases: [], findings: [] };
const NOW = Math.floor(Date.now() / 1000);
const CLEAN_DOCTOR = { applied: false, fixCount: 0, fixes: [], unfixable: [], healthy: true, warnings: [], backup: { newestAt: NOW - 86400, count: 2 } };
const CLEAN_INSTALL = { findings: [], skipped: [] };

afterEach(() => {
  delete g.window;
});

describe("the words", () => {
  it("a backup is worth a word when there is none or it is old, and never when the broker does not say", () => {
    expect(backupFinding(undefined, NOW)).toBeNull();
    expect(backupFinding({ newestAt: null, count: 0 }, NOW)?.id).toBe("backup_none");
    expect(backupFinding({ newestAt: NOW - 30 * 86400, count: 1 }, NOW)).toBeNull();
    expect(backupFinding({ newestAt: NOW - 31 * 86400, count: 1 }, NOW)?.text).toBe("The newest backup is 31 days old.");
  });
  it("a tested backup opens and is complete; nothing more is claimed", () => {
    const day = () => "a day";
    const ok = backupTestText({ file: "b.cmbk", createdAt: 1, restorable: true, complete: true, projects: 1, entries: 2, problems: [], needsVaultPassphrase: true }, day);
    expect(ok).toContain("opens with that passphrase");
    expect(ok).toContain("1 project, 2 entries");
    expect(ok).toContain("you also need the vault passphrase you had that day");
    expect(ok).not.toMatch(/verified|authentic|guarantee/i);
    expect(backupTestText({ file: null, restorable: false, problems: [], projects: 0, entries: 0 }, day)).toMatch(/could not be opened/);
  });
  it("a tested backup that opens still says what is wrong in it", () => {
    const base = { file: "b.cmbk", createdAt: 1, restorable: true, complete: true, projects: 1, entries: 2, problems: [], needsVaultPassphrase: true };
    const text = backupTestText({ ...base, warnings: ["atlas: the descriptions file is damaged"] }, () => "a day");
    expect(text).toContain("opens with that passphrase");
    expect(text).toContain("Warning: atlas: the descriptions file is damaged.");
    expect(backupTestText(base, () => "a day")).not.toContain("Warning");
  });
  it("each kind of finding has a weight, and the cut list is counted by the broker", () => {
    expect(TIDY_KINDS.every((k) => ["error", "warn", "info"].includes(k.severity))).toBe(true);
    expect(tidyLine({ kind: "undescribed", node: "a", nodeLabel: "Atlas", count: 412, entries: [{ node: "a", entry: "e", name: "K" }] })).toBe("Atlas · 412 entries");
  });
  it("what can be dismissed, the wallet's tag, and what an undo loses", () => {
    const e = (node: string, entry: string, name = entry) => ({ node, entry, name });
    expect(tidyDismissPlan({ kind: "same_seed", entries: [e("a", "2"), e("a", "1")] })).toEqual({ node: "a", key: "1+2" });
    expect(tidyDismissPlan({ kind: "duplicate_value", entries: [e("a", "1"), e("b", "2")] })).toBeNull();
    expect(tidyDismissPlan({ kind: "undescribed", entries: [e("a", "1"), e("a", "2")] })).toBeNull();
    expect(walletTag({ entries: [e("a", "1", "Main Wallet ETH"), e("a", "2", "Main Wallet")] })).toBe("wallet:main-wallet");
    expect(undoLoss({ applied: [{ grantsRevoked: ["g"], historyDropped: 2 }] })).toBe("1 grant and 2 earlier values will not come back.");
    expect(undoLoss({ applied: [{}] })).toBe("");
  });
});

describe("Check now", () => {
  it("runs the installation, the vault's files and the entries, in that order, and changes nothing", async () => {
    const { logic, calls, answer } = await booted();
    Object.assign(answer, { install_check: CLEAN_INSTALL, maintenance_doctor: CLEAN_DOCTOR, vault_doctor_scan: CLEAN_SCAN });
    calls.length = 0;
    logic.renderVals().openCheckup();
    await flush();
    expect(calls.map((c) => c.cmd).filter((c) => /install_check|doctor/.test(c))).toEqual(["install_check", "maintenance_doctor", "vault_doctor_scan"]);
    expect(sent(calls, "maintenance_doctor")).toEqual([{ apply: false }]);
    const v = logic.renderVals();
    expect(v.chkAnswer).toBe("Everything is in order");
    expect(v.chkFixShow).toBe(false);
    expect(v.chkMoreShow).toBe(false);
  });

  it("a part that fails is named, the others still run, and nothing is called in order", async () => {
    const { logic, answer, fail } = await booted();
    Object.assign(answer, { install_check: { findings: [], skipped: [{ id: "service_stopped", reason: "sandbox" }] }, vault_doctor_scan: CLEAN_SCAN });
    fail.maintenance_doctor = "busy";
    logic.renderVals().openCheckup();
    await flush();
    const v = logic.renderVals();
    expect(v.chkAnswer).toBe("Nothing found in what was checked");
    expect(v.chkNot).toBe("Not checked: the background service (not allowed to look), the vault’s files.");
  });

  it("counts problems and warnings, keeps tips behind More suggestions", async () => {
    const { logic, answer } = await booted();
    Object.assign(answer, {
      install_check: { findings: [{ id: "leftovers", severity: "info", text: "2 leftover files.", items: [{ path: "/tmp/a", note: "" }], repair: "leftovers" }], skipped: [] },
      maintenance_doctor: { ...CLEAN_DOCTOR, healthy: false, unfixable: [{ node: "atlas", type: "about_unreadable", detail: "merge.env" }], backup: { newestAt: null, count: 0 } },
      vault_doctor_scan: { ...CLEAN_SCAN, findings: [{ kind: "undescribed", node: "atlas", nodeLabel: "Atlas", count: 9, entries: [] }] },
    });
    logic.renderVals().openCheckup();
    await flush();
    let v = logic.renderVals();
    expect(v.chkAnswer).toBe("2 things need attention");
    expect(v.chkRows.map((r: any) => r.id)).toEqual(["about_unreadable", "backup_none"]);
    expect(v.chkMoreLabel).toBe("More suggestions (2)");
    expect(v.chkMoreOpen).toBe(false);
    v.chkMoreToggle();
    v = logic.renderVals();
    expect(v.chkMoreRows.map((r: any) => r.id)).toEqual(["leftovers"]);
    expect(v.tidyMoreGroups.map((x: any) => x.kind)).toEqual(["undescribed"]);
  });

  it("Set aside asks first, then sends the project with apply", async () => {
    const { logic, calls, answer } = await booted();
    Object.assign(answer, { install_check: CLEAN_INSTALL, maintenance_doctor: { ...CLEAN_DOCTOR, unfixable: [{ node: "atlas", type: "about_unreadable", detail: "x" }] }, vault_doctor_scan: CLEAN_SCAN });
    logic.renderVals().openCheckup();
    await flush();
    logic.renderVals().chkRows[0].acts[0].go();
    expect(logic.renderVals().chkAskShow).toBe(true);
    expect(sent(calls, "maintenance_doctor")).toHaveLength(1);
    await logic.renderVals().chkAskGo();
    await flush();
    expect(sent(calls, "maintenance_doctor")[1]).toEqual({ apply: true, setAsideMemory: "atlas" });
  });

  it("Fix what is safe lists what it does and sends only the doctor's fixes and the permissions", async () => {
    const { logic, calls, answer } = await booted();
    Object.assign(answer, {
      install_check: {
        findings: [
          { id: "permissions", severity: "error", text: "One file can be read by others.", items: [{ path: "~/.credmgr/x", note: "" }], repair: "permissions" },
          { id: "leftovers", severity: "info", text: "A leftover.", items: [{ path: "/tmp/old", note: "" }], repair: "leftovers" },
        ],
        skipped: [], repaired: { done: [{ path: "~/.credmgr/x", note: "" }], failed: [] },
      },
      maintenance_doctor: { ...CLEAN_DOCTOR, fixCount: 1, fixes: [{ node: "atlas", type: "manifest" }] },
      vault_doctor_scan: CLEAN_SCAN,
    });
    logic.renderVals().openCheckup();
    await flush();
    calls.length = 0;
    logic.renderVals().chkFix();
    const rows = logic.renderVals().chkAskRows.map((r: any) => r.text);
    expect(rows).toHaveLength(2);
    expect(rows.join()).not.toContain("/tmp/old");
    expect(calls).toEqual([]);
    await logic.renderVals().chkAskGo();
    await flush();
    expect(sent(calls, "maintenance_doctor")[0]).toEqual({ apply: true });
    expect(sent(calls, "install_check")).toEqual([{ repair: "permissions" }]);
  });

  it("a repair the shell could not make is said by name", async () => {
    const { logic, answer } = await booted();
    Object.assign(answer, {
      install_check: { findings: [{ id: "leftovers", severity: "info", text: "A leftover.", items: [{ path: "/tmp/old", note: "" }], repair: "leftovers" }], skipped: [], repaired: { done: [], failed: [{ path: "/tmp/old", reason: "in use" }] } },
      maintenance_doctor: CLEAN_DOCTOR, vault_doctor_scan: CLEAN_SCAN,
    });
    logic.renderVals().openCheckup();
    await flush();
    logic.askCheckup("leftovers");
    await logic.renderVals().chkAskGo();
    expect(logic.renderVals().chkErr).toBe("Not removed: /tmp/old (in use)");
  });

  it("locking drops the answers and the undo plan", async () => {
    const { logic } = await booted();
    logic.renderVals().openCheckup();
    await flush();
    logic.setState({ tidyUndo: { moves: [{}], count: 1, loss: "" } });
    logic.showLock();
    expect([logic.state.checkup, logic.state.tidy, logic.state.tidyUndo, logic.state.overlay]).toEqual([null, null, null, null]);
  });
});

describe("undo, dismissed, backups", () => {
  const HOOK = { id: "e-g2", name: "atlas-hook", type: "api", sensitivity: "low", value: "fixture-value-atlas-hook", modified: NOW, rotatedAt: null, expiresAt: null };
  it("the moves just made can be undone once; a conflict moves nothing and offers a new check", async () => {
    const { logic, calls, fail, S } = await booted((s) => s.entries.global.push(HOOK));
    logic.renderVals().openCheckup();
    await flush();
    logic.renderVals().openTidyApply();
    await logic.renderVals().tidyApplyGo?.();
    if (!logic.state.tidyUndo) await logic.applyTidyPlan();
    await flush();
    expect(S.entries.atlas.map((e: any) => e.id)).toContain("e-g2");
    expect(logic.renderVals().tidyUndoShow).toBe(true);
    fail.vault_doctor_apply = "conflict";
    await logic.renderVals().tidyUndoGo();
    expect(logic.renderVals().tidyUndoText).toMatch(/Nothing was moved/);
    expect(logic.renderVals().tidyUndoCan).toBe(false);
    delete fail.vault_doctor_apply;
    const back = sent(calls, "vault_doctor_apply").at(-1);
    logic.setState({ tidyUndo: { moves: back.moves, count: back.moves.length, loss: "", busy: false, error: "" } });
    await logic.renderVals().tidyUndoGo();
    await flush();
    expect(S.entries.global.map((e: any) => e.id)).toContain("e-g2");
    expect(sent(calls, "vault_doctor_apply").at(-1).reason).toMatch(/undo/);
    expect(logic.state.tidyUndo).toBeNull();
  });

  it("an undo that stops part-way keeps the rest offered, at the generations it left, and says how many", async () => {
    const { logic, calls, answer } = await booted();
    logic.renderVals().openCheckup();
    await flush();
    const move = (entry: string) => ({ node: "atlas", entry, to: "global", generation: 7 });
    answer.vault_doctor_apply = {
      complete: false, notApplied: 2, stopped: { index: 1, code: "node_locked" },
      applied: [{ node: "global", entry: "e1", from: "atlas", generation: 8, toGeneration: 3 }],
    };
    logic.setState({ tidyUndo: { moves: [move("e1"), move("e2"), move("e3")], count: 3, loss: "", busy: false, error: "" } });
    await logic.renderVals().tidyUndoGo();
    await flush();
    let v = logic.renderVals();
    expect(v.tidyUndoCan).toBe(true);
    expect(v.tidyUndoText).toMatch(/1 entry moved back.*node_locked.*2 entries are still to be moved back/);
    answer.vault_doctor_apply = { complete: true, notApplied: 0, applied: [{}, {}] };
    await logic.renderVals().tidyUndoGo();
    await flush();
    expect(sent(calls, "vault_doctor_apply").at(-1).moves).toEqual([{ ...move("e2"), generation: 8 }, { ...move("e3"), generation: 8 }]);
    expect(logic.state.tidyUndo).toBeNull();
  });

  it("warnings on a tested backup are a row of their own", async () => {
    const { logic, answer } = await booted();
    Object.assign(answer, {
      install_check: CLEAN_INSTALL, maintenance_doctor: CLEAN_DOCTOR, vault_doctor_scan: CLEAN_SCAN,
      maintenance_backup_check: { file: "b.cmbk", createdAt: 1, restorable: true, complete: true, problems: [], projects: 1, entries: 2, needsVaultPassphrase: true, warnings: ["atlas: the descriptions file is damaged"] },
    });
    logic.renderVals().openCheckup();
    await flush();
    logic.renderVals().chkTestOpen();
    logic._adminPass = "fixture backup passphrase";
    await logic.submitAdminPass();
    await flush();
    const v = logic.renderVals();
    expect(v.chkTestText).toContain("descriptions file is damaged");
    expect(v.chkRows.map((r: any) => r.id)).toEqual(["backup_warnings"]);
  });

  it("Put all back sends one call per project that has any", async () => {
    const { logic, calls, answer } = await booted();
    const f = (node: string, a: string, b: string) => ({ kind: "duplicate_value", match: "exact", dismissed: true, entries: [a, b].map((entry) => ({ node, nodeLabel: node, entry, name: entry, ref: 1, generation: 1 })) });
    Object.assign(answer, { install_check: CLEAN_INSTALL, maintenance_doctor: CLEAN_DOCTOR, vault_doctor_scan: { ...CLEAN_SCAN, dismissed: 3, findings: [f("atlas", "a", "b"), f("atlas", "c", "d"), f("beacon", "e", "f")] }, merge_restore_all: { restored: 1 } });
    logic.setState({ tidyShowDismissed: true });
    logic.renderVals().openCheckup();
    await flush();
    const v = logic.renderVals();
    expect(v.chkAnswer).toBe("Everything is in order"); // a dismissed group is not counted
    expect(v.tidyDismissedGroups[0].rows).toHaveLength(3);
    await v.tidyRestoreAll();
    expect(sent(calls, "merge_restore_all")).toEqual([{ node: "atlas" }, { node: "beacon" }]);
  });

  it("Test a backup sends the passphrase once and says what it showed", async () => {
    const { logic, calls } = await booted();
    logic.renderVals().openCheckup();
    await flush();
    logic.renderVals().chkTestOpen();
    expect(logic.state.dialog).toBe("adminPass");
    logic._adminPass = "fixture backup passphrase";
    await logic.submitAdminPass();
    await flush();
    expect(sent(calls, "maintenance_backup_check")).toHaveLength(1);
    expect(logic.renderVals().chkTestText).toMatch(/opens with that passphrase/);
    expect(JSON.stringify(logic.state)).not.toContain("fixture backup passphrase");
  });
});
