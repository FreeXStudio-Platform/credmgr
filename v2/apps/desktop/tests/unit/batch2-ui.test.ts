// 2.12.0 screens (docs/37 §5, §6): the header box as a command box, moving several entries, importing over existing entries, a dropped
// file, the clipboard timer, a project's rare options, and putting a setting back.  Through the real bridge client and the fixture broker.
import { afterEach, describe, expect, it } from "vitest";

import Component from "../../src/design/logic/core.js";
import { aboutPatch, aboutProblem, usageText } from "../../src/design/logic/details.js";
import { parentTargets } from "../../src/design/logic/project-more.js";
import { matchActions, parseSearch } from "../../src/design/logic/search.js";
import { brokerScript } from "../fixtures/broker/script.mjs";

const g = globalThis as unknown as { window?: any };
const flush = async (n = 12) => {
  for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0));
};

async function booted(open: Record<string, unknown> = {}) {
  const win: any = {};
  g.window = win;
  new Function("window", brokerScript({ locked: false, ...open }))(win);
  const calls: { cmd: string; args: any }[] = [];
  const fail: Record<string, string> = {};
  const inner = win.__TAURI_INTERNALS__.invoke;
  win.__TAURI_INTERNALS__.invoke = async (cmd: string, args: any = {}) => {
    calls.push({ cmd, args: JSON.parse(JSON.stringify(args)) });
    if (fail[cmd]) throw { source: "broker", code: fail[cmd], message: fail[cmd] };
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
  logic.select = (id: string) => logic.setState({ selected: id, openEntry: null });
  await logic.model.boot();
  logic._mounted = true;
  logic.state = { ...logic.state, screen: "app", selected: "atlas", dialog: null };
  logic.renderVals();
  await flush();
  return { logic, calls, fail, notes, S: win.__brokerFixture.S };
}
const sent = (calls: { cmd: string; args: any }[], cmd: string) => calls.filter((c) => c.cmd === cmd).map((c) => c.args);

afterEach(() => {
  delete g.window;
});

describe("details", () => {
  it("sends only what changed, and refuses what the broker would", () => {
    const orig = { description: "a", url: "", note: "n" };
    expect(aboutPatch({ description: "a", url: "", note: "" }, orig)).toEqual({ note: "" });
    expect(aboutProblem({ description: "x".repeat(201), url: "", note: "" })).toBeTruthy();
    expect(aboutProblem({ description: "", url: "javascript:alert(1)", note: "" })).toMatch(/http/);
    expect(aboutProblem({ description: "d", url: "https://a.example/x", note: "" })).toBeFalsy();
  });
  it("usage that is not known is said so, never as never used", () => {
    expect(usageText(null, 1760000000)).not.toMatch(/never|not used/i);
  });
});

describe("the header box", () => {
  it("reads tag: and type:, and says which types there are", () => {
    expect(parseSearch("tag:prod aws key")).toEqual({ term: "aws key", filter: { tag: "prod" }, badType: "", pending: false });
    expect(parseSearch("type:wallet").filter).toEqual({ type: "wallet" });
    expect(parseSearch("type:wal")).toMatchObject({ filter: null, badType: "wal" });
    expect(parseSearch("tag:")).toMatchObject({ filter: null, pending: true });
  });
  it("offers at most four actions, best match first", () => {
    const acts = ["Settings: Backup", "Back up now", "Lock the vault", "Settings: Security", "Settings: Agents", "Settings: Activity"].map((label) => ({ label, words: "settings", go() {} }));
    expect(matchActions(acts, "back").map((a: any) => a.label)).toEqual(["Back up now", "Settings: Backup"]);
    expect(matchActions(acts, "settings")).toHaveLength(4);
    expect(matchActions(acts, "s")).toEqual([]);
  });
  it("a filter goes to the broker with the words left over; a half-typed type asks nothing", async () => {
    const { logic, calls } = await booted();
    logic.setState({ searchQ: "type:api stripe", searchOpen: true });
    await logic.runSearch("type:api stripe");
    expect(sent(calls, "search").at(-1)).toEqual({ term: "stripe", type: "api" });
    const n = sent(calls, "search").length;
    logic.setState({ searchQ: "type:wal" });
    await logic.runSearch("type:wal");
    expect(sent(calls, "search")).toHaveLength(n);
    expect(logic.renderVals().searchNote).toMatch(/Types: server/);
  });
  it("the chips list favourites, what expires and what is unused, and say when that cannot be known", async () => {
    const { logic, calls, S } = await booted();
    logic.setState({ searchOpen: true });
    expect(logic.renderVals().searchChips.map((c: any) => c.label)).toEqual(["Favourites", "Expiring", "Unused"]);
    await logic.pickSearchChip("favourite");
    expect(sent(calls, "search").at(-1)).toEqual({ term: "", favourite: true });
    expect(logic.renderVals().searchNote).toMatch(/No favourites yet/);
    await logic.pickSearchChip("expiring");
    expect(sent(calls, "entry_expiring")).toHaveLength(1);
    S.usageUnknown = true;
    await logic.pickSearchChip("unused");
    expect(logic.renderVals().searchNote).toMatch(/does not go back far enough/);
    await logic.pickSearchChip("unused");
    expect(logic.state.searchChip).toBeNull();
  });
  it("an action opens its own screen and never runs before the broker has answered", async () => {
    const { logic } = await booted();
    logic.setState({ searchOpen: true, searchQ: "check" });
    const v = logic.renderVals();
    expect(v.searchDo.map((d: any) => d.label)).toContain("Check now");
    let went = 0;
    logic.openCheckup = () => went++;
    v.onSearchKey({ key: "Enter", preventDefault() {} });
    expect(went).toBe(0);
    await logic.runSearch("check");
    logic.renderVals().onSearchKey({ key: "Enter", preventDefault() {} });
    expect(went).toBe(1);
    expect(logic.state.searchQ).toBe("");
  });
});

describe("select and move", () => {
  it("sends the ticked entries as one plan with its reason, and keeps the way back for Check-up", async () => {
    const { logic, calls, notes, S } = await booted();
    logic.renderVals().pickStart();
    let v = logic.renderVals();
    const rows = v.inspEntries;
    expect(rows.every((r: any) => r.pick && !r.notPick)).toBe(true);
    expect(v.pickMoveDisabled).toBe(true);
    rows[0].toggle();
    rows[1].toggle();
    v = logic.renderVals();
    expect(v.pickMoveLabel).toBe("Move 2…");
    v.pickMove();
    v = logic.renderVals();
    expect(v.mvMany).toBe(true);
    expect(v.mvNames).toHaveLength(2);
    v.onMvTo({ target: { value: "beacon" } });
    expect(sent(calls, "vault_doctor_apply")).toEqual([]);
    await logic.renderVals().saveMoveForm();
    await flush();
    const [plan] = sent(calls, "vault_doctor_apply");
    expect(plan.reason).toBe("moved by hand");
    expect(plan.moves).toHaveLength(2);
    expect(plan.moves.every((m: any) => m.node === "atlas" && m.to === "beacon" && m.generation > 0)).toBe(true);
    expect(S.entries.beacon.map((e: any) => e.id)).toEqual(expect.arrayContaining(plan.moves.map((m: any) => m.entry)));
    expect(notes.at(-1)?.[1]).toMatch(/^2 entries moved to beacon\. Check-up can undo this/);
    expect(logic.state.tidyUndo.moves).toHaveLength(2);
    expect(logic.state.picking).toBeNull();
  });
  it("a refusal moves nothing and keeps the dialog; another project's ticks are not used", async () => {
    const { logic, fail } = await booted();
    logic.setState({ picking: { node: "beacon", ids: ["e-b1"] } });
    expect(logic.renderVals().pickOn).toBe(false);
    const list = logic.vault.entries.atlas.slice(0, 2);
    logic.openMoveMany("atlas", list);
    fail.vault_doctor_apply = "entry_exists";
    await logic.renderVals().saveMoveForm();
    expect(logic.state.dialog).toBe("move");
    expect(logic.renderVals().mvErr).toMatch(/Nothing was moved/);
  });
});

describe("import", () => {
  const open = async (x: Awaited<ReturnType<typeof booted>>, text: string) => {
    x.logic.openImportDlg("atlas");
    x.logic.setImportForm({ text });
    await x.logic.importPreview();
  };
  it("Update existing asks the broker again, marks new, same and will change, and writes only on Import", async () => {
    const x = await booted();
    const one = x.S.entries.atlas.find((e: any) => !e.fields && e.value) || x.S.entries.atlas[0];
    await open(x, `NEW_ONE=fixture-new\n${one.name}=fixture-changed`);
    expect(x.logic.renderVals().imBlocked).toBe(true);
    await x.logic.renderVals().onImUpdate();
    const v = x.logic.renderVals();
    expect(sent(x.calls, "entry_import_env").at(-1)).toMatchObject({ dryRun: true, onConflict: "update" });
    expect(v.imRows.map((r: any) => r.label)).toEqual(["new", "will change"]);
    expect(v.imRunLabel).toBe("Import 1, update 1");
    await v.imRun();
    await flush();
    expect(sent(x.calls, "entry_import_env").at(-1)).toMatchObject({ onConflict: "update" });
    expect(sent(x.calls, "entry_import_env").at(-1).dryRun).toBeUndefined();
    expect(x.notes.at(-1)?.[1]).toMatch(/has a new value; the earlier one is in its History/);
    expect(JSON.stringify(x.notes)).not.toContain("fixture-changed");
  });
  it("a dropped file opens the import for the project in view, and nothing is sent", async () => {
    const x = await booted();
    x.calls.length = 0;
    let stopped = 0;
    const drop = (over: any = {}, text = "A=1") => ({ preventDefault: () => stopped++, target: { closest: () => null }, dataTransfer: { types: ["Files"], files: [{ name: ".env", size: 3, text: async () => text }] }, ...over });
    await x.logic.onWindowDrop(drop());
    expect(x.logic.state.dialog).toBe("importEnv");
    expect(x.logic.state.importForm).toMatchObject({ node: "atlas", text: "A=1", fileName: ".env", stage: "input" });
    expect(x.calls).toEqual([]);
    // the QR zone keeps its own drops; another dialog takes none, but the window is still not navigated away
    stopped = 0;
    x.logic.setState({ dialog: null, importForm: null });
    await x.logic.onWindowDrop(drop({ target: { closest: () => ({}) } }));
    expect([stopped, x.logic.state.dialog]).toEqual([0, null]);
    x.logic.setState({ dialog: "move" });
    await x.logic.onWindowDrop(drop());
    expect([stopped, x.logic.state.dialog]).toEqual([1, "move"]);
    x.logic.setState({ dialog: null });
    await x.logic.onWindowDrop(drop({}, "PNG\u0000"));
    expect(x.logic.renderVals().imErr).toBe("That is not a text file.");
    expect(x.logic.state.importForm.text).toBe("");
  });
});

describe("the clipboard timer", () => {
  it("is one of five choices and goes to the broker, which the shell asks at every copy", async () => {
    const { logic } = await booted();
    const v = logic.renderVals();
    expect(v.clipSecsOpts.map((o: any) => o.value)).toEqual(["10", "20", "30", "60", "90"]);
    v.onClipSecs({ target: { value: "60" } });
    expect(logic.state.clipboardClearSecs).toBe(60);
    expect(logic.renderVals().clipSecsVal).toBe("60");
  });
});

describe("Project options, More options", () => {
  const more = async (open = {}) => {
    const x = await booted(open);
    await x.logic.openNodeOpts("beacon");
    x.logic.renderVals().noMoreToggle();
    return x;
  };
  it("a project moves only where two levels allow, and never to where it is", () => {
    const n = (id: string, depth: number, parentId: string | null, kind = "project") => ({ id, label: id, depth, parentId, kind });
    const nodes = [n("global", 0, null, "global"), n("a", 1, "global"), n("b", 1, "global"), n("a1", 2, "a", "sub")];
    expect(parentTargets(nodes, "b").map((t: any) => t.id)).toEqual(["a"]);
    expect(parentTargets(nodes, "a")).toEqual([]); // it has a sub-project
    expect(parentTargets(nodes, "a1").map((t: any) => t.id)).toEqual(["global", "b"]);
  });
  it("work folders: says the present ones cannot be shown, replaces the list, shows what was stored", async () => {
    const { logic, calls } = await more();
    expect(logic.renderVals().nmFoldersLabel).toBe("Clear folders");
    logic.renderVals().onNmFolders({ target: { value: "/srv/one\n\n/srv/two" } });
    await logic.renderVals().nmFoldersGo();
    expect(sent(calls, "node_set_workdirs")).toEqual([{ node: "beacon", workdirs: ["/srv/one", "/srv/two"] }]);
    expect(logic.renderVals().nmNote).toBe("Work folders now: /srv/one, /srv/two");
    expect(logic.state.dialog).toBe("nodeOpts");
  });
  it("a new key asks once more before it is made", async () => {
    const { logic, calls } = await more();
    await logic.renderVals().nmKeyGo();
    expect(sent(calls, "node_rekey")).toEqual([]);
    await logic.renderVals().nmKeyGo();
    await flush();
    expect(sent(calls, "node_rekey")).toEqual([{ node: "beacon" }]);
    expect(logic.renderVals().nmNote).toMatch(/New key made/);
  });
  it("the project's own second factor: the vault's dialog for one project, then removed with its own code", async () => {
    const { logic, calls, S } = await more();
    await logic.renderVals().nmGateSet();
    expect(logic.state.dialog).toBe("gateEnrol");
    expect(logic.renderVals().gateTitle).toBe("a second factor for beacon");
    expect(sent(calls, "vault_gate_enroll_begin")).toEqual([]);
    logic.setGate({ totp: S.enrollCode });
    await logic.confirmGateEnrol();
    expect(sent(calls, "node_gate_enroll_confirm")).toEqual([{ node: "beacon", code: S.enrollCode }]);
    expect(logic.renderVals().gateCodes).toHaveLength(10);
    logic.finishGateEnrol();
    logic.setState({ gateFlow: null });
    await logic.openNodeOpts("beacon");
    logic.renderVals().noMoreToggle();
    logic.renderVals().nmGateAsk();
    logic.renderVals().onNmCode({ target: { value: S.enrollCode } });
    await logic.renderVals().nmGateRemove();
    expect(sent(calls, "node_gate_verify")).toHaveLength(1);
    expect(sent(calls, "node_gate_remove")).toHaveLength(1);
    expect(logic.renderVals().nmNote).toMatch(/removed/);
    expect(logic.state.noMore.code).toBe("");
  });
  it("an answer for one project is not written into the form now open for another, nor after a lock", async () => {
    const { logic, fail } = await more();
    const inner = g.window.__TAURI_INTERNALS__.invoke;
    let release = () => {};
    g.window.__TAURI_INTERNALS__.invoke = async (cmd: string, args: any) => {
      if (cmd === "node_set_workdirs") await new Promise<void>((r) => (release = r));
      return inner(cmd, args);
    };
    const open = async (node: string) => {
      logic.setState({ dialog: null });
      logic.renderVals();
      await flush(2);
      await logic.openNodeOpts(node);
      logic.renderVals().noMoreToggle();
    };
    for (const refused of [false, true]) {
      if (refused) fail.node_set_workdirs = "conflict";
      await open("beacon");
      const going = logic.renderVals().nmFoldersGo();
      await flush(2);
      await open("atlas");
      release();
      await going;
      const v = logic.renderVals();
      expect([v.nmNote, v.nmErr, logic.state.noMore.busy]).toEqual(["", "", ""]);
    }
    delete fail.node_set_workdirs;
    await open("beacon");
    const going = logic.renderVals().nmFoldersGo();
    await flush(2);
    logic.showLock("");
    release();
    await going;
    expect(logic.state.noMore).toBeNull();
  });
  it("a refusal is said in the dialog and closing drops a typed code", async () => {
    const { logic, fail } = await more();
    fail.node_reparent = "name_taken";
    logic.renderVals().onNmParent({ target: { value: "atlas" } });
    await logic.renderVals().nmParentGo();
    expect(logic.state.dialog).toBe("nodeOpts");
    logic.renderVals().onNmCode({ target: { value: "123456" } });
    logic.setState({ dialog: null });
    logic.renderVals();
    await flush(2);
    expect(logic.state.noMore).toBeNull();
  });
});

describe("Recent changes of settings", () => {
  it("lists them newest first and puts the last one of a setting back", async () => {
    const { logic, calls, notes } = await booted();
    const w = g.window;
    await w.__TAURI_INTERNALS__.invoke("settings_set", { id: "app.autoLockMins", value: 5, reason: "fixture change" });
    await logic.loadSettingHistory();
    const rows = logic.renderVals().sbHistRows;
    expect(rows.length).toBeGreaterThan(0);
    const row = rows.find((r: any) => r.can);
    expect(row.aria).toMatch(/^put back /);
    await row.go();
    expect(sent(calls, "settings_revert")[0]).toMatchObject({ change: row.change });
    expect(notes.at(-1)?.[1]).toBe("Put back.");
  });
});
