// Register rows R24 and R19: the tag filter on a node's entry list (exact match, from the list rows already loaded, no broker call),
// the grant dialog saying why Create grant is dimmed, and the Settings shortcut.  The tag filter runs through the real logic class
// against the fixture broker, as tags-merge.test.ts does.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it } from "vitest";

import Component from "../../src/design/logic/core.js";
import { activeTagFilter, filterByTag, tagCounts } from "../../src/design/logic/finder.js";
import { isSettingsChord } from "../../src/design/logic/session.js";
import { grantMissing } from "../../src/design/logic/settings.js";
import { brokerScript } from "../fixtures/broker/script.mjs";

const ROOT = resolve(__dirname, "../..");
const read = (rel: string) => readFileSync(resolve(ROOT, rel), "utf8");
const g = globalThis as unknown as { window?: any };

const E = (id: string, tags?: string[]) => ({ id, name: id, type: "api", tags });

async function booted(plant?: (S: any) => void) {
  const win: any = {};
  g.window = win;
  new Function("window", brokerScript({ locked: false }))(win);
  const calls: string[] = [];
  const inner = win.__TAURI_INTERNALS__.invoke;
  win.__TAURI_INTERNALS__.invoke = async (cmd: string, args: Record<string, unknown> = {}) => {
    calls.push(cmd);
    return inner(cmd, args);
  };
  if (plant) plant(win.__brokerFixture.S);
  const logic: any = new (Component as any)({ mode: "pro" });
  logic.__host = {
    setLogicState(update: any, cb?: () => void) {
      const patch = typeof update === "function" ? update(logic.state) : update;
      if (patch) logic.state = { ...logic.state, ...patch };
      cb?.();
    },
    forceUpdate() {},
  };
  logic.notify = () => {};
  logic.buildEntryNodes = () => {};
  logic.renderGraph = () => {};
  await logic.model.boot();
  logic.state = { ...logic.state, screen: "app", selected: "atlas", dialog: null };
  logic.renderVals();
  for (let i = 0; i < 8; i++) await new Promise((r) => setTimeout(r, 0));
  return { logic, calls };
}

afterEach(() => {
  delete g.window;
});

describe("tag filter helpers (pure)", () => {
  const list = [E("a", ["prod", "eu"]), E("b", ["prod"]), E("c"), E("d", ["production"])];

  it("counts each tag once per entry, most used first then alphabetical", () => {
    expect(tagCounts(list)).toEqual([
      { tag: "prod", count: 2 },
      { tag: "eu", count: 1 },
      { tag: "production", count: 1 },
    ]);
    expect(tagCounts([])).toEqual([]);
    expect(tagCounts(undefined)).toEqual([]);
  });

  it("matches a tag exactly: 'prod' does not find 'production' (ADR-174 item 24)", () => {
    expect(filterByTag(list, "prod").map((e: { id: string }) => e.id)).toEqual(["a", "b"]);
    expect(filterByTag(list, "pro")).toEqual([]);
    expect(filterByTag(list, "").map((e: { id: string }) => e.id)).toEqual(["a", "b", "c", "d"]);
  });

  it("applies only on the node it was chosen on, and ends when no entry carries the tag any more", () => {
    expect(activeTagFilter({ node: "atlas", tag: "prod" }, "atlas", list)).toBe("prod");
    expect(activeTagFilter({ node: "atlas", tag: "prod" }, "beacon", list)).toBe("");
    expect(activeTagFilter({ node: "atlas", tag: "gone" }, "atlas", list)).toBe("");
    expect(activeTagFilter(null, "atlas", list)).toBe("");
  });
});

describe("the tag filter on the inspector's list", () => {
  const plant = (S: any) => {
    const [first, second] = S.entries.atlas;
    first.tags = ["prod", "eu"];
    second.tags = ["prod"];
  };

  it("shows nothing when no entry on the node has a tag", async () => {
    const { logic } = await booted();
    const v = logic.renderVals();
    expect(v.tagFilterShow).toBe(false);
  });

  it("offers the node's tags, narrows the list with no broker call, and clears", async () => {
    const { logic, calls } = await booted(plant);
    let v = logic.renderVals();
    const all = v.inspEntries.length;
    expect(v.tagFilterShow).toBe(true);
    expect(v.tagFilterOpts).toEqual([
      { value: "prod", label: "prod (2)" },
      { value: "eu", label: "eu (1)" },
    ]);
    const before = calls.length;
    v.onTagFilter({ target: { value: "eu" } });
    v = logic.renderVals();
    expect(v.tagFilterOn).toBe(true);
    expect(v.inspEntries).toHaveLength(1);
    expect(v.tagFilterNote).toBe(`Showing 1 of ${all} entries tagged eu.`);
    expect(calls.length).toBe(before); // the list on screen was filtered: nothing was asked of the broker
    v.clearTagFilter();
    v = logic.renderVals();
    expect(v.tagFilterOn).toBe(false);
    expect(v.inspEntries).toHaveLength(all);
  });

  it("does not carry over to another node", async () => {
    const { logic } = await booted(plant);
    logic.renderVals().onTagFilter({ target: { value: "prod" } });
    logic.state = { ...logic.state, selected: "beacon" };
    const v = logic.renderVals();
    expect(v.tagFilterOn).toBe(false);
  });
});

describe("the grant dialog says why Create grant is dimmed", () => {
  it("names the first thing missing, in the order the form asks for it", () => {
    expect(grantMissing({ reason: "short", from: "a", to: "b" }, ["read"])).toMatch(/at least 8 characters/);
    expect(grantMissing({ reason: "a good reason", from: "a", to: "a" }, ["read"])).toMatch(/two different nodes/);
    expect(grantMissing({ reason: "a good reason", from: "a", to: "b" }, [])).toMatch(/at least one of read/);
    expect(grantMissing({ reason: "a good reason", from: "a", to: "b" }, ["notes"])).toBe("");
  });

  it("is shown by the template and bound in renderVals", () => {
    expect(read("src/design/screens/S11-grant.html")).toContain("{{grantNeeds}}");
  });
});

describe("the Settings shortcut (Command-comma)", () => {
  const key = (o: Record<string, unknown>) => ({ metaKey: false, ctrlKey: false, shiftKey: false, altKey: false, key: ",", ...o });

  it("is Command or Control with a comma and nothing else", () => {
    expect(isSettingsChord(key({ metaKey: true }))).toBe(true);
    expect(isSettingsChord(key({ ctrlKey: true }))).toBe(true);
    expect(isSettingsChord(key({}))).toBe(false); // a bare comma is typing
    expect(isSettingsChord(key({ metaKey: true, shiftKey: true }))).toBe(false);
    expect(isSettingsChord(key({ metaKey: true, altKey: true }))).toBe(false);
    expect(isSettingsChord(key({ metaKey: true, key: "." }))).toBe(false);
    expect(isSettingsChord(null)).toBe(false);
  });

  it("opens Settings from the signed-in app and nowhere else", async () => {
    const { logic } = await booted();
    expect(logic.settingsShortcut()).toBe(true);
    expect(logic.state.overlay).toBe("settings");
    expect(logic.settingsShortcut()).toBe(false); // already open: nothing more to do

    logic.state = { ...logic.state, overlay: null, dialog: "grant" };
    expect(logic.settingsShortcut()).toBe(false); // a dialog is open: Escape first, as for every shortcut
    expect(logic.state.overlay).toBeNull();

    logic.state = { ...logic.state, dialog: null, screen: "lock" };
    expect(logic.settingsShortcut()).toBe(false); // the Lock screen has no Settings
    expect(logic.state.overlay).toBeNull();
  });

  it("is wired into the page's key handler before the typing check, so it works from a text field", () => {
    const core = read("src/design/logic/core.js");
    expect(core.indexOf("isSettingsChord(e)")).toBeGreaterThan(0);
    expect(core.indexOf("isSettingsChord(e)")).toBeLessThan(core.indexOf("if(typing)return;"));
  });
});
