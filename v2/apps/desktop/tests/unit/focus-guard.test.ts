// Delayed focus moves (register rows T25, T26).  A move made a few milliseconds after a dialog opens, re-opens or a menu opens must never take the
// keyboard from a text control the user already reached.  No browser here: `document` is a stand-in that holds an active element and the
// elements a selector finds, which is all the logic reads.
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("../../src/vault/actions/write", async (orig) => ({ ...((await orig()) as object), createEntry: async () => ({ pending: false, entry: "e1" }), nameWarningText: () => "", possibleSeedIds: () => [] }));

import Component from "../../src/design/logic/core.js";
import { focusUnlessReached, isEditable, userAlreadyReached } from "../../src/design/logic/focus.js";

type El = { tagName: string; type?: string; name: string; attrs: Record<string, string>; focus: () => void; setAttribute: (k: string, v: string) => void };
let active: El | null;
let found: Record<string, El | null>;
const el = (tagName: string, name: string, type?: string): El => {
  const e: El = { tagName, type, name, attrs: {}, focus: () => { active = e; }, setAttribute: (k, v) => { e.attrs[k] = v; } };
  return e;
};
const body = el("BODY", "body");

beforeEach(() => {
  vi.useFakeTimers();
  active = body;
  found = {};
  (globalThis as any).document = { get activeElement() { return active; }, body, querySelector: (sel: string) => found[sel] ?? null };
});
afterEach(() => {
  vi.useRealTimers();
  delete (globalThis as any).document;
});

describe("isEditable / userAlreadyReached", () => {
  it("text controls are editable; buttons, checkboxes and the body are not", () => {
    expect(isEditable(el("INPUT", "a", "text"))).toBe(true);
    expect(isEditable(el("INPUT", "a", "password"))).toBe(true);
    expect(isEditable(el("TEXTAREA", "a"))).toBe(true);
    expect(isEditable(el("SELECT", "a"))).toBe(true);
    expect(isEditable(el("INPUT", "a", "checkbox"))).toBe(false);
    expect(isEditable(el("BUTTON", "a"))).toBe(false);
    expect(isEditable(body)).toBe(false);
    expect(isEditable(null)).toBe(false);
  });
  it("is false for the target itself, for a button and for the body", () => {
    const target = el("INPUT", "name", "text");
    active = target;
    expect(userAlreadyReached(target)).toBe(false);
    active = el("BUTTON", "save");
    expect(userAlreadyReached(target)).toBe(false);
    active = body;
    expect(userAlreadyReached(target)).toBe(false);
    active = el("TEXTAREA", "value");
    expect(userAlreadyReached(target)).toBe(true);
  });
});

describe("dialog boundary", () => {
  it("a text field left focused behind a newly opened dialog does not keep the keyboard out of it", () => {
    const behind = el("INPUT", "passphrase", "password");
    const inside = el("INPUT", "second factor", "text");
    const dialog = { contains: (x: unknown) => x === inside };
    const target: any = { ...el("INPUT", "first", "text"), closest: () => dialog };
    target.focus = () => { active = target; };
    active = behind;
    expect(userAlreadyReached(target)).toBe(false);
    expect(focusUnlessReached(target)).toBe(true);
    expect(active).toBe(target);
    active = inside;
    expect(userAlreadyReached(target)).toBe(true);
  });
});

describe("focusUnlessReached", () => {
  it("moves focus and marks it settled when the user is nowhere in particular", () => {
    const target = el("INPUT", "name", "text");
    active = el("BUTTON", "save and add another");
    expect(focusUnlessReached(target)).toBe(true);
    expect(active).toBe(target);
    expect(target.attrs["data-focus-settled"]).toBe("true");
  });
  it("leaves a text control the user already reached alone, and marks that control settled", () => {
    const target = el("INPUT", "name", "text");
    const value = el("TEXTAREA", "value");
    active = value;
    expect(focusUnlessReached(target)).toBe(false);
    expect(active).toBe(value);
    expect(value.attrs["data-focus-settled"]).toBe("true");
    expect(target.attrs["data-focus-settled"]).toBeUndefined();
  });
  it("does nothing for a target that is not on the page", () => {
    expect(focusUnlessReached(null)).toBe(false);
  });
});

async function logic() {
  const l = new (Component as any)({ mode: "pro" });
  await l.model.boot();
  l.__host = { setLogicState: (u: unknown, cb?: () => void) => { const n = typeof u === "function" ? (u as (s: unknown) => unknown)(l.state) : u; if (n) l.state = { ...l.state, ...(n as object) }; cb?.(); }, forceUpdate: () => {} };
  return l;
}

describe("T26: the delayed focus moves", () => {
  it("focusLater (a dialog's first control, 40 ms late) does not pull the keyboard back from a field the user already reached", async () => {
    const l = await logic();
    const first = el("INPUT", "first", "password");
    const later = el("INPUT", "second", "password");
    found["input.first"] = first;
    l.focusLater("input.first");
    active = later; // a fast typist, a paste, a password manager
    vi.advanceTimersByTime(60);
    expect(active).toBe(later);
  });
  it("focusLater still moves focus when nothing was reached", async () => {
    const l = await logic();
    const first = el("INPUT", "first", "password");
    found["input.first"] = first;
    l.focusLater("input.first");
    vi.advanceTimersByTime(60);
    expect(active).toBe(first);
    expect(first.attrs["data-focus-settled"]).toBe("true");
  });
  it("the field menu's first item (30 ms late) does not pull the keyboard back from a field the user already reached", async () => {
    const l = await logic();
    const item = el("BUTTON", "Edit…");
    const field = el("INPUT", "label", "text");
    found[".cm-fieldmenu button:not([disabled])"] = item;
    l.toggleFieldMenu("atlas/e1/f1");
    active = field;
    vi.advanceTimersByTime(60);
    expect(active).toBe(field);
  });
  it("the field menu still moves focus to its first item when nothing was reached", async () => {
    const l = await logic();
    const item = el("BUTTON", "Edit…");
    found[".cm-fieldmenu button:not([disabled])"] = item;
    l.toggleFieldMenu("atlas/e1/f1");
    vi.advanceTimersByTime(60);
    expect(active).toBe(item);
  });
});

describe("T25: 'Save and add another' returns to the name field 30 ms later, unless the user is already typing", () => {
  async function saved() {
    const l = await logic();
    l._mounted = true;
    Object.defineProperty(l.model, "kind", { value: "bridge" }); // saving needs a shell; the write module is mocked below
    l.select = () => {}; l.buildEntryNodes = () => {}; l.renderGraph = () => {}; l.notify = () => {};
    l.state = { ...l.state, screen: "app", dialog: "addEntry", addNode: "linux", addMode: "single", addName: "n",
      singleFields: [{ label: "host", value: "v" }], addBusy: false, previewBusy: false,
      preview: { segs: [{ suggestedName: "x", fields: [{ label: "host", value: "v", type: "text", masked: false, inferredType: "text", typeOverridden: false, maskedOverridden: false }], entryType: "other", sensitivity: "low", fieldCount: 1, hasTotp: false }], hint: false, failed: null } };
    return l;
  }
  it("keeps the next field's text out of the name box: a value box reached before the timer is left alone", async () => {
    const l = await saved();
    const name = el("INPUT", "entry name", "text");
    const value = el("TEXTAREA", "value");
    found['.cm-modal-panel input[aria-label="entry name"]'] = name;
    await l.saveNewEntry(true);
    active = value; // the user (or a test's fill) is already in the value box when the 30 ms timer fires
    vi.advanceTimersByTime(60);
    expect(active).toBe(value);
  });
  it("still returns to the name field when the keyboard is on the Save button", async () => {
    const l = await saved();
    const name = el("INPUT", "entry name", "text");
    found['.cm-modal-panel input[aria-label="entry name"]'] = name;
    await l.saveNewEntry(true);
    active = el("BUTTON", "Save and add another");
    vi.advanceTimersByTime(60);
    expect(active).toBe(name);
  });
});
