/** ADR-191: six Settings sections with More options, and two-factor login that can be turned off. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { sectionOf, SECTIONS } from "../../src/design/logic/sections.js";
import { turnOffGate } from "../../src/vault/actions/session";

describe("the sections of Settings", () => {
  it("are six", () => expect(SECTIONS.map(([, label]: string[]) => label)).toEqual(["Security", "Agents", "Projects", "Appearance", "Backup", "Activity"]));

  it.each([
    ["nodes", "projects", false], ["grants", "projects", false], ["audit", "activity", false], ["report", "activity", true],
    ["maintenance", "backup", true], ["advanced", "security", true], ["mode", "security", false], ["games", "appearance", true],
    ["backup", "backup", false], ["no-such-section", "security", false],
  ])("a link to %s lands in %s", (id, section, more) => {
    expect(sectionOf({ setSection: id, setMore: null })).toEqual({ section, more });
  });

  it("the button's own choice wins over the link's", () => {
    expect(sectionOf({ setSection: "advanced", setMore: false }).more).toBe(false);
    expect(sectionOf({ setSection: "backup", setMore: true }).more).toBe(true);
  });
});

describe("turning two-factor login off", () => {
  const calls: { cmd: string; args: unknown }[] = [];
  let answers: Record<string, unknown> = {};
  const model = (): any => ({ kind: "bridge", gateConfirmed: true, gateKnown: true, withPresence: (f: () => unknown) => f() });
  beforeEach(() => {
    calls.length = 0;
    (globalThis as any).window = Object.assign((globalThis as any).window ?? {}, {
      __TAURI_INTERNALS__: {
        invoke: async (cmd: string, args: unknown) => {
          calls.push({ cmd, args });
          const a = answers[cmd] as any;
          if (a?.fail) throw { source: "broker", code: a.fail, message: a.message ?? a.fail };
          return a;
        },
      },
    });
  });
  afterEach(() => {
    delete (globalThis as any).window.__TAURI_INTERNALS__;
    vi.restoreAllMocks();
  });
  const OK = { locked: false, authenticated: true, elevated: true, expiresIn: 300 };

  it("gives the code first, then removes the factor", async () => {
    answers = { vault_gate_verify: OK, vault_gate_remove: { removed: true } };
    const m = model();
    await turnOffGate(m, "123456");
    expect(calls.map((c) => c.cmd)).toEqual(["vault_gate_verify", "vault_gate_remove"]);
    expect(calls[0]!.args).toEqual({ code: "123456" });
    expect(m.gateConfirmed).toBe(false);
  });

  it("a wrong code removes nothing, and it still reads as on", async () => {
    answers = { vault_gate_verify: { fail: "gate_verification_failed" } };
    const m = model();
    await expect(turnOffGate(m, "000000")).rejects.toMatchObject({ code: "gate_verification_failed" });
    expect(calls.map((c) => c.cmd)).toEqual(["vault_gate_verify"]);
    expect(m.gateConfirmed).toBe(true);
  });

  it("a refused removal (Touch ID dismissed) leaves it on", async () => {
    answers = { vault_gate_verify: OK, vault_gate_remove: { fail: "presence_cancelled" } };
    const m = model();
    await expect(turnOffGate(m, "123456")).rejects.toMatchObject({ code: "presence_cancelled" });
    expect(m.gateConfirmed).toBe(true);
  });

  it("already turned off elsewhere reads as off", async () => {
    answers = { vault_gate_verify: { fail: "malformed_request", message: "malformed_request: no second factor is enrolled - there is nothing to verify" } };
    const m = model();
    await turnOffGate(m, "123456");
    expect(m.gateConfirmed).toBe(false);
  });

  it("an older broker that does not know the operation leaves it on, and says so", async () => {
    answers = { vault_gate_verify: OK, vault_gate_remove: { fail: "malformed_request", message: "unknown op vault.gate_remove" } };
    const m = model();
    await expect(turnOffGate(m, "123456")).rejects.toMatchObject({ code: "malformed_request" });
    expect(m.gateConfirmed).toBe(true);
  });
});
