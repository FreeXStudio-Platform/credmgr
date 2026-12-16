// F41: the first-run "Create vault" step is slow (key derivation and the Secure Enclave take about 40 s on a real machine), so the screen says so.
// The busy state itself lives in the logic (state.fr.busy): this proves it starts, blocks a second submit, and clears on success and on failure,
// and that the template reads it into the progress indicator (frCreating) only on the Create vault step.
import { describe, expect, it, vi } from "vitest";

vi.mock("../../src/vault/actions/session", async (orig) => ({
  ...(await orig<typeof import("../../src/vault/actions/session")>()),
  confirmFirstRun: vi.fn(),
}));

import Component from "../../src/design/logic/core.js";
import * as sessionActions from "../../src/vault/actions/session";

const confirm = sessionActions.confirmFirstRun as unknown as ReturnType<typeof vi.fn>;

/** A logic instance on first-run step 2 (the recovery code is on screen), with no host to draw it. */
function onStep2() {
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
  logic.frStartEnrol = vi.fn(); // step 3's own call is not what is tested here
  logic.routeError = vi.fn((e: any, o: any) => logic.setState((st: any) => ({ fieldErrors: { ...st.fieldErrors, [o.field]: String(e?.code ?? e) } })));
  logic.setState({ screen: "firstrun", fr: { ...logic.state.fr, step: 2, recoveryCode: "AAAA-BBBB-CCCC" } });
  logic._frPass = "a-passphrase";
  return logic;
}

const vals = (logic: any) => logic.renderVals();

describe("first run: the Create vault step's busy state", () => {
  it("shows the progress indicator only while the vault is being written, and only on that step", async () => {
    const logic = onStep2();
    let release!: (v: unknown) => void;
    confirm.mockReset();
    confirm.mockReturnValue(new Promise((r) => (release = r)));
    expect(vals(logic).frCreating).toBe(false);
    expect(vals(logic).frAnnounce).toBe("");
    expect(vals(logic).frFormBusy).toBe(false);
    expect(vals(logic).frNextDisabled).toBe(false);

    const pending = logic.frNext();
    expect(logic.state.fr.busy).toBe(true);
    let v = vals(logic);
    expect(v.frCreating).toBe(true);
    expect(v.frAnnounce).toBe("Creating your vault. This can take up to a minute. Keep this window open.");
    expect(v.frFormBusy).toBe(true);
    expect(v.frNextDisabled).toBe(true);
    expect(v.frNextLabel).toBe("Working…");
    expect(v.frSkipConfirmDisabled).toBe(true);
    expect(v.frCanBack).toBe(false);

    release({ unlockError: null });
    await pending;
    expect(logic.state.fr.step).toBe(3);
    v = vals(logic);
    expect(v.frCreating).toBe(false);
    expect(v.frAnnounce).toBe("");
    expect(v.frFormBusy).toBe(false);
  });

  it("a second submit while it runs (the button, Enter, Skip for now) sends nothing", async () => {
    const logic = onStep2();
    let release!: (v: unknown) => void;
    confirm.mockReset();
    confirm.mockReturnValue(new Promise((r) => (release = r)));
    const first = logic.frNext();
    logic.frNext();
    logic.frSkipConfirm();
    vals(logic).onFrRetypedKey({ key: "Enter", preventDefault() {} });
    await Promise.resolve();
    expect(confirm).toHaveBeenCalledTimes(1);
    release({ unlockError: null });
    await first;
    expect(confirm).toHaveBeenCalledTimes(1);
  });

  it("a refusal clears the indicator, re-enables the form and leaves the error to the existing display", async () => {
    const logic = onStep2();
    confirm.mockReset();
    confirm.mockRejectedValue({ source: "broker", code: "recovery_code_mismatch", message: "x" });
    await logic.frNext();
    expect(logic.state.fr.busy).toBe(false);
    expect(logic.state.fr.step).toBe(2);
    const v = vals(logic);
    expect(v.frCreating).toBe(false);
    expect(v.frAnnounce).toBe("");
    expect(v.frFormBusy).toBe(false);
    expect(v.frNextDisabled).toBe(false);
    expect(v.frSkipConfirmDisabled).toBe(false);
    expect(v.frCanBack).toBe(true);
    expect(logic.routeError).toHaveBeenCalledTimes(1);
    expect(v.frErr).toBeTruthy();
  });

  it("never shows on the other steps, even while they are busy", () => {
    const logic = onStep2();
    logic.setState((st: any) => ({ fr: { ...st.fr, step: 1, busy: true } }));
    expect(vals(logic).frCreating).toBe(false);
    logic.setState((st: any) => ({ fr: { ...st.fr, step: 4, busy: true } }));
    expect(vals(logic).frCreating).toBe(false);
  });
});
