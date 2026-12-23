/**
 * ADR-192: everything that can be turned on can be turned off or put back.
 *
 *   - a lost Touch ID key is removed with the passphrase and the recovery code, and a Mac without the key says so instead of "off";
 *   - a project's options can be changed after it was made, with the cost of the way back said first;
 *   - a project with a second factor of its own is asked for its own code;
 *   - a dismissed Check-up group stays out, can be shown and put back;
 *   - the doctor never says "nothing needs fixing" over a missing secret;
 *   - two-factor login turns off with a backup code; the switches show what is true; an old broker is restarted after an update.
 */
import { expect, test, type App } from "./harness";
import { FIXTURE_GATE_CODE, FIXTURE_PASSPHRASE, FIXTURE_ROOT_RECOVERY_CODE } from "../fixtures/broker/index";
import { openWithExtra } from "./field-ui-helpers";
import { notice, selectNode } from "./wp-c-util";
import { openSettings } from "./wp-d-helpers";

const PROBE = { secureEnclave: true, biometry: "touchid", passcode: true, keyOnThisMac: false };
const STATUS = { helper: true, secureEnclave: true, biometry: "touchid", passcode: true, enrolled: [{ id: "pk1", label: "Old Mac", createdAt: 1 }], touchIdUnlock: false };
const AGENT = { installed: true, current: true, loaded: true, daemon: "/Applications/CredMgr.app/Contents/MacOS/credmgrd" };

const open = async (app: App) => (await app.open({ broker: { locked: false } }))!;

test("a vault that asks for a Touch ID key this Mac does not hold says so, and the passphrase with the recovery code removes it", async ({ app }) => {
  const broker = await open(app);
  await broker.set({ presenceKeys: 1 });
  await broker.script("presence_probe", { result: PROBE }, { result: PROBE }, { result: PROBE });
  await broker.script("presence_status", { result: STATUS }, { result: STATUS }, { result: { ...STATUS, enrolled: [] } });
  await openSettings(app, "Security");
  const row = app.screen("S12d Touch ID");
  await expect(row.locator(".k-chip")).toHaveText("key missing");
  await row.getByRole("button", { name: "Lost the key?" }).click();
  const dlg = app.screen("Lost Touch ID key");
  const code = FIXTURE_ROOT_RECOVERY_CODE, pass = FIXTURE_PASSPHRASE;
  await dlg.getByLabel("vault passphrase").fill(pass);
  await dlg.getByLabel("recovery code").fill("0000-0000");
  await dlg.getByRole("button", { name: "Remove the key" }).click();
  await expect(dlg.getByRole("alert")).toContainText("The passphrase or the recovery code is wrong.");
  await expect(dlg.getByLabel("vault passphrase")).toHaveValue(""); // nothing typed is kept
  await dlg.getByLabel("vault passphrase").fill(pass);
  await dlg.getByLabel("recovery code").fill(code);
  await dlg.getByRole("button", { name: "Remove the key" }).click();
  await expect(dlg).toBeHidden();
  await expect(notice(app)).toContainText("The old Touch ID key is removed.");
  await expect(row.locator(".k-chip")).toHaveText("off");
  app.assertClean();
});

test("a project's options: read from the broker, the way back is said before Save, and only what changed is sent", async ({ app }) => {
  const broker = await open(app);
  await selectNode(app, "atlas");
  await app.page.getByRole("button", { name: "Project options…" }).click();
  const dlg = app.screen("S8a Project options");
  await expect(dlg.getByLabel("agent access")).toHaveValue("read-write");
  await expect(dlg.getByRole("button", { name: "Save" })).toBeDisabled();
  await dlg.getByLabel("agent access").selectOption("read-only");
  await expect(dlg.locator("[data-node-opts-warn]")).toHaveCount(0); // that one goes back freely
  await dlg.getByLabel("Sub-projects see each other").uncheck();
  await expect(dlg.locator("[data-node-opts-warn]")).toContainText("Undoing it later");
  await dlg.getByRole("button", { name: "Save" }).click();
  await expect(notice(app)).toContainText("Project options saved.");
  expect((await broker.calls("node_policy")).map((c) => (c.args as any).policy)).toEqual([{ agentAccess: "read-only", siblingVisibility: "isolated" }]);

  // Letting more be read asks for Touch ID; refused, the dialog stays and says nothing changed.
  await app.page.getByRole("button", { name: "Project options…" }).click();
  await expect(dlg.getByLabel("agent access")).toHaveValue("read-only");
  await dlg.getByLabel("Sub-projects see each other").check();
  await expect(dlg.locator("[data-node-opts-warn]")).toContainText("Saving this asks for Touch ID.");
  await dlg.getByRole("button", { name: "Save" }).click();
  await expect(dlg.getByRole("alert")).toContainText("Nothing was changed.");
  app.assertClean();
});

test("Check-up: a dismissed group stays out after a scan, can be shown, and put back", async ({ app }) => {
  const entry = (id: string, name: string) => ({ id, name, type: "api", sensitivity: "low", value: "fixture-value-twice-in-atlas", modified: 1760000000, rotatedAt: null, expiresAt: null });
  const broker = await openWithExtra(app, "atlas", [entry("e-d1", "twice-one"), entry("e-d2", "twice-two")]);
  await openSettings(app, "Maintenance");
  await app.page.getByRole("button", { name: "Check now" }).click();
  const tidy = app.screen("S22 Check-up");
  const group = tidy.locator('[data-tidy-kind="duplicate_value"]').getByText("atlas · twice-one");
  await expect(group).toBeVisible();
  await tidy.getByRole("button", { name: "dismiss this suggestion" }).first().click();
  await expect(group).toHaveCount(0);
  await tidy.getByRole("button", { name: "Dismissed (1)" }).click();
  await expect(tidy.locator("[data-tidy-dismissed-list]")).toContainText("atlas · twice-one");
  await tidy.getByRole("button", { name: "put back this suggestion" }).click();
  await expect(tidy.getByRole("button", { name: "dismiss this suggestion" }).first()).toBeVisible();
  expect(await broker.calls("merge_undismiss")).toHaveLength(1);
  app.assertClean();
});

test("the doctor names a missing secret file instead of saying nothing needs fixing", async ({ app }) => {
  const broker = await open(app);
  await broker.set({ doctorProblems: [{ node: "atlas", detail: "missing envelope for entry e1" }] });
  await app.page.evaluate(() => (window as any).__cm.setState({ overlay: "ops" }));
  await app.page.evaluate(() => (window as any).__cm.doDoctor(false, false));
  const res = app.page.locator('[data-ops-result="true"]');
  await expect(res).toContainText("1 problem the doctor cannot fix");
  await expect(res).toContainText("missing envelope");
  await expect(res).not.toContainText("nothing needs fixing");
  await expect(res.getByRole("button", { name: "Rebuild registry…" })).toHaveCount(0); // that repairs the registry, not a secret
  app.assertClean();
});

test("two-factor login turns off with a backup code", async ({ app }) => {
  const broker = (await app.open({ broker: { locked: false, gate: true } }))!;
  await broker.set({ gateRecoveryCodes: ["ABCD-EF01-2345-6789-ABCD"], elevated: false });
  await openSettings(app, "Security");
  await app.page.locator("[data-gate-off]").click();
  const dlg = app.screen("Turn off two-factor login");
  await dlg.locator("[data-gate-off-code]").fill("abcd-ef01-2345-6789-abcd");
  await dlg.locator("[data-gate-off-confirm]").click();
  await expect(notice(app)).toContainText("Two-factor login is off.");
  expect((await broker.state()).gateEnrolled).toBe(false);
  app.assertClean();
});

test("screen-capture protection that could not be turned off still reads on", async ({ app }) => {
  const broker = await open(app);
  await broker.script("capture_protection_set", { error: { code: "worker_failed" } });
  await openSettings(app, "Security");
  const row = app.screen("S12c Screen capture");
  await row.getByRole("button").click();
  await app.page.locator("[data-capture-confirm]").click();
  await expect(notice(app)).toContainText("The window stays hidden from capture.");
  await expect(row.getByRole("button")).toHaveText("on");
  app.assertClean();
});

test("after an update the login agent's old broker is restarted once, while the vault is locked", async ({ app }) => {
  const broker = (await app.open({ broker: { locked: true }, script: { login_agent_status: [{ result: AGENT }, { result: AGENT }, { result: AGENT }], login_agent_restart: [{ result: AGENT }], vault_status: [{ result: { locked: true, authenticated: false, initialized: true, brokerVersion: "2.9.1" } }] } }))!;
  await expect(notice(app)).toContainText("its background service was restarted");
  await expect(app.screen("S16 Lock screen")).toBeVisible();
  await app.page.waitForTimeout(2500);
  expect(await broker.calls("login_agent_restart")).toHaveLength(1);
  app.assertClean();
});

test("an old broker is not restarted while the vault is open for another program: that would lock it there", async ({ app }) => {
  const open = { result: { locked: false, authenticated: false, initialized: true, brokerVersion: "2.9.1" } };
  const broker = (await app.open({ broker: { locked: false }, script: { login_agent_status: [{ result: AGENT }, { result: AGENT }], vault_status: [open, open] } }))!;
  await expect(app.screen("S16 Lock screen")).toBeVisible();
  await expect.poll(async () => (await broker.calls("login_agent_status")).length).toBeGreaterThan(0);
  await app.page.waitForTimeout(500);
  expect(await broker.calls("login_agent_restart")).toEqual([]);
  app.assertClean();
});

const OLD = { result: { locked: true, authenticated: false, initialized: true, brokerVersion: "2.9.1" } };

test("a passphrase being typed is not wiped, and no restart starts under it", async ({ app }) => {
  const broker = (await app.open({ broker: { locked: true } }))!;
  await expect(app.screen("S16 Lock screen")).toBeVisible();
  const pass = app.page.locator('input[type="password"]').first();
  await pass.fill("half typ");
  await broker.script("login_agent_status", { result: AGENT });
  await app.page.evaluate(async () => { const l = (window as any).__cm; l.model.brokerVersion = "2.9.1"; l._brokerAsked = false; await l.refreshOldBroker(); });
  expect(await app.page.evaluate(() => (window as any).__cm.state.brokerStale)).toBe(true); // it was noticed, and left for later
  await expect(pass).toHaveValue("half typ");
  expect(await broker.calls("login_agent_restart")).toEqual([]);
  app.assertClean();
});

test("a restart that left the old broker running is not called a success", async ({ app }) => {
  await app.open({ broker: { locked: true }, script: { login_agent_status: [{ result: AGENT }, { result: AGENT }, { result: AGENT }], login_agent_restart: [{ error: { code: "login_agent_failed", message: "launchctl bootout refused" } }], vault_status: [OLD, OLD, OLD] } });
  await expect(notice(app)).toContainText("still the one from before the update");
  await expect(app.screen("S16 Lock screen")).toBeVisible();
  app.assertClean();
});

test("a Touch ID key made here that the vault does not know reads as missing, not on", async ({ app }) => {
  const broker = await open(app);
  const probe = { result: { ...PROBE, keyOnThisMac: true, publicKey: "AAAA" } };
  await broker.script("presence_probe", probe, probe);
  await broker.script("presence_status", { result: STATUS }, { result: STATUS });
  await openSettings(app, "Security");
  await expect(app.screen("S12d Touch ID").locator(".k-chip")).toHaveText("key missing");
  app.assertClean();
});

test("issuing an agent token that needs a code comes back to the filled form", async ({ app }) => {
  const broker = (await app.open({ broker: { locked: false, gate: true, gateCode: FIXTURE_GATE_CODE } }))!;
  await broker.set({ elevated: false });
  await app.page.evaluate(() => (window as any).__cm.setState({ dialog: "agentToken", atForm: { node: "atlas", label: "Build bot", caps: { list: true }, expires: 2592000, busy: false, err: null } }));
  await app.page.evaluate(() => (window as any).__cm.issueAgentToken());
  await app.page.getByLabel("second factor code").fill(FIXTURE_GATE_CODE);
  await app.page.getByRole("button", { name: "Verify", exact: false }).last().click();
  await expect(notice(app)).toContainText("Code accepted.");
  expect(await app.page.evaluate(() => { const s = (window as any).__cm.state; return [s.dialog, s.atForm && s.atForm.label]; })).toEqual(["agentToken", "Build bot"]);
  app.assertClean();
});
