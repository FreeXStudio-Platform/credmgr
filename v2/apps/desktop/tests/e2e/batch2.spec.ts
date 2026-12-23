/**
 * 2.12.0 (docs/37 §5, §6), through the built page: every new control is reached by its accessible name, and what it sends is what the
 * broker is asked for.  The logic's own cases are in tests/unit/{batch2-ui,checkup}.test.ts.
 */
import { expect, test } from "./harness";
import { notice, openSettings } from "./wp-d-helpers";

type App = Parameters<Parameters<typeof test>[2]>[0]["app"];
async function open(app: App) {
  const broker = (await app.open({ broker: { locked: false } }))!;
  await expect(app.screen("S1 Main")).toBeVisible();
  return broker;
}
const inspector = (app: App) => app.page.locator("aside.cm-insp");
const selectAtlas = (app: App) => app.page.evaluate(() => (window as any).__cm.select("atlas"));

test("an entry: favourite, its details, and how often it was used", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await selectAtlas(app);
  await inspector(app).locator(".k-entry", { hasText: "stripe-live" }).click();
  await page.getByRole("button", { name: "Favourite", exact: true }).click();
  await expect(page.getByRole("button", { name: "Favourite", exact: true })).toHaveAttribute("aria-pressed", "true");
  await page.getByRole("button", { name: "Edit details…" }).click();
  const dlg = page.getByRole("dialog");
  await dlg.getByLabel("description").fill("<b>Payments</b>");
  await dlg.getByLabel("address").fill("https://pay.example/login");
  await dlg.getByRole("button", { name: "Save" }).click();
  await expect(dlg).toHaveCount(0);
  await expect(inspector(app)).toContainText("<b>Payments</b>"); // text, never markup
  expect(await inspector(app).locator("b", { hasText: "Payments" }).count()).toBe(0);
  const sent = (await broker.calls("entry_about_set")).map((c) => c.args);
  expect(sent[0]).toMatchObject({ favourite: true });
  expect(sent[1]).toMatchObject({ description: "<b>Payments</b>", url: "https://pay.example/login" });
  await page.getByRole("tab", { name: "History" }).click();
  await expect(page.locator("[data-history-usage]")).toBeVisible();
  app.assertClean();
});

test("the header box: Command-K while typing elsewhere, the lists, and an action", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await page.keyboard.press("ControlOrMeta+k");
  const box = page.getByLabel("search entries");
  await expect(box).toBeFocused();
  const drop = app.screen("S7 Search");
  await drop.getByRole("button", { name: "Favourites" }).click();
  await expect(drop.getByRole("button", { name: "Favourites" })).toHaveAttribute("aria-pressed", "true");
  await expect(drop).toContainText("No favourites yet");
  await drop.getByRole("button", { name: "Expiring" }).click();
  await expect.poll(async () => (await broker.calls("entry_expiring")).length).toBe(1);
  await box.fill("type:zzz");
  await expect(drop).toContainText("No type is called “zzz”");
  await box.fill("check now");
  await drop.getByRole("group", { name: "do" }).getByRole("button", { name: "Check now" }).click();
  await expect(app.screen("S22 Check-up")).toBeVisible();
  app.assertClean();
});

test("select entries in a project and move them with one request", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await selectAtlas(app);
  await page.getByRole("button", { name: "select entries to move" }).click();
  const rows = page.locator('[data-pick-row="1"] input');
  await rows.nth(0).check();
  await rows.nth(1).check();
  await page.getByRole("group", { name: "selected entries" }).getByRole("button", { name: "Move 2…" }).click();
  const dlg = app.screen("S5f Move");
  await dlg.getByLabel("move to node").selectOption("beacon");
  await dlg.getByRole("button", { name: "Move 2 entries" }).click();
  await expect(notice(app)).toContainText("2 entries moved to beacon");
  const [call] = await broker.calls("vault_doctor_apply");
  expect((call.args as any).reason).toBe("moved by hand");
  expect((call.args as any).moves).toHaveLength(2);
  app.assertClean();
});

test("a file dropped on the window opens the import; Update existing shows what changes first", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await selectAtlas(app);
  await page.evaluate(() => {
    const dt = new DataTransfer();
    dt.items.add(new File(["NEW_ONE=fixture-new\nstripe-live=fixture-changed\n"], ".env", { type: "text/plain" }));
    const at = document.querySelector(".cm-main") || document.body;
    at.dispatchEvent(new DragEvent("drop", { bubbles: true, cancelable: true, dataTransfer: dt }));
  });
  const dlg = app.screen("S6b Import .env");
  await expect(dlg).toContainText("read from .env");
  expect(await broker.calls("entry_import_env")).toEqual([]);
  await dlg.getByRole("button", { name: "Preview" }).click();
  await dlg.getByRole("radio", { name: /update existing/ }).check();
  await expect(dlg.locator("[data-import-rows]")).toContainText("will change");
  await dlg.getByRole("button", { name: "Import 1, update 1" }).click();
  await expect(notice(app)).toContainText("a new value");
  app.assertClean();
});

test("the clipboard timer and the settings' own history", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await openSettings(app, "Advanced"); // Security, More options
  await page.getByLabel("clear the clipboard after").selectOption("60");
  await expect.poll(async () => JSON.stringify((await broker.calls("settings_set")).map((c) => c.args))).toContain("app.clipboardClearSecs");
  await openSettings(app, "Agents");
  await page.getByRole("button", { name: "recent changes" }).click();
  const row = page.locator("[data-setting-change]").first();
  await expect(row).toContainText("from 30 to 60");
  await row.getByRole("button", { name: /^put back/ }).click();
  await expect(notice(app)).toContainText("Put back.");
  await openSettings(app, "Advanced");
  await expect(page.getByLabel("clear the clipboard after")).toHaveValue("30");
  app.assertClean();
});

test("Project options, More options: every control by its name", async ({ app }) => {
  const { page } = app;
  const broker = await open(app);
  await page.evaluate(() => (window as any).__cm.select("beacon"));
  await page.getByRole("button", { name: "Project options…" }).click();
  const dlg = page.getByRole("dialog");
  await dlg.getByRole("button", { name: "More options" }).click();
  await dlg.getByLabel("work folders, one per line").fill("/srv/beacon");
  await dlg.getByRole("button", { name: "Replace folders" }).click();
  await expect(dlg.locator("[data-nm-note]")).toHaveText("Work folders now: /srv/beacon");
  await dlg.getByLabel("parent project").selectOption("atlas");
  await dlg.getByRole("button", { name: "Move project" }).click();
  await expect(dlg.locator("[data-nm-note]")).toHaveText("Moved under atlas.");
  expect(await broker.calls("node_reparent")).toHaveLength(1);
  await dlg.getByRole("button", { name: "New key…" }).click();
  await dlg.getByRole("button", { name: "Make it now" }).click();
  await expect(dlg.locator("[data-nm-note]")).toContainText("New key made.");
  await dlg.getByRole("button", { name: "set up this project’s own second factor" }).click();
  await expect(app.screen("Second factor")).toContainText("a second factor for beacon");
  app.assertClean();
});
