/**
 * The 2.12.0 screens against the real broker: details and favourites, the header box's lists, the clipboard
 * timer and its line in Recent changes.  Not here: moves, a new key and a project's own second factor (Touch ID), and "Update existing"
 * (the shim has no .env reader).  Those are in tests/unit and tests/e2e.
 */
import { expect, fixtureSecret, test } from "./harness";
import { addEntry, closeSettings, createVaultViaWizard, inspector, KDF, MASKED_LABEL, openEntry, openSettings, railRow, selectNode } from "./helpers";

test("details, a favourite found from the header box, and the clipboard timer in Recent changes", async ({ app }) => {
  const { page } = app;
  await app.open();
  await createVaultViaWizard(app);
  await page.getByRole("button", { name: "Enrol later", exact: true }).click();
  await page.getByLabel("project name 1").fill("Atlas");
  await page.getByRole("button", { name: "Open the vault", exact: true }).click();
  await expect(railRow(app, "Atlas")).toBeVisible(KDF);
  const first = fixtureSecret("first-value");
  await addEntry(app, "Atlas", { name: "stripe-live", value: first, label: MASKED_LABEL });

  await test.step("details and favourite", async () => {
    await selectNode(app, "Atlas");
    await openEntry(app, "stripe-live");
    await page.getByRole("button", { name: "Favourite", exact: true }).click();
    await expect(page.getByRole("button", { name: "Favourite", exact: true })).toHaveAttribute("aria-pressed", "true");
    await page.getByRole("button", { name: "Edit details…" }).click();
    const dlg = page.getByRole("dialog");
    await dlg.getByLabel("description").fill("Payments, live mode");
    await dlg.getByRole("button", { name: "Save details" }).click();
    await expect(inspector(app)).toContainText("Payments, live mode");
  });

  await test.step("the header box", async () => {
    await page.keyboard.press("ControlOrMeta+k");
    const drop = app.screen("S7 Search");
    for (const chip of ["Expiring", "Unused", "Favourites"]) await drop.getByRole("button", { name: chip }).click();
    await expect(drop).toContainText("stripe-live");
    await page.getByLabel("search entries").fill("payments");
    await expect(drop).toContainText("stripe-live"); // found by its description
    await page.getByLabel("search entries").fill("");
    await page.keyboard.press("Escape");
  });

  await test.step("the clipboard timer", async () => {
    await openSettings(app, "Advanced");
    await page.getByLabel("clear the clipboard after").selectOption("10"); // stricter: nothing to confirm
    await expect.poll(() => app.frames("settings.set").length).toBeGreaterThan(0);
    await openSettings(app, "Agents");
    await page.getByRole("button", { name: "recent changes" }).click();
    await expect(page.locator("[data-setting-change]").first()).toContainText("from 30 to 10");
    await closeSettings(app);
  });
  expect(await app.pageDump()).not.toContain(first);
});
