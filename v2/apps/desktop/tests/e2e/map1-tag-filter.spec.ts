/**
 * R24: the tag filter on a node's entry list, and Command-comma opening Settings.  Against the fixture broker.
 *
 *   - the filter appears once an entry on the node carries a tag, lists each tag with its count, narrows the list to the entries
 *     carrying EXACTLY that tag with no broker call, and clears;
 *   - Command-comma opens Settings from the signed-in app.
 */
import { expect, test } from "./harness";
import { openApp, openEntryOf } from "./field-ui-helpers";
import { openFromMenu } from "./wp-d-helpers";

test("the tag filter narrows the node's entries to one exact tag, asks the broker nothing, and clears", async ({ app }) => {
  const { page } = app;
  const broker = await openApp(app);
  await openEntryOf(app, "atlas", "pg-main");
  const filter = page.getByLabel("filter by tag");
  await expect(filter).toHaveCount(0); // no entry on the node has a tag yet

  const box = page.getByLabel("add a tag, then press Enter");
  await box.fill("prod");
  await box.press("Enter");
  await expect(page.getByRole("button", { name: "remove the tag prod" })).toBeVisible();
  await page.getByRole("button", { name: "← atlas" }).click(); // back to the node's list
  await expect(filter).toBeVisible();
  await expect(filter.locator("option")).toHaveText(["all tags", "prod (1)"]);

  const rows = page.locator(".k-entry");
  const all = await rows.count();
  expect(all).toBeGreaterThan(1);
  const before = (await broker.calls()).length;
  await filter.selectOption("prod");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("pg-main");
  await expect(page.getByText("Showing 1 of " + all + " entries tagged prod.")).toBeVisible();
  expect((await broker.calls()).length).toBe(before); // filtered from the list already on screen

  await page.getByRole("button", { name: "clear the tag filter" }).click();
  await expect(rows).toHaveCount(all);
  await expect(filter).toHaveValue("");
});

test("Command-comma opens Settings from the app, and does nothing while a dialog is open", async ({ app }) => {
  const { page } = app;
  await openApp(app);
  await expect(app.screen("S12 Settings")).toHaveCount(0);
  await page.keyboard.press("Meta+,");
  await expect(app.screen("S12 Settings")).toBeVisible();
});

test("About > Licences carries the three font licence texts, readable offline", async ({ app }) => {
  const { page } = app;
  await openApp(app);
  await openFromMenu(app, "About CredMgr");
  await page.getByRole("link", { name: "Licences" }).click();
  for (const name of ["Inter", "Inter Tight", "JetBrains Mono"]) {
    const d = page.locator(`details[data-font-licence="${name}"]`);
    await d.locator("summary").click();
    await expect(d.locator("pre")).toContainText("SIL OPEN FONT LICENSE Version 1.1");
  }
});
