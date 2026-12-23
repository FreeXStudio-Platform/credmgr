/**
 * F41: first run's "Create vault" takes about 40 s on a real machine (key derivation and the Secure Enclave), so the screen shows
 * an indeterminate indicator with honest words while it runs.  The fixture broker is told to hold vault_init_confirm for a moment.
 */
import { FIXTURE_INIT_RECOVERY_CODE } from "../fixtures/broker/index";
import { expect, test, type App } from "./harness";

const PASSPHRASE = "first-run-passphrase-9";
const SENTENCE = "Creating your vault. This can take up to a minute. Keep this window open.";
const next = (app: App, name: string) => app.page.getByRole("button", { name, exact: true });

/** Steps 1 → 2: choose a passphrase and arrive at the recovery-code step. */
async function toStep2(app: App) {
  const { page } = app;
  await page.getByPlaceholder("passphrase", { exact: true }).fill(PASSPHRASE);
  await page.getByPlaceholder("repeat it").fill(PASSPHRASE);
  await next(app, "Continue").click();
  await expect(page.locator("[data-recovery-code]")).toHaveText(FIXTURE_INIT_RECOVERY_CODE);
}

test("while the vault is being created the screen says so, blocks a second creation, and moves on when it is done", async ({ app }) => {
  const { page } = app;
  const broker = (await app.open({ broker: { initialized: false } }))!;
  await expect(app.screen("S17 First run")).toBeVisible();
  await broker.script("vault_init_confirm", { delayMs: 2500 });
  await toStep2(app);
  const card = app.screen("S17 First run").locator('[aria-busy]').first();
  await expect(card).toHaveAttribute("aria-busy", "false");
  await expect(page.locator("[data-fr-creating]")).toHaveCount(0);
  // the one persistent live region: present before creation starts, empty, and not inside the aria-busy card
  const live = page.locator("[data-fr-announce]");
  await expect(live).toHaveCount(1);
  await expect(live).toHaveAttribute("role", "status");
  await expect(live).toHaveAttribute("aria-live", "polite");
  await expect(live).toHaveText("");
  expect(await live.evaluate((el) => el.closest("[aria-busy]") === null)).toBe(true);

  await next(app, "Create vault").click();
  const status = page.locator("[data-fr-creating]");
  await expect(status).toBeVisible();
  await expect(status).not.toHaveAttribute("role", /.*/); // the visible block is not a second live region
  await expect(live).toHaveText(SENTENCE);
  await expect(status).toContainText("Creating your vault…");
  await expect(status).toContainText("This can take up to a minute.");
  await expect(card).toHaveAttribute("aria-busy", "true");
  await expect(next(app, "Working…")).toBeDisabled();
  await expect(next(app, "Skip for now")).toBeDisabled();
  await expect(next(app, "Back")).toHaveCount(0);

  // a second try while it runs (Enter in the retype field) sends nothing
  await page.getByPlaceholder("retype the recovery code").press("Enter");
  expect(await broker.calls("vault_init_confirm")).toHaveLength(1);

  await expect(page.getByText("first run · step 3 of 4")).toBeVisible();
  await expect(page.locator("[data-fr-creating]")).toHaveCount(0);
  await expect(page.locator("[data-fr-announce]")).toHaveText("");
  expect(await broker.calls("vault_init_confirm")).toHaveLength(1);
});

test("a refused creation removes the indicator, frees the form and still shows the error", async ({ app }) => {
  const { page } = app;
  const broker = (await app.open({ broker: { initialized: false } }))!;
  await expect(app.screen("S17 First run")).toBeVisible();
  await broker.script("vault_init_confirm", { delayMs: 1200 });
  await toStep2(app);
  await page.getByPlaceholder("retype the recovery code").fill("WRONG-RETYPE");
  await next(app, "Create vault").click(); // waits for the broker: the answer is the existing refusal
  await expect(page.locator("[data-fr-creating]")).toBeVisible();
  await expect(page.locator("[data-fr-announce]")).toHaveText(SENTENCE);
  await expect(page.getByRole("alert")).toHaveText("The recovery code does not match.");
  await expect(page.locator("[data-fr-creating]")).toHaveCount(0);
  await expect(page.locator("[data-fr-announce]")).toHaveText("");
  await expect(next(app, "Create vault")).toBeEnabled();
  await expect(next(app, "Skip for now")).toBeEnabled();
  await expect(next(app, "Back")).toBeVisible();
  expect((await broker.state()).initialized).toBe(false);
});

test("with reduced motion asked for, the bar does not animate", async ({ app }) => {
  const { page } = app;
  await page.emulateMedia({ reducedMotion: "reduce" });
  const broker = (await app.open({ broker: { initialized: false } }))!;
  await expect(app.screen("S17 First run")).toBeVisible();
  await broker.script("vault_init_confirm", { delayMs: 2500 });
  await toStep2(app);
  await next(app, "Create vault").click();
  const bar = page.locator("[data-fr-creating] .cm-busy-bar");
  await expect(bar).toBeVisible();
  const seconds = await bar.evaluate((el) => parseFloat(getComputedStyle(el).animationDuration));
  expect(seconds).toBeLessThan(0.01); // the global reduced-motion rule: 0.001 ms, one iteration
  await expect(page.getByText("first run · step 3 of 4")).toBeVisible();
});
