/**
 * Where each Settings control lives since ADR-191 merged thirteen sections into six: the specs name a control's section by its old
 * label where that says more ("Grants", "Audit report"), and the helpers open the merged section with its More options.
 */
import type { Page } from "@playwright/test";

const MERGED: Record<string, string> = {
  Nodes: "Projects", Grants: "Projects", Audit: "Activity", "Audit report": "Activity",
  Maintenance: "Backup", Advanced: "Security", Games: "Appearance",
};

/** Click the section's nav button and open its More options, if it has any and they are closed. */
export async function goToSection(page: Page, label: string): Promise<void> {
  await page.locator(".cm-settings > div:first-child > button", { hasText: MERGED[label] ?? label }).first().click();
  const more = page.locator('.cm-settings [data-set-more][aria-expanded="false"]');
  if (await more.count()) await more.first().click();
}
