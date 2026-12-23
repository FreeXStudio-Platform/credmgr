/**
 * Writes (work package C): entries, the locked-write tray, nodes, seal and restore.
 *
 * Every function here is the same three steps and nothing else: ONE bridge call (src/lib/bridge.ts), then
 * `model.refresh({...what that call touched})`, then return the broker's answer.  There are no optimistic writes: what the
 * screens show after a write is what the broker said next.  A rejection from the bridge call propagates untouched (the
 * caller, logic/write.js, sends it to `routeError`) and nothing is refreshed, because nothing changed.
 *
 * The one case the three steps do not cover: the broker DID the work and only the re-read after it failed.  Then nothing is
 * thrown (a throw would read as "the write failed", and a retry would meet `entry_exists` or `not_found`): the action resolves
 * with the broker's answer plus `readbackError`, and the caller says what was saved, that the screen is stale, and routes the
 * read's own error (a lost login, an unreachable broker).  tests/unit/architecture.test.ts fails a caller that never looks.
 *
 * Nothing in this file ever holds a secret longer than the call: the value of an entry goes to the bridge and is not kept,
 * logged or put into an error.
 */
import * as live from "../../lib/bridge";
import { errorCode, isSessionEnded, NotWiredError } from "../errors";
import type { VaultModel } from "../model";
import type { RefreshSpec } from "../types";
import { thenReread, type Written } from "./written";

export type { Written };

export interface EntryInput {
  name: string;
  /** A one-field entry: the value, with `label` naming the field.  Give this OR {@link EntryInput.fields}, never both. */
  value?: string;
  /** The field's label (a one-field entry only).  Free text; it is stored, and the broker infers the field's type from it and the value. */
  label?: string;
  /** Several fields, in the order to keep: send what a preview showed, verbatim.  `type` / `masked` only where the user pinned them. */
  fields?: live.FieldInput[];
  /** The user's pin of the entry's own type / sensitivity.  Leave out to let the broker infer; never send the inferred value back. */
  entryType?: live.EntryTypeName;
  sensitivity?: live.SensitivityName;
}

/** `pending: true` means the vault or node was locked and the entry waits in the review tray (no generation yet). */
export type EntryCreated = Awaited<ReturnType<typeof live.entryCreate>>;
export type EntriesCreated = Awaited<ReturnType<typeof live.entryCreateBatch>>;

/** The wire body of one entry: `fields` XOR `value`, a pin only if the user chose one. */
export function itemOf(e: EntryInput): live.EntryCreateItem {
  const item: live.EntryCreateItem = { name: e.name };
  if (e.fields) item.fields = e.fields;
  else {
    item.value = e.value ?? "";
    if (e.label && e.label.trim()) item.label = e.label.trim();
  }
  if (e.entryType) item.entryType = e.entryType;
  if (e.sensitivity) item.sensitivity = e.sensitivity;
  return item;
}

/** One entry.  Held for review (`pending: true`) when its node is locked; then only the tray changes. */
export async function createEntry(m: VaultModel, node: string, input: EntryInput): Promise<Written<EntryCreated>> {
  const one = itemOf(input);
  const r = await live.entryCreate(node, one.name, one.value, one.label, one.fields, one.entryType, one.sensitivity);
  return thenReread(m, r, r.pending ? { pending: true } : { graph: true, nodes: [node] });
}

/**
 * 1 to 500 entries in ONE call (ADR-073).  The broker checks every name before it writes anything, so a refusal writes
 * nothing and throws.  `complete: false` means a write failed part-way: report `failed` and what `created` lists (those are
 * saved, so they are refreshed).
 */
export async function createEntries(m: VaultModel, node: string, entries: EntryInput[]): Promise<Written<EntriesCreated>> {
  const r = await live.entryCreateBatch(node, entries.map(itemOf));
  const spec: RefreshSpec = {};
  if (r.created.some((c) => !c.pending)) {
    spec.graph = true;
    spec.nodes = [node];
  }
  if (r.created.some((c) => c.pending)) spec.pending = true;
  return spec.graph || spec.pending ? thenReread(m, r, spec) : r;
}

// ───────────────────────────── the fields of an entry (ADR-078) ─────────────────────────────

/** The node's generation as `entry.list` last said it (the entry's own detail is the fallback): the value every change to an entry echoes. */
export function generationOf(m: VaultModel, node: string, entry: string): number {
  const g = m.generation[node];
  if (typeof g === "number" && g > 0) return g;
  return m.detail(node, entry)?.generation ?? 0;
}

/** What a change to one entry's fields touches: the node's list (type, sensitivity, count, generation), the graph's counts, the entry's own fields. */
const fieldsTouched = (node: string, entry: string): RefreshSpec => ({ graph: true, nodes: [node], details: [{ node, entry }] });

/** Appends fields (`position` inserts instead).  Retains history; the broker mints the ids. */
export async function addFields(m: VaultModel, node: string, entry: string, fields: live.FieldInput[], position?: number): Promise<Written<Awaited<ReturnType<typeof live.fieldAdd>>>> {
  const r = await live.fieldAdd(node, entry, generationOf(m, node, entry), fields, position);
  return thenReread(m, r, fieldsTouched(node, entry));
}

/**
 * Changes one field: send only the keys the user changed.  A value held from before the change is dropped at once (it is the OLD value),
 * so nothing shows it again; the screen reads the entry's fields afresh.
 */
export async function updateField(m: VaultModel, node: string, entry: string, field: string, patch: live.FieldPatch): Promise<Written<Awaited<ReturnType<typeof live.fieldUpdate>>>> {
  const r = await live.fieldUpdate(node, entry, generationOf(m, node, entry), field, patch);
  m.dropEntrySecrets(node, entry);
  return thenReread(m, r, fieldsTouched(node, entry));
}

/** Removes one field.  The broker refuses to remove the last one (`malformed_request`); the entry is removed instead. */
export async function removeField(m: VaultModel, node: string, entry: string, field: string): Promise<Written<Awaited<ReturnType<typeof live.fieldRemove>>>> {
  const r = await live.fieldRemove(node, entry, generationOf(m, node, entry), field);
  m.dropEntrySecrets(node, entry);
  return thenReread(m, r, fieldsTouched(node, entry));
}

/** Puts the fields in this order: `order` lists every current field id exactly once.  The ids stay, so nothing held is dropped. */
export async function reorderFields(m: VaultModel, node: string, entry: string, order: string[]): Promise<Written<Awaited<ReturnType<typeof live.fieldReorder>>>> {
  const r = await live.fieldReorder(node, entry, generationOf(m, node, entry), order);
  return thenReread(m, r, fieldsTouched(node, entry));
}

/**
 * What `util.generate` made (ADR-087): made in the broker (OS randomness), never in page JavaScript.  The value is the caller's to hold for
 * as long as the dialog is open and to show MASKED; it enters a field only through {@link addFields} / {@link updateField}, is never put in a
 * notice, a log or storage, and is not audited.  `entropyBits` is the broker's estimate.
 */
export async function generatePassword(m: VaultModel, length: number, symbols: boolean, pronounceable: boolean, base64url = false): Promise<live.GeneratedPassword> {
  if (m.kind !== "bridge") throw new NotWiredError("util.generate");
  const n = Math.max(8, Math.min(GENERATE_MAX, Math.round(length) || 20));
  // "Letters, digits, - and _" is an alphabet of its own: the broker takes it alone (ADR-195).
  return base64url ? live.utilGenerate(n, undefined, undefined, undefined, true) : live.utilGenerate(n, symbols, pronounceable);
}

/** The longest value the generator makes (ADR-195). */
export const GENERATE_MAX = 1024;

/**
 * The audit record of a change, which is what `entry.undo` is asked to undo: the `audit` member of the change's own answer (the shell passes
 * the broker's envelope `audit` through for every changing op, ADR-091).  `null` when the answer has none (the record could not be written):
 * then no Undo is offered, and nothing is guessed from the audit trail.
 */
export function auditOf(answer: unknown): string | null {
  const id = (answer as { audit?: unknown } | null)?.audit;
  return typeof id === "string" && id !== "" ? id : null;
}

// ───────────────────────────── aliases, near-duplicate names, .env import (ADR-121, ADR-122) ─────────────────────────────

export type AliasesSet = Awaited<ReturnType<typeof live.entryAlias>>;
export type NearName = live.NearName;
export type ImportPlan = Awaited<ReturnType<typeof live.entryImportEnv>>;
export type EnvRead = live.EnvPreview;

/**
 * Sets the other names one entry answers to: the whole list (at most 8; `[]` clears it).  Echoes the node's generation as the list last
 * said it; a stale one is `conflict`.  Metadata only: no value is read or rewritten.  The list of the node and the entry's own detail are
 * read again, so the new aliases show.  A name that is taken is `entry_exists` (nothing changed).
 */
export async function setAliases(m: VaultModel, node: string, entry: string, aliases: string[]): Promise<Written<AliasesSet>> {
  const r = await live.entryAlias(node, entry, generationOf(m, node, entry), aliases);
  return thenReread(m, r, fieldsTouched(node, entry));
}

export type AboutPatch = { description?: string; url?: string; note?: string; favourite?: boolean };
export type AboutSet = Awaited<ReturnType<typeof live.entryAboutSet>>;

/**
 * Changes an entry's details (ADR-193): only the keys given, "" clears one.  Metadata, no value is read.  Echoes the node's generation; the
 * list (favourite, description) and the entry's own detail are read again.
 */
export async function setAbout(m: VaultModel, node: string, entry: string, patch: AboutPatch): Promise<Written<AboutSet>> {
  const r = await live.entryAboutSet(node, entry, generationOf(m, node, entry), patch);
  return thenReread(m, r, { nodes: [node], details: [{ node, entry }] });
}

export type TagsSet = Awaited<ReturnType<typeof live.entryTagSet>>;

/**
 * Replaces one entry's tags (`entry.tag_set`, ADR-167): the whole set, `[]` clears it.  The broker normalises them and answers what it
 * stored.  Echoes the node's generation as the list last said it; a stale one is `conflict`.  Metadata only.  The node's list and the
 * entry's detail are read again, so the chips show what the broker stored.
 */
export async function setTags(m: VaultModel, node: string, entry: string, tags: string[]): Promise<Written<TagsSet>> {
  const r = await live.entryTagSet(node, entry, generationOf(m, node, entry), tags);
  return thenReread(m, r, fieldsTouched(node, entry));
}

export type MergeResult = live.MergeResult;
export type MergeSuggestions = live.MergeSuggestions;

/** Merge suggestions inside one node (`merge.suggestions`, ADR-168).  A read: nothing is refreshed.  Names only, never a value. */
export async function mergeSuggestions(m: VaultModel, node: string): Promise<MergeSuggestions> {
  if (m.kind !== "bridge") throw new NotWiredError("merge.suggestions");
  return live.mergeSuggestions(node);
}

/**
 * Keeps `keep` and folds `drop` into it (`merge.apply`, ADR-168): their names become its aliases, their tags join its tags, and they are
 * removed (each undoable for 7 days).  Echoes the node's generation as the list last said it; a fresh second factor is asked for by the
 * broker.  The node's list, the graph's counts and the kept entry's detail are read again.
 */
export async function mergeApply(m: VaultModel, node: string, keep: string, drop: string[]): Promise<Written<MergeResult>> {
  const r = await live.mergeApply(node, keep, drop, generationOf(m, node, keep));
  return thenReread(m, r, { graph: true, nodes: [node], details: [{ node, entry: keep }, ...drop.map((entry) => ({ node, entry }))] });
}

/** Remembers that a merge suggestion was rejected (`merge.dismiss`, ADR-168); it is not suggested again. */
export async function mergeDismiss(m: VaultModel, node: string, key: string): Promise<Written<Awaited<ReturnType<typeof live.mergeDismiss>>>> {
  const r = await live.mergeDismiss(node, key);
  return thenReread(m, r, { nodes: [node] });
}

/** Forget every dismissal of one project (`merge.restore_all`, ADR-168). */
export async function mergeRestoreAll(m: VaultModel, node: string): Promise<Written<Awaited<ReturnType<typeof live.mergeRestoreAll>>>> {
  const r = await live.mergeRestoreAll(node);
  return thenReread(m, r, { nodes: [node] });
}

/** Forget one dismissal: the group is suggested again (`merge.undismiss`, ADR-168). */
export async function mergeUndismiss(m: VaultModel, node: string, key: string): Promise<Written<Awaited<ReturnType<typeof live.mergeUndismiss>>>> {
  const r = await live.mergeUndismiss(node, key);
  return thenReread(m, r, { nodes: [node] });
}

export type ExpirySet = Awaited<ReturnType<typeof live.entrySetExpiry>>;

/**
 * Sets one entry's expiry (`expiresAt`, unix seconds) or clears it (`null`): `entry.set_expiry`, ADR-156.  Manifest metadata only: the sealed
 * value is not read or rewritten.  Echoes the node's generation as the list last said it; a stale one is `conflict`.  The node's list and the
 * entry's own detail are read again, so the chip shows what the broker stored.
 */
export async function setExpiry(m: VaultModel, node: string, entry: string, expiresAt: number | null): Promise<Written<ExpirySet>> {
  const r =
    expiresAt === null
      ? await live.entrySetExpiry(node, entry, generationOf(m, node, entry), undefined, true)
      : await live.entrySetExpiry(node, entry, generationOf(m, node, entry), expiresAt);
  return thenReread(m, r, fieldsTouched(node, entry));
}

export type EntryMoved = live.EntryMoved;

/**
 * Moves one entry to node `to` (`entry.move`, ADR-158): re-sealed to the destination's key in one crash-safe step; its id, reference,
 * name, aliases and expiry go with it.  Echoes the SOURCE node's generation as the list last said it; a stale one is `conflict`, a name
 * the destination already uses `entry_exists`.  Grants on the entry are revoked and its Undo history is dropped, so both nodes' lists,
 * the grant list, the graph's counts and the entry's detail (gone from the source, present in the destination) are read again.
 */
export async function moveEntry(m: VaultModel, node: string, entry: string, to: string): Promise<Written<EntryMoved>> {
  const r = await live.entryMove(node, entry, to, generationOf(m, node, entry));
  return thenReread(m, r, { graph: true, grants: true, nodes: [node, to], details: [{ node, entry }, { node: to, entry }] });
}

export type DoctorApplied = live.DoctorApplied;
export type DoctorMove = live.DoctorMove;

/**
 * Applies every move of one doctor plan (`vault.doctor_apply`, ADR-169).  `moves` is sent exactly as the scan carried it, generations
 * included: the plan the person confirmed is the plan the broker checks and the Touch ID proof signs.  The broker stops at the first move
 * that fails and says what was applied (and which moves put that back), so every node the plan names, the grant list and the graph are read again either way.
 */
export async function applyDoctorPlan(m: VaultModel, moves: DoctorMove[], reason?: string): Promise<Written<DoctorApplied>> {
  const plan = moves.map((mv) => ({ node: mv.node, entry: mv.entry, to: mv.to, generation: mv.generation }));
  const r = await (reason === undefined ? live.vaultDoctorApply(plan) : live.vaultDoctorApply(plan, reason));
  const nodes = [...new Set(plan.flatMap((mv) => [mv.node, mv.to]))];
  return thenReread(m, r, { graph: true, grants: true, nodes });
}

// ───────────────────────────── rotate, remove, restore (rc.2 §1 item 1) ─────────────────────────────

export type EntryRotated = Awaited<ReturnType<typeof live.entryRotate>>;
export type EntryRemoved = Awaited<ReturnType<typeof live.entryRemove>>;
export type EntryRestored = live.EntryRestored;

/**
 * Rotates one field's value (`entry.rotate` with `field` and `value`): the broker keeps the previous value as history (Undo puts it back,
 * with no time limit) and stamps `rotatedAt`.  `value` goes to the bridge and is not kept.  Echoes the node's generation as the list last
 * said it; a stale one is `conflict`.  A value held from before is dropped at once (it is the OLD value); the node, the graph and the
 * entry's fields are read again.
 */
export async function rotateEntry(m: VaultModel, node: string, entry: string, field: string, value: string): Promise<Written<EntryRotated>> {
  const r = await live.entryRotate(node, entry, value, generationOf(m, node, entry), undefined, field);
  m.dropEntrySecrets(node, entry);
  return thenReread(m, r, fieldsTouched(node, entry));
}

/**
 * Removes one entry (`entry.remove`, ADR-048): it leaves every list and search at once and is kept, sealed, for seven days, during which
 * {@link restoreEntry} brings it back.  Echoes the node's generation; a stale one is `conflict`.  The node's list and the graph's counts are
 * read again (the entry's own detail is not: it is gone).
 */
export async function removeEntry(m: VaultModel, node: string, entry: string): Promise<Written<EntryRemoved>> {
  const r = await live.entryRemove(node, entry, generationOf(m, node, entry));
  m.dropEntrySecrets(node, entry);
  return thenReread(m, r, { graph: true, nodes: [node] });
}

/**
 * Brings a removed entry back (`entry.restore`, addressed by node and entry id, so no audit id is needed).  `keepBoth` restores it under a
 * free name (`<name> old`) when an entry has taken its name since; without it that case is refused with `entry_exists`.  Past the seven
 * days it is `entry_removal_expired`.  Echoes the node's CURRENT generation; the node's list, the graph and the entry's detail are read again.
 */
export async function restoreEntry(m: VaultModel, node: string, entry: string, keepBoth = false): Promise<Written<EntryRestored>> {
  // From the audit view the node may not have been listed in this login yet: list it first, so the generation echoed is the broker's.
  if (!(typeof m.generation[node] === "number" && m.generation[node] > 0)) await m.refresh({ nodes: [node] });
  const g = m.generation[node];
  const r = await live.entryRestore(node, entry, typeof g === "number" && g > 0 ? g : 0, keepBoth ? "keep-both" : undefined);
  return thenReread(m, r, { graph: true, nodes: [node], details: [{ node, entry }] });
}

/**
 * Which entries of the node have a name or alias resembling `name`, and whether it is already taken (`entry.similar`).  A read: nothing is
 * refreshed.  `entry` leaves one entry out.
 */
export async function similarNames(m: VaultModel, node: string, name: string, entry?: string): Promise<{ taken: boolean; similar: NearName[]; nameHidden: boolean }> {
  if (m.kind !== "bridge") throw new NotWiredError("entry.similar");
  const r = await live.entrySimilar(node, name, entry);
  return { taken: r.taken === true, similar: Array.isArray(r.similar) ? r.similar : [], nameHidden: r.nameHidden === true };
}

/**
 * Reads `.env` text into pairs with the SAME Rust parser the command line uses, locally: no broker call, no login, no audit record.  The page
 * keeps no parser of its own.  A line the grammar refuses is `invalid_env`, named by number and never quoted.
 */
export async function readEnv(m: VaultModel, text: string): Promise<EnvRead> {
  if (m.kind !== "bridge") throw new NotWiredError("env.preview");
  return live.envPreview(text);
}

/**
 * The import's preview (`entry.import_env` with `dryRun`): for every pair, what it would become (new, exists, duplicate, empty, invalid) and which
 * existing names it resembles.  Writes nothing; the answer carries no value.
 */
export async function planImport(m: VaultModel, node: string, pairs: live.EnvPair[], update = false): Promise<ImportPlan> {
  if (m.kind !== "bridge") throw new NotWiredError("entry.import_env");
  return update ? live.entryImportEnv(node, pairs, true, "update") : live.entryImportEnv(node, pairs, true);
}

/**
 * The import itself: each `new` pair becomes its own entry with its own audit record.  `onConflict: "refuse"` writes nothing if any name
 * conflicts; `"skip"` leaves the conflicting ones out; `"update"` gives an existing entry the new value (ADR-195), each undoable.  `complete: false` means a write failed part-way; `created` lists what was saved.
 */
export async function runImport(m: VaultModel, node: string, pairs: live.EnvPair[], onConflict: "refuse" | "skip" | "update"): Promise<Written<ImportPlan>> {
  const r = await live.entryImportEnv(node, pairs, undefined, onConflict);
  const spec: RefreshSpec = {};
  for (const u of r.updated ?? []) m.dropEntrySecrets(node, u.entry); // what was on screen is the old value now
  if ((r.created ?? []).some((c) => !c.pending) || (r.updated ?? []).length) {
    spec.graph = true;
    spec.nodes = [node];
    if (r.updated?.length) spec.details = r.updated.filter((u) => m.detail(node, u.entry)).map((u) => ({ node, entry: u.entry }));
  }
  if ((r.created ?? []).some((c) => c.pending)) spec.pending = true;
  return spec.graph || spec.pending ? thenReread(m, r, spec) : r;
}

/** What a name the broker accepted but wants the person told about is called on the screen (ADR-084). */
export const MIXED_SCRIPT_TEXT = "This name mixes Latin with Greek or Cyrillic letters.";

/**
 * The notice text for the `warnings` of a name-creating answer (`entry.create`, `entry.create_batch`, `node.create`, `node.update`), or `""`.
 * Only the words the window knows are ever shown: an unknown warning code is ignored, never printed.  `batch` says "a name in this batch".
 */
export function nameWarningText(answer: unknown, batch = false): string {
  const w = (answer as { warnings?: unknown } | null)?.warnings;
  if (!Array.isArray(w) || !w.includes("mixed_script_name")) return "";
  return batch ? "A name in this batch mixes Latin with Greek or Cyrillic letters." : MIXED_SCRIPT_TEXT;
}

/**
 * ADR-111 (issue #40): the ids of the fields a write's answer says could be a 2FA seed but are not typed as one.  Metadata only.  `[]` when
 * the broker said nothing (an older broker, or nothing to say).
 */
export function possibleSeedIds(answer: unknown): string[] {
  const ids = (answer as { possibleSeedFields?: unknown } | null)?.possibleSeedFields;
  return Array.isArray(ids) ? ids.filter((x): x is string => typeof x === "string") : [];
}

/**
 * The one-click answer to that hint: pin the field's type to `totp-seed` through the same `field.update` as the Edit dialog (`type` is the
 * only key sent).  A seed is then never revealed, and the field gives codes.  Retains history: Undo reverses it.
 */
export function typeFieldAsSeed(m: VaultModel, node: string, entry: string, field: string) {
  return updateField(m, node, entry, field, { type: "totp-seed" });
}

/** What the window remembers of the last field change so Undo can be offered: ids and a word, never a value or a label. */
export interface UndoToken {
  node: string;
  entry: string;
  /** The audit record to undo. */
  audit: string;
  /** "add field" / "edit" / "remove field". */
  text: string;
}

/**
 * Undo one field change with `entry.undo` (ADR-086).  Echoes the node's CURRENT generation (a stale one is `conflict`); the broker answers
 * what it restored, which is what the caller says, not a copy the window kept.  The old value, if any, is not shown here.  Then the node,
 * the graph and the entry's fields are read again.  A rejection is thrown for the caller to route (`not_undoable` after seven days,
 * `conflict` when the node moved on).
 */
export async function undoFieldChange(m: VaultModel, token: UndoToken): Promise<Written<live.FieldUndone>> {
  const raw = await live.entryUndo(token.node, token.audit, generationOf(m, token.node, token.entry));
  m.dropEntrySecrets(token.node, token.entry);
  const r = raw as live.FieldUndone;
  return thenReread(m, r, fieldsTouched(token.node, token.entry));
}

/** What a preview of a bulk paste or of edited rows says (src/lib/bridge.ts `FieldsPreview`). */
export type Preview = Awaited<ReturnType<typeof live.fieldsPreview>>;

/**
 * The live preview of a paste, parsed and inferred by the SAME Rust code the broker's world uses, locally: no broker call, no login, no
 * audit record, so it is safe on every keystroke.  The page keeps no parser of its own: what this shows is what is stored.  `split`
 * makes one entry per `///` block; otherwise one entry holds every field.
 */
export async function previewPaste(m: VaultModel, text: string, split: boolean): Promise<Preview> {
  if (m.kind !== "bridge") throw new NotWiredError("fields.preview");
  return live.fieldsPreview(text, undefined, split);
}

/** The preview of rows the user typed or edited, with their pins (type / masking) if any. */
export async function previewRows(m: VaultModel, fields: live.FieldInput[]): Promise<Preview> {
  if (m.kind !== "bridge") throw new NotWiredError("fields.preview");
  return live.fieldsPreview(undefined, fields);
}

/** The `fields` to send for a previewed segment: label and value verbatim, `type` / `masked` only where they are the user's pins. */
export const previewFieldInputs = (segment: live.PreviewSegment): live.FieldInput[] => live.previewFieldInputs(segment);

/**
 * Re-read the tray (every node's), for the moment the user opens it.  The graph comes with it: whether a row can be
 * accepted depends on its node's lock, which may have changed since the last read (another process can unlock a node).
 */
export async function listPending(m: VaultModel): Promise<void> {
  await m.refresh({ graph: true, pending: true });
}

/** Accepting is the ONLY thing that moves a held entry into its node. */
export async function acceptPending(m: VaultModel, node: string, entry: string): Promise<Written<Awaited<ReturnType<typeof live.vaultPendingAccept>>>> {
  const r = await live.vaultPendingAccept(node, entry);
  return thenReread(m, r, { graph: true, nodes: [node], pending: true });
}

export async function discardPending(m: VaultModel, node: string, entry: string): Promise<Written<Awaited<ReturnType<typeof live.vaultPendingDiscard>>>> {
  const r = await live.vaultPendingDiscard(node, entry);
  return thenReread(m, r, { pending: true });
}

export interface NodeInput {
  /** The slug; never changes. */
  id: string;
  /** What the user sees; 1 to 120 characters. */
  label: string;
  parentId: string;
  /** Absolute, existing directories that scope an agent to the node.  A leading `~` is expanded to the home directory. */
  workdirs?: string[];
}

/** `~` and `~/x` become the home directory; anything else is returned as typed (the broker requires absolute paths). */
export function expandHome(paths: string[], home: string): string[] {
  const base = home.replace(/\/+$/, "");
  return paths.map((p) => (p === "~" ? base : p.startsWith("~/") ? `${base}/${p.slice(2)}` : p));
}

async function resolveWorkdirs(paths: string[] | undefined): Promise<string[] | undefined> {
  const list = (paths ?? []).map((p) => p.trim()).filter(Boolean);
  if (!list.length) return undefined;
  return list.some((p) => p === "~" || p.startsWith("~/")) ? expandHome(list, await live.homeDir()) : list;
}

export async function createNode(m: VaultModel, input: NodeInput): Promise<Written<Awaited<ReturnType<typeof live.nodeCreate>>>> {
  const workdirs = await resolveWorkdirs(input.workdirs);
  const r = await live.nodeCreate(input.id, input.label, input.parentId, workdirs);
  return thenReread(m, r, { graph: true, nodes: [input.id] });
}

/**
 * Narrowing fields and widening fields (`descendantRead: true`, `siblingVisibility: "shared"`) go in SEPARATE calls, so a
 * `presence_required` on the widening ones does not discard the rest.
 */
export async function setNodePolicy(m: VaultModel, node: string, reason: string, patch: live.NodePolicyPatch): Promise<Written<Awaited<ReturnType<typeof live.nodePolicy>>>> {
  const r = await live.nodePolicy(node, reason, patch);
  return thenReread(m, r, { graph: true });
}

// ───────────────────────────── the rare project changes (Project options > More options; register F35) ─────────────────────────────

/** Replaces the project's work folders; an empty list clears them.  Answers what the broker stored. */
export async function setWorkFolders(_m: VaultModel, node: string, folders: string[]): Promise<string[]> {
  const r = await live.nodeSetWorkdirs(node, (await resolveWorkdirs(folders)) ?? []);
  return Array.isArray(r.workdirs) ? r.workdirs : [];
}

/** Moves the project under another one (Touch ID). */
export async function reparentNode(m: VaultModel, node: string, newParent: string): Promise<Written<Record<string, unknown>>> {
  const r = await live.nodeReparent(node, newParent, "moved in the app");
  return thenReread(m, r, { graph: true });
}

/** A new key for the project: everything in it is sealed again (a fresh second factor, Touch ID).  Generations move, so its list is read again. */
export async function rekeyNode(m: VaultModel, node: string): Promise<Written<Awaited<ReturnType<typeof live.nodeRekey>>>> {
  const r = await live.nodeRekey(node);
  return thenReread(m, r, { graph: true, nodes: [node] });
}

/** The project's own second factor (ADR-135).  Begin answers the QR code's text; confirm the recovery codes, once: show them and let them go. */
export const beginNodeGate = (node: string) => live.nodeGateEnrollBegin(node);
export async function confirmNodeGate(m: VaultModel, node: string, code: string): Promise<Written<Awaited<ReturnType<typeof live.nodeGateEnrollConfirm>>>> {
  const r = await live.nodeGateEnrollConfirm(node, code.trim());
  return thenReread(m, r, { graph: true });
}
/** Its own code opens the project for five minutes, which is what removing the second factor needs (with Touch ID). */
export async function removeNodeGate(m: VaultModel, node: string, code: string): Promise<Written<Awaited<ReturnType<typeof live.nodeGateRemove>>>> {
  await live.nodeGateVerify(node, code.trim());
  const r = await live.nodeGateRemove(node);
  return thenReread(m, r, { graph: true });
}

/** The options a project's "Project options" dialog edits (ADR-192), as the broker holds them. */
export interface NodeOptions {
  agentAccess: "read-write" | "read-only" | "none";
  requireTwoFactor: "never" | "reveal" | "always";
  privateNames: boolean;
  siblingVisibility: "shared" | "isolated";
  descendantRead: boolean;
}

/** Read a project's options from the switchboard (`settings.list` on the node).  A value it does not name is what a new project has. */
export async function readNodeOptions(node: string): Promise<NodeOptions> {
  const r = await live.settingsList(node);
  const held = new Map((r.settings ?? []).map((s) => [s.id, s.value]));
  const get = <K extends keyof NodeOptions>(k: K): NodeOptions[K] => {
    const v = held.get("node." + k);
    return (typeof v === typeof CREATE_DEFAULTS[k] ? v : CREATE_DEFAULTS[k]) as NodeOptions[K];
  };
  return {
    agentAccess: get("agentAccess"),
    requireTwoFactor: get("requireTwoFactor"),
    privateNames: get("privateNames"),
    siblingVisibility: get("siblingVisibility"),
    descendantRead: get("descendantRead"),
  };
}

/**
 * What changed, as the two patches to send: `widening` (more is read than before) needs Touch ID, so it travels alone.  `lasting` names the
 * choices whose way BACK needs Touch ID: the dialog says so before Save.  Pure.
 */
export function nodeOptionPatches(from: NodeOptions, to: NodeOptions): { narrowing: live.NodePolicyPatch; widening: live.NodePolicyPatch; lasting: string[] } {
  const narrowing: live.NodePolicyPatch = {};
  const widening: live.NodePolicyPatch = {};
  const lasting: string[] = [];
  if (from.agentAccess !== to.agentAccess) narrowing.agentAccess = to.agentAccess;
  if (from.requireTwoFactor !== to.requireTwoFactor) narrowing.requireTwoFactor = to.requireTwoFactor;
  if (from.privateNames !== to.privateNames) narrowing.privateNames = to.privateNames;
  if (from.siblingVisibility !== to.siblingVisibility) {
    (to.siblingVisibility === "shared" ? widening : narrowing).siblingVisibility = to.siblingVisibility;
    if (to.siblingVisibility === "isolated") lasting.push("letting sub-projects see each other");
  }
  if (from.descendantRead !== to.descendantRead) {
    (to.descendantRead ? widening : narrowing).descendantRead = to.descendantRead;
    if (!to.descendantRead) lasting.push("letting this project read its sub-projects");
  }
  return { narrowing, widening, lasting };
}

/**
 * The id for a node whose NAME is private (ADR-083, ADR-091): `n_` and twelve random lower-case hex digits, never anything derived from the
 * name.  A node id is chosen once, at creation, and the broker shows it to every reader who may list the node, so a slug of the name would
 * give the name away; this one says nothing.  Drawn from the platform's random source; `taken` (the ids the vault already has) is avoided.
 */
export function opaqueNodeId(taken: ReadonlySet<string> = new Set()): string {
  for (let attempt = 0; attempt < 16; attempt++) {
    const bytes = new Uint8Array(6);
    globalThis.crypto.getRandomValues(bytes);
    const id = "n_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    if (!taken.has(id)) return id;
  }
  throw new Error("could not find a free node id");
}

/** What the add-node dialog's advanced section asks for. */
export interface NodeChoices {
  /** "Sub-nodes see each other" */
  siblingShare: boolean;
  /** "2FA on reveal" */
  twofaOnReveal: boolean;
  /** "This node can read its children" */
  childRead: boolean;
  agentAccess: "read-write" | "read-only" | "none";
  /** "Hide this node's name from others" (`privateNames`, ADR-083): narrows who sees the node, so it is never "widening". */
  privateNames?: boolean;
}

/** What `node.create` gives a new node (core `NodePolicy::default`, 03_DATA_MODEL.md §1 "Defaults on create"). */
export const CREATE_DEFAULTS: {
  siblingVisibility: "shared" | "isolated";
  descendantRead: boolean;
  requireTwoFactor: "never" | "reveal" | "always";
  agentAccess: "read-write" | "read-only" | "none";
  privateNames: boolean;
} = { siblingVisibility: "shared", descendantRead: false, requireTwoFactor: "reveal", agentAccess: "read-write", privateNames: false };

export const POLICY_REASON_AT_CREATION = "set at creation";

/**
 * The dialog's choices as the two patches to send, relative to the defaults a new node already has: nothing is sent for a
 * field the user left alone.  A field that turns reach ON (`descendantRead: true`, `siblingVisibility: "shared"`) is
 * "widening": the broker answers `presence_required` for it until presence can be attested, so it travels alone.
 */
export function policyPatches(c: NodeChoices): { narrowing: live.NodePolicyPatch; widening: live.NodePolicyPatch } {
  const narrowing: live.NodePolicyPatch = {};
  const widening: live.NodePolicyPatch = {};
  const sibling = c.siblingShare ? "shared" : "isolated";
  if (sibling !== CREATE_DEFAULTS.siblingVisibility) (sibling === "shared" ? widening : narrowing).siblingVisibility = sibling;
  if (c.childRead !== CREATE_DEFAULTS.descendantRead) (c.childRead ? widening : narrowing).descendantRead = c.childRead;
  const twofa = c.twofaOnReveal ? "reveal" : "never";
  if (twofa !== CREATE_DEFAULTS.requireTwoFactor) narrowing.requireTwoFactor = twofa;
  if (c.agentAccess !== CREATE_DEFAULTS.agentAccess) narrowing.agentAccess = c.agentAccess;
  if ((c.privateNames === true) !== CREATE_DEFAULTS.privateNames) narrowing.privateNames = c.privateNames === true;
  return { narrowing, widening };
}

export interface NodeCreatedWithPolicy {
  node: string;
  /** Policy fields the broker applied. */
  applied: string[];
  /** Policy calls the broker refused (the node exists regardless); hand them to {@link policyReport}. */
  refused: Array<{ fields: string[]; error: unknown }>;
  /**
   * Set when the final re-read failed AFTER the broker had already created the node and answered every policy call: the node
   * exists, the view is just not up to date.  Route it (it is usually a lost login or an unreachable broker); do not say the
   * node was not created.
   */
  readbackError?: unknown;
  /** `node.create`'s own `warnings` (a name that mixes scripts, ADR-084); hand the whole object to {@link nameWarningText}. */
  warnings?: live.NameWarning[];
}

/**
 * Create a node, then apply its policy choices.  Creating can fail (nothing exists: the error is thrown).  Once the node
 * exists nothing is thrown any more: a refused policy call (`presence_required` for a widening field, or anything else) is
 * REPORTED in `refused`, the node and every other choice stand, and {@link policyReport} says exactly which part was not
 * applied and what that leaves the node as.  The view is re-read once, at the end.
 */
export async function createNodeWithPolicy(m: VaultModel, input: NodeInput, choices: NodeChoices): Promise<NodeCreatedWithPolicy> {
  const workdirs = await resolveWorkdirs(input.workdirs);
  const created = await live.nodeCreate(input.id, input.label, input.parentId, workdirs);
  const out: NodeCreatedWithPolicy = { node: input.id, applied: [], refused: [] };
  if (created.warnings?.length) out.warnings = created.warnings;
  const { narrowing, widening } = policyPatches(choices);
  for (const patch of [narrowing, widening]) {
    const fields = Object.keys(patch);
    if (!fields.length) continue;
    try {
      const r = await live.nodePolicy(input.id, POLICY_REASON_AT_CREATION, patch);
      out.applied.push(...r.changed);
    } catch (error) {
      out.refused.push({ fields, error });
    }
  }
  try {
    await m.refresh({ graph: true, nodes: [input.id] });
  } catch (error) {
    out.readbackError = error;
  }
  return out;
}

/** What a policy field is called to the user, and what a node has when the field was left at what `node.create` gave it. */
function describePolicyField(field: string, chosen: live.NodePolicyPatch): { label: string; chosen: string; stays: string; wider: boolean } | null {
  switch (field) {
    case "siblingVisibility":
      return { label: "sub-nodes seeing each other", chosen: chosen.siblingVisibility === "isolated" ? "isolated" : "shared", stays: CREATE_DEFAULTS.siblingVisibility, wider: chosen.siblingVisibility === "isolated" && CREATE_DEFAULTS.siblingVisibility === "shared" };
    case "descendantRead":
      return { label: "this node reading its children", chosen: chosen.descendantRead ? "on" : "off", stays: CREATE_DEFAULTS.descendantRead ? "on" : "off", wider: false };
    case "requireTwoFactor":
      // Enforced since ADR-085 (`node.policy` answers `notEnforced: []`): a reveal asks for the second factor when a gate is confirmed.
      return { label: "second factor on reveal", chosen: chosen.requireTwoFactor === "never" ? "off" : "on", stays: CREATE_DEFAULTS.requireTwoFactor === "never" ? "off" : "on", wider: false };
    case "privateNames":
      // Left at the default the node's name is visible to everyone who can see the node: wider than the user chose.
      return { label: "hiding this node's name from others", chosen: chosen.privateNames ? "on" : "off", stays: CREATE_DEFAULTS.privateNames ? "on" : "off", wider: chosen.privateNames === true };
    case "agentAccess":
      return { label: "agent access", chosen: String(chosen.agentAccess), stays: CREATE_DEFAULTS.agentAccess, wider: chosen.agentAccess !== undefined && chosen.agentAccess !== CREATE_DEFAULTS.agentAccess && CREATE_DEFAULTS.agentAccess === "read-write" };
    default:
      return null;
  }
}

function policyReason(code: string | null): string {
  switch (code) {
    case "presence_required":
      return "Choices like these need presence (Touch ID). Set it up in Settings, Security, then try again.";
    case "capability_not_held":
    case "node_access_denied":
      return "This login is not allowed to change the node's settings.";
    case "broker_unreachable":
      return "The broker could not be reached.";
    case "vault_locked":
    case "session_expired":
      return "The login ended.";
    case null:
      return "An unexpected error stopped it.";
    default:
      return `The broker refused it (${code}).`;
  }
}

export interface PolicyReport {
  /** `error` when the node ended up WIDER than the user chose, `warn` when it is no wider. */
  kind: "warn" | "error";
  /** One notice that names every part that was not applied, why, and the state the node is in.  Chosen by code; no error text, no value. */
  text: string;
  /** A refusal said the login is gone: show this text on the Lock screen instead of as a notice. */
  sessionEnded: boolean;
}

/**
 * The account of a node whose creation succeeded but whose policy choices were (partly) refused: ONE notice for all of it, so
 * a second refusal cannot replace the first, and the user is told plainly what state the node is in.  A node left at the
 * defaults while the user chose something narrower (agents locked out, sub-nodes isolated) is WIDER than chosen, and the text
 * says so and what to do (the CLI's `node policy`, or seal it); a refused widening (reading its children) leaves it narrower.
 * `null` when nothing was refused.
 */
export function policyReport(label: string, id: string, choices: NodeChoices, out: Pick<NodeCreatedWithPolicy, "applied" | "refused">): PolicyReport | null {
  if (!out.refused.length) return null;
  const { narrowing, widening } = policyPatches(choices);
  const chosen: live.NodePolicyPatch = { ...narrowing, ...widening };
  const fields = out.refused.flatMap((r) => r.fields);
  const described = fields.map((f) => ({ f, d: describePolicyField(f, chosen) }));
  const parts = described.map(({ f, d }) => (d ? `${d.label} (you chose ${d.chosen}; it stays ${d.stays})` : f));
  const reasons = [...new Set(out.refused.map((r) => policyReason(errorCode(r.error))))];
  const wider = described.filter(({ d }) => d?.wider).map(({ d }) => `${d!.label}: ${d!.stays}`);
  const appliedLabels = out.applied.map((f) => describePolicyField(f, chosen)?.label ?? f);
  let text = `Node “${label}” was created, but these choices were not applied: ${parts.join("; ")}. ${reasons.join(" ")}`;
  if (appliedLabels.length) text += ` Applied: ${appliedLabels.join(", ")}.`;
  text += wider.length
    ? ` The node is WIDER than you chose (${wider.join("; ")}). Fix it before storing anything in it: run "credmgr node policy ${id} --reason …" in a terminal, or seal the node.`
    : " The node is no wider than you chose.";
  return { kind: wider.length ? "error" : "warn", text, sessionEnded: out.refused.some((r) => isSessionEnded(r.error)) };
}

const today = (): string => new Date().toISOString().slice(0, 10);

/**
 * The end of the restore window, in Unix seconds, if the broker's `node.seal` answer says when it is.  Today it does not (it answers
 * `{ node, sealed }`; the window is a fixed 7 days kept broker-side), so this is `undefined` and the screen claims no deadline.  Read
 * only as a finite positive number under the bridge's own key for such a time (`expiresAt`, as on entries and grants); anything else
 * is ignored, never shown.
 */
export function sealExpiry(answer: unknown): number | undefined {
  const v = (answer as { expiresAt?: unknown } | null)?.expiresAt;
  return typeof v === "number" && Number.isFinite(v) && v > 0 ? v : undefined;
}

/**
 * Seal a node: its entries move to the orphaned node and the broker keeps the originals for 7 days.  The broker lists no
 * sealed node to a login that is not an Admin human, so the session remembers this one for Restore (`view.sealed`; `node` and `kids` and
 * `date` are the shape Settings' rows read) until the graph re-read below replaces it with the broker's own list (ADR-080).  The node's grants are revoked by the broker, so grants and the tray are re-read.
 */
export async function sealNode(m: VaultModel, node: string): Promise<Written<Awaited<ReturnType<typeof live.nodeSeal>>>> {
  const label = m.node(node)?.label ?? node;
  const r = await live.nodeSeal(node);
  const expiresAt = sealExpiry(r);
  m.rememberSealed({ id: node, label, node: { id: node, label }, kids: [], date: today(), ...(expiresAt === undefined ? {} : { expiresAt }) });
  return thenReread(m, r, { graph: true, grants: true, pending: true });
}

/** Undo a seal inside the 7-day window.  An expired or unknown archive is forgotten, then the error propagates. */
export async function restoreNode(m: VaultModel, node: string): Promise<Written<Awaited<ReturnType<typeof live.nodeRestore>>>> {
  let r: Awaited<ReturnType<typeof live.nodeRestore>>;
  try {
    r = await live.nodeRestore(node);
  } catch (e) {
    const c = errorCode(e);
    if (c === "archive_expired" || c === "not_found") m.forgetSealed(node);
    throw e;
  }
  m.forgetSealed(node);
  return thenReread(m, r, { graph: true, nodes: [node], pending: true });
}
