/**
 * The id a new project gets, made from the name the user typed.  An id is a folder name and a fixed-width field in every entry's
 * header, so the broker refuses one longer than {@link NODE_ID_MAX} (`NODE_ID_MAX_LEN` in crates/core/src/registry.rs; a unit test
 * compares the two).  The full name stays the project's label: only the id is short.
 */
export const NODE_ID_MAX = 16;

/** Ids the broker reserves (`RESERVED_NODE_IDS`), and `orphaned`, which reads like one. */
export const RESERVED_NODE_IDS: readonly string[] = ["global", "orphan", "orphaned", "removed-entries", "entry-history"];

/** Every letter and digit of the name as lower-case ASCII with single dashes, not shortened yet. */
const fullSlug = (name: string): string =>
  String(name).normalize("NFKD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");

const cut = (s: string, max: number): string => s.slice(0, max).replace(/-+$/, "");

/** `Production Services` -> `production-servi`: the name's slug, at most {@link NODE_ID_MAX} characters; empty when nothing is left. */
export const slugify = (name: string): string => cut(fullSlug(name), NODE_ID_MAX);

/** `base`, or `base-2`, `base-3`, ... whichever is free, never longer than {@link NODE_ID_MAX}. */
export function freeNodeId(base: string, taken: ReadonlySet<string>): string {
  let id = cut(base, NODE_ID_MAX);
  for (let n = 2; taken.has(id) || RESERVED_NODE_IDS.includes(id); n++) id = `${cut(base, NODE_ID_MAX - String(n).length - 1)}-${n}`;
  return id;
}

/** Whether the name was too long for its id, so two different names can shorten to the same one. */
export const isShortened = (name: string): boolean => fullSlug(name).length > NODE_ID_MAX;
