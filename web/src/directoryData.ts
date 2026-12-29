import { isID, object } from "./investigation";

export const slugPattern = /^[a-z0-9][a-z0-9-]{0,62}$/;
const publicName = /^[\p{L}\p{N}][\p{L}\p{N} ._()（）-]{0,79}$/u;

export function directoryItem(raw: unknown, parent?: string) {
  const { id, slug, name, updated_at, project_id } = object(raw);
  if (
    typeof id !== "string" || !isID(id) || project_id !== parent ||
    typeof slug !== "string" || !slugPattern.test(slug) || typeof name !== "string" ||
    typeof updated_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(updated_at) ||
    !Number.isFinite(Date.parse(updated_at))
  ) throw new Error("Invalid catalog item");
  // Preserve PostgreSQL microseconds verbatim for optimistic locking.
  return { id, slug, name: publicName.test(name) ? name : "", updated_at };
}

export type Entry = ReturnType<typeof directoryItem>;
export type Selection = { project: Entry; service: Entry };

export function directoryPage(raw: unknown, after: string, parent?: string) {
  const { items, next_after } = object(raw);
  if (!Array.isArray(items) || items.length > 100 || typeof next_after !== "string")
    throw new Error("Invalid catalog page");
  const ids = new Set<string>();
  let previous = after;
  const rows = items.map((item: unknown) => {
    const row = directoryItem(item, parent);
    if (ids.has(row.id) || row.slug <= previous) throw new Error("Ambiguous catalog");
    ids.add(row.id);
    previous = row.slug;
    return row;
  });
  if (next_after && (rows.length !== 100 || next_after !== previous)) throw new Error("Invalid cursor");
  return { rows, next: next_after };
}

export function catalogChange(form: FormData, entry?: Entry) {
  const slug = String(form.get("slug") ?? "");
  const name = String(form.get("name") ?? "").trim();
  if (!publicName.test(name) || (!entry && !slugPattern.test(slug))) throw new Error();
  return entry ? { name, expected_updated_at: entry.updated_at } : { name, slug };
}
