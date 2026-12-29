import { isID, object } from "./investigation";
import type { MappingScope } from "./mappingInspection";

type Service = {
  id: string;
  slug: string;
  complete: boolean;
  callees: string[];
  callers: string[];
};

function invalid(): never {
  throw new Error("Invalid service topology");
}

export function parseServiceTopology(value: unknown, id: string, scope: MappingScope) {
  const data = object(value);
  if (
    data.investigation_id !== id || data.project_id !== scope.project_id ||
    data.service_id !== scope.service_id || data.environment !== scope.environment ||
    !Array.isArray(data.services) || data.services.length > 100
  ) return invalid();

  const nodes = new Map<string, Service>();
  const slugs = new Set<string>();
  let calls = 0;
  for (const raw of data.services) {
    const node = object(raw);
    if (
      typeof node.id !== "string" || !isID(node.id) || nodes.has(node.id) ||
      typeof node.slug !== "string" || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(node.slug) ||
      slugs.has(node.slug) || typeof node.complete !== "boolean" ||
      !Array.isArray(node.callee_ids) || node.callee_ids.length > 100
    ) return invalid();
    calls += node.callee_ids.length;
    if (calls > 500 || new Set(node.callee_ids).size !== node.callee_ids.length)
      return invalid();
    slugs.add(node.slug);
    nodes.set(node.id, {
      id: node.id, slug: node.slug, complete: node.complete,
      callees: node.callee_ids.map((target: unknown) =>
        typeof target === "string" && isID(target) ? target : invalid()),
      callers: [],
    });
  }
  if (!nodes.has(scope.service_id)) return invalid();
  for (const node of nodes.values()) {
    for (const id of node.callees) {
      const target = nodes.get(id);
      if (!target) return invalid();
      target.callers.push(node.id);
    }
  }
  return nodes;
}

// A cycle elsewhere in the graph does not put this service in a cycle.
export function inCallCycle(nodes: Map<string, Service>, id: string) {
  const pending = [...nodes.get(id)!.callees];
  const seen = new Set<string>();
  while (pending.length) {
    const next = pending.pop()!;
    if (next === id) return true;
    if (!seen.has(next)) {
      seen.add(next);
      pending.push(...nodes.get(next)!.callees);
    }
  }
  return false;
}
