import { describe, expect, it } from "vitest";
import { inCallCycle, parseServiceTopology } from "./serviceCalls";
import { serviceTopology, topologyScope } from "./test/serviceTopologyFixture";

const { investigation_id: id, services } = serviceTopology;
const [checkout, orders, inventory, shipping, billing] = services;
const read = (changes = {}) => parseServiceTopology({ ...serviceTopology, ...changes }, id, topologyScope);

describe("registered calls", () => {
  it("marks only cycle participants and distinguishes unknown from declared empty", () => {
    const graph = read();
    expect(inCallCycle(graph, checkout.id)).toBe(false);
    expect(inCallCycle(graph, orders.id)).toBe(true);
    expect(inCallCycle(graph, inventory.id)).toBe(true);
    expect(graph.get(orders.id)?.callers).toEqual([checkout.id, inventory.id]);
    expect(graph.get(shipping.id)).toMatchObject({ complete: false, callees: [] });
    expect(graph.get(billing.id)).toMatchObject({ complete: true, callers: [], callees: [] });
    const self = read({ services: [{ ...checkout, callee_ids: [checkout.id] }] });
    expect(inCallCycle(self, checkout.id)).toBe(true);
  });

  it("rejects foreign scope, ambiguous and missing members and unsafe display fields", () => {
    for (const change of [
      { investigation_id: orders.id }, { service_id: orders.id },
      { project_id: orders.id }, { environment: "dev" },
      { services: services.slice(1) }, { services: [checkout] },
      { services: [...services, checkout] },
      { services: [...services, { ...checkout, id }] },
      { services: [{ ...checkout, callee_ids: [orders.id, orders.id] }, ...services.slice(1)] },
      { services: [{ ...checkout, complete: null }, ...services.slice(1)] },
      { services: [{ ...checkout, slug: "hidden.token" }, ...services.slice(1)] },
    ]) expect(() => read(change)).toThrow();
  });

  it("rejects oversized graphs before traversal", () => {
    const nodes = Array.from({ length: 101 }, (_, n) => ({
      ...billing, slug: "s-" + n,
      id: n === 0 ? checkout.id : "aaaaaaaa-2222-4222-8222-" + String(n).padStart(12, "0"),
    }));
    expect(read({ services: nodes.slice(0, 100) }).size).toBe(100);
    expect(() => read({ services: nodes })).toThrow();
    const dense = nodes.slice(0, 23);
    const targets = dense.map((node) => node.id);
    expect(() => read({ services: dense.map((node) => ({ ...node, callee_ids: targets })) })).toThrow();
  });
});
