import { investigationContext, investigationID } from "./investigationFixture.ts";

export const topologyScope = {
  project_id: investigationContext.project.id,
  service_id: investigationContext.service.id,
  environment: investigationContext.environment,
};

const orders = "aaaaaaaa-1111-4111-8111-111111111111";
const inventory = "aaaaaaaa-2222-4222-8222-222222222222";
const billing = "aaaaaaaa-3333-4333-8333-333333333333";
const unknown = "aaaaaaaa-4444-4444-8444-444444444444";

export const serviceTopology = {
  ...topologyScope,
  investigation_id: investigationID,
  services: [
    { id: topologyScope.service_id, slug: "checkout-api", complete: true, callee_ids: [orders] },
    { id: orders, slug: "orders", complete: true, callee_ids: [inventory] },
    { id: inventory, slug: "inventory", complete: true, callee_ids: [orders, unknown] },
    { id: unknown, slug: "shipping", complete: false, callee_ids: [] },
    { id: billing, slug: "billing", complete: true, callee_ids: [] },
  ],
};
