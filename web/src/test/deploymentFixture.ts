import { evidence } from "./investigationFixture.ts";

const eventID = "55555555-5555-4555-8555-555555555555";
export const deployment = {
  ...evidence,
  id: "66666666-6666-4666-8666-666666666666",
  source_type: "DEPLOYMENT",
  completeness: "COMPLETE",
  observed_start: "2026-11-18T08:48:00+08:00",
  observed_end: "2026-11-18T08:51:00+08:00",
  collected_at: "2026-11-18T01:00:00Z",
  raw_reference: "https://example.test/deployments/42",
  query_text: "",
  query_parameters: { deployment_event_id: eventID },
  independence_group: "deployment:" + eventID,
  value_summary: {
    project_id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    release_id: "77777777-7777-4777-8777-777777777777",
    status: "SUCCEEDED",
    version: "checkout-2.8.1",
    environment: "prod",
    source_system: "ci",
    commit_sha: "a".repeat(40),
    image_digest: "",
    finished: true,
    instance_count: 3,
    event_version: 2,
    source_consistency: "MATCHED",
    source_conflicts: [] as string[],
  },
  relations: [],
};
