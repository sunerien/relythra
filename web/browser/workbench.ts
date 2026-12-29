import { pendingAlert, project, service as orders, setupMapping, setupOptions, setupScope } from "../src/test/setupFixture.ts";
import { serviceTopology } from "../src/test/serviceTopologyFixture.ts";
import assert from "node:assert/strict";
import { readFile, readdir } from "node:fs/promises";
import { test } from "node:test";
import { chromium, type Page } from "playwright-core";
import {
  diagnosis,
  evidence,
  investigationContext,
  investigationID,
  investigationRow,
  report,
  timeline,
} from "../src/test/investigationFixture.ts";
import { deployment } from "../src/test/deploymentFixture.ts";
import { containerEvidence, mapped } from "../src/test/containerFixture.ts";

const scopedReport = {
  ...report, hypothesis_version: "v1",
  candidates: report.candidates.map((candidate) => ({
    ...candidate, hypothesis: {
      affected_scope: "unknown", trigger_change: "unknown",
      entity_evidence_ids: [evidence.id], mechanism_evidence_ids: [evidence.id],
      scope_evidence_ids: [], change_evidence_ids: [],
    },
  })),
};
const coverage = {
  observation: {
    requested_start: "2026-11-18T00:55:00Z", start: "2026-11-18T00:55:00Z",
    end: "2026-11-18T01:02:00Z", end_bound: "current_time",
  },
  candidates: [{ deployment_id: deployment.query_parameters.deployment_event_id,
    status: "unexamined", reason: "missing_mapping" }],
  omitted: 0,
};
const origin = "https://workbench.test";
const list = "/api/v1/investigations";
const detail = list + "/" + investigationID;
const listCursor = "77777777-0000-4000-8000-000000000019";
const longVersion = "v4.8.0+" + "a".repeat(249);
const latestTime = "2026-11-18T00:57:08Z";
const control = detail + "/control";
const notices = detail + "/notification-status";
const retryNotice = notices + "/retry";
const metric = {
  ...evidence,
  query_text: "synthetic request rate",
  query_parameters: {
    template_id: "prometheus.service.request_rate.v1",
    template_version: 1,
    unit: "requests/second",
  },
  value_summary: {
    series: [
      {
        labels: { service: "checkout-api" },
        samples: [
          { timestamp: "2026-11-18T01:01:00Z", value: 12 },
          { timestamp: "2026-11-18T01:02:00Z", value: 14 },
        ],
      },
    ],
  },
};
const container = {
  ...containerEvidence,
  id: report.timeline[1].evidence_id,
  completeness: "COMPLETE",
};
const logs = {
  ...evidence,
  id: "12345678-1234-4000-8000-111111111111",
  source_type: "LOKI",
  completeness: "MISSING",
  query_text: "",
  query_parameters: { template_id: "loki.service.errors.v1", template_version: 1 },
  value_summary: {
    entries: [],
    empty: true,
    has_more: false,
    time_skew: false,
    partial: false,
  },
};
const timeout = {
  ...logs,
  id: "12345678-1234-4000-8000-222222222222",
  raw_reference: "",
  value_summary: { kind: "collection_gap", reason_code: "timeout", ...logs.query_parameters },
};
const entries = [metric, container, logs, timeout].map((item) => ({ ...item, relations: [] }));
const counts = { complete: 0, partial: 0, missing: 0, expired: 0, collection_gaps: 0 };
const scopedTimeline =
  detail +
  `/timeline?container_id=${mapped.entity_id}&entity_id=${mapped.host_id}` +
  "&limit=50&offset=0&source_type=RUNTIME";
const topologyPath = detail + "/service-topology";
const mappingPath =
  "/api/v1/data-source-mappings?environment=prod&limit=6&project_id=" +
  investigationContext.project.id +
  "&service_id=" +
  investigationContext.service.id;
const connectionPath = "/api/v1/data-source-mappings/" + metric.id +
  "/connection-test-at-version?expected_version=3";
const registrationPath = "/api/v1/deployment-events";
const syntheticToken = "synthetic-mapping-fixture";
const responses = new Map<string, unknown>([
  ["/health/ready", { status: "ready" }],
  [topologyPath, serviceTopology],
  [notices, {
    investigation_id: investigationID,
    has_matching_report: true,
    channels: [{
      channel: "FEISHU", message_version: 1, attempt: 3, status: "FAILED",
      updated_at: "2026-01-02T04:02:00Z", can_retry: true,
    }, {
      channel: "WECHAT_WORK", message_version: 1, attempt: 1, status: "SENT",
      updated_at: "2026-01-02T04:01:00Z",
    }],
  }],
  [
    mappingPath,
    {
      items: [
        {
          id: metric.id,
          project_id: investigationContext.project.id,
          service_id: investigationContext.service.id,
          environment: "prod",
          source_type: "PROMETHEUS",
          version: 3,
          secret_status: "configured",
          public_settings: { endpoint: "https://metrics.example.test" },
          templates: [
            { id: "prometheus.service.latency.v1", version: 1, source: "PROMETHEUS" },
          ],
        },
        {
          project_id: investigationContext.project.id,
          service_id: investigationContext.service.id,
          environment: "prod",
          source_type: "RUNTIME",
          runtime_type: "docker-compose",
          version: 1,
          secret_status: "not_configured",
          public_settings: {
            endpoint: "https://metrics.example.test",
            runtime_labels: { project: "hidden-project" },
          },
          templates: [],
        },
      ],
      next_cursor: "",
    },
  ],
  [list + "?limit=20", { items: [], limit: 20 }],
  [
    list + "?limit=20&service=checkout-api",
    {
      items: Array.from({ length: 20 }, (_, i) => ({
        ...investigationRow,
        investigation_id: i ? "77777777-0000-4000-8000-" + String(i).padStart(12, "0") : investigationID,
        status: "COMPLETED",
        latest_deployment: { state: "confirmed", version: i ? "v4.7." + i : longVersion, finished_at: latestTime },
      })),
      next_before: listCursor,
      limit: 20,
    },
  ],
  [
    list + "?before=" + listCursor + "&limit=20&service=checkout-api",
    {
      items: [
        { state: "tied", finished_at: latestTime },
        { state: "incomplete" },
        { state: "confirmed", version: "[REDACTED GITHUB TOKEN]", finished_at: latestTime },
        { state: "unconfirmed" },
        { state: "missing" },
      ].map((latest_deployment, i) => ({
        ...investigationRow,
        investigation_id: "88888888-0000-4000-8000-" + String(i).padStart(12, "0"),
        deployment_candidate_count: [2, 100, 1, 1, 0][i],
        latest_deployment,
      })),
      limit: 20,
    },
  ],
  [
    detail,
    { ...investigationContext, status: "COMPLETED", completed_at: "2026-11-18T01:06:00Z" },
  ],
  [detail + "/agent-activity", {
    investigation_id: investigationID, status: "INSUFFICIENT_EVIDENCE", attempts: 1, failure: "",
    version: 6, control: "retry", evidence_total: 2, evidence_complete: 1,
    calls: [{
      id: investigationID, tool: "query_metric_template", status: "SUCCEEDED",
      started_at: investigationContext.started_at, duration_ms: 123, failure: "",
      observations: [{ id: metric.id, source: "PROMETHEUS", completeness: "PARTIAL" }],
    }],
  }],
  [detail + "/diagnosis", diagnosis],
  [detail + "/diagnosis/report", { ...scopedReport, deployment_coverage: coverage, private_field: "omit from export" }],
  [
    detail + "/evidence-summary",
    {
      investigation_id: investigationID,
      sources: [
        { ...counts, source_type: "PROMETHEUS", partial: 1 },
        { ...counts, source_type: "RUNTIME", complete: 1 },
        { ...counts, source_type: "LOKI", missing: 2, collection_gaps: 1 },
      ],
    },
  ],
  [
    detail + "/timeline?limit=5&offset=0&source_type=DEPLOYMENT",
    {
      deployment_match: {
        start: "2026-11-18T00:30:00Z", end: "2026-11-18T01:30:00Z",
        total: 103, selected: 100, truncated: true,
      },
      ...timeline,
      limit: 5,
      items: Array.from({ length: 5 }, (_, index) => {
        const event = "55555555-5555-4555-8555-55555555555" + index;
        return {
          ...deployment,
          id: "66666666-6666-4666-8666-66666666666" + index,
          query_parameters: { deployment_event_id: event },
          independence_group: "deployment:" + event,
        };
      }),
      total: 100,
      has_more: true,
    },
  ],
  [
    detail + "/timeline?limit=50&offset=0",
    { ...timeline, items: entries, total: entries.length },
  ],
  [
    detail + "/timeline?limit=50&offset=0&source_type=RUNTIME",
    { ...timeline, items: [entries[1]] },
  ],
  [scopedTimeline, { ...timeline, items: [entries[1]] }],
  ["/api/v1/evidence/" + metric.id, metric],
  ["/api/v1/evidence/" + container.id, container],
  ["/api/v1/evidence/" + logs.id, logs],
  ["/api/v1/evidence/" + timeout.id, timeout],
]);

async function serveWorkbench(page: Page) {
  const assets = new Set(await readdir("dist/assets"));
  const errors: string[] = [];
  const reads: string[] = [];
  let failMetric = true;
  page.on("pageerror", (error) => errors.push(error.message));
  // Serve only built assets and declared reads. Never forward a request to a live API.
  await page.context().route("**/*", (route) => {
    const request = route.request();
    const url = new URL(request.url());
    const auth = request.headers().authorization;
    const target = url.pathname + url.search;
    if (url.origin === origin && request.method() === "POST" &&
        [connectionPath, registrationPath, retryNotice, control].includes(target)) {
      if (auth !== "Bearer " + syntheticToken || request.postData()?.includes(syntheticToken)) {
        errors.push("Invalid credential boundary");
        return route.abort();
      }
      if (target === connectionPath) {
        if (request.postData()) errors.push("Expected empty probe body");
        return route.fulfill({ json: { data: { connectivity: "CONNECTED", permission: "GRANTED" } } });
      }
      const payload = request.postDataJSON();
      if (target === control) {
        assert.deepEqual(payload, { action: "retry", version: 6 });
        return route.fulfill({ status: 202, json: { data: {
          action: "retry", investigation_id: evidence.id,
        } } });
      }
      if (target === retryNotice) {
        if (payload.channel !== "FEISHU" || payload.attempt !== 3 ||
            payload.message_version !== 1 || Object.keys(payload).length !== 3)
          errors.push("Wrong notification attempt");
        return route.fulfill({ status: 202, json: { data: {
          ...payload, status: "PENDING", attempt: 4,
        } } });
      }
      if (!payload.register_release || payload.started_at !== "2026-01-02T04:02:00.000Z" ||
          payload.service_id !== investigationContext.service.id || payload.instance_count !== 1)
        errors.push("Wrong deployment registration");
      return route.fulfill({ status: 201, json: { data: {
        ...payload, id: investigationID, source_system: "manual", source_consistency: "UNVERIFIED",
      } } });
    }
    if (
      request.url().includes(syntheticToken) ||
      (auth && (url.origin !== origin || !["/api/v1/data-source-mappings", topologyPath].includes(url.pathname)))
    ) {
      errors.push("Unexpected credential destination");
      return route.abort();
    }
    if (url.origin === origin && request.method() === "GET") {
      if (url.pathname === "/") return route.fulfill({ path: "dist/index.html" });
      if (url.pathname.startsWith("/assets/") && assets.has(url.pathname.slice(8)))
        return route.fulfill({ path: "dist" + url.pathname });
      url.searchParams.sort();
      const key = url.pathname + url.search;
      reads.push(key);
      if ((key === mappingPath || key === topologyPath) && auth !== "Bearer " + syntheticToken) {
        errors.push("Missing management authentication");
        return route.abort();
      }
      // Fail just the first evidence read while the rest of the workbench stays usable.
      if (key === "/api/v1/evidence/" + metric.id && failMetric) {
        failMetric = false;
        return route.fulfill({ status: 503, json: { error: "unavailable" } });
      }
      if (responses.has(key)) return route.fulfill({ json: { data: responses.get(key) } });
    }
    errors.push("Unexpected request " + request.method() + " " + url.pathname);
    return route.abort();
  });
  return { errors, reads };
}

async function checkWidth(page: Page) {
  assert.ok(
    await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth),
    "the page overflows horizontally",
  );
}

for (const width of [1280, 320]) {
  test(
    "investigation to report and evidence at " + width + "px",
    { timeout: 45000 },
    async (t) => {
      const browser = await chromium.launch({ channel: "chrome" });
      t.after(() => browser.close());
      const page = await browser.newPage({
        viewport: { width, height: 850 },
        serviceWorkers: "block",
      });
      page.setDefaultTimeout(5000);
      const { errors, reads } = await serveWorkbench(page);
      const button = (name: string) => page.getByRole("button", { name, exact: true });
      t.after(() => assert.deepEqual(errors, []));
      const service = page.getByLabel("服务标识");
      await page.goto(origin);
      await page.getByText("暂无调查", { exact: true }).waitFor();
      await service.fill("-invalid");
      assert.ok(await service.evaluate((el) => el.matches(":invalid")));
      await service.fill("checkout-api");
      await service.press("Enter");
      const open = button("查看调查 " + investigationID);
      await open.waitFor();
      const first = page.getByText(longVersion, { exact: true });
      const row = page.locator("tbody tr").filter({ has: open });
      const summary = row.locator("summary");
      await summary.waitFor();
      assert.ok(!(await first.isVisible()));
      await summary.press("Enter");
      await first.waitFor();
      await checkWidth(page);
      await summary.press("Enter");
      await first.waitFor({ state: "hidden" });
      await row.getByText("2026-11-18 00:57:08").waitFor();
      await row.getByText(/2 个候选/).waitFor();
      await checkWidth(page);
      await button("下一页").press("Enter");
      await page.getByText("同一时间有多次部署").waitFor();
      await page.getByText("候选范围不完整").waitFor();
      const unknown = page.locator("tbody tr").filter({ hasText: "版本未知" });
      await unknown.getByText("2026-11-18 00:57:08").waitFor();
      assert.ok(!(await page.content()).includes("[REDACTED GITHUB TOKEN]"));
      await page.getByText("暂无已确认部署").waitFor();
      await page.getByText("无部署候选", { exact: true }).waitFor();
      assert.equal(await first.count(), 0);
      await checkWidth(page);
      await button("上一页").press("Enter");
      await summary.waitFor();
      assert.equal(reads.filter((url) => url.startsWith(list + "?")).length, 4);
      assert.ok(!reads.some((url) => url.startsWith(list + "/")));
      await open.press("Enter");
      await page.getByText("MEDIUM · 定性等级").waitFor();
      await page.getByText(/共 4 条 · 本页 4 条/).waitFor();
      await page.getByText(/匹配 103 个部署，选中 100 个/).waitFor();
      await page.getByText(/另有 3 个部署未选中/).waitFor();
      await page.getByText(/最近匹配窗口 · UTC/).waitFor();
      await checkWidth(page);
      await button("查看服务调用").press("Enter");
      assert.ok(!reads.includes(topologyPath));
      const topoToken = page.getByLabel("拓扑查询令牌");
      await topoToken.fill(syntheticToken);
      await topoToken.press("Enter");
      await button("查看下游 orders").press("Enter");
      assert.equal(await topoToken.inputValue(), "");
      await page.getByText("此服务位于调用环路中").waitFor();
      await button("查看下游 inventory").press("Enter");
      await button("查看上游 orders").waitFor();
      await checkWidth(page);
      await button("查看下游 shipping").press("Enter");
      await page.getByText("下游关系未知或登记不完整。").waitFor();
      await page.getByRole("combobox", { name: "查看服务", exact: true }).selectOption({ label: "billing" });
      await page.getByText("当前登记中没有与此服务相连的调用。").waitFor();
      await button("返回调查服务").press("Enter");
      await button("查看下游 orders").waitFor();
      await checkWidth(page);
      await button("关闭服务调用").press("Enter");
      assert.equal(reads.filter((url) => url === topologyPath).length, 1);
      await button("核对数据源映射").press("Enter");
      assert.ok(!reads.includes(mappingPath));
      const password = page.getByLabel("管理令牌");
      await password.fill(syntheticToken);
      await password.press("Enter");
      await page.getByText("映射 v3 · 1 个模板 · 已登记凭据引用").waitFor();
      await page.getByText("Compose 缺少标签：service、env、host_id、container_id。").waitFor();
      assert.ok(!(await page.content()).includes("hidden-project"));
      assert.equal(await password.inputValue(), "");
      assert.ok(!(await page.content()).includes("metrics.example.test"));
      assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
      await checkWidth(page);
      await button("测试 PROMETHEUS 连接").press("Enter");
      const probe = page.getByLabel("连接测试令牌");
      assert.equal(await probe.inputValue(), "");
      await probe.fill(syntheticToken);
      await button("确认测试").press("Enter");
      await page.getByText(/连接正常/).waitFor();
      assert.equal(await probe.inputValue(), "");
      await checkWidth(page);
      await button("关闭映射核对").press("Enter");
      assert.equal(await password.count(), 0);
      await button("登记发布记录").press("Enter");
      await button("生成新 Release ID").press("Enter");
      assert.match(await page.getByLabel("Release ID").inputValue(), /^[a-f0-9-]{36}$/);
      await page.getByLabel("外部部署 ID").fill("fixture-1");
      await page.getByLabel("发布版本").fill("v1");
      await page.getByLabel("Commit SHA").fill("a".repeat(40));
      await page.getByLabel("开始时间 UTC").fill("2026-01-02T04:02");
      await page.getByLabel("结束时间 UTC").fill("2026-01-02T04:03");
      await page.getByLabel("发布登记令牌").fill(syntheticToken);
      await button("确认登记").press("Enter");
      await page.getByText(/已登记部署/).waitFor();
      assert.equal(await page.getByLabel("发布登记令牌").inputValue(), "");
      assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
      await checkWidth(page);
      await button("关闭发布登记").press("Enter");
      await button("查看通知状态").press("Enter");
      await button("重试飞书通知").press("Enter");
      assert.equal(await button("重试企业微信通知").count(), 0);
      const retryToken = page.getByLabel("飞书重试令牌");
      await retryToken.fill(syntheticToken);
      await button("确认重发").press("Enter");
      await page.getByText(/飞书通知已排队/).waitFor();
      assert.equal(await retryToken.inputValue(), "");
      assert.ok(await button("确认重发").isDisabled());
      assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
      await checkWidth(page);
      await button("收起通知状态").press("Enter");
      await button("实时诊断").press("Tab");
      assert.ok(await button("历史规则报告").evaluate((el) => el.matches(":focus")));
      await page.keyboard.press("Enter");
      await page.getByText(/影响范围 · 未知/).waitFor();
      await page.getByText(/触发变更 · 未知/).waitFor();
      await checkWidth(page);
      const [download] = await Promise.all([
        page.waitForEvent("download"),
        button("导出 JSON").press("Enter"),
      ]);
      const exported = await readFile(await download.path(), "utf8");
      assert.deepEqual(JSON.parse(exported), { ...scopedReport, deployment_coverage: coverage });
      await checkWidth(page);

      const citation = button("E01 报告支持证据 " + metric.id);
      const back = button("返回引用处");
      await citation.press("Enter");
      const retry = button("重试证据");
      await retry.waitFor();
      assert.ok(await page.locator("#evidence-heading:focus").count());
      assert.ok(await button("导出 JSON").isVisible());
      await page.keyboard.press("Tab");
      assert.ok(await back.evaluate((el) => el.matches(":focus")));
      await page.keyboard.press("Enter");
      assert.ok(await citation.evaluate((el) => el.matches(":focus")));
      const before = reads.length;
      await retry.press("Enter");
      await page.getByRole("img").locator("canvas").first().waitFor();
      assert.deepEqual(reads.slice(before), ["/api/v1/evidence/" + metric.id]);
      await page.getByText(/2 个样本 · 单位：requests\/second · 横轴：UTC/).waitFor();
      const source = page.getByRole("link", { name: "打开原始来源" });
      assert.equal(await source.getAttribute("href"), metric.raw_reference);
      assert.equal(await source.getAttribute("target"), "_blank");
      assert.match((await source.getAttribute("rel")) ?? "", /\bnoopener\b/);
      await button("查看指标趋势").press("Enter");
      assert.ok(await page.locator("#metric-trend-heading:focus").count());
      await button("核对查询参数").press("Enter");
      assert.equal(await page.locator(":focus").innerText(), "查询参数");
      await checkWidth(page);

      // The proof and the supporting citation open the same evidence.
      const proof = page.getByText(/^证明项 /);
      await proof.press("Enter");
      const check = button("E01 报告service_latency_observed " + metric.id);
      await check.press("Enter");
      await back.press("Enter");
      assert.ok(await check.evaluate((el) => el.matches(":focus")));
      await proof.press("Enter");
      await back.press("Enter");
      assert.ok(await page.locator("#timeline-heading:focus").count());
      assert.deepEqual(reads.slice(before), ["/api/v1/evidence/" + metric.id]);

      await button("E02 报告反证 " + container.id).press("Enter");
      const filter = button("筛选容器 " + mapped.entity_id);
      await filter.waitFor();
      const beforeFilter = reads.length;
      await filter.press("Enter");
      await page.getByText(/共 1 条 · 本页 1 条/).waitFor();
      assert.deepEqual(reads.slice(beforeFilter), [scopedTimeline]);
      assert.ok(await page.locator("#timeline-heading:focus").count());
      assert.ok(await button("查看证据 " + container.id).isVisible());
      assert.equal(await button("查看证据 " + metric.id).count(), 0);
      assert.equal(
        reads.filter((key) => key === "/api/v1/evidence/" + container.id).length,
        1,
      );
      await checkWidth(page);
      await button("清除容器筛选").press("Enter");
      await page.getByText(/共 1 条 · 本页 1 条/).waitFor();
      assert.equal(await button("清除容器筛选").count(), 0);
      const sourceFilter = page.getByLabel("来源", { exact: true });
      assert.equal(await sourceFilter.inputValue(), "RUNTIME");
      await sourceFilter.selectOption("");
      await page.getByText(/共 4 条 · 本页 4 条/).waitFor();

      const failed = button("查看证据 " + timeout.id);
      assert.match(await failed.innerText(), /采集缺口 · 查询超时/);
      await failed.press("Enter");
      await page.getByText("核对查询时间窗和数据源响应时间。").waitFor();
      await checkWidth(page);
      await back.press("Enter");
      assert.ok(await failed.evaluate((el) => el.matches(":focus")));
      await button("查看证据 " + logs.id).press("Enter");
      await page.getByText("此查询没有返回日志。").waitFor();
      assert.equal(await page.getByText("核对查询时间窗和数据源响应时间。").count(), 0);
      await button("查看工具调用").press("Enter");
      const observation = button("PROMETHEUS · PARTIAL");
      await observation.waitFor();
      await button("重新调查").press("Enter");
      const controlToken = page.getByLabel("调查管理令牌");
      await controlToken.fill(syntheticToken);
      await button("确认重新调查").press("Enter");
      const link = page.getByRole("link", { name: "打开新调查" });
      await link.waitFor();
      assert.equal(await link.getAttribute("href"), "/investigations/" + evidence.id);
      assert.equal(await controlToken.inputValue(), "");
      assert.ok(await button("确认重新调查").isDisabled());
      assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
      await checkWidth(page);
      await observation.press("Enter");
      await page.getByRole("img").locator("canvas").first().waitFor();
      await back.press("Enter");
      assert.ok(await observation.evaluate((el) => el.matches(":focus")));
      await button("返回列表").press("Enter");
      await open.waitFor();
      assert.equal(await service.inputValue(), "checkout-api");
      assert.equal(reads.filter((key) => key === mappingPath).length, 1);
    },
  );
}

test("deployment context survives report display and JSON export", async (t) => {
  const browser = await chromium.launch({ channel: "chrome" });
  t.after(() => browser.close());
  for (const candidates of [report.candidates, []]) {
    const status = candidates.length ? "CANDIDATES_FOUND" : "INCONCLUSIVE";
    for (const [count, gap, label, summary] of [
      [0, "no_deployment", "未记录部署", "Check the deployment history for this service and window."],
      [1, "", "", report.summary],
      [2, "multiple_deployments", "多个部署候选", "Compare each deployment with the incident timeline."],
      [1, "deployment_unavailable", "部署证据不可用", "Recover the deployment records before attributing a release."],
    ] as const) {
      const deployments = Array.from({ length: count }, (_, index) => ({
        ...report.timeline[0],
        evidence_id: "11111111-1111-4111-8111-11111111111" + index,
        source_type: "DEPLOYMENT",
        completeness: gap === "deployment_unavailable" ? "EXPIRED" : "COMPLETE",
      }));
      const expected = {
        ...report, summary, candidates, status, analysis_status: status,
        signal_total: candidates.length, eligible_total: candidates.length,
        evidence_total: report.evidence_total + count,
        timeline: [...report.timeline, ...deployments],
        input_evidence: [...report.input_evidence, ...deployments.map(({ evidence_id }) => ({ evidence_id }))],
        ...(gap && { recovery_gaps: gap === "deployment_unavailable" ? ["deployment_expired", gap] : [gap] }),
      };
      const page = await browser.newPage({ serviceWorkers: "block" });
      page.setDefaultTimeout(5000);
      const { errors } = await serveWorkbench(page);
      await page.route("**/diagnosis/report", (route) => route.fulfill({
        json: { data: { ...expected, private_field: "omit from export",
          ...(gap && { recovery_gaps: [...(expected.recovery_gaps ?? []), "private-canary"] }),
        } },
      }));
      await page.goto(origin);
      const service = page.getByLabel("服务标识");
      await service.fill("checkout-api");
      await service.press("Enter");
      await page.getByRole("button", { name: "查看调查 " + investigationID }).click();
      await page.getByRole("button", { name: "历史规则报告" }).click();
      const [file] = await Promise.all([
        page.waitForEvent("download"),
        page.getByRole("button", { name: "导出 JSON" }).click(),
      ]);
      assert.deepEqual(JSON.parse(await readFile(await file.path(), "utf8")), expected);
      if (label) assert.ok(await page.getByText(new RegExp(label)).isVisible());
      else assert.equal(await page.getByText(/未记录部署|多个部署候选|部署证据不可用/).count(), 0);
      assert.deepEqual(errors, []);
      await page.close();
    }
  }
});

test("only server-authorized completed investigations can be retried", async (t) => {
  const browser = await chromium.launch({ channel: "chrome" });
  t.after(() => browser.close());
  for (const scenario of ["definitive", "resolved", "remapped", "stale", "duplicate"]) {
    const page = await browser.newPage({ serviceWorkers: "block" });
    page.setDefaultTimeout(5000);
    const { errors } = await serveWorkbench(page);
    const button = (name: string) => page.getByRole("button", { name, exact: true });
    const allowed = scenario === "stale" || scenario === "duplicate";
    const context = {
      ...investigationContext, status: "COMPLETED", completed_at: "2026-11-18T01:06:00Z",
      ...(scenario === "resolved" && { alert: {
        ...investigationContext.alert, status: "RESOLVED", ends_at: "2026-11-18T01:07:00Z",
      } }),
      ...(scenario === "remapped" && { service: null, environment: null, mapping_status: "CONFLICT" }),
    };
    await page.route(origin + detail, (route) => route.fulfill({ json: { data: context } }));
    await page.route(origin + detail + "/agent-activity", (route) => route.fulfill({ json: { data: {
      investigation_id: investigationID, status: "COMPLETED", version: 7, attempts: 1,
      calls: [], failure: "", ...(allowed && { control: "retry" }),
    } } }));
    if (scenario !== "definitive") {
      await page.route(origin + detail + "/diagnosis/report", (route) => route.fulfill({ json: { data: {
        ...report, status: "INCONCLUSIVE", eligible_total: 0, candidates: [],
        excluded_reasons: ["no_proof_policy"], summary: "No signal met the minimum proof requirements.",
      } } }));
    }
    let posts = 0;
    await page.route(origin + control, (route) => {
      posts++;
      assert.equal(route.request().headers().authorization, "Bearer " + syntheticToken);
      assert.deepEqual(route.request().postDataJSON(), { action: "retry", version: 7 });
      return scenario === "stale"
        ? route.fulfill({ status: 409, json: { error: "conflict" } })
        : route.fulfill({ status: 202, json: { data: { action: "retry", investigation_id: evidence.id } } });
    });
    await page.goto(origin);
    const service = page.getByLabel("服务标识");
    await service.fill("checkout-api");
    await service.press("Enter");
    await button("查看调查 " + investigationID).click();
    await button("历史规则报告").click();
    await page.getByText(scenario === "definitive" ? /展示 1 \/ 1 个候选/ : /证据不足 · INCONCLUSIVE/).waitFor();
    await button("查看工具调用").click();
    await page.getByText(/当前步骤 · 已完成/).waitFor();
    assert.equal(await button("取消调查").count(), 0);
    assert.equal(posts, 0);
    if (allowed) {
      await button("重新调查").click();
      await page.getByText(/最终报告未得出结论/).waitFor();
      const token = page.getByLabel("调查管理令牌");
      await token.fill(syntheticToken);
      await button("确认重新调查").evaluate((el) => {
        (el as HTMLButtonElement).click();
        (el as HTMLButtonElement).click();
      });
      const link = page.getByRole("link", { name: "打开新调查" });
      if (scenario === "stale") {
        await page.getByText(/调查状态已变化/).waitFor();
        assert.equal(await link.count(), 0);
      } else {
        assert.equal(await link.getAttribute("href"), "/investigations/" + evidence.id);
        assert.ok(await button("确认重新调查").isDisabled());
      }
      assert.equal(posts, 1);
      assert.equal(await token.inputValue(), "");
    } else {
      assert.equal(await button("重新调查").count(), 0);
    }
    assert.deepEqual(errors, []);
    await page.close();
  }
});

for (const width of [1280, 320]) {
  test("authorized project setup and mapping lifecycle at " + width + "px", { timeout: 40000 }, async (t) => {
    const browser = await chromium.launch({ channel: "chrome" });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width, height: 860 }, serviceWorkers: "block" });
    page.setDefaultTimeout(5000);
    const { errors } = await serveWorkbench(page);
    const projects = "/api/v1/projects";
    const services = projects + "/" + project.id + "/services";
    const mappings = "/api/v1/data-source-mappings";
    const item = mappings + "/" + setupMapping.id;
    const empty = { items: [], next_after: "" };
    const expected = {
      ...setupScope, public_only: true, source_type: "PROMETHEUS",
      public_settings: setupMapping.public_settings, template_ids: [setupMapping.templates[0].id],
    };
    const requests = [
      ["GET", projects, null, 200, empty],
      ["POST", projects, { slug: project.slug, name: project.name }, 201, project],
      ["GET", services, null, 200, empty],
      ["POST", services, { slug: orders.slug, name: orders.name }, 201, orders],
      ["GET", mappings + "?" + new URLSearchParams({ ...setupScope, limit: "6", for_configuration: "true" }),
        null, 200, { items: [], next_cursor: "", configuration: setupOptions }],
      ["POST", mappings, expected, 201, setupMapping],
      ["POST", item + "/connection-test-at-version?expected_version=1", null, 200,
        { connectivity: "CONNECTED", permission: "GRANTED" }],
      ["PUT", item, { ...expected, expected_version: 1, public_settings: { endpoint: "https://second.test" } },
        200, { ...setupMapping, version: 2, public_settings: { endpoint: "https://second.test" } }],
      ["DELETE", item + "?expected_version=2", null, 204, null],
    ] as const;
    let count = 0;
    await page.route(/^https:\/\/workbench\.test\/api\/v1\/(projects|data-source-mappings)/, async (route) => {
      const req = route.request();
      const [method, path, payload, status, data] = requests[count++];
      assert.equal(req.url(), origin + path);
      assert.equal(req.method(), method);
      assert.deepEqual(req.postDataJSON(), payload);
      assert.equal(req.headers().authorization, "Bearer " + syntheticToken);
      if (status === 204) return route.fulfill({ status });
      return route.fulfill({ status, json: { data } });
    });
    const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
    const panel = page.getByRole("region", { name: "项目与服务配置" });
    const fill = (name: string, value: string) => panel.getByLabel(name, { exact: true }).fill(value);
    async function authorize(name: string, action: string) {
      await fill(name, syntheticToken);
      await click(action);
    }
    await page.goto(origin);
    await click("配置与发布");
    await page.getByRole("button", { name: "直接输入 UUID" }).waitFor();
    assert.equal(count, 0);
    for (const [type, entry] of [["项目", project], ["服务", orders]] as const) {
      await authorize(type + "查询令牌", "查询" + type);
      await page.getByText("暂无已登记的" + type + "。").waitFor();
      await click("新建" + type);
      await fill(type + "标识", entry.slug);
      await fill(type + "名称", entry.name);
      await authorize(type + "保存令牌", "创建" + type);
    }
    await fill("环境标识", "dev");
    await click("确认范围");
    await click("核对数据源映射");
    await authorize("管理令牌", "查询当前映射");
    await click("新增映射");
    await fill("数据源根地址", "https://metrics.test");
    await page.getByLabel(expected.template_ids[0], { exact: true }).check();
    await checkWidth(page);
    await authorize("映射保存令牌", "创建映射");
    await click("测试 PROMETHEUS 连接");
    await authorize("连接测试令牌", "确认测试");
    await page.getByText("连接正常，固定探测路径允许读取。").waitFor();
    await click("修改 PROMETHEUS");
    await fill("数据源根地址", "https://second.test");
    await authorize("映射保存令牌", "保存映射");
    await page.getByText(/映射 v2 ·/).waitFor();
    await click("删除 PROMETHEUS");
    await page.getByLabel("确认停用此映射").check();
    await authorize("映射删除令牌", "确认删除");
    await page.getByText("当前范围没有已登记的数据源映射。").waitFor();
    await checkWidth(page);
    assert.equal(count, requests.length);
    await click("关闭配置");
    assert.ok(!(await page.content()).includes(syntheticToken));
    assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
    assert.deepEqual(errors, []);
  });
}

for (const width of [1280, 320]) {
  test("manual mapping queue handles denial, stale, resolved and duplicate at " + width + "px", { timeout: 40000 }, async (t) => {
    const browser = await chromium.launch({ channel: "chrome" });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width, height: 860 }, serviceWorkers: "block" });
    page.setDefaultTimeout(5000);
    const { errors } = await serveWorkbench(page);
    const queue = origin + "/api/v1/alerts/pending";
    const services = origin + "/api/v1/projects/" + project.id + "/services";
    const confirm = origin + "/api/v1/alerts/" + pendingAlert.alert_id + "/confirm-mapping";
    const button = (name: string) => page.getByRole("button", { name, exact: true });
    const field = (name: string) => page.getByLabel(name, { exact: true });
    const submit = async (name: string, action: string) => {
      await field(name).fill(syntheticToken);
      await button(action).click();
    };
    let version = 3;
    let reads = 0;
    let posts = 0;
    let outcome = "denied";
    await page.route(queue, (route) => {
      assert.equal(route.request().method(), "GET");
      assert.equal(route.request().headers().authorization, "Bearer " + syntheticToken);
      if (reads++ === 0) return route.fulfill({ status: 401, json: { message: "unsafe-error" } });
      const items = outcome === "empty" ? [] : [{ ...pendingAlert, version, summary: "unsafe-summary" }];
      return route.fulfill({ json: { data: { items, next_after: "" } } });
    });
    await page.route(services, (route) => {
      assert.equal(route.request().method(), "GET");
      assert.equal(route.request().headers().authorization, "Bearer " + syntheticToken);
      return route.fulfill({ json: { data: { items: [orders], next_after: "" } } });
    });
    await page.route(confirm, async (route) => {
      posts++;
      const req = route.request();
      assert.equal(req.method(), "POST");
      assert.equal(req.headers().authorization, "Bearer " + syntheticToken);
      assert.deepEqual(req.postDataJSON(), {
        incident_id: pendingAlert.incident_id, expected_version: version, service_id: orders.id, environment: "prod",
      });
      if (outcome !== "accepted")
        return route.fulfill({ status: outcome === "denied" ? 401 : 409, json: { message: "unsafe-error" } });
      return route.fulfill({ status: 201, json: { data: {
        incident_id: pendingAlert.incident_id, alert_id: pendingAlert.alert_id, project_id: project.id,
        service_id: orders.id, environment: "prod", version: version + 1, investigation_id: investigationID,
      } } });
    });
    await page.goto(origin);
    await button("待映射告警").click();
    assert.equal(reads, 0);
    const query = () => submit("告警查询令牌", "查询待映射告警");
    await query();
    await page.getByText(/管理令牌未通过验证/).waitFor();
    assert.equal(await field("告警查询令牌").inputValue(), "");
    const save = button("确认并创建调查");
    for (const state of ["stale", "resolved", "duplicate", "accepted"]) {
      await query();
      const select = button("核对告警 " + pendingAlert.alert_id);
      await select.waitFor();
      await checkWidth(page);
      await select.click();
      await submit("服务查询令牌", "查询服务");
      await button("选择服务 orders").click();
      assert.equal(await field("目标环境").inputValue(), "");
      await field("目标环境").fill("dev");
      await field("已核对服务和环境").check();
      await field("目标环境").fill("prod");
      assert.ok(!(await field("已核对服务和环境").isChecked()));
      await field("已核对服务和环境").check();
      await checkWidth(page);
      if (state === "stale") {
        await submit("映射确认令牌", "确认并创建调查");
        await page.getByText(/管理令牌未通过验证/).waitFor();
        assert.equal(await field("映射确认令牌").inputValue(), "");
      }
      outcome = state;
      await field("映射确认令牌").fill(syntheticToken);
      await save.evaluate((element) => {
        const button = element as HTMLButtonElement;
        button.click();
        button.click();
      });
      if (state === "accepted") {
        const link = page.getByRole("link", { name: "打开新调查" });
        assert.equal(await link.getAttribute("href"), "/investigations/" + investigationID);
      } else {
        await page.getByText(/告警可能已恢复/).waitFor();
        assert.equal(await page.getByRole("link", { name: "打开新调查" }).count(), 0);
        outcome = "empty";
        await query();
        await page.getByText(/暂无待映射告警/).waitFor();
        outcome = "pending";
        version++;
      }
      assert.equal(await save.count(), 0);
    }
    assert.equal(posts, 5);
    assert.equal(await page.evaluate(() => localStorage.length + sessionStorage.length), 0);
    assert.ok(!(await page.content()).includes(syntheticToken));
    assert.ok(!(await page.content()).includes("unsafe-"));
    await checkWidth(page);
    assert.deepEqual(errors, []);
  });
}
