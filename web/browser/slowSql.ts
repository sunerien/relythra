import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { chromium, errors, type Page } from "playwright-core";
import { isID, parseDiagnosis, parseTimeline, type Evidence } from "../src/investigation.ts";

const [directory, id, mode] = process.argv.slice(2);
const origin = "http://127.0.0.1:23000";
const path = id ? "/investigations/" + id : "/";
const rule = "slow-query-latency-correlation.v1";
let stage = "arguments";

async function snapshot(name: string) {
  return JSON.parse(await readFile(join(directory, name + ".json"), "utf8"));
}

async function verify(page: Page) {
  stage = "report";
  const report = await snapshot("report");
  const row = report.investigations["slow-sql"];
  assert.equal(row.id, id);
  assert.equal(row.workbench_path, path);
  const timeline = parseTimeline((await snapshot("slow-sql-timeline")).data);
  const diagnosis = parseDiagnosis((await snapshot("slow-sql-diagnosis")).data);
  assert.equal(timeline.investigation_id, id);
  assert.equal(diagnosis.investigation_id, id);

  stage = "candidate";
  const candidate = diagnosis.candidates.find((c) => c.rule_id === rule);
  assert(candidate && candidate.support_evidence_ids.length === 2);
  const card = page.locator("article.candidate").filter({ hasText: rule });
  await card.getByRole("heading", { name: "DATABASE_PERFORMANCE" }).waitFor();
  await card.getByText(candidate.confidence + " · 定性等级", { exact: true }).waitFor();
  const detail = page.locator(".evidence-detail");

  async function open(item: Evidence, cited: boolean) {
    const entry = page.getByRole("button", { name: "查看证据 " + item.id, exact: true });
    await entry.waitFor();
    const button = cited
      ? card.getByRole("button", { name: "支持证据 " + item.id, exact: true })
      : entry;
    await button.click();
    await detail.getByText(item.id, { exact: true }).waitFor();
    if (item.source_type !== "DEPLOYMENT") {
      const link = detail.getByRole("link", { name: "打开原始来源" });
      await link.waitFor();
      assert.equal(await link.getAttribute("href"), new URL(item.raw_reference).href);
      assert.equal(await link.getAttribute("target"), "_blank");
      assert.equal(await link.getAttribute("rel"), "noopener noreferrer");
    }
  }

  for (const [source, template] of [
    ["PROMETHEUS", "prometheus.database.query_latency.v1"],
    ["LOKI", "loki.service.slow_queries.v1"],
    ["RUNTIME", "prometheus.runtime.host.memory_available.v1"],
    ["RUNTIME", "prometheus.runtime.container.memory.v1"],
  ]) {
    stage = template;
    const item = timeline.items.find((e) =>
      e.source_type === source && e.query_parameters.template_id === template);
    assert(item);
    const cited = source !== "RUNTIME";
    if (cited) assert(candidate.support_evidence_ids.includes(item.id));
    await open(item, cited);
    if (source === "LOKI") await detail.locator(".text-evidence li pre").first().waitFor();
  }

  stage = "GRAFANA";
  const alert = timeline.items.find((e) => e.source_type === "GRAFANA");
  assert(alert);
  await open(alert, false);
  stage = "DEPLOYMENT";
  const release = timeline.items.find((e) => e.source_type === "DEPLOYMENT" &&
    e.value_summary.version === "slow-sql-fault" && e.value_summary.commit_sha === report.source_commit);
  assert(release && release.query_parameters.deployment_event_id);
  await open(release, false);
  stage = "GITHUB";
  const commit = timeline.items.find((e) => e.source_type === "GITHUB" &&
    e.query_parameters.deployment_event_id === release.query_parameters.deployment_event_id &&
    e.query_parameters.commit_sha === report.source_commit);
  assert(commit);
  await open(commit, false);
  await detail.locator(".diff-body").waitFor();
}

async function save(name: string, data: Buffer | string) {
  assert(data.length <= 1024 * 1024);
  await writeFile(join(directory, name), data, { mode: 0o600, flag: "wx" });
}

async function run() {
  assert(mode === undefined || mode === "--failure");
  assert(isID(id) || (id === "" && mode === "--failure"));
  stage = "launch";
  const browser = await chromium.launch({ channel: "chrome", timeout: 30_000 });
  try {
    stage = "new page";
    const page = await browser.newPage({ serviceWorkers: "block" });
    page.setDefaultTimeout(6000);
    stage = "request routing";
    await page.context().route("**/*", async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const local = url.pathname === path || url.pathname.startsWith("/assets/") ||
        url.pathname === "/health/ready" || (id && (
          url.pathname.startsWith("/api/v1" + path) || url.pathname.startsWith("/api/v1/evidence/")
        ));
      if (url.origin !== origin || request.method() !== "GET" || !local) return route.abort();
      const response = await route.fetch({ maxRedirects: 0, timeout: 5000 }).catch(() => null);
      if (!response || (response.status() >= 300 && response.status() < 400)) return route.abort();
      await route.fulfill({ response });
    });
    stage = "report path";
    await page.goto(origin + path);
    if (mode === "--failure") {
      await page.locator(".topbar").waitFor();
      // Keep a diagnostic even when the API is still loading.
      const loading = page.locator(".diagnosis-section [role=status], .health-checking");
      await loading.first().waitFor({ state: "hidden" }).catch(() => {});
    } else {
      await page.getByText("INVESTIGATION · " + id, { exact: true }).waitFor();
      try {
        await verify(page);
        if (process.env.RELYTHRA_SECURITY_ACCEPTANCE === "true") {
          stage = "notification receipts";
          await page.getByRole("button", { name: "查看通知状态" }).click();
          const records = page.locator(".notification-records");
          await records.locator('[data-level="SENT"]').nth(1).waitFor();
          await save("notifications.png", await records.screenshot());
        }
      } catch (error) {
        // Preserve the original, fixed UI error before cleanup reloads the workbench.
        const failure = page.locator(".evidence-detail, .timeline-section, .diagnosis-section")
          .locator(".failure[role=alert]").first();
        if (await failure.isVisible()) {
          await save("slow-sql-alert.png", await failure.screenshot({ timeout: 2000 }));
        }
        throw error;
      }
    }
    // Never capture logs, diff content, source URLs or the rest of the page.
    stage = "screenshot";
    const panel = page.locator(".diagnosis-section");
    const target = mode && !(await panel.isVisible()) ? page.locator(".topbar") : panel;
    const png = await target.screenshot({
      animations: "disabled",
      mask: [panel.locator("article > p:not(.mono)")],
    });
    const file = mode ? "slow-sql-failure.png" : "slow-sql.png";
    await save(file, png);
    console.log("Slow SQL browser capture saved: " + file);
  } finally {
    await browser.close();
  }
}

await run().catch(async (error: unknown) => {
  // Browser exceptions can include untrusted text and raw request URLs.
  process.exitCode = 1;
  const reason = error instanceof errors.TimeoutError ? "timeout" : "error";
  const message = `Slow SQL browser check failed at ${stage} (${reason})`;
  console.error(message);
  if (!mode && directory) await save("slow-sql-browser.error.txt", message + "\n").catch(() => {});
});
