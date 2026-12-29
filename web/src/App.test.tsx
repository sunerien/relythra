import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { serviceTopology } from "./test/serviceTopologyFixture";
import { containerEvidence, mapped, unmapped } from "./test/containerFixture";
import { hostEvidence } from "./test/hostFixture";
import { deployment } from "./test/deploymentFixture";
import {
  diagnosis,
  report,
  evidence,
  investigationID,
  investigationRow,
  investigationContext,
  timeline,
} from "./test/investigationFixture";

function response(data: unknown, status = 200) {
  return new Response(JSON.stringify({ data }), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}
function mockAPI(overrides: Record<string, () => Promise<Response>> = {}) {
  const fetchMock = vi.fn((input: string, _options?: RequestInit) => {
    void _options;
    if (overrides[input]) return overrides[input]();
    if (input === "/health/ready")
      return Promise.resolve(response({ status: "ready" }));
    if (input.startsWith("/api/v1/investigations?"))
      return Promise.resolve(response({ items: [], limit: 20 }));
    if (input === `/api/v1/investigations/${investigationID}`)
      return Promise.resolve(response(investigationContext));
    if (input.endsWith("/evidence-summary"))
      return Promise.resolve(
        response({ investigation_id: investigationID, sources: [] }),
      );
    if (input.endsWith("/diagnosis"))
      return Promise.resolve(response(diagnosis));
    if (input.includes("/timeline?source_type=DEPLOYMENT&limit=5&"))
      return Promise.resolve(
        response({ ...timeline, limit: 5, items: [], total: 0 }),
      );
    if (input.includes("/timeline?"))
      return Promise.resolve(response(timeline));
    if (input === `/api/v1/evidence/${evidence.id}`)
      return Promise.resolve(response(evidence));
    return Promise.resolve(response({}, 404));
  });
  vi.stubGlobal("fetch", fetchMock);
  return fetchMock;
}
function openInvestigation() {
  fireEvent.change(screen.getByLabelText("Investigation ID"), {
    target: { value: investigationID },
  });
  fireEvent.click(screen.getByRole("button", { name: "打开调查" }));
}
beforeEach(() => {
  window.history.replaceState(null, "", "/");
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe("registered service topology", () => {
  const path = "/api/v1/investigations/" + investigationID + "/service-topology";
  const button = (name: string) => screen.getByRole("button", { name });
  const submit = () => {
    const token = screen.getByLabelText("拓扑查询令牌");
    fireEvent.change(token, { target: { value: "test-only" } });
    fireEvent.click(button("查询服务调用"));
    expect(token).toHaveValue("");
  };

  it("discards pending topology when the panel closes", async () => {
    let finish!: (result: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const calls = mockAPI({ [path]: () => pending });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看服务调用" }));
    submit();
    fireEvent.click(button("关闭服务调用"));
    expect(calls.mock.calls.find(([url]) => url === path)?.[1]?.signal?.aborted).toBe(true);
    await act(async () => finish(response(serviceTopology)));
    fireEvent.click(button("查看服务调用"));
    expect(screen.queryByRole("combobox", { name: "查看服务" })).toBeNull();
    expect(screen.getByLabelText("拓扑查询令牌")).toHaveValue("");
  });

  it("requires a scoped read and follows explicit edges locally in either direction", async () => {
    const read = vi.fn(async () => response(serviceTopology));
    const calls = mockAPI({ [path]: read });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看服务调用" }));
    expect(read).not.toHaveBeenCalled();
    submit();
    fireEvent.click(await screen.findByRole("button", { name: "查看下游 orders" }));
    expect(screen.getByText("此服务位于调用环路中")).toBeVisible();
    fireEvent.click(button("查看下游 inventory"));
    fireEvent.click(button("查看上游 orders"));
    fireEvent.click(button("返回调查服务"));
    expect(button("查看下游 orders")).toBeVisible();
    expect(read).toHaveBeenCalledTimes(1);
    expect(calls.mock.calls.find(([url]) => url === path)?.[1]).toMatchObject({
      method: "GET", mode: "same-origin", redirect: "error", credentials: "omit", cache: "no-store",
      headers: { Authorization: "Bearer test-only" },
    });
    fireEvent.click(button("关闭服务调用"));
    expect(screen.queryByLabelText("查看服务")).toBeNull();
  });

  it("rejects a graph from another scope and does not echo private data", async () => {
    const read = vi.fn()
      .mockResolvedValueOnce(response({ ...serviceTopology, project_id: investigationID, detail: "private" }))
      .mockResolvedValueOnce(response({ detail: "private" }, 401))
      .mockResolvedValueOnce(response({ detail: "private" }, 422));
    mockAPI({ [path]: read });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看服务调用" }));
    submit();
    await screen.findByText(/无法核对服务调用响应/);
    submit();
    await screen.findByText(/管理令牌未通过验证/);
    submit();
    await screen.findByText(/超出拓扑显示上限/);
    expect(screen.queryByLabelText("查看服务")).toBeNull();
    expect(document.body.innerHTML).not.toContain("private");
  });
});

describe("report notification status", () => {
  const path =
    "/api/v1/investigations/" + investigationID + "/notification-status";
  const sent = {
    channel: "FEISHU",
    message_version: 2,
    attempt: 3,
    status: "SENT",
    updated_at: "2026-01-02T08:00:00+08:00",
    target_ref: "private target",
  };
  const empty = {
    investigation_id: investigationID,
    has_matching_report: true,
    channels: [],
  };
  function showStatus() {
    fireEvent.click(screen.getByRole("button", { name: "查看通知状态" }));
  }

  it("requires a separate token and retries only the failed channel and attempt", async () => {
    const send = path + "/retry";
    const fetchMock = mockAPI({
      [path]: async () => response({ ...empty, channels: [
        sent, { ...sent, channel: "WECHAT_WORK", status: "FAILED", can_retry: true, failure: "timeout" },
      ] }),
      [send]: async () => response({ channel: "WECHAT_WORK", message_version: 2, attempt: 4, status: "PENDING" }, 202),
    });
    render(<App />);
    openInvestigation();
    showStatus();
    fireEvent.click(await screen.findByRole("button", { name: "重试企业微信通知" }));
    expect(screen.queryByText("重试飞书通知")).toBeNull();
    expect(screen.getByText(/投递超时/)).toBeVisible();
    const input = screen.getByLabelText("企业微信重试令牌");
    fireEvent.change(input, { target: { value: "ephemeral" } });
    fireEvent.click(screen.getByRole("button", { name: "确认重发" }));
    await screen.findByText(/已排队/);
    expect(input).toHaveValue("");
    const calls = fetchMock.mock.calls.filter(([url]) => url === send);
    expect(calls).toHaveLength(1);
    expect(calls[0][1]).toMatchObject({ method: "POST", redirect: "error", headers: { Authorization: "Bearer ephemeral" } });
    expect(JSON.parse(String(calls[0][1]?.body))).toEqual({ channel: "WECHAT_WORK", message_version: 2, attempt: 3 });
  });

  it("loads on demand, distinguishes missing reports and records, and refreshes only while open", async () => {
    const read = vi
      .fn()
      .mockResolvedValueOnce(response({ ...empty, has_matching_report: false }))
      .mockResolvedValueOnce(response(empty))
      .mockResolvedValueOnce(
        response({
          ...empty,
          channels: [sent, { ...sent, channel: "WECHAT_WORK", status: "FAILED" }],
        }),
      );
    mockAPI({ [path]: read });
    render(<App />);
    openInvestigation();
    await screen.findByText("Checkout API");
    expect(read).not.toHaveBeenCalled();
    showStatus();
    await screen.findByText("暂无与当前调查状态匹配的正式报告。");
    fireEvent.click(screen.getByRole("button", { name: "刷新通知状态" }));
    await screen.findByText("正式报告尚无通知记录。");
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    expect(await screen.findByText("飞书")).toBeVisible();
    expect(screen.getByText("已发送")).toBeVisible();
    expect(screen.getByText("企业微信")).toBeVisible();
    expect(screen.getByText("发送失败")).toBeVisible();
    expect(screen.getAllByText("版本 2 · 第 3 次尝试")).toHaveLength(2);
    expect(screen.getAllByText("2026-01-02T00:00:00.000Z")).toHaveLength(2);
    expect(screen.queryByText(/private target/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "收起通知状态" }));
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    await screen.findByText("Checkout API");
    expect(read).toHaveBeenCalledTimes(3);
    expect(screen.queryByText("飞书")).toBeNull();
  });

  it.each([
    ["PENDING", "等待发送"],
    ["SENDING", "发送中"],
  ])("shows %s without claiming delivery", async (status, label) => {
    mockAPI({
      [path]: async () =>
        response({ ...empty, channels: [{ ...sent, status }] }),
    });
    render(<App />);
    openInvestigation();
    showStatus();
    expect(await screen.findByText(label)).toBeVisible();
    expect(screen.queryByText("已发送")).toBeNull();
  });

  it.each([
    { investigation_id: evidence.id },
    { has_matching_report: false, channels: [sent] },
    { channels: null },
    { channels: [sent, sent] },
    { channels: [{ ...sent, status: "UNKNOWN" }] },
    { channels: [{ ...sent, channel: "OTHER" }] },
    { channels: [{ ...sent, attempt: 0 }] },
    { channels: [{ ...sent, message_version: 1.5 }] },
    { channels: [{ ...sent, updated_at: "invalid" }] },
  ])("rejects invalid status %# and retries independently", async (change) => {
    const fetchMock = mockAPI({
      [path]: vi.fn()
        .mockResolvedValueOnce(response({ ...empty, ...change }))
        .mockResolvedValueOnce(response({ ...empty, channels: [sent] })),
    });
    render(<App />);
    openInvestigation();
    showStatus();
    const retry = await screen.findByRole("button", { name: "重试通知状态" });
    expect(screen.queryByText("飞书")).toBeNull();
    expect(screen.getByText("Checkout API")).toBeVisible();
    fetchMock.mockClear();
    fireEvent.click(retry);
    expect(await screen.findByText("已发送")).toBeVisible();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });
});

describe("investigation refresh", () => {
  const path = "/api/v1/investigations/" + investigationID;

  it("reads the latest stage and current pages without reopening evidence or loading an unopened report", async () => {
    let stage = "COLLECTING";
    const page = path + "/timeline?limit=50&offset=50&source_type=PROMETHEUS";
    const fetchMock = mockAPI({
      [path]: async () => response({ ...investigationContext, status: stage }),
      [path + "/timeline?limit=50&offset=0&source_type=PROMETHEUS"]: async () =>
        response({ ...timeline, total: 51, has_more: true }),
      [page]: async () => response({ ...timeline, total: 51, offset: 50 }),
    });
    render(<App />);
    openInvestigation();
    await screen.findByText("采集中");
    fireEvent.change(screen.getByLabelText("来源"), {
      target: { value: "PROMETHEUS" },
    });
    fireEvent.click(await screen.findByRole("button", { name: "下一页" }));
    await screen.findByText("第 2 页");
    fireEvent.click(
      screen.getByRole("button", { name: "查看证据 " + evidence.id }),
    );
    await screen.findByText(evidence.query_text);

    fetchMock.mockClear();
    stage = "VERIFYING";
    const refresh = screen.getByRole("button", { name: "刷新调查" });
    refresh.focus();
    fireEvent.click(refresh);
    expect(await screen.findByText("验证中")).toBeInTheDocument();
    expect(refresh).toHaveFocus();
    expect(screen.getByLabelText("来源")).toHaveValue("PROMETHEUS");
    expect(await screen.findByText("第 2 页")).toBeInTheDocument();
    expect(screen.getByText(evidence.query_text)).toBeInTheDocument();
    const refreshed = fetchMock.mock.calls.map(([url]) => url);
    expect(refreshed.sort()).toEqual(
      [
        path,
        path + "/diagnosis",
        path + "/evidence-summary",
        path + "/timeline?source_type=DEPLOYMENT&limit=5&offset=0",
        page,
      ].sort(),
    );
  });

  it("recovers an open report and isolates a failed section on refresh", async () => {
    let updated = false;
    const fetchMock = mockAPI({
      [path + "/diagnosis/report"]: async () =>
        updated ? response(report) : response({}, 404),
      [path + "/evidence-summary"]: async () =>
        updated
          ? response({}, 500)
          : response({ investigation_id: investigationID, sources: [] }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(screen.getByRole("button", { name: "历史规则报告" }));
    await screen.findByText("尚无历史报告");
    updated = true;
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    expect(await screen.findByText("慢 SQL")).toBeVisible();
    const retry = await screen.findByRole("button", { name: "重试来源概览" });
    fetchMock.mockClear();
    updated = false;
    fireEvent.click(retry);
    await screen.findByText("本次调查尚无已存证据。");
    expect(screen.getByText("慢 SQL")).toBeVisible();
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("ignores an earlier context response that arrives after refresh", async () => {
    let resolveOld: (value: Response) => void = () => {};
    const old = new Promise<Response>((resolve) => {
      resolveOld = resolve;
    });
    let request = 0;
    mockAPI({
      [path]: async () => {
        if (++request === 1) return old;
        return response({
          ...investigationContext,
          status: "INSUFFICIENT_EVIDENCE",
          completed_at: "2026-11-18T01:03:00Z",
        });
      },
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    await screen.findByText("INSUFFICIENT_EVIDENCE");
    await act(async () => {
      resolveOld(response(investigationContext));
    });
    expect(screen.queryByText("RECEIVED")).not.toBeInTheDocument();
    expect(screen.getByText("INSUFFICIENT_EVIDENCE")).toBeVisible();
  });
});

describe("investigation workbench", () => {
  it("normalizes context times with offsets to the displayed UTC zone", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}`]: async () =>
        response({
          ...investigationContext,
          started_at: "2026-11-18T10:11:12+08:00",
          completed_at: "2026-11-18T10:13:14+08:00",
          alert: {
            ...investigationContext.alert,
            status: "RESOLVED",
            starts_at: "2026-11-18T10:09:10+08:00",
            ends_at: "2026-11-18T10:12:13+08:00",
          },
        }),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("2026-11-18T02:11:12.000Z"),
    ).toBeInTheDocument();
    for (const value of [
      "2026-11-18T02:13:14.000Z",
      "2026-11-18T02:09:10.000Z",
      "2026-11-18T02:12:13.000Z",
    ])
      expect(screen.getByText(value)).toBeInTheDocument();
  });
  it("shows canonical alert and service context separately from diagnosis", async () => {
    mockAPI();
    render(<App />);
    openInvestigation();
    expect(await screen.findByText("Checkout API")).toBeInTheDocument();
    expect(screen.getByText("Synthetic Shop")).toBeInTheDocument();
    expect(screen.getByText("prod")).toBeInTheDocument();
    expect(screen.getByText("Checkout latency rose")).toBeInTheDocument();
    expect(screen.getByText("ERROR · FIRING")).toBeInTheDocument();
    expect(screen.getByText("RECEIVED")).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "打开告警来源" })).toHaveAttribute(
      "rel",
      "noopener noreferrer",
    );
  });
  it.each([
    {
      mapping_status: "NEEDS_MAPPING",
      context_gaps: ["service_mapping_missing"],
      message: "服务或环境尚未完成映射。",
    },
    {
      mapping_status: "CONFLICT",
      context_gaps: ["mapping_conflict"],
      message: "关联记录的服务或环境不一致，当前归属待核对。",
    },
  ])(
    "shows $mapping_status and an absent alert without implying health",
    async (input) => {
      mockAPI({
        [`/api/v1/investigations/${investigationID}`]: async () =>
          response({
            ...investigationContext,
            ...input,
            service: null,
            environment: null,
            alert: null,
          }),
      });
      render(<App />);
      openInvestigation();
      expect(await screen.findByText(input.message)).toBeInTheDocument();
      expect(screen.getByText("尚未关联告警")).toBeInTheDocument();
      expect(screen.queryByText("Checkout API")).not.toBeInTheDocument();
      expect(
        screen.queryByRole("link", { name: "打开告警来源" }),
      ).not.toBeInTheDocument();
    },
  );
  it("retries context independently while retaining diagnosis and never displays another investigation", async () => {
    let failed = true;
    const fetchMock = mockAPI({
      [`/api/v1/investigations/${investigationID}`]: async () =>
        response(
          failed
            ? {
                ...investigationContext,
                investigation_id: evidence.id,
                alert: {
                  ...investigationContext.alert,
                  summary: "other-investigation-context",
                },
              }
            : investigationContext,
        ),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("调查摘要加载失败，请重试。"),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
    expect(
      screen.queryByText("other-investigation-context"),
    ).not.toBeInTheDocument();
    failed = false;
    fireEvent.click(screen.getByRole("button", { name: "重试调查摘要" }));
    expect(await screen.findByText("Checkout API")).toBeInTheDocument();
    expect(
      fetchMock.mock.calls.filter(([url]) => url.endsWith("/diagnosis")),
    ).toHaveLength(1);
  });
  it("renders alert HTML as text and rejects unsafe alert links", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}`]: async () =>
        response({
          ...investigationContext,
          alert: {
            ...investigationContext.alert,
            summary: "<img src=x onerror=untrusted()>",
            source_reference: "javascript:alert(1)",
          },
        }),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("<img src=x onerror=untrusted()>"),
    ).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(
      screen.queryByRole("link", { name: "打开告警来源" }),
    ).not.toBeInTheDocument();
  });
  it("rejects invalid IDs without requesting details", async () => {
    const fetchMock = mockAPI();
    render(<App />);
    expect(await screen.findByText("API is ready")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Investigation ID"), {
      target: { value: "../../admin" },
    });
    fireEvent.click(screen.getByRole("button", { name: "打开调查" }));
    expect(screen.getByRole("alert")).toHaveTextContent("有效的 UUID");
    expect(fetchMock.mock.calls.map(([url]) => url).sort()).toEqual([
      "/api/v1/investigations?limit=20",
      "/health/ready",
    ]);
  });
  it("opens the report path and clears it when returning to the list", async () => {
    mockAPI();
    const path = `/investigations/${investigationID}`;
    window.history.replaceState(null, "", path + "?from=demo");
    render(<App />);
    expect(await screen.findByText("MEDIUM · 定性等级")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "返回列表" }));
    expect(window.location.pathname + window.location.search).toBe("/?from=demo");
    window.history.replaceState(null, "", path);
    fireEvent.popState(window);
    expect(await screen.findByText("MEDIUM · 定性等级")).toBeInTheDocument();
  });
  it("does not send invalid report paths to the API", async () => {
    window.history.replaceState(null, "", "/investigations/bad%2Fpath");
    const fetchMock = mockAPI();
    render(<App />);
    expect(await screen.findByRole("alert")).toHaveTextContent("有效的 UUID");
    expect(fetchMock.mock.calls.map(([url]) => url).sort()).toEqual([
      "/api/v1/investigations?limit=20",
      "/health/ready",
    ]);
  });
  it("opens a shareable investigation and follows candidate Evidence references", async () => {
    const fetchMock = mockAPI();
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
    expect(screen.getByText("MEDIUM · 定性等级")).toBeInTheDocument();
    expect(window.location.search).toBe(`?investigation=${investigationID}`);
    fireEvent.click(
      screen.getByRole("button", { name: `支持证据 ${evidence.id}` }),
    );
    expect(
      await screen.findByRole("heading", { name: "Evidence 详情" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Evidence 详情" }),
    ).toHaveFocus();
    expect(
      await screen.findByText("select duration from queries"),
    ).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "打开原始来源" })).toHaveAttribute(
      "rel",
      "noopener noreferrer",
    );
    expect(fetchMock).toHaveBeenCalledWith(
      `/api/v1/evidence/${evidence.id}`,
      expect.objectContaining({ signal: expect.any(AbortSignal) }),
    );
  });
  it("shows HIGH configuration confidence alongside the causality gap", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () => response({
        ...diagnosis,
        candidates: [{
          ...diagnosis.candidates[0],
          rule_id: "configuration-error-log-signal.v1",
          fault_type: "CONFIGURATION_ERROR_LOG_SIGNAL",
          confidence: "HIGH",
          missing_requirements: ["configuration_error_causality_unproven"],
        }],
      }),
    });
    render(<App />);
    openInvestigation();
    expect(await screen.findByText("HIGH · 定性等级")).toBeInTheDocument();
    expect(screen.getByText("configuration_error_causality_unproven")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: `支持证据 ${evidence.id}` })).toBeInTheDocument();
  });
  it("renders container identity for the low-confidence restart signal", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () => response({
        ...diagnosis,
        candidates: [{
          ...diagnosis.candidates[0],
          entity_type: "CONTAINER",
          entity_id: "system.slice/docker-checkout-api.scope",
          rule_id: "container-restart-signal.v1",
          fault_type: "CONTAINER_RESTART_SIGNAL",
          confidence: "LOW",
        }],
      }),
    });
    render(<App />);
    openInvestigation();
    expect(await screen.findByText("container-restart-signal.v1")).toBeInTheDocument();
    expect(screen.getByText("CONTAINER · system.slice/docker-checkout-api.scope")).toBeInTheDocument();
    expect(screen.getByText("LOW · 定性等级")).toBeInTheDocument();
  });
  it("opens the named host metric from the timeline and returns to its query", async () => {
    mockAPI({
      ["/api/v1/investigations/" + investigationID + "/timeline?limit=50&offset=0"]:
        async () => response({ ...timeline, items: [{ ...hostEvidence, relations: [] }] }),
      ["/api/v1/evidence/" + evidence.id]: async () => response(hostEvidence),
    });
    render(<App />);
    openInvestigation();
    const title = await screen.findByText("宿主机 CPU 使用量");
    expect(title).toHaveAccessibleDescription("宿主机 CPU 使用量");
    fireEvent.click(title);
    expect(await screen.findByRole("img", { name: "宿主机 CPU 使用量趋势图" })).toBeVisible();
    expect(screen.getByText(/单位：cores/)).toBeVisible();
    expect(screen.getByText(/求值步长 60 秒/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "核对查询参数" }));
    expect(screen.getByRole("heading", { name: "查询参数" })).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "查看指标趋势" }));
    expect(screen.getByRole("heading", { name: "宿主机 CPU 使用量" })).toHaveFocus();
  });

  it("keeps raw host evidence when the snapshot cannot be charted", async () => {
    mockAPI({
      ["/api/v1/evidence/" + evidence.id]: async () =>
        response({ ...hostEvidence, value_summary: { measurements: null } }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "支持证据 " + evidence.id }));
    expect(await screen.findByText(/无法绘制宿主机趋势/)).toBeVisible();
    expect(screen.getByText(/"measurements": null/)).toBeVisible();
    expect(screen.queryByRole("img")).toBeNull();
  });

  it("shows a bounded Prometheus trend for the selected Evidence", async () => {
    const metricEvidence = {
      ...evidence,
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
    mockAPI({
      [`/api/v1/evidence/${evidence.id}`]: async () =>
        response(metricEvidence),
    });
    render(<App />);
    openInvestigation();
    await screen.findByText("slow-query-latency-correlation.v1");
    fireEvent.click(
      screen.getByRole("button", { name: `支持证据 ${evidence.id}` }),
    );
    expect(
      await screen.findByRole("img", { name: "Prometheus 指标趋势图" }),
    ).toBeInTheDocument();
    expect(screen.getAllByText("PARTIAL").length).toBeGreaterThanOrEqual(2);
    fireEvent.click(screen.getByText(/查看序列数据/));
    expect(screen.getByText("service=checkout-api")).toBeInTheDocument();
    expect(screen.getByText(/单位：requests\/second/)).toBeInTheDocument();
  });
  it.each([
    {
      name: "unknown template",
      evidence: {
        ...evidence,
        query_parameters: { template_id: "prometheus.unknown.v1", unit: "bytes" },
        value_summary: { series: [{ labels: {}, samples: [] }] },
      },
    },
    {
      name: "empty series",
      evidence: {
        ...evidence,
        query_parameters: {
          template_id: "prometheus.service.request_rate.v1",
          unit: "requests_per_second",
        },
        value_summary: { series: [] },
      },
    },
  ])("keeps raw evidence without charting $name", async ({ evidence: item }) => {
    mockAPI({
      [`/api/v1/evidence/${evidence.id}`]: async () => response(item),
    });
    render(<App />);
    openInvestigation();
    await screen.findByText("slow-query-latency-correlation.v1");
    fireEvent.click(
      screen.getByRole("button", { name: `支持证据 ${evidence.id}` }),
    );
    expect(await screen.findByText("select duration from queries")).toBeInTheDocument();
    expect(
      screen.queryByRole("img", { name: "Prometheus 指标趋势图" }),
    ).not.toBeInTheDocument();
  });
  it("loads a deep link, retains timeline on diagnosis failure and retries independently", async () => {
    window.history.replaceState(null, "", `/?investigation=${investigationID}`);
    let failed = true;
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () =>
        failed
          ? response({ secret: "must-not-display" }, 503)
          : response(diagnosis),
    });
    render(<App />);
    expect(
      await screen.findByRole("button", { name: `查看证据 ${evidence.id}` }),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("诊断加载失败，请重试。"),
    ).toBeInTheDocument();
    expect(screen.queryByText("must-not-display")).not.toBeInTheDocument();
    failed = false;
    fireEvent.click(screen.getByRole("button", { name: "重试诊断" }));
    expect(
      await screen.findByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
  });
  it("filters server-side, resets pagination and keeps diagnosis unfiltered", async () => {
    const fetchMock = mockAPI({
      [`/api/v1/investigations/${investigationID}/timeline?limit=50&offset=0`]:
        async () => response({ ...timeline, total: 51, has_more: true }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "下一页" }));
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("offset=50"),
        expect.anything(),
      ),
    );
    fireEvent.change(screen.getByLabelText("来源"), {
      target: { value: "LOKI" },
    });
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        `/api/v1/investigations/${investigationID}/timeline?limit=50&offset=0&source_type=LOKI`,
        expect.anything(),
      ),
    );
    expect(
      fetchMock.mock.calls.filter(([url]) => url.endsWith("/diagnosis")),
    ).toHaveLength(1);
  });
  it("shows inconclusive and truncation without implying health", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () =>
        response({
          ...diagnosis,
          status: "INCONCLUSIVE",
          candidates: [],
          evidence_total: 101,
          evidence_truncated: true,
          missing_requirements: ["complete_evidence_snapshot"],
        }),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("证据不足 · INCONCLUSIVE"),
    ).toBeInTheDocument();
    expect(screen.getByText("complete_evidence_snapshot")).toBeInTheDocument();
    expect(screen.getByText(/诊断证据超过读取上限/)).toBeInTheDocument();
  });
  it("renders untrusted text safely and does not link unsafe source references", async () => {
    mockAPI({
      [`/api/v1/evidence/${evidence.id}`]: async () =>
        response({
          ...evidence,
          completeness: "MISSING",
          raw_reference: "javascript:alert(1)",
          query_text: "<script>untrusted()</script>",
        }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: `查看证据 ${evidence.id}` }),
    );
    expect(
      await screen.findByText("<script>untrusted()</script>"),
    ).toBeInTheDocument();
    expect(
      screen.queryByRole("link", { name: "打开原始来源" }),
    ).not.toBeInTheDocument();
    expect(document.querySelector("script")).toBeNull();
  });
  it("rejects Evidence owned by another investigation", async () => {
    mockAPI({
      [`/api/v1/evidence/${evidence.id}`]: async () =>
        response({
          ...evidence,
          investigation_id: "22222222-2222-4222-8222-222222222222",
          query_text: "other-investigation",
        }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: `查看证据 ${evidence.id}` }),
    );
    expect(
      await screen.findByText("证据加载失败，请重试。"),
    ).toBeInTheDocument();
    expect(screen.queryByText("other-investigation")).not.toBeInTheDocument();
  });
  it("shows empty, not-found and readiness failure states", async () => {
    mockAPI({
      "/health/ready": async () => response({}, 503),
      [`/api/v1/investigations/${investigationID}/timeline?limit=50&offset=0`]:
        async () => response({ ...timeline, items: [], total: 0 }),
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () =>
        response({}, 404),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("当前筛选下没有证据，不能据此判断服务健康。"),
    ).toBeInTheDocument();
    expect(
      await screen.findByText("调查不存在或已不可用，请检查 ID。"),
    ).toBeInTheDocument();
    expect(await screen.findByText("API is not ready")).toBeInTheDocument();
  });

  it("ends loading after a bounded timeout", async () => {
    vi.useFakeTimers();
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: () =>
        new Promise<Response>(() => {}),
    });
    render(<App />);
    openInvestigation();
    expect(screen.getByText("正在读取诊断…")).toBeInTheDocument();
    await act(async () => {
      vi.advanceTimersByTime(15000);
    });
    expect(screen.getByText("诊断加载失败，请重试。")).toBeInTheDocument();
  });

  it("distinguishes a missing Evidence record from a missing investigation", async () => {
    mockAPI({
      [`/api/v1/evidence/${evidence.id}`]: async () => response({}, 404),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: `查看证据 ${evidence.id}` }),
    );
    expect(
      await screen.findByText("证据不存在或已不可用，请重新选择。"),
    ).toBeInTheDocument();
    expect(
      screen.getByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
  });

  it("does not display a late response from a previously opened investigation", async () => {
    const otherID = "22222222-2222-4222-8222-222222222222";
    let resolveOld: (value: Response) => void = () => {};
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: () =>
        new Promise<Response>((resolve) => {
          resolveOld = resolve;
        }),
      [`/api/v1/investigations/${otherID}/diagnosis`]: async () =>
        response({
          ...diagnosis,
          investigation_id: otherID,
          status: "INCONCLUSIVE",
          candidates: null,
        }),
      [`/api/v1/investigations/${otherID}/timeline?limit=50&offset=0`]:
        async () =>
          response({
            ...timeline,
            investigation_id: otherID,
            items: [],
            total: 0,
          }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.change(screen.getByLabelText("Investigation ID"), {
      target: { value: otherID },
    });
    fireEvent.click(screen.getByRole("button", { name: "打开调查" }));
    expect(
      await screen.findByText("证据不足 · INCONCLUSIVE"),
    ).toBeInTheDocument();
    await act(async () => {
      resolveOld(response(diagnosis));
    });
    expect(
      screen.queryByText("slow-query-latency-correlation.v1"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: `查看证据 ${evidence.id}` }),
    ).not.toBeInTheDocument();
  });

  it("can inspect counterevidence outside the visible timeline page", async () => {
    mockAPI({
      [`/api/v1/investigations/${investigationID}/diagnosis`]: async () =>
        response({
          ...diagnosis,
          candidates: [
            {
              ...diagnosis.candidates[0],
              support_evidence_ids: [],
              contradict_evidence_ids: [evidence.id],
            },
          ],
        }),
      [`/api/v1/investigations/${investigationID}/timeline?limit=50&offset=0`]:
        async () => response({ ...timeline, items: [], total: 0 }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: `反证 ${evidence.id}` }),
    );
    expect(
      await screen.findByText("select duration from queries"),
    ).toBeInTheDocument();
  });
});

describe("deployment snapshots", () => {
  const url = `/api/v1/investigations/${investigationID}/timeline?source_type=DEPLOYMENT&limit=5&offset=`;
  const page = { ...timeline, items: [deployment], limit: 5 };
  const button = "查看部署证据 " + deployment.id;

  const match = {
    start: "2026-11-18T00:30:00Z", end: "2026-11-18T01:30:00Z",
    total: 103, selected: 100, truncated: true,
  };

  it("separates deployment match coverage from snapshot pagination", async () => {
    mockAPI({ [url + 0]: async () => response({ ...page, deployment_match: match }) });
    render(<App />);
    openInvestigation();
    await screen.findByText(/匹配 103 个部署，选中 100 个/);
    expect(screen.getByText(/另有 3 个部署未选中/)).toBeVisible();
    expect(screen.getByText(/2026-11-18 00:30:00/)).toBeVisible();
    expect(screen.getByText(/2026-11-18 01:30:00/)).toBeVisible();
    expect(screen.getByText("共 1 份快照")).toBeVisible();
  });

  it("shows a known empty deployment window", async () => {
    mockAPI({ [url + 0]: async () => response({
      ...page, items: [], total: 0,
      deployment_match: { ...match, total: 0, selected: 0, truncated: false },
    }) });
    render(<App />);
    openInvestigation();
    await screen.findByText(/匹配 0 个部署，选中 0 个/);
    expect(screen.queryByText(/未记录匹配窗口/)).toBeNull();
  });

  it("shows revisions separately and jumps to the selected Evidence", async () => {
    const earlier = {
      ...deployment,
      id: "88888888-8888-4888-8888-888888888888",
      completeness: "PARTIAL",
      observed_end: deployment.observed_start,
      value_summary: {
        ...deployment.value_summary,
        event_version: 1,
        finished: false,
        status: "IN_PROGRESS",
        source_consistency: "SOURCE_CONFLICT",
        source_conflicts: ["commit_sha"],
      },
    };
    mockAPI({
      [url + 0]: async () =>
        response({ ...page, items: [earlier, deployment], total: 2 }),
      ["/api/v1/evidence/" + deployment.id]: async () => response(deployment),
    });
    render(<App />);
    openInvestigation();
    const view = await screen.findByRole("button", { name: button });
    expect(screen.getByText(/未记录匹配窗口/)).toBeVisible();
    expect(screen.getByText("事件版本 1")).toBeInTheDocument();
    expect(screen.getByText("事件版本 2")).toBeInTheDocument();
    expect(screen.getByText("来源冲突")).toBeInTheDocument();
    expect(screen.getByText("Commit 不一致")).toBeInTheDocument();
    expect(screen.getByText("未记录结束时间")).toBeInTheDocument();
    expect(screen.getByText("2026-11-18 00:51:00")).toBeInTheDocument();
    expect(screen.getAllByText("checkout-2.8.1")).toHaveLength(2);
    fireEvent.click(view);
    expect(
      screen.getByRole("heading", { name: "Evidence 详情" }),
    ).toHaveFocus();
    expect(
      await screen.findByRole("link", { name: "打开原始来源" }),
    ).toHaveAttribute("href", deployment.raw_reference);
    expect(screen.getByText(/"deployment_event_id":/)).toHaveTextContent(
      deployment.query_parameters.deployment_event_id,
    );
    fireEvent.click(screen.getByRole("button", { name: "返回引用处" }));
    expect(view).toHaveFocus();
  });

  it("keeps invalid summaries inspectable without showing unsupported facts", async () => {
    mockAPI({
      [url + 0]: async () =>
        response({
          ...page,
          items: [
            { ...deployment, value_summary: { version: "unverified-value" } },
          ],
        }),
    });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("部署摘要不可用，请查看原始证据。"),
    ).toBeInTheDocument();
    expect(screen.queryByText("unverified-value")).not.toBeInTheDocument();
    expect(screen.getByRole("button", { name: button })).toBeEnabled();
  });

  it("isolates paging, failure and retry from diagnosis and timeline filters", async () => {
    let failed = true;
    const items = Array.from({ length: 5 }, (_, i) => ({
      ...deployment,
      id: String(i) + deployment.id.slice(1),
    }));
    const fetchMock = mockAPI({
      [url + 0]: async () =>
        response({ ...page, items, total: 6, has_more: true }),
      [url + 5]: async () =>
        failed ? response({}, 503) : response({ ...page, total: 6, offset: 5 }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "下一页部署快照" }),
    );
    const retry = await screen.findByRole("button", { name: "重试部署候选" });
    expect(screen.queryByText("checkout-2.8.1")).not.toBeInTheDocument();
    expect(
      screen.getByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "查看证据 " + evidence.id }),
    ).toBeEnabled();
    failed = false;
    fireEvent.click(retry);
    expect(await screen.findByRole("button", { name: button })).toBeEnabled();
    fireEvent.change(screen.getByLabelText("来源"), {
      target: { value: "LOKI" },
    });
    expect(
      fetchMock.mock.calls.filter(([path]) => path.startsWith(url)),
    ).toHaveLength(3);
    fireEvent.click(screen.getByRole("button", { name: "上一页部署快照" }));
    expect(await screen.findAllByText("checkout-2.8.1")).toHaveLength(5);
  });

  it("distinguishes absence of snapshots from absence of deployments", async () => {
    mockAPI();
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByText("本次调查未留存部署快照，无法据此排除部署影响。"),
    ).toBeInTheDocument();
  });

  it.each([
    { deployment_coverage: { omitted: 0, candidates: [{ deployment_id: deployment.id, status: "verified", reason: "complete_evidence" }] } },
    { deployment_match: { ...match, truncated: false } },
    { deployment_match: { ...match, selected: 101 } },
    { deployment_match: { ...match, start: match.end } },
    { items: [evidence] },
    { items: [{ ...deployment, investigation_id: evidence.id }] },
    { items: null },
    { items: [deployment, deployment], total: 2 },
    { offset: 5, total: 6 },
    { has_more: true },
  ])("rejects inconsistent deployment pages %#", async (change) => {
    mockAPI({ [url + 0]: async () => response({ ...page, ...change }) });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByRole("button", { name: "重试部署候选" }),
    ).toBeEnabled();
    expect(screen.queryByText("checkout-2.8.1")).not.toBeInTheDocument();
  });
});

describe("returning from Evidence details", () => {
  const back = () => screen.getByRole("button", { name: "返回引用处" });
  const candidate = "支持证据 " + evidence.id;
  const row = "查看证据 " + evidence.id;
  const reportPath = "/api/v1/investigations/" + investigationID + "/diagnosis/report";

  it("returns to the last opener even when both links target the same evidence", async () => {
    const calls = mockAPI();
    render(<App />);
    openInvestigation();
    expect(screen.queryByRole("button", { name: "返回引用处" })).toBeNull();
    const first = await screen.findByRole("button", { name: candidate });
    const second = await screen.findByRole("button", { name: row });
    fireEvent.click(first);
    await screen.findByText(evidence.query_text);
    const before = calls.mock.calls.length;
    fireEvent.click(back());
    expect(first).toHaveFocus();
    fireEvent.click(second);
    fireEvent.click(back());
    expect(second).toHaveFocus();
    expect(calls).toHaveBeenCalledTimes(before);
    expect(screen.getByText(evidence.query_text)).toBeVisible();
  });

  it("falls back to the timeline if a diagnostic view is hidden or removed", async () => {
    mockAPI({ [reportPath]: async () => response(report) });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: candidate }));
    await screen.findByText(evidence.query_text);
    fireEvent.click(screen.getByRole("button", { name: "历史规则报告" }));
    const citation = await screen.findByRole("button", { name: "E01 报告" + candidate });
    fireEvent.click(back());
    expect(screen.getByRole("heading", { name: "证据时间线" })).toHaveFocus();
    fireEvent.click(citation);
    fireEvent.click(back());
    expect(citation).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "实时诊断" }));
    fireEvent.click(back());
    expect(screen.getByRole("heading", { name: "证据时间线" })).toHaveFocus();
  });

  it("keeps the return control available while loading and after failure", async () => {
    let finish!: (result: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    mockAPI({ ["/api/v1/evidence/" + evidence.id]: () => pending });
    render(<App />);
    openInvestigation();
    const entry = await screen.findByRole("button", { name: row });
    fireEvent.click(entry);
    fireEvent.click(back());
    expect(entry).toHaveFocus();
    finish(response({}, 503));
    await screen.findByRole("button", { name: "重试证据" });
    expect(entry).toHaveFocus();
    fireEvent.click(back());
    expect(entry).toHaveFocus();
  });
});

describe("historical rule report", () => {
  const path = `/api/v1/investigations/${investigationID}/diagnosis/report`;
  function openReport() {
    fireEvent.click(screen.getByRole("button", { name: "历史规则报告" }));
  }
  it.each([
    [
      "CONFIGURATION_ERROR_LOG_SIGNAL",
      "configuration-error-log-signal.v1",
      "An invalid timeout setting may explain the repeated configuration errors.",
      "Check the changed timeout against the deployed parser and repeated invalid-value errors for the same key and release.",
      /超时配置值无效，可能/,
      /对照已部署版本的解析规则/,
    ],
    [
      "DATABASE_PERFORMANCE",
      "slow-query-latency-correlation.v1",
      "A query plan regression after the lookup predicate changed may explain the latency increase.",
      "Compare execution plans and expression indexes for the old and case-folded predicates. Neither the plan nor index coverage was observed.",
      /执行计划可能退化/,
      /当前证据未包含实际计划或索引覆盖情况/,
    ],
    [
      "CONTAINER_MEMORY_GROWTH_SIGNAL",
      "container-memory-growth-trend.v1",
      "Retained memory may explain the growth that cleared after the container started again.",
      "Compare heap profiles, cache size and traffic across the start change. A memory reset alone cannot prove a leak.",
      /可能来自内存滞留/,
      /仅凭内存回落无法证明泄漏/,
    ],
  ] as const)(
    "shows the hypothesis and its verification limits for %s",
    async (fault_type, rule_id, mechanism, review, statement, limits) => {
      const candidate = report.candidates[0];
      const policy = "v1.17.0";
      mockAPI({
        [path]: async () =>
          response({
            ...report,
            rule_set_version: "v0.57.0",
            threshold_version: "v0.57.0",
            proof_policy_version: policy,
            candidates: [{
              ...candidate, fault_type, rule_id, mechanism, review,
              proof: { ...candidate.proof, fault_type, policy_version: policy },
            }],
          }),
      });
      render(<App />);
      openInvestigation();
      openReport();
      expect(await screen.findByText(statement)).toBeInTheDocument();
      expect(screen.getByText(limits)).toBeInTheDocument();
    },
  );

  it("loads on demand and opens scoped evidence without changing the live filters", async () => {
    const fetchMock = mockAPI({ [path]: async () => response(report) });
    render(<App />);
    openInvestigation();
    await screen.findByText("MEDIUM · 定性等级");
    expect(fetchMock.mock.calls.some(([url]) => url === path)).toBe(false);
    fireEvent.change(screen.getByLabelText("来源"), {
      target: { value: "LOKI" },
    });
    openReport();
    expect(await screen.findByText("慢 SQL")).toBeInTheDocument();
    expect(screen.getByText(/数据库查询变慢可能延长请求耗时/)).toBeInTheDocument();
    expect(screen.getByText("触发变更尚未证实")).toBeInTheDocument();
    expect(screen.getByText("映射 v9")).toBeInTheDocument();
    expect(screen.getByText("PROMETHEUS v3")).toBeInTheDocument();
    expect(screen.getByText("LOKI v4")).toBeInTheDocument();
    expect(screen.getByText("报告 ID " + report.report_id)).toBeInTheDocument();
    expect(screen.getByText("service_latency_observed")).toBeInTheDocument();
    expect(screen.getByText(/对照同一时段的查询延迟/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "导出 JSON" })).toBeEnabled();
    expect(
      screen.getByRole("button", {
        name: `E02 报告反证 ${report.timeline[1].evidence_id}`,
      }),
    ).toBeEnabled();
    fireEvent.click(
      screen.getByRole("button", { name: `E01 报告支持证据 ${evidence.id}` }),
    );
    expect(await screen.findByText(evidence.query_text)).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { name: "Evidence 详情" }),
    ).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "实时诊断" }));
    expect(await screen.findByText("MEDIUM · 定性等级")).toBeInTheDocument();
    expect(screen.getByLabelText("来源")).toHaveValue("LOKI");
  });

  it.each([
    [404, "尚无历史报告"],
    [409, "历史版本不兼容"],
    [500, "历史报告加载失败"],
  ] as const)(
    "isolates report failure %s and retries only the report",
    async (status, title) => {
      let attempts = 0;
      const fetchMock = mockAPI({
        [path]: async () =>
          ++attempts === 1
            ? response({ detail: "PRIVATE_ERROR" }, status)
            : response(report),
      });
      render(<App />);
      openInvestigation();
      openReport();
      expect(await screen.findByText(title)).toBeInTheDocument();
      expect(screen.queryByText(/PRIVATE_ERROR/)).not.toBeInTheDocument();
      expect(screen.getByText("Checkout API")).toBeInTheDocument();
      const before = fetchMock.mock.calls.length;
      fireEvent.click(screen.getByRole("button", { name: "重试报告" }));
      expect(await screen.findByText("慢 SQL")).toBeInTheDocument();
      expect(fetchMock).toHaveBeenCalledTimes(before + 1);
    },
  );

  it.each([
    [0, "调查完成时没有可用证据。"],
    [101, "证据超过 100 条上限，当时未执行分析。"],
  ] as const)(
    "distinguishes skipped and empty reports (%s inputs)",
    async (total, message) => {
      mockAPI({
        [path]: async () =>
          response({
            ...report,
            status: "INCONCLUSIVE",
            analysis_status: "INCONCLUSIVE",
            signal_total: 0,
            eligible_total: 0,
            evidence_total: total,
            evidence_truncated: total > 100,
            candidates: [],
            input_evidence: [],
            timeline: [],
          }),
      });
      render(<App />);
      openInvestigation();
      openReport();
      expect(await screen.findByText(message)).toBeInTheDocument();
      expect(screen.queryByText("慢 SQL")).not.toBeInTheDocument();
    },
  );

  it.each([true, false])("requires a matching change proof before displaying a deployment (matched=%s)", async (matched) => {
    const deployment = "10000000-0000-4000-8000-000000000001";
    const diff = "10000000-0000-4000-8000-000000000002";
    const candidate = report.candidates[0];
    const ids = [evidence.id, deployment, diff];
    mockAPI({
      [path]: async () => response({
        ...report, hypothesis_version: "v1", evidence_total: ids.length,
        input_evidence: ids.map((evidence_id) => ({ evidence_id })),
        timeline: ids.map((evidence_id, index) => ({
          ...report.timeline[0], evidence_id, completeness: "COMPLETE",
          source_type: ["PROMETHEUS", "DEPLOYMENT", "GITHUB"][index],
        })),
        candidates: [{
          ...candidate,
          hypothesis: {
            affected_scope: "service_wide", trigger_change: "sql_change_associated",
            deployment_id: investigationID, entity_evidence_ids: [evidence.id],
            mechanism_evidence_ids: [evidence.id], scope_evidence_ids: [evidence.id],
            change_evidence_ids: [deployment, diff],
          },
          proof: {
            ...candidate.proof, support_evidence_ids: ids, contradict_evidence_ids: [],
            assessments: [
              { obligation_id: "service_and_query_latency_rise_correlated", status: "satisfied", evidence_ids: [evidence.id] },
              { obligation_id: "relevant_deployment_change", status: matched ? "satisfied" : "missing",
                evidence_ids: matched ? [deployment, diff] : [] },
            ],
          },
        }],
      }),
    });
    render(<App />);
    openInvestigation();
    openReport();
    if (!matched) {
      expect(await screen.findByText("历史报告加载失败")).toBeVisible();
      expect(screen.queryByRole("button", { name: "导出 JSON" })).toBeNull();
      return;
    }
    expect(await screen.findByText(/影响范围 · 服务整体延迟升高/)).toBeVisible();
    expect(screen.getByText(/关联不能证明因果关系/)).toBeVisible();
    expect(screen.getByRole("button", { name: "E01 报告影响范围 " + evidence.id })).toBeVisible();
    expect(screen.getByRole("button", { name: "E03 报告关联变更 " + diff })).toBeVisible();
  });

  it("keeps alert symptoms separate from candidate support", async () => {
    const alertID = "df856e60-0479-4aa7-97e8-198df8c33f91";
    mockAPI({
      [path]: async () => response({
        ...report,
        evidence_total: 3,
        input_evidence: [...report.input_evidence, { evidence_id: alertID }],
        timeline: [...report.timeline, { ...report.timeline[1], evidence_id: alertID, source_type: "GRAFANA" }],
      }),
    });
    render(<App />);
    openInvestigation();
    await screen.findByText("MEDIUM · 定性等级");
    openReport();
    expect(await screen.findByRole("button", { name: "E03 报告告警症状 " + alertID })).toBeEnabled();
    expect(screen.queryByRole("button", { name: "E03 报告支持证据 " + alertID })).toBeNull();
  });

  it("does not expose a report from another investigation", async () => {
    mockAPI({
      [path]: async () =>
        response({ ...report, investigation_id: evidence.id }),
    });
    render(<App />);
    openInvestigation();
    openReport();
    expect(await screen.findByText("历史报告加载失败")).toBeInTheDocument();
    expect(
      screen.queryByRole("button", { name: "导出 JSON" }),
    ).not.toBeInTheDocument();
  });

  it("ignores a late report after switching investigation", async () => {
    let resolveOld: (value: Response) => void = () => {};
    mockAPI({
      [path]: () =>
        new Promise<Response>((resolve) => {
          resolveOld = resolve;
        }),
    });
    render(<App />);
    openInvestigation();
    openReport();
    expect(screen.getByText("正在复算历史规则报告…")).toBeInTheDocument();
    fireEvent.change(screen.getByLabelText("Investigation ID"), {
      target: { value: evidence.id },
    });
    fireEvent.click(screen.getByRole("button", { name: "打开调查" }));
    await act(async () => {
      resolveOld(response(report));
    });
    expect(screen.getByRole("button", { name: "实时诊断" })).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    expect(screen.queryByText("慢 SQL")).not.toBeInTheDocument();
  });
});

describe("investigation list", () => {
  const path = "/api/v1/investigations?limit=20";
  it("filters, pages and returns from details to the same selection", async () => {
    const filtered =
      path + "&status=RECEIVED&severity=ERROR&service=checkout-api";
    const other = "99999999-9999-4999-8999-999999999999";
    mockAPI({
      [filtered]: async () =>
        response({
          items: [{
            ...investigationRow, investigation_id: other,
            latest_deployment: { state: "confirmed", version: "r42+blue", finished_at: "2026-11-18T09:00:00+08:00" },
          }],
          limit: 1,
          next_before: other,
        }),
      [filtered + "&before=" + other]: async () =>
        response({ items: [investigationRow], limit: 1 }),
    });
    render(<App />);
    expect(await screen.findByText("暂无调查")).toBeInTheDocument();
    const service = screen.getByLabelText("服务标识");
    fireEvent.change(service, { target: { value: "-invalid" } });
    expect(service).toBeInvalid();
    fireEvent.change(screen.getByLabelText("调查状态"), {
      target: { value: "RECEIVED" },
    });
    fireEvent.change(screen.getByLabelText("严重度"), {
      target: { value: "ERROR" },
    });
    fireEvent.change(screen.getByLabelText("服务标识"), {
      target: { value: "checkout-api" },
    });
    fireEvent.click(screen.getByRole("button", { name: "筛选" }));
    expect(await screen.findByText("暂无报告")).toBeInTheDocument();
    expect(screen.getByText("r42+blue")).toBeInTheDocument();
    expect(screen.getByText("2026-11-18 01:00:00")).toHaveAttribute("datetime", "2026-11-18T09:00:00+08:00");
    expect(screen.getByText(/2 个候选/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    expect(await screen.findByText(/2 个候选/)).toBeInTheDocument();
    expect(screen.queryByText("r42+blue")).not.toBeInTheDocument();
    fireEvent.click(
      await screen.findByRole("button", {
        name: "查看调查 " + investigationID,
      }),
    );
    expect(
      await screen.findByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
    expect(window.location.search).toBe("?investigation=" + investigationID);
    fireEvent.click(screen.getByRole("button", { name: "返回列表" }));
    expect(await screen.findByText("第 2 页")).toBeInTheDocument();
    expect(screen.getByLabelText("服务标识")).toHaveValue("checkout-api");
    fireEvent.click(screen.getByRole("button", { name: "上一页" }));
    expect(await screen.findByText("第 1 页")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "重置" }));
    expect(await screen.findByText("暂无调查")).toBeInTheDocument();
  });

  it("rejects malformed lists, supports retry and skips listing on a deep link", async () => {
    let count = 0;
    mockAPI({
      [path]: async () =>
        response({ items: count++ ? [investigationRow] : null, limit: 20 }),
    });
    const view = render(<App />);
    fireEvent.click(await screen.findByRole("button", { name: "重试列表" }));
    expect(await screen.findByText("checkout-api")).toBeInTheDocument();
    view.unmount();
    window.history.replaceState(null, "", "/?investigation=" + investigationID);
    render(<App />);
    expect(
      await screen.findByText("slow-query-latency-correlation.v1"),
    ).toBeInTheDocument();
    expect(count).toBe(2);
  });
});

describe("current mapping inspection", () => {
  const url = "/api/v1/data-source-mappings?project_id=" + investigationContext.project.id +
    "&service_id=" + investigationContext.service.id + "&environment=prod&limit=6";
  const token = "synthetic-admin-only";
  const mapping = {
    project_id: investigationContext.project.id,
    service_id: investigationContext.service.id,
    environment: "prod",
    source_type: "PROMETHEUS",
    version: 3,
    secret_status: "configured",
    public_settings: { endpoint: "https://internal.example.test" },
    templates: [{ id: "prometheus.service.latency.v1", source: "PROMETHEUS", version: 1 }],
  };
  const page = { items: [mapping], next_cursor: "" };

  async function show(read: () => Promise<Response>) {
    const calls = mockAPI({ [url]: read });
    render(<App />);
    openInvestigation();
    const toggle = await screen.findByRole("button", { name: "核对数据源映射" });
    expect(screen.queryByLabelText("管理令牌")).toBeNull();
    fireEvent.click(toggle);
    expect(calls.mock.calls.some(([path]) => path === url)).toBe(false);
    return calls;
  }

  function submit() {
    const input = screen.getByLabelText("管理令牌");
    expect(input).toHaveAttribute("type", "password");
    fireEvent.change(input, { target: { value: token } });
    fireEvent.click(screen.getByRole("button", { name: "查询当前映射" }));
    expect(input).toHaveValue("");
  }

  it("sends a one-use header on explicit request and drops results on refresh", async () => {
    const read = vi.fn(async () => response(page));
    const calls = await show(read);
    submit();
    await screen.findByText("映射 v3 · 1 个模板 · 已登记凭据引用");
    expect(calls).toHaveBeenCalledWith(url, expect.objectContaining({
      method: "GET", mode: "same-origin", credentials: "omit", redirect: "error",
      cache: "no-store", headers: { Authorization: "Bearer " + token },
    }));
    expect(document.body.innerHTML).not.toContain(token);
    expect(document.body.innerHTML).not.toContain("internal.example.test");
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    await screen.findByRole("button", { name: "核对数据源映射" });
    expect(screen.queryByText(/已登记凭据引用/)).toBeNull();
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("checks labels alongside other sources without revealing raw metadata", async () => {
    const runtime = {
      ...mapping,
      source_type: "RUNTIME",
      runtime_type: "docker-compose",
      templates: [],
      public_settings: { runtime_labels: { project: "private-value", "private-key": "x" } },
    };
    const read = vi.fn(async () => response({ ...page, items: [mapping, runtime] }));
    await show(read);
    submit();
    await screen.findByText("Compose 缺少标签：service、env、host_id、container_id。含不支持的标签。");
    expect(screen.getByText("映射 v3 · 1 个模板 · 已登记凭据引用")).toBeVisible();
    expect(document.body.innerHTML).not.toMatch(/private-key|private-value/);
    expect(read).toHaveBeenCalledTimes(1);
  });

  it("rejects a mixed scope, suppresses server errors and requires a fresh token to retry", async () => {
    const read = vi.fn().mockResolvedValueOnce(response({
      ...page, items: [mapping, { ...mapping, source_type: "LOKI", environment: "dev" }],
    })).mockResolvedValueOnce(response({ message: "private failure" }, 401))
      .mockResolvedValueOnce(response({ ...page, items: [] }));
    await show(read);
    submit();
    await screen.findByText(/无法核对映射响应/);
    expect(screen.queryByText(/已登记凭据引用/)).toBeNull();
    submit();
    await screen.findByText(/管理令牌未通过验证/);
    expect(document.body.innerHTML).not.toContain("private failure");
    expect(screen.getByLabelText("管理令牌")).toHaveValue("");
    submit();
    await screen.findByText("当前范围没有已登记的数据源映射。");
  });

  it("aborts pending reads when closed and ignores late responses", async () => {
    let finish!: (result: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const calls = await show(() => pending);
    submit();
    const request = vi.mocked(fetch).mock.calls.find(([path]) => path === url);
    fireEvent.click(screen.getByRole("button", { name: "关闭映射核对" }));
    expect(request?.[1]?.signal?.aborted).toBe(true);
    await act(async () => finish(response(page)));
    fireEvent.click(screen.getByRole("button", { name: "核对数据源映射" }));
    expect(screen.queryByText(/已登记凭据引用/)).toBeNull();
    expect(screen.getByLabelText("管理令牌")).toHaveValue("");
    expect(calls.mock.calls.filter(([path]) => path === url)).toHaveLength(1);
  });

  it("times out without reusing the credential or accepting a late response", async () => {
    let finish!: (result: Response) => void;
    const pending = new Promise<Response>((resolve) => { finish = resolve; });
    const read = vi.fn().mockReturnValueOnce(pending)
      .mockResolvedValueOnce(response({ ...page, items: [] }));
    await show(read);
    vi.useFakeTimers();
    submit();
    act(() => vi.advanceTimersByTime(15000));
    expect(screen.getByRole("alert")).toHaveTextContent("读取映射超时");
    expect(read).toHaveBeenCalledTimes(1);
    vi.useRealTimers();
    submit();
    await screen.findByText("当前范围没有已登记的数据源映射。");
    await act(async () => finish(response(page)));
    expect(screen.queryByText(/已登记凭据引用/)).toBeNull();
  });

  it("withholds the management form on conflicting scope", async () => {
    mockAPI({
      ["/api/v1/investigations/" + investigationID]: async () => response({
        ...investigationContext, mapping_status: "CONFLICT", service: null, environment: null,
      }),
    });
    render(<App />);
    openInvestigation();
    await screen.findByText(/当前归属待核对/);
    expect(screen.queryByRole("button", { name: "核对数据源映射" })).toBeNull();
  });
});

describe("collection failures", () => {
  it.each([
    ["PROMETHEUS", "prometheus.runtime.host.cpu.v1"],
    ["LOKI", "loki.container.restarts.v1"],
    ["GITHUB", "github.diff.v1"],
    ["RUNTIME", "runtime.containers.v1"],
  ])("explains a %s failure in the timeline and detail", async (source_type, template_id) => {
    const query = { template_id, template_version: 1 };
    const item = {
      ...evidence,
      completeness: "MISSING",
      source_type,
      query_parameters: query,
      value_summary: { kind: "collection_gap", reason_code: "timeout", ...query },
    };
    const calls = mockAPI({
      ["/api/v1/investigations/" + investigationID + "/timeline?limit=50&offset=0"]:
        async () => response({ ...timeline, items: [{ ...item, relations: [] }] }),
      ["/api/v1/evidence/" + item.id]: async () => response(item),
    });
    render(<App />);
    openInvestigation();
    const entry = await screen.findByRole("button", { name: "查看证据 " + item.id });
    expect(entry).toHaveAccessibleDescription("采集缺口 · 查询超时");
    const before = calls.mock.calls.length;
    fireEvent.click(entry);
    expect(await screen.findByText(/核对查询时间窗和数据源响应时间/)).toBeVisible();
    expect(screen.getByText("timeout")).toBeVisible();
    expect(screen.getByText(/"reason_code": "timeout"/)).toBeVisible();
    expect(screen.queryByText(/无法解析此快照|此查询没有返回日志|运行时拓扑/)).toBeNull();
    expect(calls).toHaveBeenCalledTimes(before + 1);
  });
});

describe("text evidence", () => {
  const fragment = (source: string, content: string, truncated = false) => ({
    trust: "untrusted_data",
    source,
    content,
    truncated,
    original_bytes: content.length,
  });
  const entry = {
    timestamp: "2026-11-18T01:01:02.000000123Z",
    labels: { service: "checkout-api", pod: "orders-7" },
    line: fragment("loki", "<img src=x> SLOW query", true),
  };
  const logs = {
    entries: [
      entry,
      {
        ...entry,
        outside_time_window: true,
        line: fragment("loki", "other record"),
      },
    ],
    empty: false,
    has_more: true,
    partial: true,
    warnings: [],
    time_skew: true,
  };
  const code = {
    diff: fragment(
      "github",
      "diff --git a/app.sql b/app.sql\n@@ -1 +1 @@\n-old\n+<script>alert(1)</script>",
      true,
    ),
    changed_files: [
      {
        filename: "app.sql",
        additions: 1,
        deletions: 1,
        patch: fragment("github", "-old\n+new"),
      },
      { filename: "image.png", additions: 0, deletions: 0 },
    ],
    omitted_files: ["other.sql"],
    partial: true,
    truncated: true,
  };

  async function inspect(source_type: string, value_summary: unknown, completeness = evidence.completeness) {
    const fetchMock = mockAPI({
      ["/api/v1/evidence/" + evidence.id]: async () =>
        response({ ...evidence, source_type, completeness, value_summary }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "查看证据 " + evidence.id }),
    );
    await screen.findByRole("link", { name: "打开原始来源" });
    return fetchMock;
  }

  it("preserves UTC precision and searches only retained log text", async () => {
    const calls = await inspect("LOKI", logs);
    const before = calls.mock.calls.length;
    expect(screen.getAllByText("2026-11-18 01:01:02.000000123")).toHaveLength(
      2,
    );
    fireEvent.click(screen.getAllByText("日志标签")[0]);
    expect(
      screen.getAllByText('pod="orders-7"', { selector: "code" })[0],
    ).toBeVisible();
    expect(screen.getByText("超出时间窗")).toBeVisible();
    expect(screen.getByText("日志行已截断")).toBeVisible();
    expect(screen.getByText(/还有未采集的日志/)).toBeVisible();
    expect(document.querySelector("img")).toBeNull();
    const search = screen.getByLabelText("筛选已存日志");
    fireEvent.change(search, { target: { value: "slow" } });
    expect(screen.getByText("<img src=x> SLOW query")).toBeVisible();
    expect(screen.queryByText("other record")).not.toBeInTheDocument();
    fireEvent.change(search, { target: { value: ".*" } });
    expect(screen.getByText("已存日志中没有匹配项。")).toBeVisible();
    expect(calls).toHaveBeenCalledTimes(before);
  });

  it("does not present an unrecognized failure code as advice", async () => {
    await inspect("LOKI", { kind: "collection_gap", reason_code: "<img src=x>" }, "MISSING");
    expect(screen.getByText("采集缺口 · 原因待核对")).toBeVisible();
    expect(screen.getByText(/"reason_code": "<img src=x>"/)).toBeVisible();
    expect(document.querySelector("img")).toBeNull();
  });

  it("distinguishes empty Loki results from missing evidence", async () => {
    await inspect("LOKI", {
      ...logs,
      entries: [],
      empty: true,
      time_skew: false,
      partial: false,
      has_more: false,
    }, "MISSING");
    expect(screen.queryByText(/采集缺口 ·/)).toBeNull();
    expect(screen.getByText("此查询没有返回日志。")).toBeVisible();
    expect(screen.queryByRole("searchbox")).not.toBeInTheDocument();
  });

  it("preserves literal diff text and distinguishes omitted files and unavailable patches", async () => {
    const calls = await inspect("GITHUB", code);
    const before = calls.mock.calls.length;
    expect(screen.getByText("已省略 1 个文件")).toBeVisible();
    expect(screen.getByText("当前内容已截断")).toBeVisible();
    expect(screen.getByText("+<script>alert(1)</script>")).toBeVisible();
    expect(document.querySelector(".text-evidence script")).toBeNull();
    const select = screen.getByLabelText("查看变更");
    fireEvent.change(select, { target: { value: "0" } });
    expect(screen.getByText("+new")).toBeVisible();
    expect(screen.queryByText("当前内容已截断")).not.toBeInTheDocument();
    fireEvent.change(select, { target: { value: "1" } });
    expect(screen.getByText("此文件未留存补丁。")).toBeVisible();
    expect(calls).toHaveBeenCalledTimes(before);
  });

  it("distinguishes a retained empty diff from a missing one", async () => {
    await inspect("GITHUB", { ...code, diff: fragment("github", "") });
    expect(screen.getByText("已存变更正文为空。")).toBeVisible();
  });

  it("keeps long diffs intact without one DOM element per line", async () => {
    const content = "+synthetic change\n".repeat(510);
    await inspect("GITHUB", { ...code, diff: fragment("github", content) });
    const body = screen.getByLabelText("变更正文");
    expect(body.textContent).toBe(content);
    expect(body.childElementCount).toBe(0);
  });

  it("keeps individual patches accessible without the commit diff", async () => {
    await inspect("GITHUB", { ...code, diff: undefined });
    expect(screen.getByText("未留存提交 Diff。")).toBeVisible();
    fireEvent.change(screen.getByLabelText("查看变更"), {
      target: { value: "0" },
    });
    expect(screen.getByText("+new")).toBeVisible();
  });

  it.each([
    [
      "LOKI",
      { ...logs, entries: [{ ...entry, line: fragment("github", "wrong") }] },
    ],
    ["LOKI", { ...logs, entries: null }],
    ["LOKI", { ...logs, entries: [{ ...entry, timestamp: "bad" }] }],
    ["GITHUB", { ...code, diff: { ...code.diff, trust: "trusted" } }],
    [
      "GITHUB",
      { ...code, changed_files: Array(501).fill(code.changed_files[0]) },
    ],
  ] as const)(
    "keeps raw summary for incompatible %s data %#",
    async (source, summary) => {
      await inspect(source, summary);
      expect(
        screen.getByText("无法解析此快照，请核对下方观测摘要。"),
      ).toBeVisible();
      expect(screen.getByText("观测摘要与缺口")).toBeInTheDocument();
      expect(screen.getByText(evidence.query_text)).toBeVisible();
    },
  );
});

describe("container timeline", () => {
  const base = "/api/v1/investigations/" + investigationID;
  const first = base + "/timeline?limit=50&offset=0";
  const runtime = first + "&source_type=RUNTIME";
  const scoped = runtime + "&entity_id=host-1&container_id=" + mapped.entity_id;
  const page = { ...timeline, items: [{ ...containerEvidence, relations: [] }] };
  const detail = "/api/v1/evidence/" + evidence.id;

  async function inspect(overrides: Record<string, () => Promise<Response>> = {}) {
    const calls = mockAPI({
      [first]: async () => response(page),
      [detail]: async () => response(containerEvidence),
      [scoped]: async () => response(page),
      ...overrides,
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByText("容器内存"));
    return calls;
  }

  it("filters by host and container from page two and keeps the selected evidence", async () => {
    const calls = await inspect({
      [first]: async () => response({ ...page, total: 51, has_more: true }),
      [scoped + "&completeness=PARTIAL"]: async () => response(page),
    });
    const select = await screen.findByRole("button", { name: "筛选容器 " + mapped.entity_id });
    expect(screen.queryByRole("button", { name: "筛选容器 " + unmapped.entity_id })).toBeNull();
    expect(screen.getByText(/1 条未映射/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "下一页" }));
    await screen.findByText("第 2 页");
    calls.mockClear();
    fireEvent.click(select);
    await screen.findByText("第 1 页");
    expect(screen.getByRole("heading", { name: "证据时间线" })).toHaveFocus();
    expect(calls.mock.calls.map(([url]) => url)).toEqual([scoped]);
    expect(screen.getByLabelText("来源")).toHaveValue("RUNTIME");
    fireEvent.change(screen.getByLabelText("完整度"), { target: { value: "PARTIAL" } });
    await screen.findByText("第 1 页");
    expect(calls).toHaveBeenCalledWith(scoped + "&completeness=PARTIAL", expect.anything());
    fireEvent.click(screen.getByRole("button", { name: "清除容器筛选" }));
    await screen.findByText("第 1 页");
    expect(calls).toHaveBeenCalledWith(runtime + "&completeness=PARTIAL", expect.anything());
    expect(select).toBeVisible();
    expect(calls.mock.calls.some(([url]) => url === detail)).toBe(false);
  });

  it("retains scope on refresh and clears it on source or summary selection", async () => {
    const calls = await inspect({
      [base + "/evidence-summary"]: async () => response({
        investigation_id: investigationID,
        sources: [{
          source_type: "RUNTIME", complete: 0, partial: 1, missing: 0,
          expired: 0, collection_gaps: 0,
        }],
      }),
    });
    const select = await screen.findByRole("button", { name: "筛选容器 " + mapped.entity_id });
    fireEvent.click(select);
    await screen.findByText("第 1 页");
    fireEvent.click(screen.getByRole("button", { name: "刷新调查" }));
    await screen.findByText("第 1 页");
    expect(calls.mock.calls.filter(([url]) => url === scoped)).toHaveLength(2);
    fireEvent.click(await screen.findByRole("button", { name: "RUNTIME 部分 1 条" }));
    expect(calls).toHaveBeenCalledWith(runtime + "&completeness=PARTIAL", expect.anything());
    expect(screen.queryByText("清除容器筛选")).toBeNull();
    fireEvent.click(select);
    expect(screen.getByLabelText("完整度")).toHaveValue("");
    fireEvent.change(screen.getByLabelText("来源"), { target: { value: "LOKI" } });
    await screen.findByText("第 1 页");
    expect(calls).toHaveBeenCalledWith(first + "&source_type=LOKI", expect.anything());
    expect(screen.queryByText("清除容器筛选")).toBeNull();
  });

  it("rejects a mismatched measurement and retries only the scoped page", async () => {
    const wrong = {
      ...containerEvidence,
      value_summary: { measurements: [{ ...mapped, host_id: "other-host" }] },
      relations: [],
    };
    const calls = await inspect({
      [scoped]: vi.fn()
        .mockResolvedValueOnce(response({ ...page, items: [wrong] }))
        .mockResolvedValueOnce(response(page)),
    });
    const select = await screen.findByRole("button", { name: "筛选容器 " + mapped.entity_id });
    fireEvent.click(select);
    const retry = await screen.findByRole("button", { name: "重试时间线" });
    expect(select).toBeVisible();
    calls.mockClear();
    fireEvent.click(retry);
    await screen.findByText("第 1 页");
    expect(calls.mock.calls.map(([url]) => url)).toEqual([scoped]);
  });

  it("keeps raw evidence without offering a filter on ambiguous mapping", async () => {
    await inspect({
      [detail]: async () => response({
        ...containerEvidence, value_summary: { measurements: [mapped, mapped] },
      }),
    });
    expect(await screen.findByText(/无法核对容器映射/)).toBeVisible();
    expect(screen.getByText(/"measurements"/)).toBeVisible();
    expect(screen.queryByRole("button", { name: /筛选容器/ })).toBeNull();
  });
});

describe("evidence summary", () => {
  const url = "/api/v1/investigations/" + investigationID + "/evidence-summary";
  const row = {
    source_type: "LOKI",
    complete: 101,
    partial: 1,
    missing: 2,
    expired: 1,
    collection_gaps: 1,
  };
  const summary = { investigation_id: investigationID, sources: [row] };
  const timelineURL =
    "/api/v1/investigations/" + investigationID + "/timeline?limit=50&offset=";
  it("summarizes all pages and resets the timeline without reloading diagnosis", async () => {
    const calls = mockAPI({
      [url]: async () => response(summary),
      [timelineURL + "0"]: async () =>
        response({ ...timeline, total: 105, has_more: true }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "下一页" }));
    await waitFor(() =>
      expect(calls).toHaveBeenCalledWith(timelineURL + "50", expect.anything()),
    );
    expect(screen.getByText("采集缺口 1 条")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "LOKI 缺失 2 条" }));
    await waitFor(() =>
      expect(calls).toHaveBeenCalledWith(
        timelineURL + "0&source_type=LOKI&completeness=MISSING",
        expect.anything(),
      ),
    );
    expect(screen.getByLabelText("来源")).toHaveValue("LOKI");
    expect(screen.getByLabelText("完整度")).toHaveValue("MISSING");
    expect(screen.getByRole("heading", { name: "证据时间线" })).toHaveFocus();
    fireEvent.click(screen.getByRole("button", { name: "LOKI 完整 101 条" }));
    await waitFor(() =>
      expect(calls).toHaveBeenCalledWith(
        timelineURL + "0&source_type=LOKI&completeness=COMPLETE",
        expect.anything(),
      ),
    );
    const current = screen.getByRole("button", { name: "LOKI 完整 101 条" });
    expect(current).toHaveAttribute("aria-pressed", "true");
    fireEvent.click(current);
    await waitFor(() =>
      expect(
        calls.mock.calls.filter(([path]) =>
          path.endsWith("completeness=COMPLETE"),
        ),
      ).toHaveLength(2),
    );
    expect(calls.mock.calls.filter(([path]) => path === url)).toHaveLength(1);
    expect(
      calls.mock.calls.filter(([path]) => path.endsWith("/diagnosis")),
    ).toHaveLength(1);
  });

  it("retries and refreshes summary without discarding timeline evidence", async () => {
    let count = 0;
    const calls = mockAPI({
      [url]: async () => {
        count++;
        if (count === 1) return response({ detail: "private failure" }, 503);
        return response(count === 2 ? { ...summary, sources: [] } : summary);
      },
    });
    render(<App />);
    openInvestigation();
    const retry = await screen.findByRole("button", { name: "重试来源概览" });
    expect(screen.queryByText("private failure")).not.toBeInTheDocument();
    expect(
      screen.getByRole("button", { name: "查看证据 " + evidence.id }),
    ).toBeEnabled();
    fireEvent.click(retry);
    expect(
      await screen.findByText("本次调查尚无已存证据。"),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "刷新概览" }));
    expect(
      await screen.findByRole("button", { name: "LOKI 完整 101 条" }),
    ).toBeEnabled();
    expect(
      calls.mock.calls.filter(([path]) => path === timelineURL + "0"),
    ).toHaveLength(1);
  });

  it.each([
    { investigation_id: evidence.id },
    { sources: null },
    { sources: [row, row] },
    {
      sources: [
        {
          ...row,
          complete: 0,
          partial: 0,
          missing: 0,
          expired: 0,
          collection_gaps: 0,
        },
      ],
    },
    { sources: [{ ...row, collection_gaps: 3 }] },
    { sources: [{ ...row, expired: -1 }] },
    { sources: [{ ...row, source_type: "UNKNOWN" }] },
  ])("rejects inconsistent summaries %#", async (change) => {
    mockAPI({ [url]: async () => response({ ...summary, ...change }) });
    render(<App />);
    openInvestigation();
    expect(
      await screen.findByRole("button", { name: "重试来源概览" }),
    ).toBeEnabled();
    expect(
      screen.queryByRole("button", { name: "LOKI 完整 101 条" }),
    ).not.toBeInTheDocument();
  });
});

describe("diagnosis workspace", () => {
  const activityPath =
    "/api/v1/investigations/" + investigationID + "/agent-activity";
  const activity = {
    investigation_id: investigationID,
    status: "COLLECTING",
    attempts: 2,
    failure: "timeout",
    calls: [
      {
        id: investigationID,
        tool: "query_metric_template",
        status: "FAILED",
        failure: "timeout",
        started_at: investigationContext.started_at,
        duration_ms: 70,
        arguments: { password: "private-arguments" },
        observations: [
          { id: evidence.id, source: "PROMETHEUS", completeness: "PARTIAL" },
        ],
      },
    ],
  };
  it.each([
    ["cancel", "取消调查", "COLLECTING", "已取消调查"],
    ["retry", "重新调查", "FAILED", "新调查已排队"],
    ["retry", "重新调查", "COMPLETED", "新调查已排队"],
  ])("submits a versioned %s via %s on %s only after confirmation", async (action, label, status, message) => {
    const path = "/api/v1/investigations/" + investigationID + "/control";
    const fetchMock = mockAPI({
      [activityPath]: async () => response({ ...activity, status, control: action, version: 3,
        evidence_total: 4, evidence_complete: 2, failure_kind: "transient" }),
      [path]: async () => response({ action, investigation_id: action === "cancel" ? investigationID : evidence.id }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看工具调用" }));
    fireEvent.click(await screen.findByRole("button", { name: label }));
    expect(screen.getByText(/完整证据 2 \/ 4/)).toBeVisible();
    const token = screen.getByLabelText("调查管理令牌");
    fireEvent.change(token, { target: { value: "ephemeral" } });
    fireEvent.click(screen.getByRole("button", { name: "确认" + label }));
    await screen.findByText(new RegExp(message));
    expect(token).toHaveValue("");
    const calls = fetchMock.mock.calls.filter(([url]) => url === path);
    expect(calls).toHaveLength(1);
    expect(calls[0][1]).toMatchObject({ method: "POST", redirect: "error", headers: { Authorization: "Bearer ephemeral" } });
    expect(JSON.parse(String(calls[0][1]?.body))).toEqual({ action, version: 3 });
    if (action === "retry") expect(screen.getByRole("link", { name: "打开新调查" })).toHaveAttribute("href", "/investigations/" + evidence.id);
  });
  it.each([
    ["transient","暂时故障"],["permanent","永久错误"],["limit","资源超限"],
    ["permission","权限受限"],["configuration","配置冲突"],["missing","数据缺失"],["cancelled","已取消"],
  ])("explains the %s recovery policy without trusting provider text", async (kind, label) => {
    mockAPI({ [activityPath]: async () => response({ ...activity, failure: "", calls: [
      { ...activity.calls[0], failure_kind: kind, failure: "private-canary" },
    ] }) });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看工具调用" }));
    await screen.findByText(new RegExp(label));
    expect(document.body).not.toHaveTextContent("private-canary");
    expect(screen.queryByRole("button",{name: "取消调查"})).toBeNull();
  });

  it.each([
    { control: "cancel", version: 3 },
    { control: "retry", version: undefined },
  ])("rejects invalid completed activity controls %j", async (fields) => {
    mockAPI({ [activityPath]: async () => response({ ...activity, status: "COMPLETED", ...fields }) });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看工具调用" }));
    await screen.findByRole("button", { name: "重试执行记录" });
    expect(screen.queryByRole("button", { name: /取消调查|重新调查/ })).toBeNull();
  });

  it("rejects stale cancellation and keeps the current evidence visible", async () => {
    mockAPI({
      [activityPath]: async () => response({ ...activity, version: 3, control: "cancel" }),
      ["/api/v1/investigations/" + investigationID + "/control"]: async () => response({},409),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "查看工具调用" }));
    fireEvent.click(await screen.findByRole("button", { name: "取消调查" }));
    fireEvent.change(screen.getByLabelText("调查管理令牌"),{target:{value:"ephemeral"}});
    fireEvent.click(screen.getByRole("button",{name:"确认取消调查"}));
    await screen.findByText(/调查状态已变化/);
    expect(screen.getByText("PROMETHEUS · PARTIAL")).toBeVisible();
  });
  it("isolates activity retries, checks ownership and links observations", async () => {
    const read = vi
      .fn()
      .mockResolvedValueOnce(
        response({ ...activity, investigation_id: evidence.id }),
      )
      .mockResolvedValue(response(activity));
    mockAPI({ [activityPath]: read });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "查看工具调用" }),
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "重试执行记录" }),
    );
    const link = await screen.findByRole("button", {
      name: "PROMETHEUS · PARTIAL",
    });
    expect(screen.getByText(/指标查询/)).toBeVisible();
    expect(document.body).not.toHaveTextContent("private-arguments");
    fireEvent.click(link);
    expect(await screen.findByText(evidence.query_text)).toBeVisible();
    expect(read).toHaveBeenCalledTimes(2);
  });
  it("shows a bounded comparison without claiming a unique deployment", async () => {
    const coverage = {
      observation: {
        requested_start: "2026-11-17T17:30:00Z", requested_end: "2026-11-18T01:30:00Z",
        start: "2026-11-17T19:00:00Z", end: "2026-11-18T01:00:00Z", end_bound: "current_time",
      },
      candidates: [
        { deployment_id: investigationID, status: "unexamined", reason: "candidate_limit" },
        { deployment_id: deployment.id, status: "failed", reason: "partial_evidence" },
      ],
      omitted: 3,
    };
    mockAPI({
      ["/api/v1/investigations/" + investigationID + "/diagnosis/report"]:
        async () => response({ ...report, deployment_coverage: coverage }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "历史规则报告" }));
    await screen.findByText(/已核验 0 · 失败 1 · 未检查 4/);
    expect(screen.getByText(/不能唯一归因于某个部署/)).toBeVisible();
    expect(screen.getByText(/2026-11-17 17:30:00/)).toBeVisible();
    expect(screen.getByText(/2026-11-17 19:00:00/)).toBeVisible();
    fireEvent.click(screen.getByText(/逐项核验/));
    expect(screen.getByText(/超过单次 4 个部署的核验上限/)).toBeVisible();
    expect(screen.getByText(/GitHub 证据不完整/)).toBeVisible();
  });

  it("separates the entity from the observed scope and trigger evidence", async () => {
    const hypothesis = {
      affected_scope: "unknown", trigger_change: "unknown",
      entity_evidence_ids: [evidence.id], mechanism_evidence_ids: [evidence.id],
      scope_evidence_ids: [], change_evidence_ids: [],
    };
    mockAPI({
      ["/api/v1/investigations/" + investigationID + "/diagnosis/report"]:
        async () => response({ ...report, hypothesis_version: "v1",
          candidates: [{ ...report.candidates[0], hypothesis }] }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "历史规则报告" }));
    await screen.findByText(/影响范围 · 未知/);
    expect(screen.getByText(/触发变更 · 未知/)).toBeVisible();
    expect(screen.getByText(/候选实体 · SERVICE/)).toBeVisible();
    expect(screen.getByRole("button", { name: `E02 报告反证 ${report.timeline[1].evidence_id}` })).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: `E01 报告可能机制 ${evidence.id}` }));
    await screen.findByText(evidence.query_text);
  });

  it("explains gaps without attributing an ambiguous deployment", async () => {
    mockAPI({
      ["/api/v1/investigations/" + investigationID + "/diagnosis/report"]:
        async () => response({ ...report, recovery_gaps: [
          "multiple_deployments","deployment_source_conflict","prometheus_missing","private-canary",
        ] }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(await screen.findByRole("button", { name: "历史规则报告" }));
    await screen.findByText(/多个部署候选/);
    expect(screen.getByText(/发布来源冲突/)).toBeVisible();
    expect(screen.getByText(/PROMETHEUS 缺失/)).toBeVisible();
    expect(document.body).not.toHaveTextContent("private-canary");
  });

  it("explains model fallback without rendering arbitrary output", async () => {
    mockAPI({
      ["/api/v1/investigations/" + investigationID + "/diagnosis/report"]:
        async () =>
          response({
            ...report,
            model_review: {
              status: "degraded",
              reasons: ["rate_limited"],
              proposals: ["private-proposal"],
            },
          }),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "历史规则报告" }),
    );
    expect(await screen.findByText(/模型限流/)).toBeVisible();
    expect(document.body).not.toHaveTextContent("private-proposal");
    expect(screen.getByRole("button", { name: "导出 JSON" })).toBeVisible();
  });
  it("requires an explicit scope and clears it on close", async () => {
    mockAPI();
    render(<App />);
    fireEvent.click(screen.getByRole("button", { name: "配置与发布" }));
    fireEvent.click(screen.getByRole("button", { name: "直接输入 UUID" }));
    for (const [label, value] of [
      ["项目 ID", investigationContext.project.id],
      ["服务 ID", investigationContext.service.id],
      ["环境标识", "prod"],
    ]) {
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    }
    fireEvent.click(screen.getByRole("button", { name: "确认范围" }));
    expect(
      screen.getByRole("button", { name: "核对数据源映射" }),
    ).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "登记发布记录" }));
    expect(screen.getByLabelText("Release ID")).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "关闭配置" }));
    expect(screen.queryByLabelText("Release ID")).toBeNull();
  });
  it("registers a release with no credential in the body and verifies the receipt", async () => {
    const calls = mockAPI({
      "/api/v1/deployment-events": async () =>
        response(
          {
            id: investigationID,
            release_id: evidence.id,
            project_id: investigationContext.project.id,
            service_id: investigationContext.service.id,
            environment: "prod",
            source_system: "manual",
            source_consistency: "UNVERIFIED",
            status: "SUCCEEDED",
          },
          201,
        ),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "登记发布记录" }),
    );
    for (const [label, value] of [
      ["Release ID", evidence.id],
      ["外部部署 ID", "deploy-1"],
      ["发布版本", "v1"],
      ["Commit SHA", "a".repeat(40)],
      ["开始时间 UTC", "2026-01-02T04:02"],
      ["结束时间 UTC", "2026-01-02T04:03"],
      ["发布登记令牌", "one-use"],
    ])
      fireEvent.change(screen.getByLabelText(label), { target: { value } });
    fireEvent.click(screen.getByRole("button", { name: "确认登记" }));
    expect(await screen.findByText(/已登记部署/)).toHaveTextContent("缺少独立核验");
    fireEvent.click(screen.getByRole("button",{name:"生成新 Release ID"}));
    expect(screen.queryByText(/已登记部署/)).toBeNull();
    expect(screen.getByLabelText("发布登记令牌")).toHaveValue("");
    expect(calls).toHaveBeenCalledWith(
      "/api/v1/deployment-events",
      expect.objectContaining({
        method: "POST",
        credentials: "omit",
        redirect: "error",
        body: expect.stringContaining('"register_release":true'),
      }),
    );
    const registration = calls.mock.calls.find(([url]) => url.endsWith("/deployment-events"));
    expect(registration?.[1]?.body).not.toContain("one-use");
  });
  it("uses only the selected version for connection checks", async () => {
    const target =
      "/api/v1/data-source-mappings/" +
      evidence.id +
      "/connection-test-at-version?expected_version=7";
    const mapping = {
      id: evidence.id,
      source_type: "LOKI",
      version: 7,
      secret_status: "configured",
      templates: [],
      project_id: investigationContext.project.id,
      service_id: investigationContext.service.id,
      environment: "prod",
    };
    const url =
      "/api/v1/data-source-mappings?project_id=" +
      mapping.project_id +
      "&service_id=" +
      mapping.service_id +
      "&environment=prod&limit=6";
    const calls = mockAPI({
      [url]: async () => response({ items: [mapping], next_cursor: "" }),
      [target]: async () => response({ message: "private-error" }, 409),
    });
    render(<App />);
    openInvestigation();
    fireEvent.click(
      await screen.findByRole("button", { name: "核对数据源映射" }),
    );
    fireEvent.change(screen.getByLabelText("管理令牌"), {
      target: { value: "one-use" },
    });
    fireEvent.click(screen.getByRole("button", { name: "查询当前映射" }));
    fireEvent.click(
      await screen.findByRole("button", { name: "测试 LOKI 连接" }),
    );
    const token = screen.getByLabelText("连接测试令牌");
    expect(token).toHaveValue("");
    fireEvent.change(token, { target: { value: "one-use" } });
    fireEvent.click(screen.getByRole("button", { name: "确认测试" }));
    expect(await screen.findByText(/映射版本已变化/)).toBeVisible();
    expect(calls).toHaveBeenCalledWith(
      target,
      expect.objectContaining({
        method: "POST",
        redirect: "error",
        credentials: "omit",
        headers: { Authorization: "Bearer one-use" },
      }),
    );
    expect(document.body).not.toHaveTextContent("private-error");
    expect(token).toHaveValue("");
    expect(
      calls.mock.calls.filter(([url]) => url.includes("connection-test")),
    ).toHaveLength(1);
  });
});
