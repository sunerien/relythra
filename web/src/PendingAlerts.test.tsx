import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import Configuration from "./Configuration";
import { pendingAlert as alert, service } from "./test/setupFixture";

const token = "private-test-token";
const button = (name: string) => screen.getByRole("button", { name });
const click = (name: string) => fireEvent.click(button(name));
const fill = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
const response = (data: unknown, status = 200) => new Response(JSON.stringify({ data }), { status });
const list = (items: unknown[], next_after = "") => response({ items, next_after });
const pending = "/api/v1/alerts/pending";
const confirm = "/api/v1/alerts/" + alert.alert_id + "/confirm-mapping";
const choose = "核对告警 " + alert.alert_id;
const valid = {
  incident_id: alert.incident_id, expected_version: alert.version, service_id: service.id, environment: "prod",
};

function start() {
  const calls = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", calls);
  render(<Configuration />);
  click("待映射告警");
  expect(calls).not.toHaveBeenCalled();
  return calls;
}

function send(field: string, name: string) {
  const input = screen.getByLabelText(field);
  fill(field, token);
  click(name);
  expect(input).toHaveValue("");
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it("discards an unauthorized or late page and resets the panel on switching", async () => {
  const calls = start();
  calls.mockResolvedValueOnce(response({ message: "private-message" }, 401));
  send("告警查询令牌", "查询待映射告警");
  await screen.findByText(/管理令牌未通过验证/);
  let finish!: (value: Response) => void;
  calls.mockImplementationOnce(() => new Promise<Response>((resolve) => { finish = resolve; }));
  send("告警查询令牌", "查询待映射告警");
  click("配置与发布");
  expect(calls.mock.calls[1][1]?.signal?.aborted).toBe(true);
  await act(async () => finish(list([alert])));
  click("待映射告警");
  expect(screen.queryByText("HighLatency")).toBeNull();
  expect(document.body.innerHTML).not.toContain("private-");
  expect(calls).toHaveBeenCalledTimes(2);
});

it("rejects unsafe, ambiguous or malformed pages and cross-project choices", async () => {
  const calls = start();
  for (const page of [
    list([alert, alert]), list([{ ...alert, version: 0 }]),
    list([{ ...alert, service_hint: "https://private-host" }]), list([alert], alert.alert_id),
    list([{ ...alert, severity: "private-arbitrary" }]),
  ]) {
    calls.mockResolvedValueOnce(page);
    send("告警查询令牌", "查询待映射告警");
    await screen.findByRole("alert");
    expect(screen.queryByRole("button", { name: choose })).toBeNull();
  }
  calls.mockResolvedValueOnce(list([{ ...alert, summary: "private-summary", alert_name: "[REDACTED]" }]))
    .mockResolvedValueOnce(list([{ ...service, project_id: service.id }]));
  send("告警查询令牌", "查询待映射告警");
  fireEvent.click(await screen.findByRole("button", { name: choose }));
  send("服务查询令牌", "查询服务");
  await screen.findByRole("alert");
  expect(screen.queryByRole("button", { name: "新建服务" })).toBeNull();
  expect(screen.queryByRole("button", { name: "选择服务 orders" })).toBeNull();
  expect(document.body.innerHTML).not.toContain("private-");
});

it("requires another explicit read for the next cursor and for a reset", async () => {
  const calls = start();
  const items = Array.from({ length: 50 }, (_, i) => ({
    ...alert, alert_id: alert.alert_id.slice(0, -2) + String(i).padStart(2, "0"),
    incident_id: alert.incident_id.slice(0, -2) + String(i).padStart(2, "0"),
  }));
  const after = items[49].alert_id;
  calls.mockResolvedValueOnce(list(items, after)).mockResolvedValueOnce(list([])).mockResolvedValueOnce(list([]));
  send("告警查询令牌", "查询待映射告警");
  fireEvent.click(await screen.findByRole("button", { name: "下一批告警" }));
  expect(calls).toHaveBeenCalledTimes(1);
  send("告警查询令牌", "查询待映射告警");
  await screen.findByText(/暂无待映射告警/);
  click("返回首批告警");
  send("告警查询令牌", "查询待映射告警");
  await screen.findByText(/暂无待映射告警/);
  expect(calls.mock.calls.map(([url]) => url)).toEqual([pending, pending + "?after=" + after, pending]);
});

it.each([409, 404, 500, 201])("invalidates stale or uncertain submissions (%s) and never falls back", async (status) => {
  const calls = start();
  const reply = { ...valid, alert_id: alert.alert_id, project_id: service.id,
    version: 4, investigation_id: alert.alert_id, message: "private-message" };
  calls.mockResolvedValueOnce(list([alert])).mockResolvedValueOnce(list([service])).mockResolvedValueOnce(response(reply, status));
  send("告警查询令牌", "查询待映射告警");
  fireEvent.click(await screen.findByRole("button", { name: choose }));
  send("服务查询令牌", "查询服务");
  fireEvent.click(await screen.findByRole("button", { name: "选择服务 orders" }));
  expect(screen.getByLabelText("目标环境")).toHaveValue("");
  fill("目标环境", "prod");
  fireEvent.click(screen.getByLabelText("已核对服务和环境"));
  send("映射确认令牌", "确认并创建调查");
  await screen.findByRole("alert");
  expect(screen.queryByRole("button", { name: "确认并创建调查" })).toBeNull();
  expect(screen.queryByRole("link")).toBeNull();
  const [path, req] = calls.mock.calls[2];
  expect(calls).toHaveBeenCalledTimes(3);
  expect(path).toBe(confirm);
  expect(req).toMatchObject({ method: "POST", mode: "same-origin", redirect: "error", cache: "no-store",
    credentials: "omit", referrerPolicy: "no-referrer", headers: { Authorization: "Bearer " + token } });
  expect(JSON.parse(String(req?.body))).toEqual(valid);
  expect(document.body.innerHTML).not.toContain("private-");
});
