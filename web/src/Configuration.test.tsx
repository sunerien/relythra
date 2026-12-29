import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import Configuration from "./Configuration";
import { project, setupMapping, setupOptions, setupScope, service } from "./test/setupFixture";

const button = (name: string) => screen.getByRole("button", { name });
const click = (name: string) => fireEvent.click(button(name));
const enter = (name: string, value: string) => fireEvent.change(screen.getByLabelText(name), { target: { value } });
const response = (data: unknown, status = 200) => new Response(JSON.stringify({ data }), { status });
const token = "private-admin-token";

function authorize(label: string, action: string) {
  const input = screen.getByLabelText(label);
  enter(label, token);
  click(action);
  expect(input).toHaveValue("");
}
function start() {
  const calls = vi.fn<typeof fetch>();
  vi.stubGlobal("fetch", calls);
  render(<Configuration />);
  click("配置与发布");
  expect(calls).not.toHaveBeenCalled();
  return calls;
}
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("configuration operations", () => {
  it("does not show a denied or late catalog response and never resends authorization", async () => {
    const calls = start();
    calls.mockResolvedValueOnce(response({ message: "private-reason" }, 401));
    authorize("项目查询令牌", "查询项目");
    await screen.findByText(/管理令牌未通过验证/);
    let finish!: (value: Response) => void;
    calls.mockImplementationOnce(() => new Promise<Response>((resolve) => { finish = resolve; }));
    authorize("项目查询令牌", "查询项目");
    click("直接输入 UUID");
    expect(calls.mock.calls[1][1]?.signal?.aborted).toBe(true);
    await act(async () => finish(response({ items: [project], next_after: "" })));
    click("选择或新建项目");
    expect(screen.queryByText("shop")).toBeNull();
    expect(document.body.innerHTML).not.toContain("private-");
    expect(calls).toHaveBeenCalledTimes(2);
  });

  it("preserves the revision, reports stale names and rejects a foreign service list", async () => {
    const calls = start();
    const projects = { items: [project], next_after: "" };
    calls.mockResolvedValueOnce(response(projects))
      .mockResolvedValueOnce(response({ message: "private-version" }, 409))
      .mockResolvedValueOnce(response({ items: [{ ...service, project_id: service.id }], next_after: "" }));
    authorize("项目查询令牌", "查询项目");
    fireEvent.click(await screen.findByRole("button", { name: "修改项目 shop 名称" }));
    enter("项目名称", "另一个名称");
    authorize("项目保存令牌", "保存项目名称");
    await screen.findByText(/配置版本已变化/);
    const [url, req] = calls.mock.calls[1];
    expect(url).toBe("/api/v1/projects/" + project.id);
    expect(req).toMatchObject({ method: "PUT", mode: "same-origin", redirect: "error",
      credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer" });
    expect(JSON.parse(String(req?.body))).toEqual({ name: "另一个名称", expected_updated_at: project.updated_at });
    click("取消");
    click("选择项目 shop");
    authorize("服务查询令牌", "查询服务");
    await screen.findByText(/无法核对目录/);
    expect(screen.queryByText("orders")).toBeNull();
    expect(document.body.innerHTML).not.toContain("private-");
  });

  it("refuses ambiguous mapping pages and edits a configured source without touching its target", async () => {
    const calls = start();
    const row = { ...setupMapping, secret_status: "configured" };
    const list = { items: [row], next_cursor: "", configuration: setupOptions };
    calls.mockResolvedValueOnce(response({ ...list, items: [row, row] }))
      .mockResolvedValueOnce(response(list))
      .mockResolvedValueOnce(response({ error: "private-message" }, 409));
    click("直接输入 UUID");
    enter("项目 ID", project.id);
    enter("服务 ID", service.id);
    enter("环境标识", setupScope.environment);
    click("确认范围");
    click("核对数据源映射");
    authorize("管理令牌", "查询当前映射");
    await screen.findByText(/无法核对映射响应/);
    expect(screen.queryByRole("button", { name: "新增映射" })).toBeNull();
    authorize("管理令牌", "查询当前映射");
    fireEvent.click(await screen.findByRole("button", { name: "修改 PROMETHEUS" }));
    expect(screen.getByLabelText("数据源根地址")).toHaveAttribute("readonly");
    authorize("映射保存令牌", "保存映射");
    await screen.findByText(/配置版本已变化/);
    expect(calls).toHaveBeenCalledTimes(3);
    expect(JSON.parse(String(calls.mock.calls[2][1]?.body))).toEqual({
      ...setupScope, public_only: true, source_type: "PROMETHEUS", expected_version: 1,
      template_ids: row.templates.map((t) => t.id), public_settings: row.public_settings,
    });
    expect(document.body.innerHTML).not.toContain("private-");
  });
});
