// @vitest-environment node
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { chromium, errors } from "playwright-core";
import { expect, it, vi } from "vitest";
import { investigationID } from "../src/test/investigationFixture.ts";

it.each([
  [new errors.TimeoutError("private launch URL"), "launch (timeout)"],
  [new Error("private launch URL"), "launch (error)"],
] as const)("fails closed with a sanitized browser diagnostic for %s", async (error, stage) => {
  const directory = await mkdtemp(join(tmpdir(), "slow-sql-test-"));
  const argv = process.argv;
  const exitCode = process.exitCode;
  try {
    vi.resetModules();
    const launch = vi.spyOn(chromium, "launch").mockRejectedValue(error);
    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    process.argv = ["node", "slowSql.ts", directory, investigationID];
    process.exitCode = 0;
    await import("./slowSql.ts");

    expect(launch).toHaveBeenCalledExactlyOnceWith({ channel: "chrome", timeout: 30_000 });
    expect(process.exitCode).toBe(1);
    const message = "Slow SQL browser check failed at " + stage;
    expect(log).toHaveBeenCalledExactlyOnceWith(message);
    expect(await readFile(join(directory, "slow-sql-browser.error.txt"), "utf8")).toBe(message + "\n");
  } finally {
    process.argv = argv;
    process.exitCode = exitCode;
    vi.restoreAllMocks();
    await rm(directory, { recursive: true, force: true });
  }
});
