import { describe, expect, it, vi } from "vitest";
import { DaemonClient, normalizeLoopbackUrl } from "../src/daemon-client";

describe("normalizeLoopbackUrl", () => {
  it("accepts canonical loopback URLs", () => {
    expect(normalizeLoopbackUrl("http://127.0.0.1:9444")).toBe("http://127.0.0.1:9444");
    expect(normalizeLoopbackUrl("http://localhost:9444")).toBe("http://localhost:9444");
    expect(normalizeLoopbackUrl("http://127.0.0.2:9444")).toBe("http://127.0.0.2:9444");
  });

  it("rejects public, credentialed, and path URLs", () => {
    expect(() => normalizeLoopbackUrl("http://0.0.0.0:9444")).toThrow(/loopback/);
    expect(() => normalizeLoopbackUrl("http://127.evil.example:9444")).toThrow(/loopback/);
    expect(() => normalizeLoopbackUrl("https://127.0.0.1:9444")).toThrow(/loopback/);
    expect(() => normalizeLoopbackUrl("http://user@127.0.0.1:9444")).toThrow(/loopback/);
    expect(() => normalizeLoopbackUrl("http://127.0.0.1:9444/status")).toThrow(/path/);
  });
});

describe("DaemonClient", () => {
  it("uses share-qualified, encoded conflict paths", async () => {
    const request = vi.fn().mockResolvedValue({ status: 200, json: {} });
    const client = new DaemonClient("http://127.0.0.1:9444", request);
    await client.resolve("wiki space", "notes/a b.md", "keep-local");
    expect(request).toHaveBeenCalledWith(
      expect.objectContaining({
        url: "http://127.0.0.1:9444/conflicts/wiki%20space/notes%2Fa%20b.md",
        method: "POST",
        body: JSON.stringify({ action: "keep-local" })
      })
    );
  });

  it("sends fork_path on diff query and resolve body when provided", async () => {
    const request = vi.fn().mockResolvedValue({ status: 200, json: {} });
    const client = new DaemonClient("http://127.0.0.1:9444", request);
    await client.conflictDiff("wiki space", "notes/a b.md", "notes/a b.fork 1");
    await client.resolve("wiki space", "notes/a b.md", "keep-remote", "notes/a b.fork 1");
    expect(request).toHaveBeenNthCalledWith(
      1,
      expect.objectContaining({
        url: "http://127.0.0.1:9444/conflicts/wiki%20space/notes%2Fa%20b.md/diff?fork_path=notes%2Fa%20b.fork%201",
        method: "GET"
      })
    );
    expect(request).toHaveBeenNthCalledWith(
      2,
      expect.objectContaining({
        url: "http://127.0.0.1:9444/conflicts/wiki%20space/notes%2Fa%20b.md",
        method: "POST",
        body: JSON.stringify({ action: "keep-remote", fork_path: "notes/a b.fork 1" })
      })
    );
  });

  it("surfaces non-success status without leaking response content", async () => {
    const request = vi.fn().mockResolvedValue({ status: 409, json: { secret: "not logged" } });
    const client = new DaemonClient("http://127.0.0.1:9444", request);
    await expect(client.conflicts()).rejects.toThrow(/^Disk Arcana daemon returned HTTP 409$/);
  });

  it("includes short daemon error message when present on 409", async () => {
    const request = vi.fn().mockResolvedValue({
      status: 409,
      json: { error: "Multiple saved copies are open; pick a copy" }
    });
    const client = new DaemonClient("http://127.0.0.1:9444", request);
    await expect(client.resolve("docs", "notes/todo.md", "keep-remote")).rejects.toThrow(
      "HTTP 409: Multiple saved copies are open; pick a copy"
    );
  });

  it("falls back to HTTP status when non-2xx response.json getter throws on non-JSON body", async () => {
    const request = vi.fn().mockResolvedValue({
      status: 502,
      text: "Bad Gateway: internal trace secret",
      get json(): unknown {
        throw new SyntaxError("Unexpected token 'B'");
      }
    });
    const client = new DaemonClient("http://127.0.0.1:9444", request);
    await expect(client.resolve("docs", "notes/todo.md", "keep-remote")).rejects.toThrow(
      /^Disk Arcana daemon returned HTTP 502$/
    );
  });
});
