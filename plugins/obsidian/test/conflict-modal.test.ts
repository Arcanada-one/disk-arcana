import { beforeEach, describe, expect, it, vi } from "vitest";

interface FakeElement {
  tag: string;
  cls: string;
  text: string;
  children: FakeElement[];
  removed: boolean;
  listeners: Map<string, Array<() => void>>;
  empty(): void;
  createDiv(opts?: { cls?: string }): FakeElement;
  createEl(tag: string, opts?: { text?: string; cls?: string }): FakeElement;
  setText(text: string): void;
  addClass(cls: string): void;
  addEventListener(event: string, listener: () => void): void;
  remove(): void;
  click(): void;
}

function makeElement(tag: string, opts?: { text?: string; cls?: string }): FakeElement {
  const el: FakeElement = {
    tag,
    cls: opts?.cls ?? "",
    text: opts?.text ?? "",
    children: [],
    removed: false,
    listeners: new Map(),
    empty() {
      this.children = [];
    },
    createDiv(divOpts?: { cls?: string }) {
      const child = makeElement("div", divOpts);
      this.children.push(child);
      return child;
    },
    createEl(childTag: string, childOpts?: { text?: string; cls?: string }) {
      const child = makeElement(childTag, childOpts);
      this.children.push(child);
      return child;
    },
    setText(text: string) {
      this.text = text;
    },
    addClass(cls: string) {
      this.cls = this.cls ? `${this.cls} ${cls}` : cls;
    },
    addEventListener(event: string, listener: () => void) {
      const list = this.listeners.get(event) ?? [];
      list.push(listener);
      this.listeners.set(event, list);
    },
    remove() {
      this.removed = true;
    },
    click() {
      for (const listener of this.listeners.get("click") ?? []) listener();
    }
  };
  return el;
}

function findButtons(el: FakeElement, text: string): FakeElement[] {
  const out: FakeElement[] = [];
  if (el.tag === "button" && el.text === text) out.push(el);
  for (const child of el.children) out.push(...findButtons(child, text));
  return out;
}

function findByTag(el: FakeElement, tag: string): FakeElement[] {
  const out: FakeElement[] = [];
  if (el.tag === tag) out.push(el);
  for (const child of el.children) out.push(...findByTag(child, tag));
  return out;
}

const notices = vi.hoisted(() => [] as string[]);

vi.mock("obsidian", () => ({
  Notice: class {
    constructor(message: string) {
      notices.push(message);
    }
  },
  Modal: class {
    contentEl: FakeElement = makeElement("div");
    title = "";
    setTitle(title: string) {
      this.title = title;
    }
  }
}));

import { ConflictModal } from "../src/conflict-modal";
import { DaemonClient, type RequestFn } from "../src/daemon-client";

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

describe("ConflictModal per-copy targeting", () => {
  beforeEach(() => {
    notices.length = 0;
  });

  it("sends each entry's own fork_path for diff and resolve when two copies share one path", async () => {
    const olderFork = "notes/todo.sync-conflict-older";
    const newerFork = "notes/todo.sync-conflict-newer";
    const calls: Array<{ url: string; method: string; body?: string }> = [];

    const request: RequestFn = vi.fn(async (req) => {
      calls.push({ url: req.url, method: req.method ?? "GET", body: req.body as string | undefined });
      if (req.url.endsWith("/conflicts")) {
        return {
          status: 200,
          headers: {},
          text: "",
          arrayBuffer: new ArrayBuffer(0),
          json: [
            {
              id: 1,
              vault_id: "docs",
              path: "notes/todo.md",
              conflict_type: "Concurrent",
              fork_path: olderFork,
              created_at: 100
            },
            {
              id: 2,
              vault_id: "docs",
              path: "notes/todo.md",
              conflict_type: "Concurrent",
              fork_path: newerFork,
              created_at: 200
            }
          ]
        };
      }
      if (req.url.includes("/diff")) {
        const parsed = new URL(req.url);
        const requestedFork = parsed.searchParams.get("fork_path");
        return {
          status: 200,
          headers: {},
          text: "",
          arrayBuffer: new ArrayBuffer(0),
          json: {
            vault_id: "docs",
            path: "notes/todo.md",
            fork_path: requestedFork,
            local_content: "local content",
            local_error: null,
            fork_content: requestedFork === olderFork ? "older remote content" : "newer remote content",
            fork_error: null
          }
        };
      }
      return {
        status: 200,
        headers: {},
        text: "",
        arrayBuffer: new ArrayBuffer(0),
        json: { resolved: true }
      };
    });

    const client = new DaemonClient("http://127.0.0.1:9444", request);
    const modal = new ConflictModal({} as never, client, "keep-remote");
    await modal.onOpen();

    const contentEl = modal.contentEl as unknown as FakeElement;
    expect(contentEl.children).toHaveLength(2);
    const [olderRow, newerRow] = contentEl.children;

    // Click "Show diff" on the older entry, then on the newer entry.
    findButtons(olderRow, "Show diff")[0].click();
    await flushMicrotasks();
    findButtons(newerRow, "Show diff")[0].click();
    await flushMicrotasks();

    const diffCalls = calls.filter((c) => c.url.includes("/diff"));
    expect(diffCalls).toHaveLength(2);
    expect(diffCalls[0].url).toBe(
      `http://127.0.0.1:9444/conflicts/docs/notes%2Ftodo.md/diff?fork_path=${encodeURIComponent(olderFork)}`
    );
    expect(diffCalls[1].url).toBe(
      `http://127.0.0.1:9444/conflicts/docs/notes%2Ftodo.md/diff?fork_path=${encodeURIComponent(newerFork)}`
    );

    const olderRemotePre = findByTag(olderRow, "pre")[1];
    const newerRemotePre = findByTag(newerRow, "pre")[1];
    expect(olderRemotePre.text).toContain("older remote content");
    expect(newerRemotePre.text).toContain("newer remote content");

    // Click "keep-remote" on the older entry first, then on the newer entry.
    findButtons(olderRow, "keep-remote")[0].click();
    await flushMicrotasks();
    findButtons(newerRow, "keep-remote")[0].click();
    await flushMicrotasks();

    const resolveCalls = calls.filter((c) => c.method === "POST");
    expect(resolveCalls).toHaveLength(2);
    expect(resolveCalls[0]).toEqual({
      url: "http://127.0.0.1:9444/conflicts/docs/notes%2Ftodo.md",
      method: "POST",
      body: JSON.stringify({ action: "keep-remote", fork_path: olderFork })
    });
    expect(resolveCalls[1]).toEqual({
      url: "http://127.0.0.1:9444/conflicts/docs/notes%2Ftodo.md",
      method: "POST",
      body: JSON.stringify({ action: "keep-remote", fork_path: newerFork })
    });
    expect(olderRow.removed).toBe(true);
    expect(newerRow.removed).toBe(true);
  });
});
