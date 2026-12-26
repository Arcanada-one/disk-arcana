import type { RequestUrlParam, RequestUrlResponse } from "obsidian";
import type {
  ConflictAction,
  ConflictDiff,
  ConflictItem,
  StatusResponse
} from "./contracts";

export type RequestFn = (request: RequestUrlParam) => Promise<RequestUrlResponse>;

export function normalizeLoopbackUrl(raw: string): string {
  const url = new URL(raw);
  const loopback = isLoopbackHostname(url.hostname);
  if (url.protocol !== "http:" || !loopback || url.username || url.password) {
    throw new Error("Daemon URL must be an unauthenticated HTTP loopback address");
  }
  if (url.pathname !== "/" || url.search || url.hash) {
    throw new Error("Daemon URL must not include a path, query, or fragment");
  }
  return url.origin;
}

function isLoopbackHostname(hostname: string): boolean {
  if (hostname === "localhost" || hostname === "::1" || hostname === "[::1]") return true;
  const octets = hostname.split(".");
  return (
    octets.length === 4 &&
    octets[0] === "127" &&
    octets.every((octet) => /^\d{1,3}$/.test(octet) && Number(octet) <= 255)
  );
}

export class DaemonClient {
  private readonly baseUrl: string;

  constructor(baseUrl: string, private readonly request: RequestFn) {
    this.baseUrl = normalizeLoopbackUrl(baseUrl);
  }

  status(): Promise<StatusResponse> {
    return this.json<StatusResponse>("GET", "/status");
  }

  conflicts(): Promise<ConflictItem[]> {
    return this.json<ConflictItem[]>("GET", "/conflicts");
  }

  conflictDiff(vaultId: string, path: string, forkPath?: string | null): Promise<ConflictDiff> {
    const query = forkPath ? `?fork_path=${encodeURIComponent(forkPath)}` : "";
    return this.json<ConflictDiff>(
      "GET",
      `/conflicts/${encodeURIComponent(vaultId)}/${encodeURIComponent(path)}/diff${query}`
    );
  }

  async resolve(
    vaultId: string,
    path: string,
    action: ConflictAction,
    forkPath?: string | null
  ): Promise<void> {
    const payload = forkPath ? { action, fork_path: forkPath } : { action };
    await this.json(
      "POST",
      `/conflicts/${encodeURIComponent(vaultId)}/${encodeURIComponent(path)}`,
      payload
    );
  }

  async sync(): Promise<void> {
    await this.json("POST", "/sync");
  }

  async reloadConfig(): Promise<void> {
    await this.json("POST", "/config/reload");
  }

  private async json<T>(method: "GET" | "POST", path: string, body?: unknown): Promise<T> {
    const response = await this.request({
      url: `${this.baseUrl}${path}`,
      method,
      contentType: body === undefined ? undefined : "application/json",
      body: body === undefined ? undefined : JSON.stringify(body),
      throw: false
    });
    if (response.status < 200 || response.status >= 300) {
      const detail = safeExtractDaemonError(response);
      throw new Error(
        detail
          ? `Disk Arcana daemon returned HTTP ${response.status}: ${detail}`
          : `Disk Arcana daemon returned HTTP ${response.status}`
      );
    }
    return response.json;
  }
}

function safeExtractDaemonError(response: RequestUrlResponse): string | null {
  try {
    return extractDaemonError(response.json);
  } catch {
    return null;
  }
}

function extractDaemonError(payload: unknown): string | null {
  if (typeof payload !== "object" || payload === null) return null;
  if ("error" in payload && typeof payload.error === "string" && payload.error.trim().length > 0) {
    return payload.error.trim();
  }
  if ("reason" in payload && typeof payload.reason === "string" && payload.reason.trim().length > 0) {
    return payload.reason.trim();
  }
  return null;
}
