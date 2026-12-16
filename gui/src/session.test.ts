import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, getToken, logout, onSessionEnd, setToken } from "./api";

describe("operator session changes", () => {
  const unauthorized = vi.fn();
  let unsubscribe: () => void;

  beforeEach(() => {
    const values = new Map<string, string>();
    vi.stubGlobal("sessionStorage", {
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    });
    setToken("first");
    unsubscribe = onSessionEnd(unauthorized);
  });

  afterEach(() => {
    unsubscribe();
    unauthorized.mockClear();
    vi.unstubAllGlobals();
  });

  it.each([200, 401])("discards a late %i after a new login", async status => {
    let finish!: (reply: Response) => void;
    const pending = new Promise<Response>(resolve => { finish = resolve; });
    // Deliberately emulate a transport that still delivers after cancellation.
    const fetch = vi.fn((_url: string, _init: RequestInit) => pending);
    vi.stubGlobal("fetch", fetch);
    const request = api("/plans");
    const { headers, signal } = fetch.mock.calls[0][1];
    expect(new Headers(headers).get("X-Operator-Token")).toBe("first");
    expect(signal?.aborted).toBe(false);
    setToken("second");
    expect(signal?.aborted).toBe(true);
    finish(Response.json([], { status }));
    await expect(request).rejects.toMatchObject({ name: "AbortError" });
    expect(getToken()).toBe("second");
    expect(unauthorized).not.toHaveBeenCalled();
  });

  it("clears the rejected session and notifies the UI once", async () => {
    vi.stubGlobal("fetch", async () => Response.json({ detail: "login required" }, { status: 401 }));
    await expect(api("/plans")).rejects.toMatchObject({ status: 401 });
    await expect(api("/plans")).rejects.toMatchObject({ status: 401 });
    expect(getToken()).toBe("");
    expect(unauthorized).toHaveBeenCalledTimes(1);
  });

  it("signs out locally even if server revocation fails", async () => {
    const fetch = vi.fn(async (_url: string, _init: RequestInit) => new Response(null, { status: 503 }));
    vi.stubGlobal("fetch", fetch);
    const request = logout();
    expect(getToken()).toBe("");
    expect(unauthorized).toHaveBeenCalledTimes(1);
    expect(fetch).toHaveBeenCalledWith("/api/logout", {
      method: "POST", headers: { "X-Operator-Token": "first" }, keepalive: true,
    });
    setToken("second");
    await expect(request).rejects.toThrow("Logout was not confirmed");
    expect(getToken()).toBe("second");
  });

  it("does not treat a rejected setup or login as an expired session", async () => {
    vi.stubGlobal("fetch", async () => Response.json({ detail: "denied" }, { status: 401 }));
    for (const path of ["/setup", "/login"]) {
      await expect(api(path, {})).rejects.toMatchObject({ status: 401 });
    }
    expect(getToken()).toBe("first");
    expect(unauthorized).not.toHaveBeenCalled();
  });
});
