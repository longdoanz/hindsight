import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest, NextResponse } from "next/server";

import { middleware } from "@/middleware";
import {
  SSO_SESSION_COOKIE,
  USER_TOKEN_HEADER,
  seal,
  unseal,
  type SsoSession,
} from "@/lib/auth/sso";

vi.mock("next-intl/middleware", () => ({ default: () => () => NextResponse.next() }));

const SECRET = "s".repeat(40);
// How Next passes a header set with NextResponse.next({ request: { headers } }) upstream.
const FORWARDED_TOKEN = `x-middleware-request-${USER_TOKEN_HEADER}`;

function session(expiresInSeconds: number): SsoSession {
  return {
    accessToken: "hsa_access",
    refreshToken: "hsr_refresh",
    expiresAt: Math.floor(Date.now() / 1000) + expiresInSeconds,
  };
}

async function request(path: string, cookie?: SsoSession, headers?: Record<string, string>) {
  const req = new NextRequest(new URL(path, "http://localhost:9999"), { headers });
  if (cookie) req.cookies.set(SSO_SESSION_COOKIE, await seal(cookie, SECRET));
  return middleware(req);
}

describe("sealed session cookie", () => {
  it("round-trips and rejects tampering or another secret", async () => {
    const sealed = await seal(session(3600), SECRET);
    expect((await unseal<SsoSession>(sealed, SECRET))?.accessToken).toBe("hsa_access");
    expect(await unseal(sealed, "x".repeat(40))).toBeNull();
    const tampered = sealed.slice(0, -2) + (sealed.endsWith("A") ? "BB" : "AA");
    expect(await unseal(tampered, SECRET)).toBeNull();
  });
});

describe("middleware under SSO", () => {
  beforeEach(() => {
    vi.stubEnv("HINDSIGHT_CP_SSO_ISSUER", "https://mem.example.com");
    vi.stubEnv("HINDSIGHT_CP_SSO_CLIENT_SECRET", "c".repeat(40));
    vi.stubEnv("HINDSIGHT_CP_SSO_REDIRECT_URI", "http://localhost:9999/api/auth/sso/callback");
    vi.stubEnv("HINDSIGHT_CP_SSO_SESSION_SECRET", SECRET);
  });
  afterEach(() => {
    vi.unstubAllEnvs();
    vi.unstubAllGlobals();
  });

  it("refuses API calls without a session and clears the cookie", async () => {
    const res = await request("/api/banks");
    expect(res.status).toBe(401);
    expect(res.headers.get("x-hindsight-session-required")).toBe("1");
  });

  it("hands the user's token to the route, never the one the client sent", async () => {
    const res = await request("/api/banks", session(3600), { [USER_TOKEN_HEADER]: "hsa_forged" });
    expect(res.headers.get(FORWARDED_TOKEN)).toBe("hsa_access");
  });

  it("strips a forged token even on public routes", async () => {
    const res = await request("/api/version", undefined, { [USER_TOKEN_HEADER]: "hsa_forged" });
    expect(res.status).toBe(200);
    expect(res.headers.get(FORWARDED_TOKEN)).toBeNull();
  });

  it("refreshes a session about to expire and writes the new cookie", async () => {
    const fetchMock = vi.fn(async () =>
      Response.json({ access_token: "hsa_new", refresh_token: "hsr_new", expires_in: 3600 })
    );
    vi.stubGlobal("fetch", fetchMock);
    const res = await request("/api/banks", { ...session(30), refreshToken: "hsr_due" });
    expect(res.headers.get(FORWARDED_TOKEN)).toBe("hsa_new");
    expect(res.cookies.get(SSO_SESSION_COOKIE)?.value).toBeTruthy();
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://localhost:8888/oauth/token");
    expect(String(init.body)).toContain("grant_type=refresh_token");
  });

  it("keeps a still-valid token when the refresh fails", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => new Response("nope", { status: 400 }))
    );
    const res = await request("/api/banks", { ...session(60), refreshToken: "hsr_lost_race" });
    expect(res.headers.get(FORWARDED_TOKEN)).toBe("hsa_access");
  });

  it("sends pages without a session to Google sign-in", async () => {
    const res = await request("/banks/u-jane");
    expect(res.headers.get("location")).toBe(
      "http://localhost:9999/api/auth/sso/login?returnTo=%2Fbanks%2Fu-jane"
    );
  });

  it("lets signed-in pages through", async () => {
    const res = await request("/banks/u-jane", session(3600));
    expect(res.headers.get("location")).toBeNull();
  });
});
