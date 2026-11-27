/**
 * Google SSO for the control plane, through the dataplane's own OAuth server.
 *
 * The dataplane (with the google-sso-acl extension) is the authorization server; the
 * control plane is a confidential client of it, so Google settings live in one place.
 * The browser holds the dataplane's access + refresh token in one encrypted httpOnly
 * cookie. The middleware unseals it on every request, refreshes it when it is about to
 * expire, and passes the access token to route handlers in USER_TOKEN_HEADER, where
 * `installDataplaneAuth` (dataplane-auth.ts) puts it on each dataplane call. The
 * dataplane then authorizes every call as the signed-in user.
 *
 * Runs in the middleware, so only Web APIs (fetch, WebCrypto) — no Node imports.
 */
import type { NextRequest } from "next/server";

/** Encrypted {access, refresh, expiry} session. */
export const SSO_SESSION_COOKIE = "hindsight_cp_sso";
/** Short-lived PKCE verifier + state + returnTo for one sign-in round trip. */
export const SSO_FLOW_COOKIE = "hindsight_cp_sso_flow";
/** Request header carrying the user's access token from the middleware to route handlers. */
export const USER_TOKEN_HEADER = "x-hindsight-user-token";

export const SSO_FLOW_MAX_AGE_SECONDS = 10 * 60;
/** The cookie outlives the access token: the refresh token inside renews it. */
export const SSO_SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60;
/** Refresh this long before the access token expires, so in-flight calls never carry a dead one. */
const REFRESH_MARGIN_SECONDS = 120;

export interface SsoConfig {
  /** Browser-facing base URL of the dataplane (the OAuth issuer). */
  issuer: string;
  /** Server-side base URL of the dataplane, used for the token endpoint. */
  dataplaneUrl: string;
  clientId: string;
  clientSecret: string;
  redirectUri: string;
  sessionSecret: string;
}

export interface SsoSession {
  accessToken: string;
  refreshToken: string;
  /** Unix seconds. */
  expiresAt: number;
}

interface FlowState {
  verifier: string;
  state: string;
  returnTo: string;
}

interface TokenResponse {
  access_token: string;
  refresh_token: string;
  expires_in: number;
}

/** The SSO settings, or null when SSO is off (HINDSIGHT_CP_SSO_ISSUER unset). */
export function ssoConfig(): SsoConfig | null {
  const issuer = process.env.HINDSIGHT_CP_SSO_ISSUER;
  if (!issuer) return null;
  const clientSecret = process.env.HINDSIGHT_CP_SSO_CLIENT_SECRET || "";
  const redirectUri = process.env.HINDSIGHT_CP_SSO_REDIRECT_URI || "";
  const sessionSecret = process.env.HINDSIGHT_CP_SSO_SESSION_SECRET || "";
  if (!clientSecret || !redirectUri || sessionSecret.length < 32) {
    // Misconfiguration must not silently fall back to "no auth": refuse every request.
    throw new Error(
      "HINDSIGHT_CP_SSO_ISSUER is set but HINDSIGHT_CP_SSO_CLIENT_SECRET, HINDSIGHT_CP_SSO_REDIRECT_URI " +
        "or HINDSIGHT_CP_SSO_SESSION_SECRET (>= 32 chars) is missing"
    );
  }
  return {
    issuer: issuer.replace(/\/+$/, ""),
    dataplaneUrl: (process.env.HINDSIGHT_CP_DATAPLANE_API_URL || "http://localhost:8888").replace(
      /\/+$/,
      ""
    ),
    clientId: process.env.HINDSIGHT_CP_SSO_CLIENT_ID || "hindsight-control-plane",
    clientSecret,
    redirectUri,
    sessionSecret,
  };
}

// ---------------------------------------------------------------------------
// Sealed cookies (AES-GCM, key = SHA-256 of the session secret)
// ---------------------------------------------------------------------------

async function aesKey(secret: string): Promise<CryptoKey> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret));
  return crypto.subtle.importKey("raw", digest, "AES-GCM", false, ["encrypt", "decrypt"]);
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function fromBase64Url(value: string): Uint8Array {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(base64 + "=".repeat((4 - (base64.length % 4)) % 4));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export async function seal(value: unknown, secret: string): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const plaintext = new TextEncoder().encode(JSON.stringify(value));
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(secret), plaintext)
  );
  const out = new Uint8Array(iv.length + ciphertext.length);
  out.set(iv);
  out.set(ciphertext, iv.length);
  return toBase64Url(out);
}

export async function unseal<T>(sealed: string | undefined, secret: string): Promise<T | null> {
  if (!sealed) return null;
  try {
    const bytes = fromBase64Url(sealed);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: bytes.slice(0, 12) },
      await aesKey(secret),
      bytes.slice(12)
    );
    return JSON.parse(new TextDecoder().decode(plaintext)) as T;
  } catch {
    // Tampered, truncated, or sealed with a rotated secret: treat as signed out.
    return null;
  }
}

// ---------------------------------------------------------------------------
// OAuth
// ---------------------------------------------------------------------------

export async function newFlow(returnTo: string): Promise<FlowState & { challenge: string }> {
  const verifier = toBase64Url(crypto.getRandomValues(new Uint8Array(48)));
  const state = toBase64Url(crypto.getRandomValues(new Uint8Array(24)));
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return { verifier, state, returnTo, challenge: toBase64Url(new Uint8Array(digest)) };
}

export function authorizeUrl(config: SsoConfig, state: string, challenge: string): string {
  const params = new URLSearchParams({
    response_type: "code",
    client_id: config.clientId,
    redirect_uri: config.redirectUri,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state,
  });
  return `${config.issuer}/oauth/authorize?${params}`;
}

async function tokenRequest(config: SsoConfig, form: Record<string, string>): Promise<SsoSession> {
  const response = await fetch(`${config.dataplaneUrl}/oauth/token`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      ...form,
      client_id: config.clientId,
      client_secret: config.clientSecret,
    }),
    cache: "no-store",
  });
  if (!response.ok) {
    throw new Error(`Token request failed (${response.status}): ${await response.text()}`);
  }
  const body = (await response.json()) as TokenResponse;
  return {
    accessToken: body.access_token,
    refreshToken: body.refresh_token,
    expiresAt: Math.floor(Date.now() / 1000) + body.expires_in,
  };
}

export function exchangeCode(
  config: SsoConfig,
  code: string,
  verifier: string
): Promise<SsoSession> {
  return tokenRequest(config, {
    grant_type: "authorization_code",
    code,
    redirect_uri: config.redirectUri,
    code_verifier: verifier,
  });
}

/**
 * Concurrent requests from one browser all see the same expiring cookie. Sharing one
 * refresh per refresh token keeps them from racing each other into the dataplane's
 * replay detection (which tolerates a short race anyway, see runtime.refresh).
 */
const inflightRefreshes = new Map<string, Promise<SsoSession>>();

function refreshSession(config: SsoConfig, refreshToken: string): Promise<SsoSession> {
  let pending = inflightRefreshes.get(refreshToken);
  if (!pending) {
    pending = tokenRequest(config, {
      grant_type: "refresh_token",
      refresh_token: refreshToken,
    }).finally(() => {
      // Keep the result briefly so requests that read the old cookie a moment later reuse it.
      setTimeout(() => inflightRefreshes.delete(refreshToken), 30_000);
    });
    inflightRefreshes.set(refreshToken, pending);
  }
  return pending;
}

export async function revokeSession(config: SsoConfig, session: SsoSession): Promise<void> {
  await fetch(`${config.dataplaneUrl}/oauth/revoke`, {
    method: "POST",
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ token: session.refreshToken }),
    cache: "no-store",
  }).catch(() => undefined);
}

export interface ResolvedSession {
  session: SsoSession;
  /** Set when the session was refreshed: the caller must write it back to the cookie. */
  sealed: string | null;
}

/** The request's session, refreshed if it is about to expire; null when signed out. */
export async function resolveSession(
  request: NextRequest,
  config: SsoConfig
): Promise<ResolvedSession | null> {
  const session = await unseal<SsoSession>(
    request.cookies.get(SSO_SESSION_COOKIE)?.value,
    config.sessionSecret
  );
  if (!session) return null;
  const now = Math.floor(Date.now() / 1000);
  if (session.expiresAt - now > REFRESH_MARGIN_SECONDS) {
    return { session, sealed: null };
  }
  try {
    const refreshed = await refreshSession(config, session.refreshToken);
    return { session: refreshed, sealed: await seal(refreshed, config.sessionSecret) };
  } catch (error) {
    // Lost a refresh race or the dataplane blipped: the old access token is still good
    // for up to REFRESH_MARGIN_SECONDS, so keep using it rather than signing out.
    if (session.expiresAt > now) return { session, sealed: null };
    console.warn("[Control Plane] SSO session refresh failed:", error);
    return null;
  }
}

export async function sealFlow(flow: FlowState, config: SsoConfig): Promise<string> {
  return seal(flow, config.sessionSecret);
}

export async function unsealFlow(
  value: string | undefined,
  config: SsoConfig
): Promise<FlowState | null> {
  return unseal<FlowState>(value, config.sessionSecret);
}
