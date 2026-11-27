/**
 * The middleware's SSO gates. Kept out of middleware.ts so that file only gains two
 * calls — it is upstream code, and a small diff there is what keeps upgrades painless.
 */
import { NextResponse, type NextRequest } from "next/server";

import { sanitizeReturnTo, withBasePath } from "@/lib/base-path";
import { SESSION_REQUIRED_HEADER, sessionCookieOptions } from "@/lib/auth/session";
import {
  SSO_SESSION_COOKIE,
  SSO_SESSION_MAX_AGE_SECONDS,
  USER_TOKEN_HEADER,
  resolveSession,
  unseal,
  type SsoConfig,
  type SsoSession,
} from "@/lib/auth/sso";

/** API routes that work without a session (the sign-in round trip itself, health). */
const PUBLIC_API_PREFIXES = ["/api/auth/sso/", "/api/health", "/api/version"];

/**
 * API routes: require a session, refresh it when due, and hand the access token to the
 * route handler in USER_TOKEN_HEADER. Any copy of that header the client sent is
 * replaced, so a browser cannot choose the token its request runs under.
 */
export async function ssoApiGate(
  request: NextRequest,
  config: SsoConfig,
  appPathname: string
): Promise<NextResponse> {
  const requestHeaders = new Headers(request.headers);
  requestHeaders.delete(USER_TOKEN_HEADER);

  if (PUBLIC_API_PREFIXES.some((prefix) => appPathname.startsWith(prefix))) {
    return NextResponse.next({ request: { headers: requestHeaders } });
  }

  const resolved = await resolveSession(request, config);
  if (!resolved) {
    const response = NextResponse.json(
      { error: "Unauthorized" },
      // Tells the browser this 401 is about its own session, so it goes to sign-in.
      { status: 401, headers: { [SESSION_REQUIRED_HEADER]: "1" } }
    );
    // Drop a dead session so the next page load starts a fresh sign-in instead of looping.
    response.cookies.set({
      name: SSO_SESSION_COOKIE,
      value: "",
      ...sessionCookieOptions(request),
      maxAge: 0,
    });
    return response;
  }

  requestHeaders.set(USER_TOKEN_HEADER, resolved.session.accessToken);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  if (resolved.sealed) {
    response.cookies.set({
      name: SSO_SESSION_COOKIE,
      value: resolved.sealed,
      ...sessionCookieOptions(request),
      maxAge: SSO_SESSION_MAX_AGE_SECONDS,
    });
  }
  return response;
}

/**
 * Pages: without a session, go straight to Google sign-in (the access-key form is not
 * used under SSO). Pages render no dataplane data server-side, so the session is only
 * checked to exist here; refreshing it is left to the API calls the page makes.
 * Returns null to let the request continue to the i18n middleware.
 */
export async function ssoPageGate(
  request: NextRequest,
  config: SsoConfig,
  appPathname: string
): Promise<NextResponse | null> {
  const session = await unseal<SsoSession>(
    request.cookies.get(SSO_SESSION_COOKIE)?.value,
    config.sessionSecret
  );
  if (session && appPathname !== "/login") return null;

  const returnTo =
    appPathname === "/login"
      ? sanitizeReturnTo(request.nextUrl.searchParams.get("returnTo"))
      : appPathname;
  if (session) {
    // Already signed in and sent to /login: continue where the link pointed.
    return NextResponse.redirect(new URL(withBasePath(returnTo), request.url));
  }
  const loginUrl = new URL(withBasePath("/api/auth/sso/login"), request.url);
  loginUrl.searchParams.set("returnTo", returnTo);
  return NextResponse.redirect(loginUrl);
}
