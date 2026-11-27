/**
 * Under SSO, every dataplane call made while handling a request carries that request's
 * user token instead of the shared HINDSIGHT_CP_DATAPLANE_API_KEY.
 *
 * The ~80 route handlers reach the dataplane through module-level clients
 * (hindsight-client.ts) built once with static headers. Rewriting each of them to pass a
 * per-request token would touch every route, so instead `fetch` is wrapped once at
 * startup: a call to the dataplane URL gets the token the middleware put in
 * USER_TOKEN_HEADER, read through Next's request-scoped `headers()`.
 *
 * Fails closed: a dataplane call with no user token in scope goes out with no
 * Authorization at all (the shared key is never used under SSO), so the dataplane
 * answers 401 rather than acting as some service identity.
 */
import { USER_TOKEN_HEADER } from "./sso";

let installed = false;

async function currentUserToken(): Promise<string | null> {
  try {
    const { headers } = await import("next/headers");
    return (await headers()).get(USER_TOKEN_HEADER);
  } catch {
    // Outside a request scope (startup, background work): no user.
    return null;
  }
}

export function installDataplaneAuth(dataplaneUrl: string): void {
  if (installed) return;
  installed = true;
  const base = dataplaneUrl.replace(/\/+$/, "");
  const originalFetch = globalThis.fetch;

  globalThis.fetch = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    // The OAuth endpoints authenticate the client itself (secret in the form body).
    if (!url.startsWith(base) || url.startsWith(`${base}/oauth/`)) {
      return originalFetch(input, init);
    }
    const token = await currentUserToken();
    const headers = new Headers(
      init?.headers ?? (input instanceof Request ? input.headers : undefined)
    );
    headers.delete("authorization");
    if (token) headers.set("authorization", `Bearer ${token}`);
    if (input instanceof Request) {
      return originalFetch(new Request(input, { ...init, headers }));
    }
    return originalFetch(input, { ...init, headers });
  };
}
