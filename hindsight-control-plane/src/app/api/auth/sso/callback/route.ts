import { NextRequest, NextResponse } from "next/server";

import { withBasePath } from "@/lib/base-path";
import { sessionCookieOptions } from "@/lib/auth/session";
import {
  SSO_FLOW_COOKIE,
  SSO_SESSION_COOKIE,
  SSO_SESSION_MAX_AGE_SECONDS,
  exchangeCode,
  seal,
  ssoConfig,
  unsealFlow,
} from "@/lib/auth/sso";

/** The dataplane sends the browser back here with a code once Google sign-in succeeds. */
export async function GET(request: NextRequest) {
  const config = ssoConfig();
  if (!config) {
    return NextResponse.json({ error: "SSO is not enabled" }, { status: 404 });
  }
  const params = request.nextUrl.searchParams;
  const flow = await unsealFlow(request.cookies.get(SSO_FLOW_COOKIE)?.value, config);
  const error = params.get("error");
  const code = params.get("code");

  // The state must match the one this browser started with, or the code could be an
  // attacker's injected into the victim's session (login CSRF).
  if (!flow || params.get("state") !== flow.state || error || !code) {
    const message = error
      ? `${error}: ${params.get("error_description") ?? ""}`
      : "Sign-in expired, please try again";
    return new NextResponse(`Sign-in failed — ${message}`, {
      status: 400,
      headers: { "Content-Type": "text/plain; charset=utf-8" },
    });
  }

  const session = await exchangeCode(config, code, flow.verifier);
  const response = NextResponse.redirect(new URL(withBasePath(flow.returnTo), request.url));
  const options = sessionCookieOptions(request);
  response.cookies.set({
    name: SSO_SESSION_COOKIE,
    value: await seal(session, config.sessionSecret),
    ...options,
    maxAge: SSO_SESSION_MAX_AGE_SECONDS,
  });
  response.cookies.set({ name: SSO_FLOW_COOKIE, value: "", ...options, maxAge: 0 });
  return response;
}
