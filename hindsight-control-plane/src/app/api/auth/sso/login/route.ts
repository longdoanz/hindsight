import { NextRequest, NextResponse } from "next/server";

import { sanitizeReturnTo } from "@/lib/base-path";
import { sessionCookieOptions } from "@/lib/auth/session";
import {
  SSO_FLOW_COOKIE,
  SSO_FLOW_MAX_AGE_SECONDS,
  authorizeUrl,
  newFlow,
  sealFlow,
  ssoConfig,
} from "@/lib/auth/sso";

/** Start Google sign-in: send the browser to the dataplane's /oauth/authorize. */
export async function GET(request: NextRequest) {
  const config = ssoConfig();
  if (!config) {
    return NextResponse.json({ error: "SSO is not enabled" }, { status: 404 });
  }
  const flow = await newFlow(sanitizeReturnTo(request.nextUrl.searchParams.get("returnTo")));
  const response = NextResponse.redirect(authorizeUrl(config, flow.state, flow.challenge));
  response.cookies.set({
    name: SSO_FLOW_COOKIE,
    value: await sealFlow(
      { verifier: flow.verifier, state: flow.state, returnTo: flow.returnTo },
      config
    ),
    ...sessionCookieOptions(request),
    maxAge: SSO_FLOW_MAX_AGE_SECONDS,
  });
  return response;
}
