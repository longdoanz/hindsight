import { NextRequest, NextResponse } from "next/server";

import { sessionCookieOptions } from "@/lib/auth/session";
import {
  SSO_SESSION_COOKIE,
  revokeSession,
  ssoConfig,
  unseal,
  type SsoSession,
} from "@/lib/auth/sso";

/** Revoke the session at the dataplane and clear the cookie. */
export async function POST(request: NextRequest) {
  const config = ssoConfig();
  const response = NextResponse.json({ success: true });
  if (config) {
    const session = await unseal<SsoSession>(
      request.cookies.get(SSO_SESSION_COOKIE)?.value,
      config.sessionSecret
    );
    if (session) await revokeSession(config, session);
  }
  response.cookies.set({
    name: SSO_SESSION_COOKIE,
    value: "",
    ...sessionCookieOptions(request),
    maxAge: 0,
  });
  return response;
}
