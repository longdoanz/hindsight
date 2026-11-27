import { NextRequest, NextResponse } from "next/server";

import { ACCESS_KEY_COOKIE, sessionCookieOptions } from "@/lib/auth/session";
import { ssoConfig } from "@/lib/auth/sso";
import { POST as ssoLogout } from "../sso/logout/route";

export async function POST(request: NextRequest) {
  if (ssoConfig()) return ssoLogout(request);
  const response = NextResponse.json({ success: true });

  response.cookies.set({
    name: ACCESS_KEY_COOKIE,
    value: "",
    ...sessionCookieOptions(request),
    maxAge: 0,
  });

  return response;
}
