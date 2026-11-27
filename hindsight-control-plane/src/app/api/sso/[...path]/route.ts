import { NextRequest, NextResponse } from "next/server";

import { DATAPLANE_URL } from "@/lib/hindsight-client";

/**
 * Proxies /api/sso/* to the dataplane's /ext/sso/* (the google-sso-acl extension's
 * account and grant API). Authorization is added by the dataplane-auth fetch wrapper,
 * so every call runs as the signed-in user and the dataplane decides what is allowed.
 */
async function proxy(request: NextRequest, { params }: { params: Promise<{ path: string[] }> }) {
  const { path } = await params;
  const target = new URL(`${DATAPLANE_URL}/ext/sso/${path.map(encodeURIComponent).join("/")}`);
  target.search = request.nextUrl.search;
  const hasBody = request.method !== "GET" && request.method !== "DELETE";
  const upstream = await fetch(target, {
    method: request.method,
    headers: hasBody ? { "Content-Type": "application/json" } : undefined,
    body: hasBody ? await request.text() : undefined,
    cache: "no-store",
  });
  if (upstream.status === 204) return new NextResponse(null, { status: 204 });
  return new NextResponse(await upstream.text(), {
    status: upstream.status,
    headers: { "Content-Type": upstream.headers.get("content-type") ?? "application/json" },
  });
}

export const GET = proxy;
export const POST = proxy;
export const PUT = proxy;
export const PATCH = proxy;
export const DELETE = proxy;
