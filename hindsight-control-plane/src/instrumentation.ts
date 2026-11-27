/**
 * Next.js instrumentation file - runs exactly once at server startup.
 * https://nextjs.org/docs/app/building-your-application/optimizing/instrumentation
 */
export async function register() {
  const dataplaneUrl = process.env.HINDSIGHT_CP_DATAPLANE_API_URL || "http://localhost:8888";
  const apiKey = process.env.HINDSIGHT_CP_DATAPLANE_API_KEY || "";

  console.log(`[Control Plane] Connecting to dataplane at: ${dataplaneUrl}`);
  if (process.env.HINDSIGHT_CP_SSO_ISSUER && process.env.NEXT_RUNTIME === "nodejs") {
    const { installDataplaneAuth } = await import("@/lib/auth/dataplane-auth");
    installDataplaneAuth(dataplaneUrl);
    console.log("[Control Plane] Google SSO: dataplane calls run as the signed-in user");
  } else if (apiKey) {
    console.log("[Control Plane] Using API key authentication");
  } else {
    console.log("[Control Plane] No API key configured (public access)");
  }
}
