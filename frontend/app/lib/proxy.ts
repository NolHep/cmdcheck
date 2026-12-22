// Server-side only: reads ADMIN_SECRET. Never import from a "use client" file.
/**
 * Headers for a server-side call to the backend on behalf of a browser.
 *
 * Calls proxied through Next.js reach the backend from the frontend's address,
 * so the backend's per-IP rate limits would lump every visitor together. We
 * name the visitor (Vercel sets x-real-ip / x-forwarded-for to the real client)
 * and prove the claim with the secret both services already share; the backend
 * ignores the claim without it (backend/app/main.py `_real_ip`).
 */
export function proxyHeaders(request: Request | undefined, extra: Record<string, string> = {}): Record<string, string> {
  const headers: Record<string, string> = { "Content-Type": "application/json", ...extra };
  const secret = process.env.ADMIN_SECRET ?? "";
  const ip =
    request?.headers.get("x-real-ip")?.trim() ||
    request?.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ||
    "";
  if (secret && ip) {
    headers["x-shellhawk-client-ip"] = ip;
    headers["x-proxy-secret"] = secret;
  }
  return headers;
}
