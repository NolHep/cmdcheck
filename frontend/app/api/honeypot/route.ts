import { NextResponse } from "next/server";
import { fetchLive } from "@/app/lib/honeypot";

// Same-origin proxy so the browser never talks to the backend directly
// (CSP connect-src 'self'). The backend response is cached for 15 s.
export const revalidate = 15;

export async function GET() {
  const live = await fetchLive();
  return NextResponse.json(live, {
    headers: { "Cache-Control": "public, max-age=15, stale-while-revalidate=30" },
  });
}
