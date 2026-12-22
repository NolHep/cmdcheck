import { NextResponse } from "next/server";
import { z } from "zod";
import { backendUrl } from "@/app/lib/api";
import { proxyHeaders } from "@/app/lib/proxy";

/**
 * Same-origin gateway for the few backend calls browsers make directly.
 *
 * The site's CSP (connect-src 'self') keeps browsers from talking to the
 * backend's own origin, so pages call /api/backend/<path> instead. Only the
 * routes listed here pass, each with a schema; the visitor's IP is forwarded so
 * the backend's per-IP rate limits still apply per visitor.
 */

const email = z.string().trim().min(3).max(254);
const password = z.string().min(1).max(128);

const POST_ROUTES: Record<string, z.ZodType> = {
  "auth/register": z.object({ email, password: z.string().min(8).max(128) }),
  "auth/verify": z.object({ email, password }),
  "auth/resend-verification": z.object({ email, password }),
  "auth/forgot-password": z.object({ email }),
  "auth/reset-password": z.object({ token: z.string().min(1).max(512), password: z.string().min(8).max(128) }),
};

const GET_ROUTES: Record<string, z.ZodType<Record<string, string>>> = {
  search: z.object({ q: z.string().trim().min(2).max(500), limit: z.string().regex(/^\d{1,2}$/).optional() }),
  recent: z.object({ limit: z.string().regex(/^\d{1,3}$/).optional() }),
};

type Ctx = { params: Promise<{ path: string[] }> };

function notFound() {
  return NextResponse.json({ code: "not_found", detail: "Unknown endpoint" }, { status: 404 });
}

async function relay(res: Response): Promise<NextResponse> {
  const body = await res.text();
  return new NextResponse(body, {
    status: res.status,
    headers: { "Content-Type": res.headers.get("content-type") ?? "application/json", "Cache-Control": "no-store" },
  });
}

function unavailable() {
  return NextResponse.json({ code: "backend_unavailable", detail: "Service temporarily unavailable" }, { status: 502 });
}

export async function POST(request: Request, { params }: Ctx): Promise<NextResponse> {
  const path = (await params).path.join("/");
  const schema = POST_ROUTES[path];
  if (!schema) return notFound();
  const parsed = schema.safeParse(await request.json().catch(() => null));
  if (!parsed.success) {
    return NextResponse.json({ code: "invalid_input", detail: "Check the form and try again" }, { status: 400 });
  }
  try {
    const res = await fetch(`${backendUrl()}/${path}`, {
      method: "POST",
      headers: proxyHeaders(request),
      body: JSON.stringify(parsed.data),
      cache: "no-store",
    });
    return relay(res);
  } catch {
    return unavailable();
  }
}

export async function GET(request: Request, { params }: Ctx): Promise<NextResponse> {
  const path = (await params).path.join("/");
  const schema = GET_ROUTES[path];
  if (!schema) return notFound();
  const query = Object.fromEntries(new URL(request.url).searchParams);
  const parsed = schema.safeParse(query);
  if (!parsed.success) {
    return NextResponse.json({ code: "invalid_input", detail: "Invalid query" }, { status: 400 });
  }
  try {
    const res = await fetch(`${backendUrl()}/${path}?${new URLSearchParams(parsed.data)}`, {
      headers: proxyHeaders(request),
      cache: "no-store",
    });
    return relay(res);
  } catch {
    return unavailable();
  }
}
