import { z } from "zod";
import { backendUrl } from "@/app/lib/api";

/**
 * Live honeypot feed. The backend serves the latest signed snapshot pushed by
 * the honeypot's SIEM (see backend/app/honeypot_feed.py). Everything in it is
 * already aggregated and scrubbed: attacker sources only, delayed, no
 * destination or sensor details.
 */

const n = z.number().int().nonnegative();

export const EventKind = z.enum(["connect", "login_fail", "login_ok", "command", "download", "probe", "exploit"]);

export const HoneypotEventSchema = z.object({
  t: z.string(),
  src: z.string(),
  cc: z.string(),
  lat: z.number(),
  lon: z.number(),
  svc: z.string(),
  kind: EventKind,
});

export const SnapshotSchema = z.object({
  v: z.literal(1),
  generated_at: z.string(),
  window_end: z.string(),
  window_hours: z.number(),
  delay_minutes: z.number(),
  totals: z.object({
    events: n, sources: n, countries: n, login_attempts: n, logins_ok: n, commands: n, downloads: n,
  }),
  hourly: z.array(z.object({ t: z.string(), n })),
  services: z.array(z.object({ name: z.string(), n })),
  countries: z.array(z.object({ cc: z.string(), name: z.string(), n, sources: n })),
  points: z.array(z.object({ lat: z.number(), lon: z.number(), n })),
  networks: z.array(z.object({ asn: z.number(), org: z.string(), n })),
  credentials: z.array(z.object({ u: z.string(), p: z.string(), n, sources: n })),
  commands: z.array(z.object({ cmd: z.string(), n, sources: n })),
  techniques: z.array(z.object({ id: z.string(), name: z.string(), n })),
  samples: z.array(z.object({ sha256: z.string(), kind: z.string(), label: z.string(), first_seen: z.string() })),
  sources: z.array(z.object({ src: z.string(), cc: z.string(), n, hosts: n.optional(), listed: z.boolean() })),
  events: z.array(HoneypotEventSchema),
});

export const LiveResponseSchema = z.object({
  status: z.enum(["ok", "stale", "waiting", "disabled"]),
  snapshot: SnapshotSchema.optional(),
});

export type Snapshot = z.infer<typeof SnapshotSchema>;
export type HoneypotEvent = z.infer<typeof HoneypotEventSchema>;
export type LiveResponse = z.infer<typeof LiveResponseSchema>;

/** Server-side fetch of the live feed (cached for 15 s across requests). */
export async function fetchLive(): Promise<LiveResponse> {
  try {
    const res = await fetch(`${backendUrl()}/honeypot/live`, { next: { revalidate: 15 } });
    if (!res.ok) return { status: "waiting" };
    const parsed = LiveResponseSchema.safeParse(await res.json());
    return parsed.success ? parsed.data : { status: "waiting" };
  } catch {
    return { status: "waiting" };
  }
}

/** Three identity groups (dataviz rule: at most three hues on a scatter/map). */
export type KindGroup = "attempt" | "breakin" | "payload";

export function kindGroup(kind: HoneypotEvent["kind"]): KindGroup {
  if (kind === "login_ok" || kind === "command") return "breakin";
  if (kind === "download" || kind === "exploit") return "payload";
  return "attempt";
}

export const GROUP_COLOR: Record<KindGroup, string> = {
  attempt: "#338ced",
  breakin: "#e76624",
  payload: "#00a888",
};

export const GROUP_LABEL: Record<KindGroup, string> = {
  attempt: "Scan or password guess",
  breakin: "Logged in / ran a command",
  payload: "Malware download or exploit",
};

export const KIND_LABEL: Record<HoneypotEvent["kind"], string> = {
  connect: "connected",
  login_fail: "password guess",
  login_ok: "logged in",
  command: "ran a command",
  download: "pulled malware",
  probe: "probed",
  exploit: "exploit attempt",
};

export function flag(cc: string): string {
  if (!/^[A-Z]{2}$/.test(cc)) return "🏳️";
  return String.fromCodePoint(...[...cc].map((c) => 0x1f1a5 + c.charCodeAt(0)));
}

export function compact(v: number): string {
  return new Intl.NumberFormat("en", { notation: v >= 10000 ? "compact" : "standard", maximumFractionDigits: 1 }).format(v);
}
