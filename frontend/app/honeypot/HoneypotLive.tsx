"use client";

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import WorldMap, { type Ping } from "./WorldMap";
import {
  compact,
  flag,
  GROUP_COLOR,
  GROUP_LABEL,
  KIND_LABEL,
  kindGroup,
  LiveResponseSchema,
  type HoneypotEvent,
  type KindGroup,
  type LiveResponse,
  type Snapshot,
} from "@/app/lib/honeypot";

const POLL_MS = 30_000;
const FEED_MAX = 60;
const PINGS_MAX = 40;

type FeedRow = HoneypotEvent & { id: string };

function timeOf(iso: string): string {
  return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

function ago(iso: string, now: number): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 90) return `${s}s ago`;
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

export default function HoneypotLive({ initial }: { initial: LiveResponse }) {
  const [live, setLive] = useState<LiveResponse>(initial);
  const [feed, setFeed] = useState<FeedRow[]>([]);
  const [pings, setPings] = useState<Ping[]>([]);
  const [now, setNow] = useState(() => Date.now());
  const lastT = useRef<string>("");
  const timers = useRef<ReturnType<typeof setTimeout>[]>([]);
  const seq = useRef(0);

  const snap = live.snapshot;

  const emit = useCallback((ev: HoneypotEvent) => {
    const id = `${ev.t}-${seq.current++}`;
    setFeed((f) => [{ ...ev, id }, ...f].slice(0, FEED_MAX));
    setPings((p) => [...p, { id, lat: ev.lat, lon: ev.lon, group: kindGroup(ev.kind) }].slice(-PINGS_MAX));
  }, []);

  // Play the snapshot's new events at their real relative pace (compressed to
  // fit before the next poll), so the map moves like the honeypot did.
  const schedule = useCallback(
    (s: Snapshot) => {
      const sorted = [...s.events].sort((a, b) => a.t.localeCompare(b.t));
      const first = !lastT.current;
      const fresh = first ? sorted.slice(-30) : sorted.filter((e) => e.t > lastT.current);
      if (sorted.length) lastT.current = sorted[sorted.length - 1].t;
      if (!fresh.length) return;
      if (first) {
        setFeed(fresh.slice(0, -8).reverse().map((e, i) => ({ ...e, id: `init-${i}` })));
      }
      const play = first ? fresh.slice(-8) : fresh.slice(-150);
      const t0 = new Date(play[0].t).getTime();
      const span = Math.max(1, new Date(play[play.length - 1].t).getTime() - t0);
      const budget = first ? 6_000 : POLL_MS * 1.6;
      const scale = Math.min(1, budget / span);
      for (const ev of play) {
        const delay = (new Date(ev.t).getTime() - t0) * scale;
        timers.current.push(setTimeout(() => emit(ev), delay));
      }
    },
    [emit],
  );

  useEffect(() => {
    if (snap) schedule(snap);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [snap?.generated_at]);

  useEffect(() => {
    let alive = true;
    async function poll() {
      try {
        const res = await fetch("/api/honeypot", { cache: "no-store" });
        const parsed = LiveResponseSchema.safeParse(await res.json());
        if (alive && parsed.success) {
          setLive((prev) =>
            prev.snapshot?.generated_at === parsed.data.snapshot?.generated_at && prev.status === parsed.data.status
              ? prev
              : parsed.data,
          );
        }
      } catch {
        /* keep showing the last snapshot */
      }
    }
    const poller = setInterval(poll, POLL_MS);
    const clock = setInterval(() => setNow(Date.now()), 1000);
    const pending = timers.current;
    return () => {
      alive = false;
      clearInterval(poller);
      clearInterval(clock);
      pending.forEach(clearTimeout);
    };
  }, []);

  return (
    <div className="w-full max-w-7xl mx-auto px-4 sm:px-6 py-8 sm:py-12 flex flex-col gap-6">
      <Hero live={live} now={now} />
      {!snap ? (
        <Empty status={live.status} />
      ) : (
        <>
          <Kpis s={snap} />
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_340px]">
            <section className="card p-3 sm:p-4 overflow-hidden">
              <div className="flex flex-wrap items-center justify-between gap-2 px-1 pb-2">
                <h2 className="section-label !mb-0">Where attacks come from · last {snap.window_hours} h</h2>
                <Legend />
              </div>
              <WorldMap countries={snap.countries} points={snap.points} pings={pings} />
            </section>
            <LiveFeed rows={feed} now={now} delay={snap.delay_minutes} />
          </div>
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
            <Hourly s={snap} />
            <Services s={snap} />
            <Countries s={snap} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Credentials s={snap} />
            <Commands s={snap} />
          </div>
          <div className="grid gap-4 lg:grid-cols-2">
            <Sources s={snap} />
            <div className="flex flex-col gap-4">
              <Techniques s={snap} />
              <Networks s={snap} />
            </div>
          </div>
          {snap.samples.length > 0 && <Samples s={snap} />}
        </>
      )}
      <Method delay={snap?.delay_minutes ?? 10} />
    </div>
  );
}

// ── Pieces ───────────────────────────────────────────────────────────────────

function StatusPill({ live, now }: { live: LiveResponse; now: number }) {
  const s = live.snapshot;
  const map = {
    ok: { dot: "bg-[var(--live)]", text: `Live · ${s?.delay_minutes ?? 10}-minute delay`, pulse: true },
    stale: { dot: "bg-[#fbb315]", text: `Paused · last update ${s ? ago(s.generated_at, now) : ""}`, pulse: false },
    waiting: { dot: "bg-[var(--muted)]", text: "Waiting for the sensor", pulse: false },
    disabled: { dot: "bg-[var(--muted)]", text: "Feed offline", pulse: false },
  }[live.status];
  return (
    <span className="inline-flex items-center gap-2 rounded-full border border-[var(--border)] bg-[var(--surface)] px-3 py-1 text-xs text-[var(--muted)]">
      <span className="relative flex h-2 w-2">
        {map.pulse && <span className={`absolute inline-flex h-full w-full rounded-full ${map.dot} opacity-60 animate-ping`} />}
        <span className={`relative inline-flex h-2 w-2 rounded-full ${map.dot}`} />
      </span>
      {map.text}
    </span>
  );
}

function Hero({ live, now }: { live: LiveResponse; now: number }) {
  return (
    <header className="flex flex-col gap-4">
      <div className="flex flex-wrap items-center gap-3">
        <span className="eyebrow">Honeypot · live threat feed</span>
        <StatusPill live={live} now={now} />
      </div>
      <h1 className="display text-3xl sm:text-5xl max-w-3xl">
        Watch the internet try to break in.
      </h1>
      <p className="text-[var(--muted)] max-w-2xl leading-relaxed">
        We run a decoy server that pretends to be an easy target: SSH, Telnet, VNC, RDP, databases
        and a web login. Nobody legitimate has a reason to touch it, so everything here is an attack:
        bots guessing passwords, worms installing themselves and scanners looking for the next victim.
        Commands it captures can be pasted straight into the{" "}
        <Link href="/" className="text-[var(--accent)] hover:underline">ShellHawk analyzer</Link>.
      </p>
    </header>
  );
}

function Empty({ status }: { status: LiveResponse["status"] }) {
  return (
    <div className="card p-10 text-center flex flex-col items-center gap-3">
      <div className="h-10 w-10 rounded-full border-2 border-[var(--border)] border-t-[var(--accent)] animate-spin" />
      <p className="font-semibold">{status === "disabled" ? "The live feed is offline right now." : "Waiting for the first snapshot from the sensor…"}</p>
      <p className="text-sm text-[var(--muted)] max-w-md">
        The honeypot pushes a new snapshot every minute. This page refreshes on its own.
      </p>
    </div>
  );
}

function Kpis({ s }: { s: Snapshot }) {
  const t = s.totals;
  const tiles: [string, number, string][] = [
    ["Events", t.events, `last ${s.window_hours} h`],
    ["Attackers", t.sources, "unique addresses"],
    ["Countries", t.countries, "attack origins"],
    ["Password guesses", t.login_attempts, "all services"],
    ["Break-ins", t.logins_ok, "guessed a login"],
    ["Commands run", t.commands, "after breaking in"],
    ["Malware pulls", t.downloads, "files fetched"],
  ];
  return (
    <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
      {tiles.map(([label, v, sub]) => (
        <div key={label} className="card px-4 py-3">
          <div className="text-[11px] uppercase tracking-wider text-[var(--muted)]">{label}</div>
          <div className="display text-2xl tabular-nums mt-1" title={v.toLocaleString()}>{compact(v)}</div>
          <div className="text-[11px] text-[var(--muted)]">{sub}</div>
        </div>
      ))}
    </div>
  );
}

function Dot({ group }: { group: KindGroup }) {
  return <span className="inline-block h-2 w-2 rounded-full shrink-0" style={{ background: GROUP_COLOR[group] }} />;
}

function Legend() {
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] text-[var(--muted)]">
      {(Object.keys(GROUP_LABEL) as KindGroup[]).map((g) => (
        <span key={g} className="inline-flex items-center gap-1.5"><Dot group={g} />{GROUP_LABEL[g]}</span>
      ))}
    </div>
  );
}

function LiveFeed({ rows, now, delay }: { rows: FeedRow[]; now: number; delay: number }) {
  return (
    // On large screens the feed takes the map's height (absolute inner box), never the other way round.
    <section className="relative min-h-[340px]">
      <div className="card flex flex-col absolute inset-0">
      <div className="flex items-center justify-between px-4 pt-3 pb-2 border-b border-[var(--border-subtle)]">
        <h2 className="section-label !mb-0">Live attacks</h2>
        <span className="text-[10px] text-[var(--muted)]">times are real, shown {delay} min late</span>
      </div>
      <ol className="flex-1 overflow-y-auto divide-y divide-[var(--border-subtle)]" aria-live="polite">
        {rows.length === 0 && <li className="px-4 py-6 text-sm text-[var(--muted)]">Listening…</li>}
        {rows.map((r) => {
          const g = kindGroup(r.kind);
          return (
            <li key={r.id} className="hp-row px-4 py-2 grid grid-cols-[auto_1fr_auto] items-center gap-x-3 text-xs">
              <Dot group={g} />
              <div className="min-w-0">
                <div className="flex items-center gap-1.5 min-w-0">
                  <span aria-hidden>{flag(r.cc)}</span>
                  <span className="font-mono truncate text-[var(--foreground)]">{r.src}</span>
                </div>
                <div className="text-[var(--muted)]">
                  {KIND_LABEL[r.kind]} on <span className="uppercase tracking-wide">{r.svc}</span>
                </div>
              </div>
              <time className="text-[var(--muted)] tabular-nums text-right" dateTime={r.t} title={ago(r.t, now)}>
                {timeOf(r.t)}
              </time>
            </li>
          );
        })}
      </ol>
      </div>
    </section>
  );
}

function Hourly({ s }: { s: Snapshot }) {
  const [hover, setHover] = useState<number | null>(null);
  // Hour labels use the viewer's time zone, which the server doesn't know: draw them after hydration.
  const [mounted, setMounted] = useState(false);
  useEffect(() => setMounted(true), []);
  const data = s.hourly.slice(-24);
  const max = Math.max(1, ...data.map((d) => d.n));
  const W = 480, H = 110, gap = 4;
  const bw = (W - gap * (data.length - 1)) / Math.max(1, data.length);
  const h = hover !== null ? data[hover] : null;
  return (
    <section className="card p-4">
      <div className="flex items-baseline justify-between">
        <h2 className="section-label">Activity per hour</h2>
        <span className="text-xs text-[var(--muted)] tabular-nums">
          {h ? `${new Date(h.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })} · ${h.n.toLocaleString()} events` : `peak ${compact(max)}/h`}
        </span>
      </div>
      <svg viewBox={`0 0 ${W} ${H + 16}`} className="w-full h-auto" onMouseLeave={() => setHover(null)}
        role="img" aria-label="Events per hour, last 24 hours">
        <line x1={0} x2={W} y1={H} y2={H} stroke="var(--border)" />
        {data.map((d, i) => {
          const bh = Math.max(4, (d.n / max) * (H - 6));
          const x = i * (bw + gap);
          return (
            <g key={d.t} onMouseEnter={() => setHover(i)}>
              <rect x={x - gap / 2} y={0} width={bw + gap} height={H} fill="transparent" />
              <path
                d={`M${x},${H} v${-(bh - 3)} q0,-3 3,-3 h${bw - 6} q3,0 3,3 v${bh - 3} z`}
                fill={hover === i ? "#6aabf1" : "#338ced"}
              />
            </g>
          );
        })}
        {data.map((d, i) =>
          mounted && i % 6 === 0 ? (
            <text key={`l${d.t}`} x={i * (bw + gap)} y={H + 13} fontSize={10} fill="var(--muted)">
              {new Date(d.t).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}
            </text>
          ) : null,
        )}
      </svg>
    </section>
  );
}

function BarList({ rows }: { rows: { key: string; label: React.ReactNode; n: number; sub?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.n));
  return (
    <ul className="flex flex-col gap-2">
      {rows.map((r) => (
        <li key={r.key} className="text-xs">
          <div className="flex items-baseline justify-between gap-3">
            <span className="truncate">{r.label}</span>
            <span className="tabular-nums text-[var(--muted)] shrink-0">
              {r.n.toLocaleString()}{r.sub ? <span className="ml-1 opacity-70">{r.sub}</span> : null}
            </span>
          </div>
          <div className="mt-1 h-1.5 rounded-full bg-[var(--border-subtle)] overflow-hidden">
            <div className="h-full rounded-full bg-[#338ced]" style={{ width: `${Math.max(1.5, (r.n / max) * 100)}%` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

function Services({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Most attacked services</h2>
      <BarList rows={s.services.slice(0, 8).map((x) => ({ key: x.name, label: <span className="uppercase tracking-wide">{x.name}</span>, n: x.n }))} />
    </section>
  );
}

function Countries({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Top origin countries</h2>
      <BarList
        rows={s.countries.slice(0, 8).map((c) => ({
          key: c.cc,
          label: <span>{flag(c.cc)} {c.name || c.cc}</span>,
          n: c.n,
          sub: `· ${c.sources} IP${c.sources === 1 ? "" : "s"}`,
        }))}
      />
    </section>
  );
}

function Credentials({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Passwords bots try</h2>
      {s.credentials.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">Nothing shared by enough attackers yet.</p>
      ) : (
        <table className="w-full text-xs">
          <thead className="text-[var(--muted)] text-left">
            <tr><th className="font-medium pb-2">Username</th><th className="font-medium pb-2">Password</th><th className="font-medium pb-2 text-right">Tries</th><th className="font-medium pb-2 text-right">Attackers</th></tr>
          </thead>
          <tbody className="font-mono">
            {s.credentials.slice(0, 12).map((c) => (
              <tr key={`${c.u}:${c.p}`} className="border-t border-[var(--border-subtle)]">
                <td className="py-1.5 pr-2 truncate max-w-[8rem]">{c.u || <em className="text-[var(--muted)]">(empty)</em>}</td>
                <td className="py-1.5 pr-2 truncate max-w-[10rem] text-[var(--accent)]">{c.p || <em className="text-[var(--muted)]">(empty)</em>}</td>
                <td className="py-1.5 text-right tabular-nums">{c.n.toLocaleString()}</td>
                <td className="py-1.5 text-right tabular-nums text-[var(--muted)]">{c.sources}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="mt-3 text-[11px] text-[var(--muted)]">If one of these protects something of yours, change it today.</p>
    </section>
  );
}

function Commands({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">What attackers run after breaking in</h2>
      {s.commands.length === 0 ? (
        <p className="text-sm text-[var(--muted)]">Nothing shared by enough attackers yet.</p>
      ) : (
        <ul className="flex flex-col gap-2">
          {s.commands.slice(0, 10).map((c) => (
            <li key={c.cmd} className="group flex items-start gap-2">
              <code className="flex-1 min-w-0 rounded-md bg-[var(--background)] border border-[var(--border-subtle)] px-2.5 py-1.5 text-[11px] break-all">
                {c.cmd}
              </code>
              <div className="flex flex-col items-end gap-1 shrink-0">
                <span className="text-[10px] text-[var(--muted)] tabular-nums">{c.n.toLocaleString()}× · {c.sources} IPs</span>
                <Link
                  href={`/?cmd=${encodeURIComponent(c.cmd)}`}
                  className="text-[11px] text-[var(--accent)] hover:underline"
                  title="Open in the ShellHawk analyzer"
                >
                  Analyze →
                </Link>
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Sources({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Busiest attackers</h2>
      <table className="w-full text-xs">
        <thead className="text-[var(--muted)] text-left">
          <tr><th className="font-medium pb-2">Source</th><th className="font-medium pb-2">Note</th><th className="font-medium pb-2 text-right">Events</th></tr>
        </thead>
        <tbody>
          {s.sources.slice(0, 12).map((x) => (
            <tr key={x.src} className="border-t border-[var(--border-subtle)]">
              <td className="py-1.5 pr-2 font-mono whitespace-nowrap">{flag(x.cc)} {x.src}</td>
              <td className="py-1.5 pr-2 text-[var(--muted)]">
                {x.listed ? (
                  <span className="rounded border border-[#eb6263]/40 bg-[#eb6263]/10 px-1.5 py-0.5 text-[10px] text-[#eb6263]">on public blocklists</span>
                ) : (x.hosts ?? 1) > 1 ? `${x.hosts} hosts in this range` : "masked"}
              </td>
              <td className="py-1.5 text-right tabular-nums">{x.n.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p className="mt-3 text-[11px] text-[var(--muted)]">
        Addresses already on public blocklists are shown in full. The rest are masked, because many
        attackers are hijacked home routers and cameras whose owners have no idea.
      </p>
    </section>
  );
}

function Techniques({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">MITRE ATT&amp;CK techniques seen</h2>
      <div className="flex flex-wrap gap-2">
        {s.techniques.map((t) => (
          <a
            key={t.id}
            href={`https://attack.mitre.org/techniques/${t.id.replace(".", "/")}/`}
            target="_blank"
            rel="noopener noreferrer"
            className="chip"
            title={`${t.n.toLocaleString()} events`}
          >
            <span className="font-mono text-[var(--accent)]">{t.id}</span>
            <span>{t.name}</span>
          </a>
        ))}
      </div>
    </section>
  );
}

function Networks({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Networks they attack from</h2>
      <BarList rows={s.networks.slice(0, 6).map((x) => ({ key: String(x.asn), label: <span><span className="font-mono text-[var(--muted)]">AS{x.asn}</span> {x.org}</span>, n: x.n }))} />
    </section>
  );
}

function Samples({ s }: { s: Snapshot }) {
  return (
    <section className="card p-4">
      <h2 className="section-label">Malware they tried to install</h2>
      <ul className="flex flex-col gap-1.5 text-xs">
        {s.samples.map((x) => (
          <li key={x.sha256} className="flex flex-wrap items-center gap-2">
            <span className="chip !py-0.5">{x.label}</span>
            <span className="text-[var(--muted)]">{x.kind}</span>
            <code className="font-mono break-all text-[11px] text-[var(--muted)]">{x.sha256}</code>
          </li>
        ))}
      </ul>
    </section>
  );
}

function Method({ delay }: { delay: number }) {
  const items = useMemo(
    () => [
      `Shown ${delay} minutes late, and only as a summary: no data reaches this page faster.`,
      "Only the attacker's side is published: never the honeypot's address, hostname or location.",
      "Passwords and commands appear only after several different attackers have used them.",
      "Locations come from GeoIP and are approximate: city level at best.",
    ],
    [delay],
  );
  return (
    <section className="card p-5 grid gap-4 md:grid-cols-[220px_1fr]">
      <div>
        <h2 className="display text-lg">How this works</h2>
        <p className="text-xs text-[var(--muted)] mt-1">Research honeypot, fed by a private SIEM.</p>
      </div>
      <ul className="grid gap-2 sm:grid-cols-2 text-sm text-[var(--muted)]">
        {items.map((t) => (
          <li key={t} className="flex gap-2"><span className="text-[var(--accent)]">▸</span><span>{t}</span></li>
        ))}
      </ul>
    </section>
  );
}
