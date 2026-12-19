import Link from "next/link";
import { auth } from "@/auth";
import HomeContent from "@/app/components/HomeContent";
import AnalysisTicker from "@/app/components/AnalysisTicker";
import { backendUrl } from "@/app/lib/api";
import { compact, fetchLive, flag } from "@/app/lib/honeypot";

async function getUserWorkspaces(email: string): Promise<{ id: string; name: string }[]> {
  try {
    const res = await fetch(
      `${backendUrl()}/workspaces/mine?email=${encodeURIComponent(email)}`,
      { cache: "no-store" },
    );
    if (!res.ok) return [];
    const data = await res.json();
    return data.map((w: { id: string; name: string }) => ({ id: w.id, name: w.name }));
  } catch {
    return [];
  }
}

async function getAnalysisCount(): Promise<number> {
  try {
    const res = await fetch(`${backendUrl()}/stats/count`, { next: { revalidate: 60 } });
    if (!res.ok) return 0;
    const data = await res.json();
    return data.count ?? 0;
  } catch {
    return 0;
  }
}

const FEATURES: { title: string; body: string; tag: string }[] = [
  { tag: "decode", title: "Peels every layer", body: "Base64, UTF-16LE, gzip, char codes and string tricks, decoded recursively until the real payload shows." },
  { tag: "lolbas", title: "Knows the living-off-the-land tricks", body: "Matches LOLBAS, GTFOBins and LOLDrivers by argument similarity, so light obfuscation doesn't hide a known abuse." },
  { tag: "att&ck", title: "Maps to MITRE ATT&CK", body: "Every finding is tagged with techniques and tactics, with parent-process plausibility scoring." },
  { tag: "share", title: "One permalink per command", body: "The same command always gets the same link. Paste it in a ticket and everyone sees the same analysis." },
];

export default async function HomePage({
  searchParams,
}: {
  searchParams: Promise<{ cmd?: string | string[] }>;
}) {
  const session = await auth();
  const loggedIn = !!session?.user;
  const params = await searchParams;
  const initialCommand = (typeof params.cmd === "string" ? params.cmd : "").slice(0, 8000);
  const [workspaces, analysisCount, live] = await Promise.all([
    loggedIn && session.user?.email ? getUserWorkspaces(session.user.email) : Promise.resolve([]),
    getAnalysisCount(),
    fetchLive(),
  ]);
  const snap = live.status === "ok" || live.status === "stale" ? live.snapshot : undefined;

  return (
    <div className="w-full max-w-6xl mx-auto px-4 sm:px-6 pt-12 sm:pt-16 flex flex-col gap-14">
      <section className="grid gap-10 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)] items-start">
        <div className="flex flex-col gap-5 lg:pt-6">
          <span className="eyebrow">Command-line analyzer for incident responders</span>
          <h1 className="display text-4xl sm:text-6xl">
            Read hostile command lines <span className="text-gradient">like a hawk.</span>
          </h1>
          <p className="text-[var(--muted)] text-base sm:text-lg leading-relaxed max-w-xl">
            Paste the suspicious command from your alert. ShellHawk decodes it, explains what it does,
            matches it against known abuse patterns and gives you a link to share. Free, no account needed.
          </p>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-sm text-[var(--muted)]">
            {analysisCount > 0 && (
              <span className="tabular-nums">
                <AnalysisTicker count={analysisCount} /> commands analyzed
              </span>
            )}
            <Link href="/honeypot" className="inline-flex items-center gap-2 hover:text-[var(--foreground)] transition-colors">
              <span className="relative flex h-2 w-2">
                <span className="absolute inline-flex h-full w-full rounded-full bg-[var(--live)] opacity-60 animate-ping" />
                <span className="relative inline-flex h-2 w-2 rounded-full bg-[var(--live)]" />
              </span>
              {snap ? `${compact(snap.totals.events)} attacks on our honeypot today` : "Live honeypot feed"} →
            </Link>
          </div>
        </div>
        <div className="card p-4 sm:p-5 shadow-[0_0_0_1px_rgba(46,230,197,0.06),0_30px_80px_-30px_rgba(46,230,197,0.25)]">
          <HomeContent loggedIn={loggedIn} workspaces={workspaces} initialCommand={initialCommand} />
        </div>
      </section>

      <section className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        {FEATURES.map((f) => (
          <div key={f.tag} className="card card-hover p-5 flex flex-col gap-2">
            <span className="font-mono text-[11px] text-[var(--accent)]">{f.tag}</span>
            <h2 className="display text-lg">{f.title}</h2>
            <p className="text-sm text-[var(--muted)] leading-relaxed">{f.body}</p>
          </div>
        ))}
      </section>

      <section className="card overflow-hidden">
        <div className="grid lg:grid-cols-[1.1fr_1fr]">
          <div className="p-6 sm:p-8 flex flex-col gap-4">
            <span className="eyebrow">From our honeypot, right now</span>
            <h2 className="display text-2xl sm:text-3xl">An exposed server gets attacked every few seconds.</h2>
            <p className="text-sm text-[var(--muted)] leading-relaxed max-w-lg">
              We run a decoy that looks like an easy target and publish what hits it: where the attacks
              come from, the passwords bots guess and the commands they run once inside. Every command
              can be opened in the analyzer with one click.
            </p>
            {snap && (
              <dl className="grid grid-cols-3 gap-3 max-w-md">
                {([
                  ["Attackers", snap.totals.sources],
                  ["Countries", snap.totals.countries],
                  ["Break-ins", snap.totals.logins_ok],
                ] as const).map(([k, v]) => (
                  <div key={k} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--background)] px-3 py-2">
                    <dt className="text-[10px] uppercase tracking-wider text-[var(--muted)]">{k}</dt>
                    <dd className="display text-xl tabular-nums">{compact(v)}</dd>
                  </div>
                ))}
              </dl>
            )}
            <div>
              <Link href="/honeypot" className="btn-primary">Open the live attack map →</Link>
            </div>
          </div>
          <div className="border-t lg:border-t-0 lg:border-l border-[var(--border-subtle)] bg-[rgba(7,9,13,0.5)] p-6 sm:p-8 flex flex-col gap-3">
            <span className="section-label !mb-1">Most-tried passwords today</span>
            {snap && snap.credentials.length > 0 ? (
              <ul className="font-mono text-xs flex flex-col divide-y divide-[var(--border-subtle)]">
                {snap.credentials.slice(0, 6).map((c) => (
                  <li key={`${c.u}:${c.p}`} className="flex items-center justify-between gap-3 py-2">
                    <span className="truncate"><span className="text-[var(--muted)]">{c.u || "(empty)"}</span> / <span className="text-[var(--accent)]">{c.p || "(empty)"}</span></span>
                    <span className="text-[var(--muted)] tabular-nums shrink-0">{c.sources} bots</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="text-sm text-[var(--muted)]">The live feed is warming up.</p>
            )}
            {snap && snap.countries.length > 0 && (
              <p className="text-xs text-[var(--muted)] pt-1">
                Top sources: {snap.countries.slice(0, 5).map((c) => `${flag(c.cc)} ${c.name || c.cc}`).join("  ·  ")}
              </p>
            )}
          </div>
        </div>
      </section>

      <section className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border-t border-[var(--border-subtle)] pt-6">
        <p className="text-sm text-[var(--muted)]">Need private submissions, higher limits or team workspaces?</p>
        <Link href="/pricing" className="btn-ghost">See plans →</Link>
      </section>
    </div>
  );
}
