"use client";

import { useMemo, useState } from "react";
import { geoEqualEarth, geoGraticule10, geoPath } from "d3-geo";
import { feature } from "topojson-client";
import type { Topology, GeometryCollection } from "topojson-specification";
import type { Feature, Geometry } from "geojson";
import world from "world-atlas/countries-110m.json";
import { NUMERIC_TO_ALPHA2 } from "./iso";
import { compact, flag, GROUP_COLOR, type KindGroup } from "@/app/lib/honeypot";

const W = 960;
const H = 470;

type CountryFeature = Feature<Geometry, { name: string }> & { id?: string };

const topo = world as unknown as Topology<{ countries: GeometryCollection<{ name: string }> }>;
const FEATURES = (feature(topo, topo.objects.countries).features as CountryFeature[]).filter(
  (f) => f.id !== "010", // Antarctica: no attackers, lots of pixels
);
const projection = geoEqualEarth().fitExtent([[6, 6], [W - 6, H - 6]], { type: "Sphere" });
// Fixed precision so server and client render identical markup (no hydration mismatch).
const path = geoPath(projection).digits(1);
const r1 = (v: number) => Math.round(v * 10) / 10;
const SPHERE = path({ type: "Sphere" }) ?? "";
const GRATICULE = path(geoGraticule10()) ?? "";
const COUNTRIES = FEATURES.map((f) => ({
  d: path(f) ?? "",
  cc: f.id ? NUMERIC_TO_ALPHA2[String(f.id)] ?? "" : f.properties.name === "Kosovo" ? "XK" : "",
  name: f.properties.name,
}));

export function project(lon: number, lat: number): [number, number] | null {
  const p = projection([lon, lat]);
  return p ? [r1(p[0]), r1(p[1])] : null;
}

// Sequential single-hue ramp (blue) on a log scale: dark = few events, light = many.
const RAMP = ["#132238", "#15325a", "#1b4a85", "#2365b4", "#338ced", "#6aabf1"];
function rampColor(t: number): string {
  return RAMP[Math.min(RAMP.length - 1, Math.max(0, Math.floor(t * RAMP.length)))];
}

export type Ping = { id: string; lat: number; lon: number; group: KindGroup };

type Tip = { x: number; y: number; title: string; body: string } | null;

export default function WorldMap({
  countries,
  points,
  pings,
}: {
  countries: { cc: string; name: string; n: number; sources: number }[];
  points: { lat: number; lon: number; n: number }[];
  pings: Ping[];
}) {
  const [tip, setTip] = useState<Tip>(null);

  const byCc = useMemo(() => new Map(countries.map((c) => [c.cc, c])), [countries]);
  const maxCountry = useMemo(() => Math.max(1, ...countries.map((c) => c.n)), [countries]);
  const maxPoint = useMemo(() => Math.max(1, ...points.map((p) => p.n)), [points]);
  const dots = useMemo(
    () =>
      points
        .map((p) => ({ ...p, xy: project(p.lon, p.lat) }))
        .filter((p): p is typeof p & { xy: [number, number] } => !!p.xy)
        .sort((a, b) => b.n - a.n),
    [points],
  );

  function showTip(e: React.MouseEvent, title: string, body: string) {
    const box = (e.currentTarget.closest("svg") as SVGSVGElement).getBoundingClientRect();
    setTip({ x: e.clientX - box.left, y: e.clientY - box.top, title, body });
  }

  return (
    <div className="relative w-full" onMouseLeave={() => setTip(null)}>
      <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-auto block" role="img"
        aria-label="World map of attack sources over the last 24 hours">
        <defs>
          <radialGradient id="hp-glow" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#2ee6c5" stopOpacity="0.07" />
            <stop offset="100%" stopColor="#2ee6c5" stopOpacity="0" />
          </radialGradient>
        </defs>
        <path d={SPHERE} fill="url(#hp-glow)" stroke="var(--border)" strokeWidth={1} />
        <path d={GRATICULE} fill="none" stroke="var(--border-subtle)" strokeWidth={0.6} />
        <g>
          {COUNTRIES.map((c, i) => {
            const hit = byCc.get(c.cc);
            const t = hit ? Math.log1p(hit.n) / Math.log1p(maxCountry) : 0;
            return (
              <path
                key={i}
                d={c.d}
                fill={hit ? rampColor(t) : "#111823"}
                stroke="#0a0e14"
                strokeWidth={0.6}
                className="transition-[fill] duration-500"
                onMouseMove={(e) =>
                  showTip(e, `${flag(c.cc)} ${hit?.name ?? c.name}`,
                    hit ? `${hit.n.toLocaleString()} events · ${hit.sources} attacker${hit.sources === 1 ? "" : "s"}` : "No attacks in the last 24 h")
                }
              />
            );
          })}
        </g>
        <g>
          {dots.map((p, i) => (
            <circle
              key={i}
              cx={p.xy[0]}
              cy={p.xy[1]}
              r={r1(1.6 + 7 * Math.sqrt(p.n / maxPoint))}
              fill="#e8edf4"
              fillOpacity={0.22}
              stroke="#0a0e14"
              strokeWidth={1}
              onMouseMove={(e) => showTip(e, "Attack source area", `${p.n.toLocaleString()} events in 24 h`)}
            />
          ))}
        </g>
        <g pointerEvents="none">
          {pings.map((p) => {
            const xy = project(p.lon, p.lat);
            if (!xy) return null;
            const color = GROUP_COLOR[p.group];
            return (
              <g key={p.id}>
                <circle cx={xy[0]} cy={xy[1]} r={9} fill="none" stroke={color} strokeWidth={2} className="hp-ping-ring" />
                <circle cx={xy[0]} cy={xy[1]} r={3.5} fill={color} stroke="#0a0e14" strokeWidth={2} className="hp-ping-dot" />
              </g>
            );
          })}
        </g>
      </svg>
      {tip && (
        <div
          className="pointer-events-none absolute z-10 rounded-md border border-[var(--border)] bg-[var(--surface-raised)] px-2.5 py-1.5 text-xs shadow-xl"
          style={{
            left: `min(calc(${(tip.x / 1) | 0}px + 12px), calc(100% - 200px))`,
            top: tip.y + 12,
          }}
        >
          <div className="font-semibold text-[var(--foreground)]">{tip.title}</div>
          <div className="text-[var(--muted)] tabular-nums">{tip.body}</div>
        </div>
      )}
      <div className="pointer-events-none absolute left-3 bottom-2 flex items-center gap-2 text-[10px] text-[var(--muted)]">
        <span>fewer</span>
        <span className="flex">
          {RAMP.map((c) => <span key={c} className="h-2 w-4" style={{ background: c }} />)}
        </span>
        <span>more events per country</span>
        <span className="ml-3 hidden sm:inline">· {compact(points.reduce((a, p) => a + p.n, 0))} located events</span>
      </div>
    </div>
  );
}
