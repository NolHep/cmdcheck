import type { Metadata } from "next";
import Link from "next/link";
import { auth } from "@/auth";
import SiteBanner from "@/app/components/SiteBanner";
import UserMenu from "@/app/components/UserMenu";
import MobileNav from "@/app/components/MobileNav";
import HawkMark from "@/app/components/HawkMark";
import { backendUrl } from "@/app/lib/api";
import { Inter, JetBrains_Mono, Space_Grotesk } from "next/font/google";
import "./globals.css";

// Self-hosted at build time by next/font: no request to Google from the browser (CSP font-src 'self').
const grotesk = Space_Grotesk({ subsets: ["latin"], variable: "--font-grotesk", display: "swap" });
const jetbrains = JetBrains_Mono({ subsets: ["latin"], variable: "--font-jetbrains", display: "swap" });
const inter = Inter({ subsets: ["latin"], variable: "--font-inter", display: "swap" });

export const metadata: Metadata = {
  metadataBase: new URL(process.env.NEXT_PUBLIC_SITE_URL ?? "https://shellhawk.net"),
  title: "ShellHawk — command-line analyzer for incident responders",
  description:
    "Paste a suspicious command line and get structured analysis: deobfuscation, LOLBAS match, MITRE ATT&CK techniques, and a shareable permalink.",
  applicationName: "ShellHawk",
  openGraph: {
    siteName: "ShellHawk",
    title: "ShellHawk — command-line analyzer for incident responders",
    description:
      "Paste a suspicious command line and get structured analysis: deobfuscation, LOLBAS match, MITRE ATT&CK techniques, and a shareable permalink.",
    type: "website",
  },
  twitter: {
    card: "summary",
    title: "ShellHawk — command-line analyzer for incident responders",
    description:
      "Paste a suspicious command line and get structured analysis: deobfuscation, LOLBAS match, MITRE ATT&CK techniques, and a shareable permalink.",
  },
};

async function getBanner() {
  try {
    const res = await fetch(`${backendUrl()}/settings/banner`, {
      next: { revalidate: 60 },
    });
    if (!res.ok) return null;
    return res.json();
  } catch {
    return null;
  }
}

export default async function RootLayout({
  children,
}: Readonly<{ children: React.ReactNode }>) {
  const [session, banner] = await Promise.all([auth(), getBanner()]);

  return (
    <html lang="en" className={`h-full ${grotesk.variable} ${jetbrains.variable} ${inter.variable}`} suppressHydrationWarning>
      <body className="min-h-full flex flex-col text-[var(--foreground)]">
        <SiteBanner banner={banner} />
        <header className="sticky top-0 z-40 border-b border-[var(--border-subtle)] bg-[rgba(7,9,13,0.78)] backdrop-blur-xl">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center gap-6">
            <Link href="/" className="flex items-center gap-2.5 group" aria-label="ShellHawk home">
              <span className="grid place-items-center h-8 w-8 rounded-lg bg-[var(--accent-dim)] border border-[rgba(46,230,197,0.35)] text-[var(--accent)] group-hover:border-[var(--accent)] transition-colors">
                <HawkMark size={20} />
              </span>
              <span className="display text-[1.05rem] tracking-tight">Shell<span className="text-[var(--accent)]">Hawk</span></span>
            </Link>
            <nav className="hidden md:flex items-center gap-5 ml-2">
              <Link href="/" className="nav-link">Analyzer</Link>
              <Link href="/honeypot" className="nav-link inline-flex items-center gap-1.5">
                <span className="relative flex h-1.5 w-1.5">
                  <span className="absolute inline-flex h-full w-full rounded-full bg-[var(--live)] opacity-70 animate-ping" />
                  <span className="relative inline-flex h-1.5 w-1.5 rounded-full bg-[var(--live)]" />
                </span>
                Live attacks
              </Link>
              <Link href="/recent" className="nav-link">Recent</Link>
              <Link href="/search" className="nav-link">Search</Link>
              <Link href="/docs" className="nav-link">Docs</Link>
              <Link href="/pricing" className="nav-link">Pricing</Link>
              {session?.user && <Link href="/workspaces" className="nav-link">Workspaces</Link>}
            </nav>
            <div className="ml-auto flex items-center gap-3">
              <div className="hidden md:flex items-center">
                {session?.user ? (
                  <UserMenu email={session.user.email!} role={session.user.role} />
                ) : (
                  <Link href="/login" className="btn-ghost !py-1.5">Sign in</Link>
                )}
              </div>
              <MobileNav
                loggedIn={!!session?.user}
                email={session?.user?.email ?? undefined}
                role={session?.user?.role}
              />
            </div>
          </div>
        </header>
        <main className="flex-1 flex flex-col">{children}</main>
        <footer className="mt-16 border-t border-[var(--border-subtle)]">
          <div className="max-w-7xl mx-auto px-4 sm:px-6 py-10 grid gap-8 sm:grid-cols-[1.4fr_1fr_1fr]">
            <div className="flex flex-col gap-3">
              <div className="flex items-center gap-2 text-[var(--accent)]">
                <HawkMark size={18} />
                <span className="display text-[var(--foreground)]">ShellHawk</span>
              </div>
              <p className="text-xs text-[var(--muted)] max-w-xs leading-relaxed">
                Free command-line analysis for incident responders, plus a live window onto
                what attackers do to an exposed server.
              </p>
            </div>
            <div className="flex flex-col gap-2 text-xs">
              <span className="section-label">Product</span>
              <Link href="/" className="nav-link !text-xs">Analyzer</Link>
              <Link href="/honeypot" className="nav-link !text-xs">Live attacks</Link>
              <Link href="/recent" className="nav-link !text-xs">Recent analyses</Link>
              <Link href="/pricing" className="nav-link !text-xs">Pricing</Link>
            </div>
            <div className="flex flex-col gap-2 text-xs">
              <span className="section-label">Resources</span>
              <Link href="/docs" className="nav-link !text-xs">Docs &amp; API</Link>
              <Link href="/search" className="nav-link !text-xs">Search the corpus</Link>
              <Link href="/feedback" className="nav-link !text-xs">Report a bug</Link>
            </div>
          </div>
          <div className="border-t border-[var(--border-subtle)]">
            <div className="max-w-7xl mx-auto px-4 sm:px-6 py-4 flex flex-wrap items-center justify-between gap-2 text-[11px] text-[var(--muted)]">
              <span>© {new Date().getFullYear()} ShellHawk</span>
              <span>No trackers. Pasted commands are redacted before they are stored.</span>
            </div>
          </div>
        </footer>
      </body>
    </html>
  );
}
