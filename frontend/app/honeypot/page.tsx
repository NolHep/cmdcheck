import type { Metadata } from "next";
import HoneypotLive from "./HoneypotLive";
import { fetchLive } from "@/app/lib/honeypot";

export const revalidate = 15;

export const metadata: Metadata = {
  title: "Live honeypot attacks — ShellHawk",
  description:
    "A live map of real attacks against a research honeypot: where they come from, the passwords bots guess and the commands they run once inside.",
  openGraph: {
    title: "Live honeypot attacks — ShellHawk",
    description: "Watch the internet try to break in: a live, privacy-scrubbed feed from a research honeypot.",
  },
};

export default async function HoneypotPage() {
  const initial = await fetchLive();
  return <HoneypotLive initial={initial} />;
}
