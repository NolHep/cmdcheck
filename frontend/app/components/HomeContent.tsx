"use client";

import { useState } from "react";
import CommandForm from "./CommandForm";
import ExampleCommands from "./ExampleCommands";

interface Workspace { id: string; name: string }

export default function HomeContent({
  loggedIn = false,
  workspaces = [],
  initialCommand = "",
}: {
  loggedIn?: boolean;
  workspaces?: Workspace[];
  initialCommand?: string;
}) {
  const [prefill, setPrefill] = useState(initialCommand);

  return (
    <>
      {/* key forces CommandForm to remount (re-init state) when example selected */}
      <CommandForm key={prefill} defaultCommand={prefill} loggedIn={loggedIn} workspaces={workspaces} />
      <div className="w-full border-t border-[var(--border)] pt-6">
        <ExampleCommands onSelect={setPrefill} />
      </div>
    </>
  );
}
