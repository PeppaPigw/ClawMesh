import React from "react";

import { cn } from "../../lib/utils";

export function Card(props: React.HTMLAttributes<HTMLDivElement>): JSX.Element {
  return (
    <div
      className={cn("rounded-xl border border-zinc-800 bg-zinc-900/40 p-4", props.className)}
      {...props}
    />
  );
}

