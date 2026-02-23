import React from "react";

import { cn } from "../../lib/utils";

export function Button(
  props: React.ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: "primary" | "secondary" | "danger";
  },
): JSX.Element {
  const { variant = "primary", className, ...rest } = props;
  const base =
    "inline-flex items-center justify-center rounded-md px-3 py-2 text-sm font-medium transition disabled:opacity-50";
  const variantClass =
    variant === "primary"
      ? "bg-emerald-500 text-black hover:bg-emerald-400"
      : variant === "danger"
        ? "bg-red-600 text-white hover:bg-red-500"
        : "bg-zinc-800 text-zinc-100 hover:bg-zinc-700";
  return <button className={cn(base, variantClass, className)} {...rest} />;
}

