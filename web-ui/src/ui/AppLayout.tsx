import React from "react";
import { NavLink, Outlet } from "react-router-dom";

import { cn } from "../lib/utils";

function NavItem(props: { to: string; label: string }) {
  return (
    <NavLink
      to={props.to}
      className={({ isActive }) =>
        cn(
          "rounded-md px-3 py-2 text-sm",
          isActive ? "bg-zinc-800 text-white" : "text-zinc-300 hover:bg-zinc-900",
        )
      }
    >
      {props.label}
    </NavLink>
  );
}

export function AppLayout(): JSX.Element {
  return (
    <div className="min-h-screen">
      <header className="border-b border-zinc-900">
        <div className="mx-auto flex max-w-6xl items-center justify-between px-4 py-3">
          <div className="font-semibold">ClawMesh UI</div>
          <nav className="flex gap-2">
            <NavItem to="/" label="Dashboard" />
            <NavItem to="/devices" label="Devices" />
            <NavItem to="/jobs" label="Jobs" />
            <NavItem to="/audit" label="Audit" />
            <NavItem to="/settings" label="Settings" />
          </nav>
        </div>
      </header>

      <main className="mx-auto max-w-6xl px-4 py-6">
        <Outlet />
      </main>
    </div>
  );
}

