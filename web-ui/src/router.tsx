import React from "react";
import { createBrowserRouter } from "react-router-dom";

import { AppLayout } from "./ui/AppLayout";
import { Dashboard } from "./ui/pages/Dashboard";
import { Devices } from "./ui/pages/Devices";
import { Jobs } from "./ui/pages/Jobs";
import { Audit } from "./ui/pages/Audit";
import { Settings } from "./ui/pages/Settings";

export const router = createBrowserRouter([
  {
    path: "/",
    element: <AppLayout />,
    children: [
      { index: true, element: <Dashboard /> },
      { path: "devices", element: <Devices /> },
      { path: "jobs", element: <Jobs /> },
      { path: "audit", element: <Audit /> },
      { path: "settings", element: <Settings /> },
    ],
  },
]);

