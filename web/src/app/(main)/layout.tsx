"use client";

import type { ReactNode } from "react";
import * as React from "react";

import { V8Shell } from "@/app/(main)/_components/shell/v8-shell";
import { auth } from "@/lib/auth";

export default function Layout({ children }: Readonly<{ children: ReactNode }>) {
  // Client-side auth gate — static export has no Next middleware. No token →
  // bounce to /login and keep the protected UI (and its API calls) from flashing.
  const [authed, setAuthed] = React.useState(false);
  React.useEffect(() => {
    if (auth.getToken()) {
      setAuthed(true);
    } else {
      auth.clearToken();
      window.location.href = "/login";
    }
  }, []);

  if (!authed) return null;

  return <V8Shell>{children}</V8Shell>;
}
