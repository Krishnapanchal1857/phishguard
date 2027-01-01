"use client";

import type { ReactNode } from "react";
import { ThemeProvider } from "@/lib/theme/theme-context";
import { AuthProvider } from "@/lib/auth/auth-context";
import { OrgProvider } from "@/lib/org/org-context";
import { ToastProvider } from "@/components/glass/toast";

/** Client-side providers shared by public and authenticated routes. */
export function Providers({ children }: { children: ReactNode }) {
  return (
    <ThemeProvider>
      <ToastProvider>
        <AuthProvider>
          <OrgProvider>{children}</OrgProvider>
        </AuthProvider>
      </ToastProvider>
    </ThemeProvider>
  );
}
