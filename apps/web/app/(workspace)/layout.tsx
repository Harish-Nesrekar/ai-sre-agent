import type { ReactNode } from "react";
import { AuthGuard } from "@/components/auth-guard";
import { DashboardShell } from "@/components/dashboard-shell";
export default function WorkspaceLayout({children}:{children:ReactNode}){return <AuthGuard><DashboardShell>{children}</DashboardShell></AuthGuard>}
