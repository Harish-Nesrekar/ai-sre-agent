import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import { Providers } from "@/components/providers";
export const metadata: Metadata = { title: {default:"AI SRE Agent",template:"%s · AI SRE Agent"}, description:"A workspace-scoped reliability operations control plane.", robots:{index:false,follow:false} };
export default function RootLayout({children}:{children:ReactNode}){return <html lang="en"><body><Providers>{children}</Providers></body></html>}
