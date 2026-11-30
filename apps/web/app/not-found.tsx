"use client";
import Link from "next/link";
import { Home, SearchX } from "lucide-react";
export default function NotFound(){return <main className="standalone-state"><div className="empty-icon"><SearchX size={26}/></div><span className="eyebrow">404 · PAGE NOT FOUND</span><h1>This route doesn’t exist</h1><p>The page may have moved, or the address may be incorrect.</p><Link className="button" href="/dashboard"><Home size={16}/> Return to dashboard</Link></main>}
