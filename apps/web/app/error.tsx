"use client";
import { useEffect } from "react";
import { AlertTriangle } from "lucide-react";
export default function GlobalError({error,reset}:{error:Error&{digest?:string};reset:()=>void}){useEffect(()=>{console.error(error)},[error]);return <main className="standalone-state"><div className="empty-icon danger"><AlertTriangle/></div><h1>Something went wrong</h1><p>The page encountered an unexpected error. Your workspace data has not been intentionally changed.</p><button className="button" onClick={()=>reset()}>Try again</button></main>}
