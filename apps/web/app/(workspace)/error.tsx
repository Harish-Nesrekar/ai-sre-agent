"use client";
import {useEffect} from "react";import {AlertTriangle} from "lucide-react";
export default function WorkspaceError({error,reset}:{error:Error&{digest?:string};reset:()=>void}){useEffect(()=>{console.error(error)},[error]);return <div className="standalone-state"><div className="empty-icon danger"><AlertTriangle/></div><h1>Workspace page failed</h1><p>This page could not be rendered. Your other workspace pages remain available.</p><button className="button" onClick={()=>reset()}>Retry this page</button></div>}
