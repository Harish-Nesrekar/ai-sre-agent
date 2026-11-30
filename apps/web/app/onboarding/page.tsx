"use client";
import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { Activity, CheckCircle2, LogOut } from "lucide-react";
import { useAuth } from "@/components/auth-provider";
import { endpoints } from "@/lib/api";
import { errorMessage } from "@/lib/utils";
export default function OnboardingPage(){
 const {user,setUser,signOut,loading}=useAuth();const router=useRouter();useEffect(()=>{if(!loading&&!user)router.replace("/login")},[loading,user,router]);const [busy,setBusy]=useState(false);const [error,setError]=useState("");
 async function finish(){if(!user?.workspace?.id)return;setBusy(true);setError("");try{const workspace=await endpoints.completeOnboarding(user.workspace.id);setUser({...user,workspace:{...user.workspace,...workspace,onboarding_completed:true}});router.replace("/dashboard")}catch(e){setError(errorMessage(e))}finally{setBusy(false)}}
 if(loading||!user)return <main className="auth-loading">Loading workspace…</main>;
 return <main className="auth-page"><section className="auth-card onboarding-card"><div className="brand"><span className="brand-mark"><Activity/></span><b>AI SRE Agent</b></div><span className="eyebrow">WORKSPACE INITIALIZATION</span><h1>Welcome to your workspace</h1><p>Your account has a private workspace. Confirm the workspace details to open your reliability control plane.</p><div className="workspace-summary"><div className="workspace-summary-icon"><CheckCircle2/></div><div><small>YOUR WORKSPACE</small><h2>{user.workspace?.name||"Personal workspace"}</h2><span>{user.workspace?.slug||"Private workspace"} · {user.workspace?.role||user.role}</span></div></div>{error&&<div className="form-error">{error}</div>}<button className="button button-wide" disabled={busy||!user.workspace?.id} onClick={()=>void finish()}>{busy?"Preparing workspace…":"Complete setup"}</button><button className="button button-quiet button-wide" onClick={()=>void signOut()}><LogOut size={16}/> Sign out</button><small className="auth-footnote">This step initializes your workspace profile. It does not create integrations or deploy services.</small></section></main>
}
