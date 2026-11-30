"use client";
import { useEffect, useState, type FormEvent } from "react";
import { Activity, Github, Chrome, Eye, EyeOff, LockKeyhole, Mail } from "lucide-react";
import { useRouter, useSearchParams } from "next/navigation";
import { useAuth } from "@/components/auth-provider";
import { endpoints, oauthUrl } from "@/lib/api";
import { errorMessage } from "@/lib/utils";
import { Suspense } from "react";
function LoginForm(){
 const [email,setEmail]=useState("");const [password,setPassword]=useState("");const [show,setShow]=useState(false);const [busy,setBusy]=useState(false);const [error,setError]=useState("");
 const {user,setUser,loading}=useAuth();const router=useRouter();const params=useSearchParams();
 useEffect(()=>{if(!loading&&user)router.replace(user.workspace&&!user.workspace.onboarding_completed?"/onboarding":"/dashboard")},[loading,user,router]);
 async function submit(e:FormEvent){e.preventDefault();setBusy(true);setError("");try{const result=await endpoints.login(email.trim(),password);setUser(result.user);const next=params.get("next");router.replace(next?.startsWith("/")&&!next.startsWith("//")?next:"/dashboard")}catch(err){setError(errorMessage(err))}finally{setBusy(false)}}
 return <main className="auth-page"><section className="auth-card"><div className="brand auth-brand"><span className="brand-mark"><Activity size={23}/></span><span><b>AI SRE Agent</b><small>RELIABILITY CONTROL PLANE</small></span></div><div className="auth-heading"><span className="eyebrow">SECURE WORKSPACE ACCESS</span><h1>Welcome back</h1><p>Sign in to investigate incidents and manage safe remediation.</p></div><form onSubmit={submit} className="form-stack"><label>Email address<div className="input-wrap"><Mail size={17}/><input autoComplete="username" type="email" value={email} onChange={e=>setEmail(e.target.value)} placeholder="you@company.com" required/></div></label><label>Password<div className="input-wrap"><LockKeyhole size={17}/><input autoComplete="current-password" type={show?"text":"password"} value={password} onChange={e=>setPassword(e.target.value)} placeholder="Your password" required/><button type="button" className="input-action" aria-label={show?"Hide password":"Show password"} onClick={()=>setShow(!show)}>{show?<EyeOff size={17}/>:<Eye size={17}/>}</button></div></label>{error&&<div className="form-error" role="alert">{error}</div>}<button className="button button-wide" disabled={busy}>{busy?"Signing in…":"Sign in"}</button></form><div className="auth-divider"><span/>OR CONTINUE WITH<span/></div><div className="oauth-grid"><a className="button button-secondary" href={oauthUrl("google")}><Chrome size={17}/> Google</a><a className="button button-secondary" href={oauthUrl("github")}><Github size={17}/> GitHub</a></div><p className="auth-footnote">Access is provisioned by your workspace administrator. OAuth availability depends on server configuration.</p></section><div className="auth-legal">Private workspace · Session-protected · Approval-gated operations</div></main>
}
export default function LoginPage(){return <Suspense fallback={<div className="auth-loading">Loading sign in…</div>}><LoginForm/></Suspense>}
