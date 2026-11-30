"use client";
import { createContext, useContext, useEffect, useMemo, useState } from "react";
import type { ReactNode } from "react";
import { endpoints } from "@/lib/api";
import type { User } from "@/types";
type AuthContextValue = { user: User|null; loading: boolean; setUser: (u:User|null)=>void; signOut:()=>Promise<void> };
const AuthContext = createContext<AuthContextValue|null>(null);
export function AuthProvider({children}:{children:ReactNode}) {
  const [user,setUser]=useState<User|null>(null); const [loading,setLoading]=useState(true);
  useEffect(()=>{let active=true; endpoints.me().then(u=>{if(active)setUser(u)}).catch(()=>{if(active)setUser(null)}).finally(()=>{if(active)setLoading(false)});return()=>{active=false}},[]);
  async function signOut(){try{await endpoints.logout()}finally{setUser(null);window.location.assign("/login")}}
  const value=useMemo(()=>({user,loading,setUser,signOut}),[user,loading]);
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}
export function useAuth(){const value=useContext(AuthContext);if(!value)throw new Error("useAuth must be used inside AuthProvider");return value}
