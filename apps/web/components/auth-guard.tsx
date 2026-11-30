"use client";
import { useEffect } from "react";
import { usePathname, useRouter } from "next/navigation";
import { useAuth } from "@/components/auth-provider";
import { Loading } from "@/components/ui";
export function AuthGuard({children}:{children:React.ReactNode}){
 const {user,loading}=useAuth();const router=useRouter();const path=usePathname();
 useEffect(()=>{if(!loading&&!user)router.replace(`/login?next=${encodeURIComponent(path)}`);else if(!loading&&user?.workspace&&!user.workspace.onboarding_completed&&!path.startsWith("/onboarding"))router.replace("/onboarding")},[loading,user,path,router]);
 if(loading||!user)return <div className="auth-loading"><Loading label="Checking your session"/></div>;
 if(user.workspace&&!user.workspace.onboarding_completed&&!path.startsWith("/onboarding"))return <div className="auth-loading"><Loading label="Opening workspace setup"/></div>;
 return <>{children}</>;
}
