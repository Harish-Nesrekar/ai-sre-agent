import type { ReactNode } from "react";
import { AlertCircle, CheckCircle2, Info, LoaderCircle } from "lucide-react";
export function PageHeader({title,description,actions}:{title:string;description?:string;actions?:ReactNode}){return <div className="page-header"><div><h1>{title}</h1>{description&&<p>{description}</p>}</div>{actions&&<div className="header-actions">{actions}</div>}</div>}
export function Panel({children,className=""}:{children:ReactNode;className?:string}){return <section className={`panel ${className}`}>{children}</section>}
export function EmptyState({title,description,icon}:{title:string;description:string;icon?:ReactNode}){return <div className="empty-state"><div className="empty-icon">{icon||<Info size={20}/>}</div><h3>{title}</h3><p>{description}</p></div>}
export function ErrorState({message,onRetry}:{message:string;onRetry?:()=>void}){return <div className="error-state"><AlertCircle size={18}/><span>{message}</span>{onRetry&&<button className="button button-quiet" onClick={onRetry}>Retry</button>}</div>}
export function Loading({label="Loading"}:{label?:string}){return <div className="loading"><LoaderCircle className="spin" size={20}/>{label}…</div>}
export function Notice({kind="success",children}:{kind?:"success"|"error"|"info";children:ReactNode}){const Icon=kind==="success"?CheckCircle2:kind==="error"?AlertCircle:Info;return <div className={`notice ${kind}`} role="status"><Icon size={17}/>{children}</div>}
export function Status({value}:{value?:string}){const v=(value||"unknown").toLowerCase();return <span className={`status status-${v.replace(/[^a-z0-9_-]/g,"-")}`}>{(value||"unknown").replaceAll("_"," ")}</span>}
export function Metric({label,value,detail,icon}:{label:string;value:ReactNode;detail?:string;icon:ReactNode}){return <div className="metric"><div className="metric-top"><span>{label}</span>{icon}</div><strong>{value}</strong>{detail&&<small>{detail}</small>}</div>}
