"use client";
import { FormEvent, useEffect, useState } from "react";
import Lightfall from "@/components/Lightfall";

const API = "https://nzaelikbjumaidaombmp.supabase.co/functions/v1/admin-console";
export default function Home() {
  const [identity,setIdentity]=useState("");
  const [password,setPassword]=useState("");
  const [showPassword,setShowPassword]=useState(false);
  const [remember,setRemember]=useState(true);
  const [loading,setLoading]=useState(false);
  const [error,setError]=useState("");
  const [shake,setShake]=useState(false);
  const [welcome,setWelcome]=useState(false);
  const [ready,setReady]=useState(false);
  const [forgot,setForgot]=useState(false);
  const [timeGreeting,setTimeGreeting]=useState("Welcome back");
  const rotatingLines=["Your command starts here.","One console. Total clarity.","Every signal, in one place.","Built for the people behind it.","Stay ahead of every detail.","The control room is yours."];
  const [lineIndex,setLineIndex]=useState(0);
  useEffect(()=>{const timer=window.setInterval(()=>setLineIndex(i=>(i+1)%rotatingLines.length),5000);return()=>window.clearInterval(timer);},[]);
  useEffect(()=>{
    const h=new Date().getHours();
    setTimeGreeting(h<12?"Good morning":h<17?"Good afternoon":h<21?"Good evening":"Working late?");
    const remembered=localStorage.getItem("nl_admin_token");
    if(remembered){sessionStorage.setItem("nl_admin_token",remembered);sessionStorage.setItem("nl_admin_user",localStorage.getItem("nl_admin_user")||"");sessionStorage.setItem("nl_admin_role",localStorage.getItem("nl_admin_role")||"");setReady(true);}
  },[]);
  async function submit(e:FormEvent<HTMLFormElement>){
    e.preventDefault(); if(loading)return; setLoading(true);setError("");
    try{
      const res=await fetch(API,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({action:"login",username:identity.trim(),password})});
      const data=await res.json().catch(()=>({}));
      if(!res.ok||!data.token)throw new Error(data.error||"Those credentials didn't match an admin account.");
      sessionStorage.setItem("nl_admin_token",data.token);sessionStorage.setItem("nl_admin_user",data.username||identity.trim());sessionStorage.setItem("nl_admin_role",data.role||"ADMIN");
      if(remember){localStorage.setItem("nl_admin_token",data.token);localStorage.setItem("nl_admin_user",data.username||identity.trim());localStorage.setItem("nl_admin_role",data.role||"ADMIN");}
      else{localStorage.removeItem("nl_admin_token");localStorage.removeItem("nl_admin_user");localStorage.removeItem("nl_admin_role");}
      setWelcome(true);window.setTimeout(()=>setReady(true),1500);
    }catch(err){setError(err instanceof Error?err.message:"Unable to sign in.");setShake(true);window.setTimeout(()=>setShake(false),380);}
    finally{setLoading(false);}
  }
  if(ready)return <iframe title="Nameless Labs Admin Console" className="console-frame" src="/console.html"/>;
  return <main className="login-shell">
    <Lightfall colors={["#ffffff","#a78bfa","#c4b5fd","#7dd3fc"]} backgroundColor="#7c3aed" speed={1.45} streakCount={12} streakWidth={0.95} streakLength={1.35} twinkle={0.42} backgroundGlow={0.22} headGlow={0.72} bloom={0.42} mouseInteraction holdToWarp={false} intro mixBlendMode="screen" dpr={1.25} style={{ position: "fixed", inset: 0, width: "100vw", height: "100svh", zIndex: 0, pointerEvents: "none" }}/>
    <section className="login-copy">
      <div className="brandline"><div className="brand-mark">N</div><div><div className="brand-name">NAMELESS LABS</div><div className="brand-sub">PRIVATE OPERATIONS</div></div></div>
      <div className="eyebrow">ADMINISTRATOR ACCESS · V1.2</div>
      <h1 className="hero-title" key={lineIndex} aria-live="polite">{timeGreeting}.<br/><span className="rotating-line">{rotatingLines[lineIndex]}</span></h1>
      <p className="hero-desc">One secure space to oversee the platform, manage access, and keep everything moving.</p>
    </section>
    <section className="login-side">
      <div className={"login-card "+(shake?"shake":"")}>
        <div className="card-kicker">Restricted workspace</div>
        <h2 className="card-title">Sign in to continue</h2>
        <p className="card-sub">Enter your administrator credentials to access the Nameless Labs command center.</p>
        <form onSubmit={submit}>
          <div className="form-field"><input id="identity" type="text" autoComplete="username" placeholder=" " required value={identity} onChange={e=>setIdentity(e.target.value)}/><label htmlFor="identity">Admin username</label></div>
          <div className="form-field"><input id="password" type={showPassword?"text":"password"} autoComplete="current-password" placeholder=" " required value={password} onChange={e=>setPassword(e.target.value)}/><label htmlFor="password">Password</label><button type="button" className="field-icon" onClick={()=>setShowPassword(v=>!v)} aria-label={showPassword?"Hide password":"Show password"} aria-pressed={showPassword} title={showPassword?"Hide password":"Show password"}><svg viewBox="0 0 24 24" width="19" height="19" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">{showPassword?<><path d="M3 3l18 18"/><path d="M10.6 10.6a2 2 0 002.8 2.8"/><path d="M9.9 5.2A10.8 10.8 0 0112 5c5.2 0 8.7 4.5 9.5 6.2a1.8 1.8 0 010 1.6 13 13 0 01-3.1 3.7"/><path d="M6.2 6.2a13.2 13.2 0 00-3.7 5 1.8 1.8 0 000 1.6C3.3 14.5 6.8 19 12 19c1 0 1.9-.2 2.8-.5"/></>:<><path d="M2.5 12s3.3-7 9.5-7 9.5 7 9.5 7-3.3 7-9.5 7-9.5-7-9.5-7z"/><circle cx="12" cy="12" r="2.6"/></>}</svg></button></div>
          <div className="form-options"><label className="remember"><input type="checkbox" checked={remember} onChange={e=>setRemember(e.target.checked)}/> Remember this device</label><button type="button" className="text-link" onClick={()=>setForgot(v=>!v)}>Forgot password?</button></div>
          {forgot&&<div className="login-error" role="status">Password recovery is managed by the workspace owner. Contact an existing Nameless Labs administrator to reset access.</div>}
          {error&&<div className="login-error" role="alert">{error}</div>}
          <button className="submit-btn" type="submit" disabled={loading}>{loading?<><span className="spinner"/>Verifying credentials…</>:<>Enter command center <span aria-hidden="true">↗</span></>}</button>
        </form>
        <div className="card-foot"><span className="secure-dot"/><span>Encrypted admin session · Authorized personnel only</span></div>
        <div style={{marginTop:17,textAlign:"center",fontSize:10,color:"#686775"}}>Account creation and social sign-in are disabled for this private admin portal.</div>
      </div>
    </section>
    <div className="copy-foot">© {new Date().getFullYear()} NAMELESS LABS <span style={{padding:"0 9px",color:"#393744"}}>·</span> INTERNAL SYSTEMS</div>
    {welcome&&<div className="welcome-screen"><div className="welcome-inner"><div className="welcome-check">✓</div><div className="welcome-label">IDENTITY VERIFIED</div><h2 className="welcome-title">Welcome in.</h2><p className="welcome-note">Preparing your command center…</p></div></div>}
  </main>;
}
