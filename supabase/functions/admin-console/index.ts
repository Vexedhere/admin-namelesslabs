import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-admin-session",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const admins: Record<string,{role:string,salt:string,hash:string,iterations:number}> = {
  "Chethan": {role:"OWNER",salt:"3b36e2d8ed321a62a277c3ab44fe44a2",hash:"f4afff385f20109db38ca617d7459df50116489db25a88026654354a3ab3a38b",iterations:310000},
  "Vijay": {role:"FOUNDER",salt:"9caf6ef919b46db461e5da95124fa8b2",hash:"f8c1feaa54fd7372e96027709a758144c78009f6ece4997228312a4bcd462f76",iterations:310000},
  "Kedar": {role:"CMO",salt:"8afdc4d048096bf0e3856f2d4d16265a",hash:"7599451841e55d426bdddf3bead501d9a670e7e2399153f5e12b87f478aea2ce",iterations:310000},
  "ITAdmin": {role:"IT_ADMIN",salt:"f04d582a169031318096e613988fb76a",hash:"4a124cb2f304ee55575d757ff0600fc17cd55dde5022fcbf18542a8eedb7fd84",iterations:310000},
  "Shoaib": {role:"DEVELOPER",salt:"fe09a66f47b5b55528a33e8a364b7276",hash:"ffb8676ba1688f262c5ff855dde82f7f7b408adc2ff00b298c351b801e3b6c69",iterations:310000},
};
const hex=(b:Uint8Array)=>Array.from(b).map(x=>x.toString(16).padStart(2,"0")).join("");
const fromHex=(s:string)=>new Uint8Array(s.match(/.{2}/g)!.map(x=>parseInt(x,16)));
async function digest(s:string){return hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))));}
async function verifyPassword(password:string,a:typeof admins[string]){
 const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
 const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:fromHex(a.salt),iterations:a.iterations},key,256);
 const got=hex(new Uint8Array(bits));
 return got.length===a.hash.length && [...got].reduce((n,c,i)=>n|(c.charCodeAt(0)^a.hash.charCodeAt(i)),0)===0;
}
const db=()=>createClient(Deno.env.get("SUPABASE_URL")!,Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,{auth:{persistSession:false,autoRefreshToken:false}});
const reply=(data:unknown,status=200)=>new Response(JSON.stringify(data),{status,headers:{...cors,"Content-Type":"application/json"}});
const audit=async(supa:any,username:string,action:string,target_user_id:string|null=null,target_session_id:string|null=null,reason:string|null=null,details:Record<string,unknown>={})=>{
 await supa.from("nl_moderation_audit").insert({admin_username:username,action,target_user_id,target_session_id,reason,details});
};
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply({error:"POST required"},405);
 let body:any;try{body=await req.json()}catch{return reply({error:"Invalid JSON"},400)}
 const action=String(body.action||"");
 const supa=db();
 if(action==="login"){
  const username=String(body.username||"").trim(),password=String(body.password||"");
  const {data:stored,error:lookupError}=await supa.from("nl_admin_staff").select("role,password_salt,password_hash,iterations,enabled").eq("username",username).maybeSingle();
  if(lookupError)return reply({error:"Could not verify administrator account"},500);
  let role:string;
  if(stored){
   if(!stored.enabled)return reply({error:"Invalid username or password"},401);
   const legacy=admins[username];
   const valid=stored.password_hash==="LEGACY" ? !!legacy&&await verifyPassword(password,legacy) : await verifyPassword(password,{salt:stored.password_salt,hash:stored.password_hash,iterations:stored.iterations});
   if(!valid)return reply({error:"Invalid username or password"},401);
   role=stored.role;
   if(stored.password_hash==="LEGACY"&&legacy)await supa.from("nl_admin_staff").update({password_salt:legacy.salt,password_hash:legacy.hash,iterations:legacy.iterations,updated_at:new Date().toISOString()}).eq("username",username);
  }else{
   const legacy=admins[username];
   if(!legacy||!(await verifyPassword(password,legacy)))return reply({error:"Invalid username or password"},401);
   role=legacy.role;
   const {error:staffInsertError}=await supa.from("nl_admin_staff").insert({username,role,password_salt:legacy.salt,password_hash:legacy.hash,iterations:legacy.iterations,enabled:true,created_by:"system"});
   if(staffInsertError)return reply({error:"Could not initialize administrator account"},500);
   await supa.from("admin_accounts").upsert({username,password_hash:"managed-by-admin-console",role:role==="OWNER"?"OWNER":"MANAGER",enabled:true},{onConflict:"username",ignoreDuplicates:true});
  }
  const token=hex(crypto.getRandomValues(new Uint8Array(32))),tokenHash=await digest(token),expires=new Date(Date.now()+8*60*60*1000).toISOString();
  const {error}=await supa.from("admin_sessions").insert({username,token_hash:tokenHash,expires_at:expires});
  if(error)return reply({error:"Could not create admin session"},500);
  return reply({token,username,role,expires_at:expires});
 }
 const token=String(req.headers.get("x-admin-session")||"");
 if(!token)return reply({error:"Admin session required"},401);
 const tokenHash=await digest(token);
 const {data:session,error:sessionError}=await supa.from("admin_sessions").select("username,expires_at").eq("token_hash",tokenHash).gt("expires_at",new Date().toISOString()).maybeSingle();
 if(sessionError||!session)return reply({error:"Admin session expired. Sign in again."},401);
 const username=session.username;
 const {data:staffRecord,error:staffRecordError}=await supa.from("nl_admin_staff").select("role,enabled").eq("username",username).maybeSingle();
 const role=staffRecord?.role||admins[username]?.role;
 if(staffRecordError||!role||staffRecord?.enabled===false)return reply({error:"Admin disabled"},403);
 const owner=["OWNER","FOUNDER"].includes(role),moderator=["OWNER","FOUNDER","IT_ADMIN"].includes(role),comms=["OWNER","FOUNDER","CMO"].includes(role);
 if(["set-tier","set-ban","kick-session","unkick-session","mute-user","set-rank","restrict-ip"].includes(action)&&!moderator)return reply({error:"Your administrator role cannot perform moderation actions."},403);
 if(action==="review-payment"&&!comms)return reply({error:"Your administrator role cannot review payments."},403);
 if(action==="send-email"&&!comms)return reply({error:"Your administrator role cannot send account emails."},403);
 if(action==="logout"){await supa.from("admin_sessions").delete().eq("token_hash",tokenHash);return reply({ok:true});}
 if(action==="announcement-create"){
  if(!comms)return reply({error:"Your administrator role cannot publish updates."},403);
  const title=String(body.title||"").trim(),content=String(body.body||"").trim(),category=String(body.category||"UPDATE").toUpperCase();
  if(title.length<3||title.length>120||!content||content.length>5000||!["UPDATE","FEATURE","MAINTENANCE","IMPORTANT"].includes(category))return reply({error:"Check the headline, message and category."},400);
  const {data,error}=await supa.from("announcements").insert({title,body:content,category,published:true,created_by:username}).select("id,title,body,category,created_at").single();
  if(error)return reply({error:"Could not publish announcement"},500);
  await supa.from("admin_audit_log").insert({action:"announcement_published",details:{username,announcement_id:data.id}});
  return reply({ok:true,announcement:data});
 }
 if(action==="announcement-delete"){
  if(!comms)return reply({error:"Your administrator role cannot manage updates."},403);
  const {error}=await supa.from("announcements").delete().eq("id",String(body.id||""));
  if(error)return reply({error:"Could not delete announcement"},500);
  return reply({ok:true});
 }
 if(action==="overview"){
  const [users,visitors,payments,announcements]=await Promise.all([
   supa.from("profiles").select("id,email,display_name,tier,banned,created_at,last_login_at").order("created_at",{ascending:false}).limit(500),
   supa.from("nl_live_visitors").select("session_id,user_id,display_name,user_agent,last_seen,current_path,current_activity,last_activity_at,ip_digest,kicked").order("last_seen",{ascending:false}).limit(250),
   supa.from("tier_payment_submissions").select("id,user_id,plan,amount,upi_id,transaction_ref,status,created_at").order("created_at",{ascending:false}).limit(100),
   supa.from("announcements").select("id,title,body,category,created_at").order("created_at",{ascending:false}).limit(100)
  ]);
  if(users.error||visitors.error||payments.error||announcements.error)return reply({error:"Could not load management data"},500);
  return reply({username,role,users:users.data,visitors:visitors.data,payments:payments.data,announcements:announcements.data});
 }
 if(action==="person-detail"){
  const userId=String(body.user_id||""),sessionId=String(body.session_id||"");
  let visitor:any=null,profile:any=null,authUser:any=null,moderation:any=null,threads:any[]=[];
  if(sessionId){const r=await supa.from("nl_live_visitors").select("session_id,user_id,display_name,user_agent,last_seen,current_path,current_activity,last_activity_at,ip_digest,kicked").eq("session_id",sessionId).maybeSingle();if(r.error)return reply({error:"Could not load visitor session"},500);visitor=r.data;}
  const id=userId||visitor?.user_id||null;
  if(id){
   const [p,m,t,u]=await Promise.all([
    supa.from("profiles").select("id,email,display_name,tier,banned,created_at,last_login_at").eq("id",id).maybeSingle(),
    supa.from("nl_user_moderation").select("rank,muted_until,mute_reason,updated_at,updated_by").eq("user_id",id).maybeSingle(),
    supa.from("chats").select("id,title,model,messages,updated_at").eq("user_id",id).order("updated_at",{ascending:false}).limit(50),
    supa.auth.admin.getUserById(id)
   ]);
   profile=p.data;moderation=m.data;threads=t.data||[];authUser=u.data?.user?{email:u.data.user.email,created_at:u.data.user.created_at,last_sign_in_at:u.data.user.last_sign_in_at}:null;
  }
  const [sessions,auditRows]=await Promise.all([
   id?supa.from("nl_live_visitors").select("session_id,display_name,last_seen,current_path,current_activity,user_agent,kicked").eq("user_id",id).order("last_seen",{ascending:false}).limit(50):Promise.resolve({data:visitor?[visitor]:[]}),
   id?supa.from("nl_moderation_audit").select("action,reason,details,created_at,admin_username").eq("target_user_id",id).order("created_at",{ascending:false}).limit(30):Promise.resolve({data:[]})
  ]);
  return reply({visitor,profile,auth_user:authUser,moderation,chats:threads,sessions:sessions.data||[],audit:auditRows.data||[]});
 }
 if(action==="set-tier"){
  const user_id=String(body.user_id||""),tier=String(body.tier||"").toUpperCase();
  if(!user_id||!["BASE","PLUS","PRO","FREE"].includes(tier))return reply({error:"Invalid account or tier"},400);
  const {error}=await supa.from("profiles").update({tier}).eq("id",user_id);
  if(error)return reply({error:"Tier update failed"},500);
  await supa.from("admin_audit_log").insert({action:"tier_changed",target_user_id:user_id,details:{username,tier}});
  await audit(supa,username,"tier_changed",user_id,null,null,{tier});
  return reply({ok:true});
 }
 if(action==="set-ban"){
  const user_id=String(body.user_id||""),banned=!!body.banned,reason=String(body.reason||"").slice(0,500);
  if(!user_id)return reply({error:"User ID required"},400);
  const {error}=await supa.from("profiles").update({banned}).eq("id",user_id);
  if(error)return reply({error:"Account status update failed"},500);
  await audit(supa,username,banned?"user_banned":"user_unbanned",user_id,null,reason);
  return reply({ok:true});
 }
 if(action==="kick-session"){
  const session_id=String(body.session_id||""),reason=String(body.reason||"Kicked by administrator").slice(0,500);
  const {data:v,error:lookupError}=await supa.from("nl_live_visitors").select("user_id").eq("session_id",session_id).maybeSingle();
  if(lookupError||!v)return reply({error:"Visitor session not found"},404);
  const {error}=await supa.from("nl_live_visitors").update({kicked:true}).eq("session_id",session_id);
  if(error)return reply({error:"Could not kick visitor"},500);
  await supa.from("nl_blocked_guest_sessions").upsert({session_id,expires_at:new Date(Date.now()+30*86400000).toISOString(),reason},{onConflict:"session_id"});
  await audit(supa,username,"session_kicked",v.user_id,session_id,reason);
  return reply({ok:true});
 }
 if(action==="unkick-session"){
  const session_id=String(body.session_id||"");
  if(!session_id)return reply({error:"Session ID required"},400);
  const {data:v,error:lookupError}=await supa.from("nl_live_visitors").select("user_id").eq("session_id",session_id).maybeSingle();
  if(lookupError||!v)return reply({error:"Visitor session not found"},404);
  const {error:updateError}=await supa.from("nl_live_visitors").update({kicked:false,last_seen:new Date().toISOString()}).eq("session_id",session_id);
  if(updateError)return reply({error:"Could not restore visitor session"},500);
  const {error:unblockError}=await supa.from("nl_blocked_guest_sessions").delete().eq("session_id",session_id);
  if(unblockError)return reply({error:"Session restored but block record could not be cleared"},500);
  await audit(supa,username,"session_unkicked",v.user_id,session_id,"Restored by administrator");
  return reply({ok:true});
 }
 if(action==="mute-user"){
  const user_id=String(body.user_id||""),minutes=Math.max(1,Math.min(525600,Number(body.minutes)||60)),reason=String(body.reason||"Muted by administrator").slice(0,500);
  if(!user_id)return reply({error:"User ID required"},400);
  const {error}=await supa.from("nl_user_moderation").upsert({user_id,muted_until:new Date(Date.now()+minutes*60000).toISOString(),mute_reason:reason,updated_at:new Date().toISOString(),updated_by:username},{onConflict:"user_id"});
  if(error)return reply({error:"Could not mute account"},500);
  await audit(supa,username,"user_muted",user_id,null,reason,{minutes});
  return reply({ok:true});
 }
 if(action==="set-rank"){
  const user_id=String(body.user_id||""),rank=String(body.rank||"User");
  if(!user_id||!["Owner","Admin","Moderator","Premium","User"].includes(rank))return reply({error:"Invalid rank"},400);
  const {error}=await supa.from("nl_user_moderation").upsert({user_id,rank,updated_at:new Date().toISOString(),updated_by:username},{onConflict:"user_id"});
  if(error)return reply({error:"Could not update rank"},500);
  await audit(supa,username,"rank_changed",user_id,null,null,{rank});
  return reply({ok:true});
 }
 if(action==="restrict-ip"){
  const ip_digest=String(body.ip_digest||""),hours=Math.max(1,Math.min(8760,Number(body.hours)||24)),reason=String(body.reason||"Restricted by administrator").slice(0,500);
  if(!/^[a-f0-9]{64}$/i.test(ip_digest))return reply({error:"A valid visitor IP fingerprint is required"},400);
  const {error}=await supa.from("nl_ip_restrictions").upsert({ip_digest,expires_at:new Date(Date.now()+hours*3600000).toISOString(),reason,created_by:username},{onConflict:"ip_digest"});
  if(error)return reply({error:"Could not restrict network"},500);
  await audit(supa,username,"ip_restricted",null,null,reason,{hours});
  return reply({ok:true});
 }
 if(action==="send-email"){
  if(!comms)return reply({error:"Your administrator role cannot send account emails."},403);
  const to=String(body.to||"").trim(),subject=String(body.subject||"").trim(),content=String(body.body||"").trim();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(to)||!subject||subject.length>180||!content||content.length>10000)return reply({error:"Enter a valid recipient, subject and message."},400);
  const key=Deno.env.get("RESEND_API_KEY"),from=Deno.env.get("ADMIN_EMAIL_FROM");
  if(!key||!from)return reply({error:"Email delivery is not configured yet. Add RESEND_API_KEY and ADMIN_EMAIL_FROM to Supabase Edge Function secrets."},503);
  const sent=await fetch("https://api.resend.com/emails",{method:"POST",headers:{"Authorization":"Bearer "+key,"Content-Type":"application/json"},body:JSON.stringify({from,to:[to],subject,text:content})});
  const result=await sent.json().catch(()=>({}));
  if(!sent.ok)return reply({error:result.message||"Email provider rejected the message."},502);
  await audit(supa,username,"email_sent",body.user_id||null,null,null,{to,subject,email_id:result.id||null});
  return reply({ok:true,email_id:result.id||null});
 }
 if(action==="review-payment"){
  if(!comms)return reply({error:"Your administrator role cannot review payments."},403);
  const {payment_id,status}=body;
  if(!["approved","rejected"].includes(status))return reply({error:"Invalid review status"},400);
  const {data:payment,error}=await supa.from("tier_payment_submissions").select("id,user_id,plan").eq("id",payment_id).maybeSingle();
  if(error||!payment)return reply({error:"Payment not found"},404);
  const {error:updateError}=await supa.from("tier_payment_submissions").update({status:String(status).toUpperCase(),reviewed_at:new Date().toISOString(),reviewed_by:null}).eq("id",payment_id);
  if(updateError)return reply({error:"Could not review payment"},500);
  if(status==="approved"){const {error:tierError}=await supa.from("profiles").update({tier:String(payment.plan).toUpperCase()}).eq("id",payment.user_id);if(tierError)return reply({error:"Payment approved but tier activation failed"},500);}
  await supa.from("admin_audit_log").insert({action:"payment_"+status,target_user_id:payment.user_id,details:{username,payment_id}});
  return reply({ok:true});
 }
 return reply({error:"Unknown action"},400);
});