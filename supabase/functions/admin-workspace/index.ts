import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
const cors={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Headers":"authorization, apikey, content-type, x-admin-session","Access-Control-Allow-Methods":"POST, OPTIONS"};
const reply=(data:unknown,status=200)=>new Response(JSON.stringify(data),{status,headers:{...cors,"Content-Type":"application/json"}});
const hex=(b:Uint8Array)=>Array.from(b).map(x=>x.toString(16).padStart(2,"0")).join("");
const digest=async(s:string)=>hex(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(s))));
const legacy=[["Chethan","OWNER"],["Vijay","FOUNDER"],["Kedar","CMO"],["ITAdmin","IT_ADMIN"],["Shoaib","DEVELOPER"]];
const db=()=>createClient(Deno.env.get("SUPABASE_URL")!,Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!,{auth:{persistSession:false,autoRefreshToken:false}});
const audit=async(s:any,actor:string,action:string,target:string|null=null,task:string|null=null,details:Record<string,unknown>={})=>{await s.from("nl_admin_audit_events").insert({actor,action,target_username:target,task_id:task,details});};
const ensureLegacy=async(s:any)=>{
 for(const [username,role] of legacy){
  await s.from("nl_admin_staff").upsert({username,role,password_salt:"LEGACY",password_hash:"LEGACY",iterations:310000,enabled:true,created_by:"system"},{onConflict:"username",ignoreDuplicates:true});
  await s.from("admin_accounts").upsert({username,password_hash:"managed-by-admin-console",role:role==="OWNER"?"OWNER":"MANAGER",enabled:true},{onConflict:"username",ignoreDuplicates:true});
 }
};
Deno.serve(async(req)=>{
 if(req.method==="OPTIONS")return new Response("ok",{headers:cors});
 if(req.method!=="POST")return reply({error:"POST required"},405);
 let body:any;try{body=await req.json();}catch{return reply({error:"Invalid JSON"},400);}
 const token=String(req.headers.get("x-admin-session")||"");if(!token)return reply({error:"Admin session required"},401);
 const s=db(),tokenHash=await digest(token);
 const {data:session,error:sessionError}=await s.from("admin_sessions").select("username").eq("token_hash",tokenHash).gt("expires_at",new Date().toISOString()).maybeSingle();
 if(sessionError||!session)return reply({error:"Admin session expired. Sign in again."},401);
 const username=session.username,action=String(body.action||"");
 if(action==="staff-list")await ensureLegacy(s);
 let {data:member,error:memberError}=await s.from("nl_admin_staff").select("username,role,enabled").eq("username",username).maybeSingle();
 if(!member&&!memberError){
  const legacyRole=legacy.find(x=>x[0]===username)?.[1];
  if(legacyRole){
   await s.from("nl_admin_staff").upsert({username,role:legacyRole,password_salt:"LEGACY",password_hash:"LEGACY",iterations:310000,enabled:true,created_by:"system"},{onConflict:"username",ignoreDuplicates:true});
   await s.from("admin_accounts").upsert({username,password_hash:"managed-by-admin-console",role:legacyRole==="OWNER"?"OWNER":"MANAGER",enabled:true},{onConflict:"username",ignoreDuplicates:true});
   const retry=await s.from("nl_admin_staff").select("username,role,enabled").eq("username",username).maybeSingle();member=retry.data;memberError=retry.error;
  }
 }
 if(memberError||!member||!member.enabled)return reply({error:"Admin disabled"},403);
 const role=member.role,owner=["OWNER","FOUNDER"].includes(role);
 if(action==="staff-password-change"){
  const target=String(body.username||username).trim(),currentPassword=String(body.current_password||""),newPassword=String(body.new_password||"");
  if(newPassword.length<12||newPassword.length>128)return reply({error:"New password must be 12–128 characters."},400);
  const {data:targetRow,error:targetError}=await s.from("nl_admin_staff").select("username,role,enabled,password_salt,password_hash,iterations").eq("username",target).maybeSingle();
  if(targetError||!targetRow||!targetRow.enabled)return reply({error:"Active staff account not found."},404);
  if(target!==username){if(!owner)return reply({error:"Only owners can reset another staff member’s password."},403);if(["OWNER","FOUNDER"].includes(targetRow.role))return reply({error:"Owner and founder passwords can only be changed by their own account."},403);}
  else {
   if(!currentPassword)return reply({error:"Enter your current password."},400);
   if(!targetRow.password_salt||!targetRow.password_hash||targetRow.password_hash==="LEGACY")return reply({error:"This legacy account needs an owner-assisted password reset."},400);
   const key=await crypto.subtle.importKey("raw",new TextEncoder().encode(currentPassword),"PBKDF2",false,["deriveBits"]);
   const iterations=Number(targetRow.iterations)||310000;
   const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:Uint8Array.from(String(targetRow.password_salt).match(/.{2}/g)!.map(x=>parseInt(x,16))),iterations},key,256);
   if(hex(new Uint8Array(bits))!==targetRow.password_hash)return reply({error:"Current password is incorrect."},403);
  }
  const salt=hex(crypto.getRandomValues(new Uint8Array(16))),key=await crypto.subtle.importKey("raw",new TextEncoder().encode(newPassword),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:Uint8Array.from(salt.match(/.{2}/g)!.map(x=>parseInt(x,16))),iterations:310000},key,256),hash=hex(new Uint8Array(bits));
  const {error}=await s.from("nl_admin_staff").update({password_salt:salt,password_hash:hash,iterations:310000,updated_at:new Date().toISOString()}).eq("username",target);
  if(error)return reply({error:"Could not update password."},500);
  await audit(s,username,target===username?"staff_password_changed":"staff_password_reset",target,null,{changed_by_owner:target!==username});
  return reply({ok:true});
 }
 if(action==="staff-list"){
  const {data,error}=await s.from("nl_admin_staff").select("username,role,enabled,created_at,created_by,hierarchy_order").order("hierarchy_order",{ascending:true}).order("created_at",{ascending:true}).limit(100);
  if(error)return reply({error:"Could not load staff."},500);return reply({staff:data||[]});
 }
 if(action==="staff-create"){
  if(!owner)return reply({error:"Only owners can add staff."},403);
  const name=String(body.username||"").trim(),password=String(body.password||""),newRole=String(body.role||"").trim().toUpperCase().replace(/\s+/g,"_");
  if(!/^[A-Za-z0-9._-]{3,32}$/.test(name))return reply({error:"Username must be 3–32 characters using letters, numbers, dots, underscores or hyphens."},400);
  if(newRole.length<2||newRole.length>32||!/^[A-Z][A-Z0-9_-]*$/.test(newRole)||["OWNER","FOUNDER"].includes(newRole))return reply({error:"Enter a valid custom role title (2–32 letters, numbers, spaces or hyphens)."},400);
  if(password.length<12||password.length>128)return reply({error:"Password must be 12–128 characters."},400);
  const salt=hex(crypto.getRandomValues(new Uint8Array(16))),key=await crypto.subtle.importKey("raw",new TextEncoder().encode(password),"PBKDF2",false,["deriveBits"]);
  const bits=await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:Uint8Array.from(salt.match(/.{2}/g)!.map(x=>parseInt(x,16))),iterations:310000},key,256),hash=hex(new Uint8Array(bits));
  const {data:lastStaff}=await s.from("nl_admin_staff").select("hierarchy_order").not("role","in","(OWNER,FOUNDER)").order("hierarchy_order",{ascending:false}).limit(1).maybeSingle();
  const {error}=await s.from("nl_admin_staff").insert({username:name,role:newRole,hierarchy_order:(lastStaff?.hierarchy_order??10)+10,password_salt:salt,password_hash:hash,iterations:310000,enabled:true,created_by:username});
  if(error)return reply({error:error.code==="23505"?"That username already exists.":"Could not create staff account."},error.code==="23505"?409:500);
  const {error:linkError}=await s.from("admin_accounts").upsert({username:name,password_hash:"managed-by-admin-console",role:"MANAGER",enabled:true},{onConflict:"username",ignoreDuplicates:true});
  if(linkError){await s.from("nl_admin_staff").delete().eq("username",name);return reply({error:"Could not link the account to the session service."},500);}
  await audit(s,username,"staff_created",name,null,{role:newRole});return reply({ok:true});
 }
 if(action==="staff-update"){
  if(!owner)return reply({error:"Only owners can manage staff access."},403);
  const target=String(body.username||"").trim(),updates:any={updated_at:new Date().toISOString()};
  if(!target||target===username)return reply({error:"You cannot change your own access here."},400);
  const {data:targetRow}=await s.from("nl_admin_staff").select("role,hierarchy_order").eq("username",target).maybeSingle();
  if(!targetRow)return reply({error:"Staff member not found."},404);
  if(["OWNER","FOUNDER"].includes(targetRow.role))return reply({error:"Owner and founder access cannot be changed here."},403);
  if(body.enabled!==undefined)updates.enabled=!!body.enabled;
  if(body.role!==undefined){const next=String(body.role).trim().toUpperCase().replace(/\s+/g,"_");if(next.length<2||next.length>32||!/^[A-Z][A-Z0-9_-]*$/.test(next)||["OWNER","FOUNDER"].includes(next))return reply({error:"Enter a valid custom role title."},400);updates.role=next;}
  const {error}=await s.from("nl_admin_staff").update(updates).eq("username",target);
  if(error)return reply({error:"Could not update staff member."},500);
  await audit(s,username,"staff_updated",target,null,{enabled:updates.enabled,role:updates.role});return reply({ok:true});
 }
 if(action==="staff-reorder"){
  if(!owner)return reply({error:"Only owners can change the staff hierarchy."},403);
  const target=String(body.username||"").trim(),direction=String(body.direction||"");
  if(!["up","down"].includes(direction))return reply({error:"Choose up or down."},400);
  const {data:ordered,error}=await s.from("nl_admin_staff").select("username,role,hierarchy_order").not("role","in","(OWNER,FOUNDER)").order("hierarchy_order",{ascending:true}).order("created_at",{ascending:true});
  if(error)return reply({error:"Could not load staff hierarchy."},500);
  const index=(ordered||[]).findIndex((x:any)=>x.username===target);
  const other=(ordered||[])[index+(direction==="up"?-1:1)];
  if(index<0||!other)return reply({error:"That staff member cannot move further."},400);
  const current=ordered[index];
  const {error:first}=await s.from("nl_admin_staff").update({hierarchy_order:other.hierarchy_order}).eq("username",current.username);
  const {error:second}=await s.from("nl_admin_staff").update({hierarchy_order:current.hierarchy_order}).eq("username",other.username);
  if(first||second)return reply({error:"Could not update hierarchy order."},500);
  await audit(s,username,"staff_hierarchy_changed",target,null,{direction,swapped_with:other.username});
  return reply({ok:true});
 }
 if(action==="task-list"){
  let q=s.from("nl_admin_tasks").select("id,title,description,assigned_to,created_by,status,priority,due_at,completed_at,created_at,updated_at").order("due_at",{ascending:true,nullsFirst:false}).order("created_at",{ascending:false}).limit(200);
  if(!owner)q=q.eq("assigned_to",username);
  const {data,error}=await q;if(error)return reply({error:"Could not load tasks."},500);return reply({tasks:data||[]});
 }
 if(action==="task-create"){
  if(!owner)return reply({error:"Only owners can assign tasks."},403);
  const title=String(body.title||"").trim(),description=String(body.description||"").trim(),assignee=String(body.assigned_to||"").trim(),priority=String(body.priority||"NORMAL").toUpperCase();
  if(title.length<3||title.length>140||description.length>4000||!["LOW","NORMAL","HIGH","URGENT"].includes(priority))return reply({error:"Check the title, description and priority."},400);
  const {data:target}=await s.from("nl_admin_staff").select("enabled").eq("username",assignee).maybeSingle();
  if(!target||!target.enabled)return reply({error:"Choose an active staff member."},400);
  let dueAt:string|null=null;if(body.due_at){const d=new Date(body.due_at);if(Number.isNaN(d.getTime()))return reply({error:"Invalid due date."},400);dueAt=d.toISOString();}
  const {data:task,error}=await s.from("nl_admin_tasks").insert({title,description,assigned_to:assignee,created_by:username,priority,due_at:dueAt}).select("id").single();
  if(error)return reply({error:"Could not create task."},500);await audit(s,username,"task_created",assignee,task.id,{title,priority,due_at:dueAt});return reply({ok:true,task_id:task.id});
 }
 if(action==="task-status"){
  const id=String(body.task_id||""),status=String(body.status||"").toUpperCase();
  if(!id||!["TODO","IN_PROGRESS","REVIEW","DONE"].includes(status))return reply({error:"Choose a valid task status."},400);
  const {data:task}=await s.from("nl_admin_tasks").select("assigned_to").eq("id",id).maybeSingle();
  if(!task)return reply({error:"Task not found."},404);if(!owner&&task.assigned_to!==username)return reply({error:"You can only update tasks assigned to you."},403);
  const {error}=await s.from("nl_admin_tasks").update({status,completed_at:status==="DONE"?new Date().toISOString():null,updated_at:new Date().toISOString()}).eq("id",id);
  if(error)return reply({error:"Could not update task."},500);await audit(s,username,"task_status_changed",task.assigned_to,id,{status});return reply({ok:true});
 }
 if(action==="task-delete"){
  if(!owner)return reply({error:"Only owners can delete tasks."},403);const id=String(body.task_id||"");
  const {data:task}=await s.from("nl_admin_tasks").select("assigned_to,title").eq("id",id).maybeSingle();if(!task)return reply({error:"Task not found."},404);
  const {error}=await s.from("nl_admin_tasks").delete().eq("id",id);if(error)return reply({error:"Could not delete task."},500);
  await audit(s,username,"task_deleted",task.assigned_to,id,{title:task.title});return reply({ok:true});
 }
 if(action==="audit-list"){
  if(!owner)return reply({error:"Only owners can view the global audit feed."},403);
  const {data,error}=await s.from("nl_admin_audit_events").select("id,actor,action,target_username,task_id,details,created_at").order("created_at",{ascending:false}).limit(100);
  if(error)return reply({error:"Could not load audit feed."},500);return reply({events:data||[]});
 }
 return reply({error:"Unknown action"},400);
});