// Small helpers shared by the managed-service modules.
const enc=new TextEncoder();
export const now=()=>Math.floor(Date.now()/1000);
export const q=(env,sql,...args)=>env.DB.prepare(sql).bind(...args);
export const fail=(status,message)=>{throw Object.assign(new Error(message),{status})};
export const hex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,"0")).join("");
export const random=(n=32)=>hex(crypto.getRandomValues(new Uint8Array(n)));
export const digest=async s=>hex(await crypto.subtle.digest("SHA-256",enc.encode(s)));
export async function batch(env,statements){if(typeof env.DB.batch==="function")return env.DB.batch(statements);const out=[];for(const s of statements)out.push(await s.run());return out;}
export function equal(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let n=0;for(let i=0;i<a.length;i++)n|=a.charCodeAt(i)^b.charCodeAt(i);return n===0;}
export async function passwordHash(password,salt){
 const key=await crypto.subtle.importKey("raw",enc.encode(password),"PBKDF2",false,["deriveBits"]);
 return hex(await crypto.subtle.deriveBits({name:"PBKDF2",hash:"SHA-256",salt:enc.encode(salt),iterations:100000},key,256));
}
export async function permit(env,key,max,seconds=3600){
 const bucket=await digest("limit:"+key),t=now();
 await q(env,"INSERT INTO saas_mail_limits(bucket,since,attempts) VALUES(?,?,1) ON CONFLICT(bucket) DO UPDATE SET attempts=CASE WHEN since<=? THEN 1 ELSE attempts+1 END,since=CASE WHEN since<=? THEN excluded.since ELSE since END",bucket,t,t-seconds,t-seconds).run();
 return Number((await q(env,"SELECT attempts FROM saas_mail_limits WHERE bucket=?",bucket).first()).attempts)<=max;
}
