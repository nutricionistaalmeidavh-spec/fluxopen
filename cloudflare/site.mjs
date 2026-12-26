// Public customer address (SITE_ORIGIN), separate from the technical address used by the owner,
// the GitHub App callback and the private executor (PUBLIC_ORIGIN).
const OWNER_TENANT="00000000-0000-4000-8000-000000000001";
export function siteOrigin(env){
 try{const u=new URL(env.SITE_ORIGIN);return u.protocol==="https:"?u.origin:null}catch{return null}
}
export const isSite=(env,url)=>{const s=siteOrigin(env);return !!s&&url.origin===s};
/** GitHub always returns to the registered address. A customer's return continues on the public one. */
export async function customerCallback(env,url){
 const site=siteOrigin(env),state=url.searchParams.get("state");
 if(!site||!/^[A-Za-z0-9_-]{20,200}$/.test(state||""))return null;
 const row=await env.DB.prepare("SELECT workspace_id FROM saas_github_oauth WHERE state=? AND expires>?").bind(state,Math.floor(Date.now()/1000)).first();
 return row&&row.workspace_id!==OWNER_TENANT?site+"/saas"+url.search:null;
}
