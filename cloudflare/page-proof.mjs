// Proof of control without DNS, for sites on a free address such as meuapp.lovable.app.
// The only request made to an address typed by the customer: one GET of the home page, by name, over HTTPS, without
// cookies or parameters, following at most two moves between the address and its "www", and reading at most 1 MB.
const MAX=1_000_000;
/** Free addresses given by site builders: the person cannot create a record in their DNS. */
export const FREE_HOST=/\.(?:lovable\.app|lovableproject\.com|vercel\.app|netlify\.app|github\.io|gitlab\.io|pages\.dev|workers\.dev|web\.app|firebaseapp\.com|replit\.app|repl\.co|bolt\.host|base44\.app|v0\.app|onrender\.com|up\.railway\.app|fly\.dev|herokuapp\.com|surge\.sh|framer\.(?:app|website|ai)|webflow\.io|wixsite\.com|wixstudio\.com|wordpress\.com|blogspot\.com|myshopify\.com|carrd\.co|hostingersite\.com|glide\.page|bubbleapps\.io|streamlit\.app)$/;
const family=(a,b)=>a===b||a==="www."+b||b==="www."+a;
async function readPage(host){
 let url="https://"+host+"/";
 for(let i=0;i<3;i++){
  const res=await fetch(url,{redirect:"manual",headers:{Accept:"text/html","User-Agent":"Blindora-Confirmacao/1.0 (+https://blindora.artisys.dev/denuncia)"},signal:AbortSignal.timeout(8000)});
  if([301,302,303,307,308].includes(res.status)){
   const next=new URL(res.headers.get("location")||"",url);
   if(next.protocol!=="https:"||next.port||next.username||!family(next.hostname,host))return "";
   url=next.origin+next.pathname;continue;
  }
  if(!res.ok||!res.body||!/text\/html/i.test(res.headers.get("content-type")||""))return "";
  const reader=res.body.getReader(),parts=[];let size=0;
  while(size<MAX){const {done,value}=await reader.read();if(done)break;parts.push(value);size+=value.length}
  await reader.cancel().catch(()=>{});
  const all=new Uint8Array(size);let at=0;for(const p of parts){all.set(p,at);at+=p.length}
  return new TextDecoder().decode(all.subarray(0,MAX));
 }
 return "";
}
/** "etiqueta" (only who edits the code can add it), "texto" (weaker: some sites show what visitors write) or "". */
export async function pageProof(env,host,challenge){
 let html="";
 try{html=await (typeof env.SAAS_READ_PAGE==="function"?env.SAAS_READ_PAGE(host):readPage(host))}catch{return ""}
 if(!html.includes(challenge))return "";
 const head=html.split(/<body[\s>]/i)[0];
 for(const [tag] of head.matchAll(/<meta\b[^>]*>/gi))if(/\bname\s*=\s*["']?blindora["'\s]/i.test(tag)&&tag.includes(challenge))return "etiqueta";
 return "texto";
}
