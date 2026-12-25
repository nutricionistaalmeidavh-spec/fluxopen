// Scope and signed-report validation shared by the administrator and customer audits.
export class WebError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const fail=(status,reason)=>{throw new WebError(status,reason)};
export function normalizeTarget(raw) {
  if(typeof raw!=="string" || raw.length>2048 || raw.length<10 || raw.trim()!==raw || /[\u0000-\u0020\u007f]/.test(raw))fail(422,"URL inválida");
  let u;try{u=new URL(raw);}catch{fail(422,"URL inválida")}
  if(!["http:","https:"].includes(u.protocol)||u.username||u.password||u.hash)fail(422,"Somente HTTP(S), sem credenciais ou fragmentos");
  const host=u.hostname.toLowerCase().replace(/^\[|\]$/g,"");
  if(!/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/.test(host)||host.length>253||!host.includes(".")||host.includes("..")||host.endsWith("."))fail(422,"Domínio público inválido");
  if(/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)||host.includes(":")||/^\d+$/.test(host.split(".").at(-1)))fail(422,"IPs e nomes numéricos são bloqueados");
  if(["localhost","local","internal","test","invalid","example"].some(x=>host===x||host.endsWith("."+x)))fail(422,"Domínio reservado ou interno");
  if(u.port&&!["80","443","8080","8443"].includes(u.port))fail(422,"Porta fora do conjunto permitido");
  // Host resolution and final public-IP validation happen again in the signed runner.
  return u.toString();
}
/** row: {url, mode, tools: JSON string} as authorized when the audit was created. */
export function validateReport(report,row){
  if(report.url!==row.url||report.mode!==row.mode||!Array.isArray(report.modules)||report.modules.length>10||!Array.isArray(report.findings)||report.findings.length>200)fail(422,"Relatório fora do escopo");
  const allowed=JSON.parse(row.tools);
  if(report.modules.some(m=>!m||typeof m!=="object"||!allowed.includes(m.tool)||!["ok","warning","error","skipped","timeout"].includes(m.status)||typeof m.excerpt!=="string"||m.excerpt.length>16000))fail(422,"Módulos inválidos");
  if(report.findings.some(f=>!f||typeof f!=="object"||!allowed.includes(f.tool)||typeof f.severity!=="string"||f.severity.length>30||typeof f.title!=="string"||f.title.length>500||typeof f.url!=="string"||f.url.length>2048||f.urls!==undefined&&(!Array.isArray(f.urls)||f.urls.length>12||f.urls.some(u=>typeof u!=="string"||u.length>2048))))fail(422,"Achados inválidos");
  if(!["completed","completed_with_errors","failed"].includes(report.status))fail(422,"Status de relatório inválido");
}
