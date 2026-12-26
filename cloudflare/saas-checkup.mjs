// What no scan can see: backup, access and leaked passwords (answers) and the Microsoft 365 settings (one reading, nothing kept but the result).
import {q,now,fail} from "./saas-core.mjs";
const YES="sim",NO="nao",UNKNOWN="naosei";
// good: the safe answer. The order is the order of repair.
export const QUESTIONS=[
 {id:"backup",area:"Backup",ask:"Existe uma cópia dos dados da empresa feita automaticamente?",good:YES,title:"Não há cópia automática dos dados",why:"Se um ataque ou defeito apagar tudo, não há de onde voltar.",todo:"Podem ligar uma cópia automática diária do banco de dados e dos arquivos?"},
 {id:"fora",area:"Backup",ask:"Uma dessas cópias fica fora do servidor e do computador do dia a dia?",good:YES,title:"A cópia fica no mesmo lugar dos dados",why:"Quem sequestra os dados procura e apaga as cópias que estiverem ao alcance.",todo:"Podem guardar uma cópia em outro serviço, com outra senha e proteção contra exclusão?"},
 {id:"teste",area:"Backup",ask:"Alguém já restaurou uma cópia para ver se funciona, nos últimos 6 meses?",good:YES,title:"Ninguém testou se a cópia funciona",why:"Muita cópia só mostra que está quebrada no dia em que é preciso.",todo:"Podem restaurar uma cópia em um ambiente separado e me dizer quanto tempo levou?"},
 {id:"doisfatores",area:"Acessos",ask:"O e-mail da empresa pede um segundo código além da senha?",good:YES,title:"O e-mail entra só com a senha",why:"Com o e-mail, um invasor troca a senha de quase todo o resto.",todo:"Podem exigir a confirmação em duas etapas no e-mail de todos?"},
 {id:"contas",area:"Acessos",ask:"O mesmo vale para o banco, a hospedagem, o domínio e as redes sociais?",good:YES,title:"Contas importantes entram só com a senha",why:"Perder o domínio ou a hospedagem tira o site e o e-mail do ar.",todo:"Podem ligar a confirmação em duas etapas na hospedagem, no domínio, no banco e nas redes sociais?"},
 {id:"saida",area:"Acessos",ask:"Quando alguém sai da empresa, os acessos são cortados no mesmo dia?",good:YES,title:"Quem sai pode continuar com acesso",why:"Contas esquecidas são usadas por ex-funcionários e por invasores.",todo:"Podem listar quem tem acesso a quê e remover quem já saiu?"},
 {id:"compartilhada",area:"Acessos",ask:"Existe senha usada por mais de uma pessoa?",good:NO,title:"Há senhas compartilhadas",why:"Não dá para saber quem fez o quê, nem cortar o acesso de uma pessoa só.",todo:"Podem criar um usuário para cada pessoa e trocar a senha compartilhada?"},
 {id:"atualiza",area:"Aparelhos",ask:"Computadores e celulares do trabalho se atualizam sozinhos?",good:YES,title:"Aparelhos podem estar desatualizados",why:"Falhas já corrigidas continuam abertas em quem não atualiza.",todo:"Podem ligar a atualização automática em todos os aparelhos do trabalho?"},
 {id:"vazamento",area:"Vazamentos",ask:"Você conferiu, nos últimos 3 meses, se e-mails da empresa apareceram em vazamentos?",good:YES,title:"Ninguém conferiu se senhas vazaram",why:"Senhas vazadas em outros sites são testadas no e-mail e nos sistemas da empresa.",todo:"Podem conferir o domínio da empresa no Have I Been Pwned e trocar as senhas de quem aparecer?"},
 {id:"plano",area:"Se acontecer",ask:"Está escrito quem chamar e o que desligar se houver um ataque?",good:YES,title:"Não há plano para o dia do ataque",why:"Nas primeiras horas, a falta de combinado aumenta o prejuízo.",todo:"Podem escrever em uma página quem decide, quem é chamado e o que é desligado primeiro?"}
];
const load=(env,w,kind)=>q(env,"SELECT data,updated FROM saas_checkups WHERE workspace_id=? AND kind=?",w,kind).first();
const save=(env,w,kind,data)=>q(env,"INSERT INTO saas_checkups(workspace_id,kind,data,updated) VALUES(?,?,?,?) ON CONFLICT(workspace_id,kind) DO UPDATE SET data=excluded.data,updated=excluded.updated",w,kind,JSON.stringify(data),now()).run();
/** Only the public part of each question reaches the browser; the server decides what is missing. */
export async function checkupView(env,user){
 const w=user.workspace_id,row=await load(env,w,"empresa"),ms=await load(env,w,"microsoft"),answers=row?JSON.parse(row.data):{};
 const missing=row?QUESTIONS.filter(x=>answers[x.id]!==x.good).map(({id,title,why,todo})=>({id,title,why,todo,unsure:answers[id]===UNKNOWN})):[];
 return {questions:QUESTIONS.map(({id,area,ask})=>({id,area,ask})),answers,updated:row?.updated||null,missing,good:row?QUESTIONS.length-missing.length:0,
  microsoft:{available:!!microsoft(env),updated:ms?.updated||null,items:ms?JSON.parse(ms.data):[]}};
}
export async function checkupSave(env,user,b){
 if(user.role==="viewer")fail(403,"Seu acesso é só de leitura");
 const answers={};
 for(const x of QUESTIONS){if(![YES,NO,UNKNOWN].includes(b.answers?.[x.id]))fail(422,"Responda todas as perguntas");answers[x.id]=b.answers[x.id]}
 await save(env,user.workspace_id,"empresa",answers);return checkupView(env,user);
}
// Microsoft 365. The administrator signs in at Microsoft and the token lives only during the request: no access is kept
// and nothing can be read later. Signing in also proves that the person belongs to that company.
const SCOPE="openid https://graph.microsoft.com/Policy.Read.All https://graph.microsoft.com/RoleManagement.Read.Directory";
const LOGIN="https://login.microsoftonline.com/organizations/oauth2/v2.0/";
const microsoft=env=>env.MS_CLIENT_ID&&env.MS_CLIENT_SECRET&&env.MS_CALLBACK_URL?{id:env.MS_CLIENT_ID,secret:env.MS_CLIENT_SECRET,callback:env.MS_CALLBACK_URL}:null;
const b64=x=>btoa(String.fromCharCode(...new Uint8Array(x))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
const nonce=()=>b64(crypto.getRandomValues(new Uint8Array(32)));
export async function microsoftStart(env,user){
 const app=microsoft(env);if(!app)fail(503,"Conexão com a Microsoft indisponível");
 if(user.role!=="owner")fail(403,"Apenas responsável");
 const state="ms-"+nonce(),verifier=nonce(),challenge=b64(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(verifier)));
 await q(env,"DELETE FROM saas_checkup_oauth WHERE expires<=? OR session_id=?",now(),user.csrf).run();
 await q(env,"INSERT INTO saas_checkup_oauth(state,session_id,workspace_id,verifier,expires) VALUES(?,?,?,?,?)",state,user.csrf,user.workspace_id,verifier,now()+600).run();
 return {url:LOGIN+"authorize?"+new URLSearchParams({client_id:app.id,response_type:"code",redirect_uri:app.callback,response_mode:"query",scope:SCOPE,state,code_challenge:challenge,code_challenge_method:"S256",prompt:"select_account"})};
}
export async function microsoftFinish(env,user,b,fetcher=fetch){
 const app=microsoft(env);if(!app)fail(503,"Conexão com a Microsoft indisponível");
 if(user.role!=="owner")fail(403,"Apenas responsável");
 if(!/^ms-[\w-]{43}$/.test(b.state||""))fail(422,"Autorização inválida");
 // Deleted when read: a code is never used twice.
 const flow=await q(env,"DELETE FROM saas_checkup_oauth WHERE state=? AND session_id=? AND workspace_id=? AND expires>? RETURNING verifier",b.state,user.csrf,user.workspace_id,now()).first();
 if(!flow)fail(403,"Autorização expirada ou pertencente a outra sessão. Comece de novo");
 if(typeof b.code!=="string"||!b.code||b.code.length>4096)fail(422,"A Microsoft não autorizou. É preciso entrar com um administrador da empresa");
 const res=await fetcher(LOGIN+"token",{method:"POST",redirect:"manual",body:new URLSearchParams({client_id:app.id,client_secret:app.secret,grant_type:"authorization_code",code:b.code,redirect_uri:app.callback,code_verifier:flow.verifier,scope:SCOPE})});
 const token=res.ok?(await res.json()).access_token:null;
 if(typeof token!=="string"||!token)fail(502,"A Microsoft não concluiu a autorização");
 const read=async path=>{
  const r=await fetcher("https://graph.microsoft.com/v1.0/"+path,{redirect:"manual",headers:{Authorization:"Bearer "+token}});
  return r.ok?await r.json():null;
 };
 const [defaults,access,roles,rules]=await Promise.all([read("policies/identitySecurityDefaultsEnforcementPolicy"),read("identity/conditionalAccess/policies"),
  read("directoryRoles/roleTemplateId=62e90394-69f5-4237-9190-012177145e10/members?$select=id"),read("policies/authorizationPolicy")]);
 if(!defaults&&!roles&&!rules)fail(502,"A Microsoft não liberou a leitura. É preciso entrar com um administrador da empresa");
 const items=microsoftItems({defaults,access,roles,rules});
 await save(env,user.workspace_id,"microsoft",items);return checkupView(env,user);
}
/** state: ok, falta (to fix) or confirmar (could not be read or needs a person). */
export function microsoftItems({defaults,access,roles,rules}){
 const items=[],add=(id,state,title,why,todo="")=>items.push({id,state,title,why,todo});
 const everyone=(access?.value||[]).some(p=>p.state==="enabled"&&p.conditions?.users?.includeUsers?.includes("All")&&(p.grantControls?.builtInControls?.includes("mfa")||p.grantControls?.authenticationStrength));
 if(defaults?.isEnabled||everyone)add("duas-etapas","ok","A confirmação em duas etapas é exigida","Só a senha não basta para entrar.");
 // Conditional Access needs a paid licence, and Microsoft refuses the reading without one: never call that a failure.
 else if(!defaults||!access)add("duas-etapas","confirmar",defaults?"O padrão que exige duas etapas está desligado":"Não consegui ler a exigência de duas etapas",defaults?"Pode haver outra regra que exija, mas a Microsoft não deixou ler.":"A Microsoft não devolveu essa configuração.","Podem confirmar se a confirmação em duas etapas é exigida de todos?");
 else add("duas-etapas","falta","A confirmação em duas etapas não é exigida de todos","Uma senha vazada basta para entrar no e-mail da empresa.","Podem ligar os Padrões de Segurança do Microsoft Entra ou uma regra que exija duas etapas de todos?");
 const n=Array.isArray(roles?.value)?roles.value.length:null;
 if(n===null)add("administradores","confirmar","Não consegui contar os administradores","A Microsoft não devolveu essa lista.","Podem confirmar quantas pessoas são administrador global?");
 else if(n>4)add("administradores","falta","Há "+n+" administradores com acesso total","Cada um deles é um alvo que abre a empresa inteira. A Microsoft recomenda menos de 5.","Podem reduzir os administradores globais para 2 a 4 pessoas?");
 else if(n<2)add("administradores","falta","Só uma pessoa tem acesso total","Se ela perder o acesso, ninguém consegue recuperar a conta da empresa.","Podem criar um segundo administrador global, guardado para emergência?");
 else add("administradores","ok",n+" administradores com acesso total","Está dentro do recomendado.");
 if(rules){
  const user=rules.defaultUserRolePermissions||{},consent=(user.permissionGrantPoliciesAssigned||[]).some(x=>/microsoft-user-default-legacy/.test(x));
  if(consent)add("aplicativos","falta","Qualquer funcionário pode liberar aplicativos de fora","Um aplicativo falso com esse aval lê e-mails sem precisar da senha.","Podem exigir a aprovação de um administrador para aplicativos novos?");
  else add("aplicativos","ok","Funcionários não liberam qualquer aplicativo sozinhos","Reduz o golpe do aplicativo falso.");
  if(rules.allowInvitesFrom==="everyone")add("convidados","falta","Até convidados podem convidar outras pessoas","O controle de quem vê os arquivos da empresa se perde.","Podem limitar os convites a administradores ou a quem precisa?");
 }else add("aplicativos","confirmar","Não consegui ler as regras de aplicativos","A Microsoft não devolveu essa configuração.","Podem confirmar quem pode aprovar aplicativos de fora?");
 return items;
}
