// Public sales page. Prices, limits and report texts come from the product itself, so they cannot drift.
import {PLANS} from "./saas-plans.mjs";
import {KNOWLEDGE} from "./friendly.mjs";
import {operator} from "./legal.mjs";
import {siteOrigin} from "./site.mjs";
import {FONT_BASE64} from "./landing-font.mjs";
export const LANDING_CSP="default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; form-action 'none'; base-uri 'none'; frame-ancestors 'none'";
export const landingFont=headers=>new Response(Uint8Array.from(atob(FONT_BASE64),c=>c.charCodeAt(0)),{headers:{...headers,"Content-Type":"font/woff2","Cache-Control":"public, max-age=31536000, immutable"}});
const esc=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const brl=v=>v.toLocaleString("pt-BR",{style:"currency",currency:"BRL"});
const SAMPLES=[
 {tab:"Criptografia antiga",raw:"TLS 1.0   offered (deprecated)",key:"tls_legacy"},
 {tab:"Scripts sem regra",raw:"Content Security Policy (CSP) Header Not Set [10038]",key:"zap_10038"},
 {tab:"HTTPS incompleto",raw:"Strict-Transport-Security Header Not Set [10035]",key:"zap_10035"}
];
const LEVEL={alta:"Prioridade alta",media:"Prioridade média",baixa:"Prioridade baixa",revisar:"Revisar"};
const sites=n=>n===1?"1 site":n+" sites";
function plan(id,p,cta){
 const rows=[sites(p.domains),p.scansPerWeek?p.scansPerWeek+" auditoria por semana":p.scansPerMonth+" auditorias por mês",p.active?"Auditoria conservadora e testes ativos":"Auditoria conservadora",p.schedule==="daily"?"Repete a auditoria todo dia":p.schedule?"Repete a auditoria toda semana":"Você inicia cada auditoria",p.aiPerDay+" perguntas por dia ao assistente"];
 return `<article class="plan${id==="pro"?" pick":""}"><h3>${esc(p.name)}</h3><p class="price">${p.price?`<strong>${brl(p.price)}</strong> por mês`:"<strong>R$ 0</strong>"}</p><ul>${rows.map(r=>`<li>${esc(r)}</li>`).join("")}</ul><a class="button${id==="pro"?"":" quiet"}" href="${cta.href}">${p.price?"Começar no "+esc(p.name):esc(cta.label)}</a></article>`;
}
export function landingPage(env){
 const {who,contact}=operator(env),open=env.SAAS_SIGNUP==="1";
 const cta=open?{href:"/saas#criar-conta",label:"Criar conta grátis"}:{href:"https://wa.me/5516982338805?text="+encodeURIComponent("Olá! Quero conhecer a Blindora."),label:"Falar no WhatsApp"};
 const faq=[
  ["Preciso entender de segurança?","Não. O relatório diz o que foi encontrado, por que importa e como corrigir. Se quem cuida do site é outra pessoa, envie o relatório para ela."],
  ["A auditoria pode derrubar meu site?","A auditoria conservadora só acessa e observa as páginas. Os testes ativos, dos planos pagos, enviam tentativas de ataque controladas e podem afetar sistemas frágeis. Eles só rodam depois que liberamos o site e você confirma. Tenha backup e prefira horários de pouco movimento."],
  ["Posso auditar o site de outra empresa?","Só com autorização do responsável. Você declara sua relação com o site, e a declaração fica registrada. Além disso, a Blindora confere no DNS, antes de cada auditoria, se quem pediu controla o domínio."],
  ["O relatório garante que meu site está seguro?","Não. Nenhuma ferramenta automática encontra todas as falhas, e alguns alertas precisam ser confirmados por uma pessoa. O relatório mostra por onde começar."],
  ["O plano renova sozinho?","Não. Cada pagamento por Pix ou cartão libera 32 dias. Para continuar, você paga de novo no painel. Se não pagar, a conta volta ao plano grátis."],
  ["E se eu desistir?",`Você tem 7 dias depois do pagamento para pedir o dinheiro de volta, ${contact}.`]
 ];
 return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blindora: auditoria de segurança para sites</title><meta name="description" content="A Blindora audita a segurança do seu site e entrega um relatório em português, com o que corrigir primeiro. Comece grátis."><meta property="og:title" content="Blindora: auditoria de segurança para sites"><meta property="og:description" content="Descubra o que corrigir no seu site, em português claro.">${siteOrigin(env)?`<link rel="canonical" href="${siteOrigin(env)}/"><meta property="og:url" content="${siteOrigin(env)}/">`:""}<meta name="theme-color" content="#0a4a43">
<style>
@font-face{font-family:Bricolage;src:url(/blindora/fonte.woff2) format("woff2");font-weight:200 800;font-display:swap}
:root{--deep:#0a4a43;--brand:#0b6b60;--mist:#e3efec;--paper:#fff;--ink:#13282a;--soft:#4d6263;--line:#cddcd9;--alert:#a61b29}
*{box-sizing:border-box}html{scroll-behavior:smooth;-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:17px/1.6 Bricolage,system-ui,sans-serif}
a{color:var(--brand)}h1,h2,h3,p,ul{margin:0}:focus-visible{outline:3px solid #f2b544;outline-offset:3px;border-radius:4px}
.wrap{width:min(1080px,100% - 40px);margin:auto}
.top{background:var(--deep);color:#fff;padding-bottom:210px}
.bar{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:18px 0}
.bar b{font-size:22px;font-weight:700;letter-spacing:-.02em}.bar a{color:#fff;padding:10px 0;min-height:44px}
.hero{padding:52px 0 44px;max-width:780px}
h1{font-size:clamp(38px,7.4vw,68px);line-height:1.02;letter-spacing:-.035em;font-weight:700;text-wrap:balance}
.hero p{font-size:clamp(18px,2.3vw,21px);line-height:1.5;color:#cfe3df;margin:20px 0 28px;max-width:56ch}
.button{display:inline-flex;align-items:center;justify-content:center;min-height:50px;padding:12px 22px;border-radius:8px;background:var(--brand);border:1px solid var(--brand);color:#fff;font-weight:600;text-decoration:none}
.button:hover{background:var(--deep)}.top .button{background:#f2b544;border-color:#f2b544;color:#2b1f04}.top .button:hover{background:#ffc75f}
.button.quiet{background:transparent;color:var(--brand)}.button.quiet:hover{background:var(--mist)}
.hero small{display:block;margin-top:14px;color:#a9cbc5;font-size:15px}
.demo{margin-top:-190px;background:var(--paper);border:1px solid var(--line);border-radius:4px;box-shadow:0 26px 50px -30px #0a4a4399;position:relative}
.demo input{position:absolute;opacity:0;pointer-events:none}
.tabs{display:flex;border-bottom:1px solid var(--line)}
.tabs label{flex:1;padding:16px 10px;text-align:center;font-weight:600;font-size:16px;line-height:1.25;color:var(--soft);cursor:pointer;border-bottom:3px solid transparent;margin-bottom:-1px;display:flex;align-items:center;justify-content:center}
.tabs label:hover{color:var(--ink)}
#t0:checked~.tabs label[for=t0],#t1:checked~.tabs label[for=t1],#t2:checked~.tabs label[for=t2]{color:var(--brand);border-color:var(--brand)}
#t0:focus-visible~.tabs label[for=t0],#t1:focus-visible~.tabs label[for=t1],#t2:focus-visible~.tabs label[for=t2]{outline:3px solid #f2b544;outline-offset:-3px}
.sheet{display:none;grid-template-columns:minmax(0,4fr) minmax(0,7fr)}#t0:checked~.s0,#t1:checked~.s1,#t2:checked~.s2{display:grid}
.raw{background:#edf2f1;padding:28px;border-right:1px solid var(--line)}.raw p,.note{font-size:15px;color:var(--soft)}
.raw code{display:block;margin-top:12px;font:15px/1.6 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere;color:var(--ink)}
.plain{padding:28px 32px 34px}.plain h2{font-size:clamp(23px,3vw,30px);line-height:1.15;letter-spacing:-.02em;margin:4px 0 18px}
.level{color:var(--alert);font-weight:600;font-size:16px}.plain dl{margin:0;display:grid;gap:14px}.plain dt{font-weight:700}.plain dd{margin:2px 0 0;color:var(--soft)}
.plain .fix{border-left:4px solid var(--brand);padding-left:16px}.plain .fix dd{color:var(--ink)}
.note{padding:14px 0 0}
section{padding:84px 0 0}h2{font-size:clamp(29px,4.4vw,42px);line-height:1.1;letter-spacing:-.03em;font-weight:700;text-wrap:balance}
.steps{list-style:none;padding:0;margin-top:30px;border-top:1px solid var(--line)}
.steps li{display:grid;grid-template-columns:52px minmax(0,4fr) minmax(0,6fr);gap:20px;padding:24px 0;border-bottom:1px solid var(--line)}
.steps span{font-size:30px;line-height:1.1;font-weight:700;color:var(--brand)}.steps h3{font-size:21px;line-height:1.25}.steps p{color:var(--soft)}
.checks{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:26px 56px;margin-top:28px}.checks h3{font-size:19px}.checks p{color:var(--soft)}
.plans{background:var(--mist);margin-top:84px;padding:76px 0}
.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));margin-top:32px;background:var(--paper);border:1px solid var(--line);border-radius:4px}
.plan{padding:28px;display:flex;flex-direction:column;border-right:1px solid var(--line)}.plan:last-child{border:0}.plan.pick{box-shadow:inset 0 5px 0 var(--brand)}
.plan h3{font-size:22px}.price{margin:6px 0 16px;color:var(--soft)}.price strong{font-size:32px;letter-spacing:-.03em;color:var(--ink)}
.plan ul{padding:0;list-style:none;margin-bottom:24px;flex:1}.plan li{padding:9px 0;border-top:1px solid var(--line);font-size:16px;line-height:1.4}
.pay{margin-top:18px;color:var(--soft)}
.faq{margin-top:22px;border-top:1px solid var(--line)}details{border-bottom:1px solid var(--line)}summary{cursor:pointer;padding:18px 0;font-weight:600;font-size:19px;line-height:1.35}details p{padding:0 0 20px;color:var(--soft);max-width:68ch}
.end{padding:84px 0 88px}.end .button{margin-top:24px}
footer{background:var(--deep);color:#cfe3df;font-size:15px;padding:30px 0 36px}footer a{color:#fff;overflow-wrap:anywhere}footer nav{display:flex;flex-wrap:wrap;gap:4px 24px;margin-top:10px}footer nav a{padding:8px 0}
@media(max-width:760px){.hero{padding:30px 0 40px}.tabs label{font-size:15px;padding:14px 6px}.sheet{grid-template-columns:1fr}.raw{border-right:0;border-bottom:1px solid var(--line);padding:20px}.plain{padding:22px 20px 26px}section{padding-top:64px}.steps li{grid-template-columns:36px minmax(0,1fr);gap:6px 12px}.steps p{grid-column:2}.checks,.grid{grid-template-columns:1fr}.plan{border-right:0;border-bottom:1px solid var(--line)}.plans{margin-top:64px;padding:60px 0}.end{padding:64px 0}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}}
</style></head><body>
<header class="top"><div class="wrap"><div class="bar"><b>Blindora</b><a href="/saas">Entrar</a></div>
<div class="hero"><h1>Saiba o que corrigir no seu site antes que alguém se aproveite</h1><p>A Blindora audita a segurança do seu site e entrega um relatório em português, com as correções em ordem de prioridade.</p><a class="button" href="${cta.href}">${cta.label}</a>${open?`<small>${PLANS.core.scansPerWeek} auditoria grátis por semana, sem cartão.</small>`:""}</div></div></header>
<main><div class="wrap"><div class="demo" role="group" aria-label="Exemplos de alertas explicados">${SAMPLES.map((s,i)=>`<input type="radio" name="exemplo" id="t${i}"${i?"":" checked"}>`).join("")}<div class="tabs">${SAMPLES.map((s,i)=>`<label for="t${i}">${s.tab}</label>`).join("")}</div>${SAMPLES.map((s,i)=>{const k=KNOWLEDGE[s.key];return `<div class="sheet s${i}"><div class="raw"><p>O que a ferramenta técnica mostra</p><code>${esc(s.raw)}</code></div><div class="plain"><p class="level">${LEVEL[k.priority]}</p><h2>${esc(k.title)}</h2><dl><div><dt>O que foi identificado?</dt><dd>${esc(k.description)}</dd></div><div><dt>Por que isso importa?</dt><dd>${esc(k.impact)}</dd></div><div class="fix"><dt>Como corrigir</dt><dd>${esc(k.recommendation)}</dd></div></dl></div></div>`}).join("")}</div><p class="note">Textos do relatório da Blindora, com alertas de exemplo.</p></div>
<section><div class="wrap"><h2>Do cadastro ao relatório</h2><ol class="steps"><li><span>1</span><h3>Cadastre o endereço do site</h3><p>Crie a conta, abra um projeto e informe o site que é seu ou que você tem autorização para testar.</p></li><li><span>2</span><h3>Confirme que o domínio é seu</h3><p>Adicione no DNS o código que a Blindora mostra. Assim ninguém audita o seu site sem permissão.</p></li><li><span>3</span><h3>Inicie a auditoria</h3><p>Ela roda em um ambiente isolado e leva alguns minutos. Você pode fechar a página e voltar depois.</p></li><li><span>4</span><h3>Corrija pela ordem</h3><p>Leia o relatório, pergunte ao assistente de IA o que não ficou claro e rode de novo para conferir.</p></li></ol></div></section>
<section><div class="wrap"><h2>O que a auditoria verifica</h2><div class="checks"><div><h3>Conexão segura</h3><p>Versões de criptografia, certificado e configuração do HTTPS.</p></div><div><h3>Proteções do navegador</h3><p>Regras que o site deveria enviar para limitar scripts, molduras e permissões.</p></div><div><h3>O que está exposto</h3><p>Páginas, endereços e subdomínios que aparecem para quem procura.</p></div><div><h3>Falhas conhecidas</h3><p>Nos planos pagos, testes ativos procuram arquivos esquecidos e problemas já catalogados.</p></div></div></div></section>
<div class="plans" id="planos"><div class="wrap"><h2>Comece grátis e pague quando precisar de mais</h2><div class="grid">${Object.entries(PLANS).map(([id,p])=>plan(id,p,cta)).join("")}</div><p class="pay">Pagamento por Pix ou cartão no Mercado Pago. Não renova sozinho.</p></div></div>
<section><div class="wrap"><h2>Perguntas antes de começar</h2><div class="faq">${faq.map(([a,b])=>`<details><summary>${a}</summary><p>${b}</p></details>`).join("")}</div></div></section>
<div class="end wrap"><h2>Faça a primeira auditoria do seu site</h2><a class="button" href="${cta.href}">${cta.label}</a></div></main>
<footer><div class="wrap"><p>Blindora é oferecida por ${who}.</p><p>Atendimento ${contact}${open?' ou pelo <a href="https://wa.me/5516982338805" rel="noopener">WhatsApp (16) 98233-8805</a>':""}.</p><nav aria-label="Documentos"><a href="/termos">Termos de uso</a><a href="/privacidade">Política de privacidade</a><a href="/denuncia">Denunciar uso indevido</a></nav></div></footer></body></html>`;
}
