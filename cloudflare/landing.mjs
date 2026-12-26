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
// Motion is CSS only: the page keeps a CSP without scripts. Base styles are the final frame, so
// reduced motion and browsers without scroll timelines still show the complete content.
const words=(t,from=0)=>t.split(" ").map((x,i)=>`<span class="w"><span style="--i:${from+i}">${x}</span></span>`).join(" ");
// Listed in the order the demo finds them; the final order is the report's own priority.
const RANK={alta:0,media:1,baixa:2};
const STAGE=[
 {key:"zap_90004",raw:"Cross-Origin-Resource-Policy Missing [90004]",x:74,y:20},
 {key:"zap_10063",raw:"Permissions Policy Header Not Set [10063]",x:27,y:40},
 {key:"tls_legacy",raw:"TLS 1.0 offered (deprecated)",x:62,y:62}
];
function stage(){
 const sorted=[...STAGE].sort((a,b)=>RANK[KNOWLEDGE[a.key].priority]-RANK[KNOWLEDGE[b.key].priority]);
 const pins=STAGE.map((s,i)=>`<i class="pin ${KNOWLEDGE[s.key].priority}" style="--i:${i};left:${s.x}%;top:${s.y}%"></i>`).join("");
 const rows=STAGE.map((s,i)=>{const k=KNOWLEDGE[s.key],to=sorted.indexOf(s);return `<div class="row" style="--to:${to};--move:${i-to}"><div class="in ${k.priority}" style="--i:${i}"><code>${esc(s.raw)}</code><div class="pt"><b>${LEVEL[k.priority]}</b><span>${esc(k.title)}</span></div></div></div>`}).join("");
 return `<div class="stage"><input type="checkbox" id="pausa" class="sr"><div class="scene" role="img" aria-label="Demonstração: a Blindora percorre um site, encontra três alertas técnicos, traduz cada um para o português e coloca o mais importante em primeiro lugar."><div class="win"><div class="chrome"><i></i><i></i><i></i><span>seusite.com.br</span></div><div class="site"><div class="s-nav"><i></i><i></i><i></i></div><div class="s-hero"><i></i><i></i><i></i></div><div class="s-cards"><i></i><i></i><i></i></div>${pins}<div class="beam"></div></div></div><div class="report"><div class="r-head"><span class="st a">Auditando o site</span><span class="st b">3 alertas encontrados</span><span class="st c">Em ordem de prioridade</span></div><div class="rows">${rows}</div></div></div><label for="pausa"><span class="p1">Pausar animação</span><span class="p2">Continuar animação</span></label></div>`;
}
// What each audit looks at, drawn as the layers of one site. Top layer first.
const LAYERS=[
 ["Conexão segura","Versões de criptografia, certificado e configuração do HTTPS.",'<path d="M78 84V64a22 22 0 0 1 44 0v20"/><rect x="66" y="84" width="68" height="50" rx="8"/><path d="M100 102v14"/>'],
 ["Proteções do navegador","Regras que o site deveria enviar para limitar scripts, molduras e permissões.",'<rect x="38" y="48" width="124" height="104" rx="8"/><path d="M38 72h124M50 60h.5M60 60h.5M70 60h.5M80 112l14 14 28-28"/>'],
 ["O que está exposto","Páginas, endereços e subdomínios que aparecem para quem procura.",'<circle cx="100" cy="58" r="12"/><circle cx="54" cy="138" r="12"/><circle cx="100" cy="138" r="12"/><circle cx="146" cy="138" r="12"/><path d="M100 70v56M100 96H54v30M100 96h46v30"/>'],
 ["Falhas conhecidas","Nos planos pagos, testes ativos procuram arquivos esquecidos e problemas já catalogados.",'<path d="M62 44h50l26 26v86H62z"/><path d="M112 44v26h26M78 92h44M78 112h44M78 132h26"/>']
];
function layers(){
 const n=LAYERS.length;
 return `<div class="layers" role="radiogroup" aria-label="Partes do site verificadas">${LAYERS.map((l,i)=>`<input type="radio" class="sr" name="camada" id="l${i}" aria-label="${l[0]}"${i?"":" checked"}>`).join("")}<div class="stack">${LAYERS.map((l,i)=>`<label for="l${i}" class="plate c${i}" style="--z:${n-1-i}" aria-hidden="true"><svg viewBox="0 0 200 200">${l[2]}</svg><b>${i+1}</b></label>`).join("")}</div><div class="names">${LAYERS.map((l,i)=>`<label for="l${i}" class="name c${i}"><b>${i+1}</b><span><strong>${l[0]}</strong>${l[1]}</span></label>`).join("")}</div></div>`;
}
const step=(n,title,text,art)=>`<li><span class="n">${n}</span><div class="tx"><h3>${title}</h3><p>${text}</p></div><div class="art" aria-hidden="true">${art}</div></li>`;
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
 return `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Blindora: auditoria de segurança para sites</title><meta name="description" content="A Blindora audita a segurança do seu site e entrega um relatório em português, com o que corrigir primeiro. Comece grátis."><meta property="og:title" content="Blindora: auditoria de segurança para sites"><meta property="og:description" content="Descubra o que corrigir no seu site, em português claro.">${siteOrigin(env)?`<link rel="canonical" href="${siteOrigin(env)}/"><meta property="og:url" content="${siteOrigin(env)}/">`:""}<meta name="theme-color" content="#1c2127">
<style>
@font-face{font-family:Bricolage;src:url(/blindora/fonte.woff2) format("woff2");font-weight:200 800;font-display:swap}
@property --gap{syntax:"<number>";inherits:true;initial-value:1}
:root{--deep:#1c2127;--night:#12161a;--brand:#3d5a78;--mist:#e6ebf1;--paper:#fff;--ink:#171b20;--soft:#505c69;--line:#d0d8e1;--alert:#a61b29;--sun:#a9c7e8;--focus:#4f8fd6;--out:cubic-bezier(.16,1,.3,1);--t:13s;--d:1.2s}
*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:68px;-webkit-text-size-adjust:100%}
body{margin:0;background:var(--paper);color:var(--ink);font:17px/1.6 Bricolage,system-ui,sans-serif;overflow-x:clip}
a{color:var(--brand)}h1,h2,h3,p,ul,ol{margin:0}:focus-visible{outline:3px solid var(--focus);outline-offset:3px;border-radius:4px}
.wrap{width:min(1160px,100% - 40px);margin:auto}.sr{position:absolute;opacity:0;pointer-events:none}
.skip{position:absolute;left:20px;top:-60px;z-index:9;background:var(--sun);color:#12161a;padding:10px 16px;border-radius:0 0 8px 8px}.skip:focus{top:0}
.bar{position:sticky;top:0;z-index:5;background:var(--deep);color:#fff}.bar .wrap{display:flex;align-items:center;gap:28px;min-height:68px}
.bar b{font-size:23px;font-weight:700;letter-spacing:-.02em;margin-right:auto}.bar a{color:#fff;text-decoration:none;padding:10px 0;min-height:44px}.bar a:hover{text-decoration:underline;text-underline-offset:5px}
.top{background:var(--deep);color:#fff;overflow:clip}
.hero{display:grid;grid-template-columns:minmax(0,11fr) minmax(0,10fr);gap:56px;align-items:center;padding:48px 0 76px}.hero>*{min-width:0}
h1{font-size:clamp(39px,5.3vw,68px);line-height:1.04;letter-spacing:-.035em;font-weight:700}h1 em{font-style:normal;color:var(--sun)}
.w{display:inline-block;overflow:clip;padding:.08em .06em .2em .04em;margin:-.08em -.06em -.2em -.04em;vertical-align:top}.w>span{display:inline-block}
.lead{font-size:clamp(18px,1.7vw,21px);line-height:1.5;color:#ced7e1;margin:24px 0 30px;max-width:46ch}
.button{display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:52px;padding:12px 24px;border-radius:12px;background:var(--brand);border:1px solid var(--brand);color:#fff;font-weight:600;text-decoration:none;transition:background .2s,scale .2s var(--out)}
.button::after{content:"";width:9px;height:9px;border:solid currentColor;border-width:2px 2px 0 0;transform:rotate(45deg);transition:translate .25s var(--out)}
.button:hover{background:var(--deep)}.button:hover::after{translate:4px 0}.button:active{scale:.98}
.sun{background:var(--sun);border-color:var(--sun);color:#12161a}.sun:hover{background:#c6dcf4}.button.quiet{background:transparent;color:var(--brand)}.button.quiet:hover{background:var(--mist)}
.hero small{display:block;margin-top:14px;color:#a3b1c0;font-size:15px}

.win{background:#f7f9fb;border-radius:18px;overflow:clip;box-shadow:0 40px 70px -30px #05070a}
.chrome{display:flex;align-items:center;gap:7px;height:44px;padding:0 16px;background:#dfe5ec}.chrome i{width:10px;height:10px;border-radius:50%;background:#b3bfcc}.chrome span{flex:1;margin-left:10px;background:#fff;border-radius:6px;font-size:14px;line-height:26px;padding:0 12px;color:var(--soft)}
.site{position:relative;height:300px;padding:20px 24px;overflow:clip}.site>div>i{display:block;background:#d5dde6;border-radius:4px}
.s-nav{display:flex;gap:12px}.s-nav i{width:44px;height:9px}.s-nav i:first-child{width:76px;margin-right:auto;background:#a7b6c6}
.s-hero{margin-top:26px}.s-hero i{height:15px;width:68%;margin-bottom:9px}.s-hero i:nth-child(2){width:48%}.s-hero i:nth-child(3){width:104px;height:26px;background:#a7b6c6;margin-top:14px}
.s-cards{display:grid;grid-template-columns:repeat(3,1fr);gap:12px;margin-top:22px}.s-cards i{height:120px}
.beam{position:absolute;inset:0;transform:translateY(-101%);border-bottom:3px solid var(--focus);background:linear-gradient(to top,#4f8fd666,#4f8fd600 90px)}
.pin{position:absolute;width:20px;height:20px;margin:-10px;border-radius:50%;background:var(--c);border:3px solid #fff;box-shadow:0 0 0 2px var(--c)}
.alta{--c:var(--alert)}.media{--c:#9a5300}.baixa{--c:#56687b}
.report{position:relative;margin:-96px -14px 0 44px;background:#fff;color:var(--ink);border-radius:18px;box-shadow:0 30px 60px -22px #05070a;padding:18px 20px 20px}
.r-head{display:grid;font-weight:600;font-size:17px;margin-bottom:12px}.st{grid-area:1/1}.st.a,.st.b{opacity:0}
.rows{--h:64px;--g:8px;position:relative;height:calc(var(--h)*3 + var(--g)*2)}.row{position:absolute;left:0;right:0;height:var(--h);top:calc(var(--to)*(var(--h) + var(--g)))}
.in{position:relative;height:100%;background:#f0f3f7;border-radius:10px;overflow:clip}.in::before{content:"";position:absolute;left:14px;top:50%;width:12px;height:12px;margin-top:-6px;border-radius:50%;background:var(--c)}
.in code,.pt{position:absolute;inset:0 12px 0 40px;display:flex}.in code{align-items:center;font:14px/1.35 ui-monospace,Menlo,Consolas,monospace;color:var(--soft);clip-path:inset(0 0 0 100%)}
.pt{flex-direction:column;justify-content:center;line-height:1.25;font-size:15px}.pt b{color:var(--c);font-weight:600;font-size:14px}.pt span{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.stage>label{display:none;width:max-content;margin:10px 0 0 auto;font-size:14px;color:#ced7e1;cursor:pointer;padding:8px 0;text-decoration:underline;text-underline-offset:4px}.p2,#pausa:checked~label .p1{display:none}#pausa:checked~label .p2{display:inline}#pausa:focus-visible~label{outline:3px solid var(--focus);outline-offset:2px}

section{padding:104px 0 0}h2{font-size:clamp(31px,4.4vw,52px);line-height:1.06;letter-spacing:-.032em;font-weight:700;text-wrap:balance;max-width:20ch}
.sub{margin-top:14px;color:var(--soft);font-size:19px;max-width:56ch}
.demo{margin-top:34px;border-radius:24px;background:var(--mist);position:relative;padding:14px}
.tabs{display:grid;grid-template-columns:repeat(3,1fr);gap:10px}.tabs label{padding:15px 10px;text-align:center;font-weight:600;font-size:16px;line-height:1.25;color:var(--ink);background:#fff;border:2px solid #bcc9d7;border-radius:14px;cursor:pointer;display:flex;align-items:center;justify-content:center;transition:background .25s,color .25s,border-color .25s}.tabs label:hover{border-color:var(--brand)}
#t0:checked~.tabs label[for=t0],#t1:checked~.tabs label[for=t1],#t2:checked~.tabs label[for=t2]{background:var(--deep);border-color:var(--deep);color:#fff}
#t0:focus-visible~.tabs label[for=t0],#t1:focus-visible~.tabs label[for=t1],#t2:focus-visible~.tabs label[for=t2]{outline:3px solid var(--focus);outline-offset:2px}
.sheet{display:none;grid-template-columns:minmax(0,4fr) minmax(0,7fr);margin-top:14px;border-radius:14px;overflow:clip;background:#fff}#t0:checked~.s0,#t1:checked~.s1,#t2:checked~.s2{display:grid}
.raw{background:var(--night);padding:34px}.raw p,.note{font-size:15px}.raw p{color:#a3b1c0}.note{color:var(--soft);padding:14px 0 0}.raw code{display:block;margin-top:12px;font:16px/1.6 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere;color:#fff}
.plain{padding:34px 40px 42px}.plain h3{font-size:clamp(23px,3vw,31px);line-height:1.15;letter-spacing:-.02em;margin:4px 0 20px}
.level{color:var(--alert);font-weight:600;font-size:16px}.plain dl{margin:0;display:grid;gap:16px}.plain dt{font-weight:700}.plain dd{margin:2px 0 0;color:var(--soft)}.plain .fix{background:var(--mist);border-radius:12px;padding:16px 18px}.plain .fix dd{color:var(--ink)}

.steps{list-style:none;padding:0;margin-top:44px;position:relative}.steps::before,.steps::after{content:"";position:absolute;left:23px;top:44px;bottom:150px;width:2px;background:var(--line)}.steps::after{background:var(--brand);transform-origin:top}
.steps li{position:relative;z-index:1;display:grid;grid-template-columns:48px minmax(0,5fr) minmax(0,5fr);gap:28px;align-items:center;padding:14px 0}
.n{width:48px;height:48px;border-radius:50%;background:var(--brand);color:#fff;font-size:21px;font-weight:700;display:grid;place-items:center;box-shadow:0 0 0 8px var(--paper)}
.steps h3{font-size:26px;line-height:1.2;letter-spacing:-.015em}.steps p{color:var(--soft);margin-top:6px;max-width:44ch}
.art{background:var(--mist);border-radius:18px;height:184px;display:grid;align-content:center;padding:0 clamp(16px,3vw,44px);font-size:15px;overflow:clip}
.box{background:#fff;border-radius:12px;padding:14px 18px;box-shadow:0 14px 26px -18px #1c2127;line-height:1.4;min-width:0}.box small{display:block;color:var(--soft);font-size:14px}.box code{font:14px/1.4 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.type{display:inline-block;white-space:nowrap;overflow:clip;vertical-align:bottom;border-right:2px solid var(--brand);padding-right:3px;font-weight:600;font-size:18px;max-width:14em}
.ok{display:flex;align-items:center;gap:10px;margin:14px 0 0 4px;color:var(--brand);font-weight:600}.ok::before,.tick::before{content:"";width:7px;height:13px;border:solid var(--brand);border-width:0 2.5px 2.5px 0;transform:rotate(45deg) translate(-2px,-2px);flex:none}
.track{height:10px;border-radius:5px;background:#d5dee8;margin:12px 0 4px;overflow:clip}.track i{display:block;height:100%;background:var(--brand);transform-origin:left}
.tick{display:flex;align-items:center;gap:14px;padding:5px 0;font-weight:600}

.inside{background:var(--night);color:#fff;margin-top:112px;padding:100px 0}.inside .sub{color:#bac6d3}
.layers{position:relative;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:48px;align-items:center;margin-top:20px}
.stack{--s:270px;--lift:74px;position:relative;height:540px;perspective:1500px;transform-style:preserve-3d}
.plate{position:absolute;left:50%;top:50%;width:var(--s);height:var(--s);margin:calc(var(--s)*-.5 + 34px) 0 0 calc(var(--s)*-.5);border-radius:26px;background:#2a323bf0;border:2px solid #566779;cursor:pointer;transform:rotateX(56deg) rotateZ(-42deg) translateZ(calc((var(--z) - 1.5)*var(--lift)*var(--gap) + var(--up,0px)));transition:transform .7s var(--out),background .35s,border-color .35s,opacity .4s}
.plate svg{width:100%;height:100%;fill:none;stroke:#94a9bf;stroke-width:5;stroke-linecap:round;stroke-linejoin:round;transition:stroke .35s}
.plate b,.name b{display:grid;place-items:center;width:36px;height:36px;border-radius:50%;background:#465a70;color:#fff;font-size:17px;transition:background .3s,color .3s}.plate b{position:absolute;left:14px;bottom:14px;transform:rotateZ(42deg)}
.plate:hover{border-color:var(--sun)}
.names{display:grid;gap:10px}.name{display:grid;grid-template-columns:36px minmax(0,1fr);gap:16px;padding:18px 20px;border-radius:16px;background:#1f262e;color:#ced7e1;cursor:pointer;line-height:1.45;transition:background .3s,color .3s,translate .5s var(--out)}.name:hover{background:#2a333d}.name strong{display:block;color:#fff;font-size:20px;line-height:1.3;font-weight:700}
#l0:checked~* .plate.c0,#l1:checked~* .plate.c1,#l2:checked~* .plate.c2,#l3:checked~* .plate.c3{--up:22px;background:var(--sun);border-color:#d8e8f8}
#l1:checked~* .plate.c0,#l2:checked~* .plate.c0,#l2:checked~* .plate.c1,#l3:checked~* .plate:not(.c3){--up:64px;opacity:.16}
#l2:checked~* .plate.c0,#l3:checked~* .plate.c0{opacity:.09}
#l0:checked~* .c0 svg,#l1:checked~* .c1 svg,#l2:checked~* .c2 svg,#l3:checked~* .c3 svg{stroke:#12161a}
#l0:checked~* .c0 b,#l1:checked~* .c1 b,#l2:checked~* .c2 b,#l3:checked~* .c3 b{background:#12161a;color:var(--sun)}
#l0:checked~* .name.c0,#l1:checked~* .name.c1,#l2:checked~* .name.c2,#l3:checked~* .name.c3{background:var(--sun);color:#12161a;translate:-10px 0}
#l0:checked~* .c0 strong,#l1:checked~* .c1 strong,#l2:checked~* .c2 strong,#l3:checked~* .c3 strong{color:#12161a}
#l0:focus-visible~* .name.c0,#l1:focus-visible~* .name.c1,#l2:focus-visible~* .name.c2,#l3:focus-visible~* .name.c3{outline:3px solid #fff;outline-offset:3px}

.plans{background:var(--mist);padding:104px 0}.grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:18px;align-items:stretch;margin-top:62px}
.plan{padding:32px;display:flex;flex-direction:column;background:var(--paper);border-radius:24px}.plan.pick{background:var(--deep);color:#fff;margin:-18px 0;padding:50px 32px;box-shadow:0 36px 60px -34px #1c2127}
.plan h3{font-size:23px}.price{margin:6px 0 18px;color:var(--soft)}.price strong{font-size:40px;letter-spacing:-.035em;color:var(--ink)}
.plan ul{padding:0;list-style:none;margin-bottom:26px;flex:1}.plan li{padding:10px 0;border-top:1px solid var(--line);font-size:16px;line-height:1.4}
.pick .price{color:#ced7e1}.pick .price strong{color:#fff}.pick li{border-color:#ffffff33}.pick .button{background:var(--sun);border-color:var(--sun);color:#12161a}.pick .button:hover{background:#c6dcf4}.pay{margin-top:40px;color:var(--soft)}

.ask{display:grid;grid-template-columns:minmax(0,4fr) minmax(0,7fr);gap:48px;align-items:start}
.faq{border-top:1px solid var(--line);interpolate-size:allow-keywords}details{border-bottom:1px solid var(--line)}summary{cursor:pointer;padding:20px 44px 20px 0;font-weight:600;font-size:20px;line-height:1.35;list-style:none;position:relative}summary::-webkit-details-marker{display:none}
summary::before,summary::after{content:"";position:absolute;right:8px;top:50%;width:16px;height:2px;margin-top:-1px;background:var(--brand);transition:transform .35s var(--out)}summary::after{transform:rotate(90deg)}details[open] summary::after{transform:none}summary:hover{color:var(--brand)}
details::details-content{height:0;overflow:clip;transition:height .4s var(--out),content-visibility .4s allow-discrete}details[open]::details-content{height:auto}details p{padding:0 44px 22px 0;color:var(--soft)}
.end{position:relative;margin-top:112px;background:var(--deep);color:#fff;padding:108px 0;overflow:clip}.end .wrap{position:relative;z-index:1}.end h2{font-size:clamp(38px,5.6vw,70px);max-width:14ch}.end .button{margin-top:32px}
.end::before{content:"";position:absolute;inset:0;background:linear-gradient(to left,#a9c7e840,#a9c7e800 340px);border-right:3px solid var(--sun);transform:translateX(-18%)}
footer{background:var(--night);color:#ced7e1;font-size:15px;padding:32px 0 38px}footer a{color:#fff;overflow-wrap:anywhere}footer nav{display:flex;flex-wrap:wrap;gap:4px 24px;margin-top:10px}footer nav a{padding:8px 0}

@media(max-width:940px){.hero{grid-template-columns:minmax(0,1fr);gap:44px;padding:36px 0 48px}.stage{max-width:620px}.report{margin-right:0}.ask,.layers{grid-template-columns:minmax(0,1fr);gap:28px}.grid{grid-template-columns:minmax(0,1fr);max-width:560px;margin-top:36px}.plan.pick{margin:0;padding:36px 32px}}
@media(max-width:760px){.bar .wrap{min-height:60px}.bar .nav{display:none}.site{height:240px;padding:16px 18px}.s-cards i{height:80px}.s-hero{margin-top:18px}.report{margin:-70px 0 0 14px;padding:16px}.pt span{white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical}.rows{--h:76px}.in code{font-size:13px}.demo{padding:10px;border-radius:20px}.tabs{gap:6px}.tabs label{font-size:15px;padding:12px 4px}.sheet{grid-template-columns:minmax(0,1fr)}.raw{padding:20px}.plain{padding:24px 20px 24px}section{padding-top:80px}.steps li{grid-template-columns:48px minmax(0,1fr);gap:14px 16px;align-items:start}.art{grid-column:2;height:auto;min-height:160px;padding:18px 16px}.end::before{transform:translateX(-4%)}.steps::before,.steps::after{bottom:240px}.inside{margin-top:84px;padding:72px 0}.stack{--s:200px;--lift:56px;height:400px}#l0:checked~* .name,#l1:checked~* .name,#l2:checked~* .name,#l3:checked~* .name{translate:none!important}.plans{padding:76px 0}.end{margin-top:84px;padding:80px 0}}

@media(prefers-reduced-motion:no-preference){
.w>span{animation:up .9s var(--out) calc(var(--i)*55ms) both}
.lead,.hero .button,.hero small{animation:rise .8s var(--out) .75s both}.hero .button{animation-delay:.87s}.hero small{animation-delay:.99s}
.stage{animation:rise 1s var(--out) .35s both}.stage>label{display:block}
.beam{animation:beam var(--t) var(--d) infinite both}.pin{animation:pin var(--t) calc(var(--d) + var(--i)*.55s) infinite both}
.st.a{animation:sa var(--t) var(--d) infinite both}.st.b{animation:sb var(--t) var(--d) infinite both}.st.c{animation:sc var(--t) var(--d) infinite both}
.row{animation:sort var(--t) var(--d) infinite both}.in{animation:found var(--t) calc(var(--d) + var(--i)*.55s) infinite both}
.in code{animation:tech var(--t) calc(var(--d) + var(--i)*.18s) infinite both}.pt{animation:plain var(--t) calc(var(--d) + var(--i)*.18s) infinite both}
#pausa:checked~.scene *{animation-play-state:paused}
.raw code{animation:wipe .7s var(--out) both}.plain>*,.plain dl>div{animation:rise .6s var(--out) both}.plain h3{animation-delay:.08s}.plain dl>div:nth-child(1){animation-delay:.16s}.plain dl>div:nth-child(2){animation-delay:.24s}.plain dl>div:nth-child(3){animation-delay:.32s}
}
@keyframes up{from{transform:translateY(115%)}}
@keyframes rise{from{opacity:0;transform:translateY(22px)}}
@keyframes wipe{from{clip-path:inset(0 100% 0 0)}to{clip-path:inset(0)}}
@keyframes beam{0%{transform:translateY(-101%);opacity:1;animation-timing-function:cubic-bezier(.45,.05,.55,.95)}25%{transform:none;opacity:1}28%,100%{transform:none;opacity:0}}
@keyframes pin{0%,6%{opacity:0;transform:scale(0);animation-timing-function:cubic-bezier(.34,1.7,.5,1)}10%,84%{opacity:1;transform:none}88%,100%{opacity:0;transform:none}}
@keyframes found{0%,8%{opacity:0;transform:translateX(34px);animation-timing-function:cubic-bezier(.16,1,.3,1)}14%,84%{opacity:1;transform:none}88%,100%{opacity:0;transform:none}}
@keyframes tech{0%,38%{clip-path:inset(0)}44%,100%{clip-path:inset(0 0 0 100%)}}
@keyframes plain{0%,38%{clip-path:inset(0 100% 0 0)}44%,100%{clip-path:inset(0)}}
@keyframes sort{0%,54%{transform:translateY(calc(var(--move)*(var(--h) + var(--g))));animation-timing-function:cubic-bezier(.65,0,.2,1)}62%,100%{transform:none}}
@keyframes sa{0%,24%{opacity:1;transform:none}26%,98%{opacity:0;transform:translateY(-8px)}100%{opacity:1;transform:none}}
@keyframes sb{0%,26%{opacity:0;transform:translateY(8px)}28%,53%{opacity:1;transform:none}55%,100%{opacity:0;transform:translateY(-8px)}}
@keyframes sc{0%,55%{opacity:0;transform:translateY(8px)}58%,96%{opacity:1;transform:none}98%,100%{opacity:0;transform:none}}
@keyframes grow{from{transform:scaleX(0)}}
@keyframes growy{from{transform:scaleY(0)}}
@keyframes typing{from{max-width:0}}
@keyframes sweep{from{transform:translateX(-101%)}}
@keyframes open{from{--gap:.08}}
@supports(animation-timeline:view()){@media(prefers-reduced-motion:no-preference){
main h2,.sub,.demo,.steps li,.plan,.faq{animation:rise linear both;animation-timeline:view();animation-range:entry 0% entry 80%}.steps li,.faq,.demo{animation-range:entry 0% entry 35%}
.steps::after{animation:growy linear both;animation-timeline:view();animation-range:cover 18% cover 72%}
.type{animation:typing steps(22) both;animation-timeline:view();animation-range:entry 100% cover 42%}
.dns{animation:wipe linear both;animation-timeline:view();animation-range:entry 60% cover 28%}.ok{animation:rise linear both;animation-timeline:view();animation-range:cover 24% cover 36%}
.track i{animation:grow linear both;animation-timeline:view();animation-range:entry 100% cover 50%}
.tick{animation:wipe linear both;animation-timeline:view();animation-range:cover 14% cover 30%}
.stack{animation:open linear both;animation-timeline:view();animation-range:entry 40% cover 48%}
.end::before{animation:sweep linear both;animation-timeline:view();animation-range:entry 20% entry 100%}
}}
@media(prefers-reduced-motion:reduce){html{scroll-behavior:auto}*,*::before,*::after,details::details-content{transition:none!important}}
</style></head><body>
<a class="skip" href="#conteudo">Pular para o conteúdo</a>
<header class="bar"><div class="wrap"><b>Blindora</b><a class="nav" href="#como">Como funciona</a><a class="nav" href="#planos">Planos</a><a class="nav" href="#duvidas">Dúvidas</a><a href="/saas">Entrar</a></div></header>
<div class="top"><div class="wrap"><div class="hero"><div><h1>${words("Saiba o que corrigir no seu site")} <em>${words("antes que alguém se aproveite",7)}</em></h1><p class="lead">A Blindora audita a segurança do seu site e entrega um relatório em português, com as correções em ordem de prioridade.</p><a class="button sun" href="${cta.href}">${cta.label}</a>${open?`<small>${PLANS.core.scansPerWeek} auditoria grátis por semana, sem cartão.</small>`:""}</div>${stage()}</div></div></div>
<main id="conteudo"><section><div class="wrap"><h2>O alerta técnico vira uma instrução clara</h2><p class="sub">Escolha um alerta e compare o que a ferramenta mostra com o que chega no seu relatório.</p><div class="demo" role="group" aria-label="Exemplos de alertas explicados">${SAMPLES.map((s,i)=>`<input type="radio" class="sr" name="exemplo" id="t${i}" aria-label="${s.tab}"${i?"":" checked"}>`).join("")}<div class="tabs">${SAMPLES.map((s,i)=>`<label for="t${i}">${s.tab}</label>`).join("")}</div>${SAMPLES.map((s,i)=>{const k=KNOWLEDGE[s.key];return `<div class="sheet s${i}"><div class="raw"><p>O que a ferramenta técnica mostra</p><code>${esc(s.raw)}</code></div><div class="plain"><p class="level">${LEVEL[k.priority]}</p><h3>${esc(k.title)}</h3><dl><div><dt>O que foi identificado?</dt><dd>${esc(k.description)}</dd></div><div><dt>Por que isso importa?</dt><dd>${esc(k.impact)}</dd></div><div class="fix"><dt>Como corrigir</dt><dd>${esc(k.recommendation)}</dd></div></dl></div></div>`}).join("")}</div><p class="note">Textos do relatório da Blindora, com alertas de exemplo.</p></div></section>
<section id="como"><div class="wrap"><h2>Do cadastro ao relatório</h2><ol class="steps">${step(1,"Cadastre o endereço do site","Crie a conta, abra um projeto e informe o site que é seu ou que você tem autorização para testar.",'<div class="box"><small>Endereço do site</small><span class="type">https://seusite.com.br</span></div>')}${step(2,"Confirme que o domínio é seu","Adicione no DNS o código que a Blindora mostra. Assim ninguém audita o seu site sem permissão.",'<div class="box dns"><small>Registro TXT no DNS</small><code>_fluxopen-verification.seusite.com.br</code></div><span class="ok">Domínio confirmado</span>')}${step(3,"Inicie a auditoria","Ela roda em um ambiente isolado e leva alguns minutos. Você pode fechar a página e voltar depois.",'<div class="box"><b>Auditoria em andamento</b><small>seusite.com.br</small><div class="track"><i></i></div></div>')}${step(4,"Corrija pela ordem","Leia o relatório, pergunte ao assistente de IA o que não ficou claro e rode de novo para conferir.",'<div class="box"><div class="tick">Prioridade alta</div><div class="tick">Prioridade média</div><div class="tick">Prioridade baixa</div></div>')}</ol></div></section>
<div class="inside"><div class="wrap"><h2>O que a auditoria verifica</h2><p class="sub">Toque em um número para ver cada camada do site.</p>${layers()}</div></div>
<div class="plans" id="planos"><div class="wrap"><h2>Comece grátis e pague quando precisar de mais</h2><div class="grid">${Object.entries(PLANS).map(([id,p])=>plan(id,p,cta)).join("")}</div><p class="pay">Pagamento por Pix ou cartão no Mercado Pago. Não renova sozinho.</p></div></div>
<section id="duvidas"><div class="wrap ask"><h2>Perguntas antes de começar</h2><div class="faq">${faq.map(([a,b])=>`<details><summary>${a}</summary><p>${b}</p></details>`).join("")}</div></div></section>
<div class="end"><div class="wrap"><h2>Faça a primeira auditoria do seu site</h2><a class="button sun" href="${cta.href}">${cta.label}</a></div></div></main>
<footer><div class="wrap"><p>Blindora é oferecida por ${who}.</p><p>Atendimento ${contact}${open?' ou pelo <a href="https://wa.me/5516982338805" rel="noopener">WhatsApp (16) 98233-8805</a>':""}.</p><nav aria-label="Documentos"><a href="/termos">Termos de uso</a><a href="/privacidade">Política de privacidade</a><a href="/denuncia">Denunciar uso indevido</a></nav></div></footer></body></html>`;
}
