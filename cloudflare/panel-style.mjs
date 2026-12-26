// Visual language of the customer panel: the same type, colours and plates as the sales page (landing.mjs). Rules in DESIGN.md.
import {PLATES,ICONS} from "./panel-guide.mjs";
// One plate, drawn once and moved by CSS: top (.t), edge (.l), icon (.i) and the alert pin (.p) of a problem.
export const TOP="M30 61.75L124 13.25Q140 5 156 13.25L250 61.75Q266 70 250 78.25L156 126.75Q140 135 124 126.75L30 78.25Q14 70 30 61.75Z",SIDE="M22 70H258V77Q257 81 250 85.25L156 133.75Q140 142 124 133.75L30 85.25Q23 81 22 77Z";
const plate=i=>`<div class="placa" data-i="${i}" style="--y:${i*40}px;--d:${(5-i)*80}ms"><svg width="280" height="170" viewBox="0 0 280 170"><path class="l" d="${SIDE}"/><path class="t" d="${TOP}"/><g pointer-events="none"><path class="i" transform="matrix(.63 -.325 .63 .325 14 70)" d="${ICONS[PLATES[i]]}"/><ellipse class="p" cx="140" cy="118" rx="12" ry="6.6"/></g></svg></div>`;
export const BLOCK=`${[5,4,3,2,1,0].map(plate).join("")}<svg id="luz" width="340" height="190" viewBox="-30 -10 340 190"><path d="M-22 70L140 -14L302 70L140 154Z" fill="#a9c7e8" fill-opacity=".2" stroke="#e3f0ff" stroke-width="2.5" stroke-linejoin="round"/></svg>`;
export const PANEL_CSS=`@font-face{font-family:Bricolage;src:url(/blindora/fonte.woff2) format("woff2");font-weight:200 800;font-display:swap}
:root{color-scheme:light;--ink:#171b20;--soft:#505c69;--line:#d0d8e1;--paper:#fff;--mist:#e6ebf1;--row:#f0f3f7;--deep:#1c2127;--night:#12161a;--brand:#3d5a78;--sun:#a9c7e8;--focus:#4f8fd6;--red:#a61b29;--red-soft:#fdeaec;--amber:#8a4b00;--amber-soft:#fff1dc;--low:#56687b;--green:#14693f;--green-soft:#e4f5eb;--out:cubic-bezier(.16,1,.3,1);--spring:cubic-bezier(.3,1.45,.5,1)}
*,*:before,*:after{box-sizing:border-box}
body{margin:0;overflow-x:clip;background:var(--deep);color:var(--ink);font:400 17px/1.55 Bricolage,system-ui,sans-serif;-webkit-text-size-adjust:100%}
.hide,section[data-tela]:not(.on){display:none!important}
h1,h2,h3,h4{margin:0;overflow-wrap:anywhere;text-wrap:balance;font-weight:700}
h1{font-size:40px;line-height:1.04;letter-spacing:-.035em;margin-bottom:18px}
h2{font-size:27px;line-height:1.1;letter-spacing:-.028em}
h3{font-size:22px;line-height:1.2;letter-spacing:-.02em;margin:36px 0 8px}
h4{font-size:18px;line-height:1.3;margin:26px 0 4px}
p{margin:10px 0;color:var(--soft);overflow-wrap:anywhere}small{font-size:15px;color:var(--soft)}
a{color:var(--brand);text-underline-offset:3px}
:focus-visible{outline:3px solid var(--focus);outline-offset:3px}
label{display:block;margin:18px 0 6px;font-weight:600}
label:has(>input[type=checkbox]){padding-left:34px;font-weight:400;color:var(--soft)}
input,select,textarea{width:100%;max-width:100%;min-height:52px;padding:12px 14px;border:1px solid #8596a8;border-radius:12px;background:#fff;color:var(--ink);font:inherit;transition:border-color .2s}
input:hover,select:hover,textarea:hover{border-color:var(--brand)}
textarea{resize:vertical}input[type=checkbox]{float:left;width:22px;height:22px;min-height:0;margin:2px 0 0 -34px;accent-color:var(--brand)}
input[type=file]{padding:11px}input[type=date]{-webkit-appearance:none;appearance:none;min-width:0}
form{max-width:620px}
button,.botao{display:inline-flex;align-items:center;justify-content:center;gap:12px;min-height:48px;margin:12px 8px 0 0;padding:10px 18px;border:1px solid var(--brand);border-radius:12px;background:transparent;color:var(--brand);font:inherit;font-weight:600;line-height:1.25;text-decoration:none;cursor:pointer;overflow-wrap:anywhere;transition:background .2s,color .2s,scale .2s var(--out)}
button:hover,.botao:hover{background:var(--mist)}button:active,.botao:active{scale:.98}
form>button:not([type=button]):not(.quiet),button.main,.botao.main,.botao.hot,button.hot{min-height:54px;padding:12px 24px;background:var(--brand);color:#fff}
form>button:not([type=button]):not(.quiet):hover,button.main:hover,.botao.main:hover,.hot:hover{background:var(--deep);border-color:var(--deep)}
.hot::after,.botao.main::after{content:"";width:9px;height:9px;border:solid currentColor;border-width:2px 2px 0 0;transform:rotate(45deg);transition:translate .25s var(--out)}.hot:hover::after,.botao.main:hover::after{translate:4px 0}
.botao.hot,button.hot{width:100%;margin:18px 0 0}
button.danger{border-color:#d9a4aa;color:var(--red)}button.danger:hover{background:var(--red-soft)}
button:disabled{opacity:.5;cursor:default}
ul{list-style:none;margin:10px 0 0;padding:0}
li{padding:18px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}li:first-child{border-top:0}
li strong{font-weight:700}li select{width:auto;min-height:48px;margin:12px 8px 0 0;padding:8px 12px}
.meta{display:block;margin-top:3px;font-size:15.5px;color:var(--soft)}.fix{display:block;font-weight:600;color:var(--green)}
.tag{display:inline-block;margin-right:8px;padding:2px 9px;border-radius:6px;background:var(--mist);color:var(--soft);font-size:14.5px;font-weight:600}
.tag.critical,.tag.high{background:var(--red-soft);color:var(--red)}.tag.medium{background:var(--amber-soft);color:var(--amber)}.tag.low,.tag.info{background:var(--mist);color:var(--brand)}.tag.ok{background:var(--green-soft);color:var(--green)}
details{margin:22px 0 0;border-top:1px solid var(--line)}summary{min-height:54px;padding:14px 0;font-weight:600;cursor:pointer}
/* Block of plates: the same sheets as the "layers" of the sales page */
#hero{position:relative;color:#fff;background:var(--deep);overflow:hidden}
#marca{position:relative;z-index:2;display:flex;justify-content:space-between;align-items:center;gap:14px;min-height:66px;padding:10px 20px 0}
#marca strong{font-size:23px;font-weight:700;letter-spacing:-.02em}#marca strong a{color:inherit;text-decoration:none}
#projeto{min-width:0;max-width:62%;color:#ced7e1;font-size:16px;text-align:right}#projectTitle{overflow-wrap:anywhere}
#projectPick{min-height:44px;padding:8px 10px;border-color:#566779;background:var(--deep);color:#fff;font-size:16px;text-overflow:ellipsis}#projectPick option{color:var(--ink);background:#fff}
#placar{position:relative;z-index:2;display:flex;align-items:flex-end;gap:14px;min-height:118px;padding:18px 20px 0}
#numero{font-size:118px;font-weight:700;line-height:.8;letter-spacing:-.06em}#numero.longo{font-size:84px}#numero:empty{display:none}
#placar h1{margin:0;font-size:28px;line-height:1.06;letter-spacing:-.03em;max-width:330px;text-wrap:balance}#placar em{font-style:normal;color:var(--sun)}
.w{display:inline-block;overflow:clip;padding:.08em .06em .2em .04em;margin:-.08em -.06em -.2em -.04em;vertical-align:top}.w>span{display:inline-block;animation:palavra .7s var(--out) backwards;animation-delay:calc(var(--i)*55ms)}
#bloco{position:relative;width:280px;height:356px;margin:0 auto -50px;transform:scale(.8);transform-origin:50% 0;transition:transform .6s var(--out)}
.placa{position:absolute;inset:0;pointer-events:none;transform:translate(var(--x,0),var(--y,0));transition:transform .7s var(--spring),opacity .4s}
.placa svg{position:absolute;left:0;top:0;overflow:visible;animation:cai .8s var(--out) backwards;animation-delay:var(--d)}
.placa path,.placa ellipse{transition:fill .4s,stroke .4s,opacity .4s}
.placa .t{fill:#333e49;stroke:#7288a0;stroke-width:1.6}.placa .l{fill:#12161a;stroke:#3a4652;stroke-width:1.6}.placa .i{fill:none;stroke:#a9bdd2;stroke-width:5;stroke-linecap:round;stroke-linejoin:round}.placa .p{opacity:0;fill:var(--pin,var(--red));stroke:#fff;stroke-width:2.5}
.placa.fora .t{fill:var(--sun);stroke:#d8e8f8}.placa.fora .l{fill:#5d7a9a;stroke:#5d7a9a}.placa.fora .i{stroke:#12161a}.placa.fora .p{opacity:1}
.placa.espera .t{fill:var(--brand);stroke:var(--sun)}.placa.espera .i{stroke:#fff}
.placa.vazia .t,.placa.vazia .l{fill:#1c212700;stroke:#4a5866;stroke-dasharray:7 6}.placa.vazia .l{opacity:0}.placa.vazia .i{stroke:#566779}
.placa.fora .t,.placa.aceita .t{pointer-events:auto;cursor:pointer}
.apagada{opacity:.28}.eu{z-index:2}
#luz{position:absolute;left:-30px;top:-10px;display:none}.auditando #luz{display:block;animation:varre 1.9s ease-in-out infinite alternate}
@keyframes cai{from{translate:0 -90px;opacity:0}}@keyframes sobe{from{transform:translateY(24px);opacity:0}}@keyframes entra{from{translate:18px 0;opacity:0}}@keyframes palavra{from{translate:0 105%}}@keyframes varre{from{transform:translateY(-20px)}to{transform:translateY(206px)}}
/* Sheet */
#folha{position:relative;z-index:3;display:block;min-height:60vh;margin-top:-24px;padding:30px 20px 120px;border-radius:24px 24px 0 0;background:var(--paper);box-shadow:0 -24px 50px -20px #05070a}
section[data-tela].on{animation:sobe .6s var(--out)}
.volta{display:inline-flex;align-items:center;min-height:44px;margin:-8px 0 10px;font-weight:600;text-decoration:none}.volta:before{content:"";width:9px;height:9px;margin:0 9px 0 4px;border:solid currentColor;border-width:0 0 2px 2px;transform:rotate(45deg)}
.chamada{margin:0 0 4px;font-weight:600;color:var(--brand)}.chamada.alta{color:var(--red)}.chamada.media{color:var(--amber)}.chamada.baixa,.chamada.revisar{color:var(--low)}.chamada+h2{font-size:32px;line-height:1.06}
.alta{--c:var(--red)}.media{--c:#9a5300}.baixa,.revisar,.info{--c:#56687b}
.linha{position:relative;display:flex;justify-content:space-between;align-items:center;gap:12px;min-height:64px;margin-top:8px;padding:12px 16px;border-radius:12px;background:var(--row);color:var(--ink);line-height:1.3;text-decoration:none;transition:background .25s,translate .4s var(--out);animation:entra .6s var(--out) backwards}.linha:hover{background:var(--mist);translate:4px 0}
.linha:nth-of-type(2){animation-delay:60ms}.linha:nth-of-type(3){animation-delay:.12s}.linha:nth-of-type(4){animation-delay:.18s}.linha:nth-of-type(n+5){animation-delay:.24s}
.linha>span:first-child{font-weight:600}.linha>span:last-child:not(:first-child){flex:none;max-width:42%;font-size:15.5px;color:var(--soft);text-align:right}
.linha.alta,.linha.media,.linha.baixa,.linha.revisar,.linha.info{padding-left:42px}.linha.alta:before,.linha.media:before,.linha.baixa:before,.linha.revisar:before,.linha.info:before{content:"";position:absolute;left:16px;top:50%;width:12px;height:12px;margin-top:-6px;border-radius:50%;background:var(--c)}.linha.revisar:before{background:none;border:3px solid var(--c)}
.linha.grande{display:block;padding:15px 16px}.linha.grande strong{display:block;font-size:19px;letter-spacing:-.01em}.linha.grande>span:last-child{display:block;max-width:none;margin-top:3px;font-size:16px;font-weight:400;color:var(--soft);text-align:left}
#avisoInicio .linha{min-height:52px;margin:-6px 0 26px}#avisoInicio .linha>span:last-child{font-weight:600;color:var(--brand)}
.grupo{margin:32px 0 10px;font-size:19px}
/* A problem: what can happen, who solves it, what to do now; the technical part stays folded */
#problema h1{margin:0;font-size:31px;line-height:1.08;letter-spacing:-.03em}.onde{margin:8px 0 0}
.risco{margin:24px 0 0}.risco h2,.recado h2{font-size:19px;letter-spacing:-.01em}.risco p{margin:6px 0 0;color:var(--ink);font-size:18px}.risco .calma{margin-top:10px;font-size:16px;color:var(--soft)}
.recado{margin:24px 0 0;padding:18px;border-radius:18px;background:var(--mist)}.recado p{margin:12px 0 0;padding:16px 18px;border-radius:12px;background:#fff;color:var(--ink);box-shadow:0 14px 26px -18px #1c2127}.recado .dica{margin:4px 0 0;padding:0;background:none;box-shadow:none;color:var(--soft)}.recado .botao,.recado button{width:100%;margin:12px 0 0;min-height:54px}
/* Findings in the owner panel (panel.mjs) */
.demo{margin:4px 0 0;padding:10px;border-radius:22px;background:var(--mist)}.demo .plain{padding:18px 18px 20px;border-radius:13px;background:#fff}.demo .plain p:last-child{margin-bottom:0}
.feito{width:100%;min-height:54px}
.raw{margin:0 0 14px;padding:16px 18px;border-radius:13px;background:var(--night)}.raw p{margin:0;color:#a3b1c0;font-size:15.5px}.raw code{display:block;margin-top:4px;color:#fff;font:15px/1.5 ui-monospace,Menlo,Consolas,monospace;overflow-wrap:anywhere}
.copia code{display:block;white-space:pre-wrap;overflow-wrap:anywhere}.escolha{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:10px;margin-top:12px;padding:10px;border-radius:18px;background:var(--mist)}.escolha button{min-height:54px;margin:0;padding:8px;border:2px solid #bcc9d7;background:#fff;color:var(--ink)}.escolha button:hover{border-color:var(--brand)}.escolha button[aria-pressed=true]{border-color:var(--deep);background:var(--deep);color:#fff}
.pergunta{margin:24px 0 0;color:var(--ink);font-size:20px;font-weight:700;letter-spacing:-.01em}.passos{margin:20px 0 0;padding:0;list-style:none;counter-reset:passo}.passos li{position:relative;padding:0 0 16px 46px;border:0;color:var(--ink);counter-increment:passo}.passos li:before{content:counter(passo);position:absolute;left:0;top:-3px;display:grid;place-items:center;width:32px;height:32px;border-radius:10px;background:var(--mist);color:var(--brand);font-weight:700}.recado .texto{white-space:pre-line}
.urgente{position:relative;margin:22px 0 14px;padding:22px 20px 20px;border-radius:20px;background:var(--night);color:#fff;box-shadow:0 30px 50px -28px #05070a}.urgente h2{padding-left:28px}.urgente h2:before{content:"";position:absolute;left:20px;top:30px;width:14px;height:14px;border-radius:50%;background:#e5485a;box-shadow:0 0 0 4px #e5485a40}.urgente p{color:#ced7e1}.urgente .botao{width:100%;margin:10px 0 0;min-height:54px;border-color:var(--sun);background:var(--sun);color:#12161a}.urgente .botao:hover{background:#c6dcf4}
.copia{margin:18px 0;padding:4px 18px 18px;border-radius:18px;background:var(--mist)}.copia dt{margin-top:14px;font-size:15.5px;color:var(--soft)}.copia dd{margin:4px 0 0;padding:12px 14px;border-radius:10px;background:#fff;font:15px/1.5 ui-monospace,Menlo,Consolas,monospace;word-break:break-all;user-select:all}.copia dl{margin:0}.copia dd button{display:flex;margin-top:10px;font-family:Bricolage,system-ui,sans-serif}
.segredo:not(:empty){padding:14px 16px;border-radius:12px;background:var(--mist);color:var(--ink);word-break:break-all;user-select:all}
#overviewStats{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:8px}#overviewStats li{padding:14px 16px;border:0;border-radius:12px;background:var(--row)}
.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}.plans li{padding:22px 20px;border:0;border-radius:20px;background:var(--mist)}.plans strong{display:block;font-size:24px;letter-spacing:-.02em}.plans .wanted{background:var(--deep);color:#fff}.plans .wanted .meta{color:#ced7e1}.plans .wanted button{border-color:var(--sun);background:var(--sun);color:#12161a}
#chat li{margin:10px 0;padding:14px 18px;border:0;border-radius:16px;background:var(--row);white-space:pre-wrap;animation:sobe .5s var(--out)}#chat li.me{margin-left:14%;background:var(--deep);color:#fff}
#suggestions button{display:flex;width:100%;min-height:58px;margin:8px 0 0;padding:12px 16px;justify-content:flex-start;border:0;background:var(--row);color:var(--ink);text-align:left}#suggestions button:hover{background:var(--mist)}
/* Coming from the sales page to sign up: the form goes first */
.novo #loginForm,.novo #login>h2,.novo #login>details:not(#signupBox){display:none}body:not(.novo) #haveAccount{display:none}.novo #login{display:flex;flex-direction:column}.novo #signupBox{order:-1;margin:0 0 28px;padding-bottom:28px;border-top:0;border-bottom:1px solid var(--line)}.novo #signupBox>summary{min-height:0;padding:0;list-style:none;font-size:27px;font-weight:700;letter-spacing:-.028em;line-height:1.1}.novo #signupBox>summary::-webkit-details-marker{display:none}
#linkDono{margin:0 0 30px}.bloco2{margin-top:44px}#telaAdmin #voltaDono{display:none}#provision h3{margin:22px 0 0;font-size:19px}
#rodape{margin-top:40px;padding-top:16px;border-top:1px solid var(--line);font-size:16px}#rodape a{display:inline-block;padding:10px 16px 10px 0}
/* Navigation */
#dock{position:fixed;z-index:5;left:0;right:0;bottom:0;display:grid;grid-template-columns:1fr 1fr 1.25fr 1fr 1fr;align-items:center;gap:2px;padding:8px 8px calc(10px + env(safe-area-inset-bottom));background:var(--deep)}
#dock a{position:relative;display:flex;align-items:center;justify-content:center;min-height:50px;font-size:16px;color:#ced7e1;text-decoration:none}#dock a[aria-current]{font-weight:600;color:#fff}#dock a[aria-current]:not(.auditar):after{content:"";position:absolute;bottom:4px;width:22px;height:3px;border-radius:2px;background:var(--sun)}
#dock .auditar,#dock .auditar[aria-current]{border-radius:12px;background:var(--sun);color:#12161a;font-weight:600;transition:background .2s,scale .2s var(--out)}#dock .auditar:hover{background:#c6dcf4}#dock .auditar:active{scale:.97}
#avisosN{position:absolute;top:1px;left:calc(50% + 11px);min-width:21px;padding:0 6px;border-radius:11px;background:var(--red);color:#fff;font-size:14px;font-weight:600;line-height:21px;text-align:center}#avisosN:empty{display:none}
/* Messages */
#message{position:fixed;z-index:9;left:12px;right:12px;top:12px;max-width:560px;margin:0 auto;display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;padding:12px 16px;border-radius:16px;background:var(--night);color:#fff;font-weight:600;line-height:1.35;box-shadow:0 0 0 1px #566779,0 30px 50px -18px #05070a;animation:sobe .4s var(--out)}#message:empty{display:none}#message span{flex:1 1 200px;overflow-wrap:anywhere}#message.erro{background:#7d1420;box-shadow:0 0 0 1px #c56a75,0 30px 50px -18px #05070a}#message a,#message button{min-height:44px;margin:0;padding:6px 14px;border:0;border-radius:10px;background:var(--sun);color:#12161a;font-weight:600;text-decoration:none;display:inline-flex;align-items:center}#message button{background:transparent;color:#fff}
dialog{width:min(440px,calc(100vw - 32px));padding:26px 24px;border:0;border-radius:22px;background:#fff;color:var(--ink);box-shadow:0 40px 70px -20px #05070a}dialog[open]{animation:sobe .4s var(--out)}dialog::backdrop{background:#12161ab8}dialog form{max-width:none}
/* Small hero in a problem, no hero in work screens */
body[data-hero=menor] #placar{display:none}body[data-hero=menor] #hero{height:282px}body[data-hero=menor] #bloco{transform:scale(.58);margin-top:-2px}
@media(max-width:899px){.dentro #message{top:auto;bottom:calc(84px + env(safe-area-inset-bottom))}body[data-hero=nao] #placar,body[data-hero=nao] #bloco{display:none}body[data-hero=nao] #hero{padding-bottom:34px}#hero{transition:height .6s var(--out)}}
@media(min-width:900px){
 body{display:grid;grid-template-columns:clamp(390px,36vw,520px) minmax(0,1fr);min-height:100vh}
 #hero,body[data-hero=menor] #hero{position:sticky;top:0;height:100vh;display:flex;flex-direction:column}
 #marca{padding:18px 50px 0 32px}#placar,body[data-hero=menor] #placar{display:flex;padding:18px 50px 0 32px}#placar h1{font-size:32px}
 #bloco,body[data-hero=menor] #bloco{flex:none;margin:auto auto auto calc(50% - 152px);transform-origin:50% 50%;transform:scale(min(1,calc((100vh - 300px)/390px)))}
 #folha{margin:0 0 0 -24px;min-height:100vh;padding:52px clamp(32px,5vw,76px) 72px;border-radius:24px 0 0 24px;box-shadow:-24px 0 50px -20px #05070a}
 #folha>*{max-width:780px}
 #dock{position:relative;order:3;flex:none;margin:0 24px 0 0;padding:0 24px 22px;background:none}
 body:not(.dentro) #hero{padding-bottom:40px}
 #message{left:auto;right:32px;top:24px;width:520px}
 h1{font-size:52px}h2{font-size:32px}.chamada+h2{font-size:40px}.urgente h2{font-size:27px}.risco h2,.recado h2{font-size:19px}.botao.hot,button.hot{width:auto}
 #problema h1{font-size:40px}.demo{padding:14px}.recado{padding:24px 30px 28px}.recado .botao,.recado button,.feito,.urgente .botao{width:auto}.recado button{margin-left:10px}
 .escolha:not(.dupla){grid-template-columns:repeat(4,minmax(0,1fr))}
}
@media(prefers-reduced-motion:reduce){*,*:before,*:after{animation:none!important;transition:none!important}}`;
