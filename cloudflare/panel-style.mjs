// Visual language of the customer panel. Tokens and rules are described in DESIGN.md.
import {PANEL_FONT_BASE64} from "./panel-font.mjs";
export const panelFont=headers=>new Response(Uint8Array.from(atob(PANEL_FONT_BASE64),c=>c.charCodeAt(0)),{headers:{...headers,"Content-Type":"font/woff2","Cache-Control":"public, max-age=31536000, immutable"}});
export const PANEL_CSS=`@font-face{font-family:Archivo;src:url(/blindora/archivo.woff2) format("woff2");font-weight:100 900;font-stretch:62% 125%;font-display:swap}
:root{color-scheme:light;--ink:#171b20;--soft:#505c69;--line:#d0d8e1;--sheet:#eaeff4;--well:#d5dde6;--deep:#12161a;--steel:#2b333c;--link:#3d5a78;--panel:#1c2127;--hot:#f47425;--hot-ink:#a84100;--red:#a61b29;--red-soft:#f9dfe2;--amber:#7a4300;--amber-soft:#ffe6cb;--blue:#3d5a78;--blue-soft:#dce6f1;--green:#14693f;--green-soft:#d8eee2;--spring:cubic-bezier(.3,1.45,.5,1);--glide:cubic-bezier(.2,.8,.2,1)}
*{box-sizing:border-box}
body{margin:0;background:var(--deep);color:var(--ink);font:400 16px/1.45 Archivo,"Helvetica Neue",Arial,sans-serif;font-variant-numeric:tabular-nums;-webkit-text-size-adjust:100%}
.hide,section[data-tela]:not(.on){display:none!important}
h1,h2,h3,h4{margin:0;overflow-wrap:anywhere;text-wrap:balance}
h1{font-size:38px;font-weight:900;font-stretch:112%;line-height:1;margin-bottom:16px}
h2{font-size:24px;font-weight:800;font-stretch:108%;line-height:1.1}
h3{font-size:20px;font-weight:800;font-stretch:108%;line-height:1.15;margin:32px 0 6px}
h4{font-size:17px;font-weight:700;margin:24px 0 4px}
p{margin:10px 0;color:var(--soft);overflow-wrap:anywhere}small{font-size:14px;color:var(--soft)}
a{color:var(--link)}
:focus-visible{outline:3px solid #ff8a45;outline-offset:3px}
label{display:block;margin:16px 0 6px;font-weight:600}
label:has(>input[type=checkbox]){padding-left:34px;font-weight:400;color:var(--soft)}
input,select,textarea{width:100%;max-width:100%;min-height:50px;padding:12px 14px;border:1px solid #8596a8;border-radius:12px;background:#fff;color:var(--ink);font:inherit;box-shadow:inset 0 2px 5px rgba(18,22,26,.12)}
textarea{resize:vertical}input[type=checkbox]{float:left;width:22px;height:22px;min-height:0;margin:1px 0 0 -34px;box-shadow:none;accent-color:var(--link)}
input[type=file]{padding:10px}
form{max-width:620px}
button,.botao{display:inline-flex;align-items:center;justify-content:center;min-height:46px;margin:12px 8px 0 0;padding:9px 16px;border:0;border-radius:12px;background:linear-gradient(#fff,#e1e8f0);color:var(--deep);font:inherit;font-weight:700;text-decoration:none;cursor:pointer;overflow-wrap:anywhere;box-shadow:0 0 0 1px #b3c0ce,0 3px 0 #94a5b7;transition:transform .12s,box-shadow .12s}
button:active,.botao:active{transform:translateY(3px);box-shadow:0 0 0 1px #b3c0ce,0 0 0 #94a5b7}
form>button:not([type=button]):not(.quiet),button.main,.botao.main{min-height:54px;padding:10px 22px;border-radius:14px;background:linear-gradient(#414d5a,var(--steel));color:#fff;font-weight:800;box-shadow:inset 0 1px 0 rgba(255,255,255,.25),0 4px 0 var(--deep)}
.botao.hot,button.hot{width:100%;min-height:56px;margin:18px 0 0;border-radius:14px;background:linear-gradient(#ff9553,var(--hot));color:#2b0e00;font-size:18px;font-weight:800;box-shadow:inset 0 1px 0 rgba(255,255,255,.55),0 4px 0 #a83c03,0 16px 22px -10px rgba(168,60,3,.55)}
form>button:not([type=button]):not(.quiet):active,button.main:active,.botao.main:active,.hot:active{box-shadow:inset 0 1px 0 rgba(255,255,255,.25)}
button.danger{color:var(--red);box-shadow:0 0 0 1px #d9a4aa,0 3px 0 #c58990}
button:disabled{opacity:.5;cursor:default}
ul{list-style:none;margin:10px 0 0;padding:0}
li{padding:16px 0;border-top:1px solid var(--line);overflow-wrap:anywhere}
li strong{font-weight:700}li select{width:auto;min-height:46px;margin:12px 8px 0 0;padding:8px 12px}
.meta{display:block;margin-top:3px;font-size:15px;color:var(--soft)}.fix{display:block;font-weight:700;color:var(--green)}
.tag{display:inline-block;margin-right:8px;padding:2px 8px;border-radius:6px;background:var(--well);color:var(--soft);font-size:14px;font-weight:700}
.tag.critical,.tag.high{background:var(--red-soft);color:var(--red)}.tag.medium{background:var(--amber-soft);color:var(--amber)}.tag.low,.tag.info{background:var(--blue-soft);color:var(--blue)}.tag.ok{background:var(--green-soft);color:var(--green)}
details{margin:20px 0 0;border-top:1px solid var(--line)}summary{min-height:54px;padding:14px 0;font-weight:700;cursor:pointer}
/* Block of plates */
#hero{position:relative;color:#fff;background:radial-gradient(110% 75% at 72% 38%,#56687b 0%,var(--steel) 42%,var(--deep) 100%);overflow:hidden}
#marca{position:relative;z-index:2;display:flex;justify-content:space-between;align-items:center;gap:14px;min-height:62px;padding:10px 22px 0}
#marca strong{font-size:18px;font-weight:900;font-stretch:125%}
#marca strong a{color:inherit;text-decoration:none}
#projeto{min-width:0;max-width:62%;color:#d5e1ee;font-size:15px;text-align:right}
#projectTitle{overflow-wrap:anywhere}
#projectPick{min-height:44px;padding:8px 10px;border-color:rgba(255,255,255,.35);background:rgba(18,22,26,.45);color:#fff;font-size:15px;box-shadow:none;text-overflow:ellipsis}#projectPick option{color:var(--ink)}
#placar{position:relative;z-index:2;display:flex;align-items:flex-end;gap:14px;min-height:116px;padding:20px 22px 0}
#numero{font-size:128px;font-weight:900;font-stretch:70%;line-height:.78;text-shadow:0 3px 0 var(--deep),0 14px 26px rgba(0,0,0,.35)}#numero.longo{font-size:92px}#numero:empty{display:none}
#placar h1{margin:0;font-size:25px;font-weight:800;line-height:1.04;max-width:290px}
#bloco{position:relative;width:280px;height:304px;margin:0 auto;transform:scale(.86);transform-origin:50% 0;transition:transform .55s var(--glide)}
#bloco:before{content:"";position:absolute;left:-30px;top:212px;width:340px;height:120px;border-radius:50%;background:radial-gradient(closest-side,rgba(8,11,14,.75),rgba(8,11,14,0))}
.placa{position:absolute;inset:0;pointer-events:none;transform:translate(var(--x,0),var(--y,0));transition:transform .65s var(--spring),filter .4s}
.placa svg{position:absolute;left:0;top:0;overflow:visible;animation:cai .6s cubic-bezier(.2,.9,.3,1.1) backwards;animation-delay:var(--d)}
.placa .l,.placa .e,.placa .s{transition:opacity .4s}.placa .l,.placa .e{opacity:0}.placa .s{opacity:.38}
.placa.fora .l{opacity:1}.placa.fora .s,.placa.aceita .s{opacity:0}.placa.espera .e{opacity:1}
.placa.vazia svg{opacity:.34}.placa.vazia .s{opacity:0}
.placa.fora path.t,.placa.aceita path.t{pointer-events:auto;cursor:pointer}
.apagada{filter:brightness(.58)}
#luz{position:absolute;left:-30px;top:-10px;display:none}.auditando #luz{display:block;animation:varre 1.7s ease-in-out infinite alternate}
@keyframes cai{from{translate:0 -70px;opacity:0}}@keyframes sobe{from{transform:translateY(26px);opacity:0}}@keyframes varre{from{transform:translateY(-26px)}to{transform:translateY(176px)}}
/* Sheet */
#folha{position:relative;z-index:3;display:block;min-height:60vh;margin-top:-26px;padding:26px 22px 140px;border-radius:26px 26px 0 0;background:var(--sheet);box-shadow:0 -18px 40px -12px rgba(8,11,14,.55),inset 0 1px 0 #fff}
[data-tela].on{animation:sobe .45s var(--glide)}
.volta{display:inline-flex;align-items:center;min-height:44px;margin:-6px 0 10px;font-weight:700;text-decoration:none}.volta:before{content:"";width:9px;height:9px;margin:0 9px 0 4px;border:solid currentColor;border-width:0 0 2.4px 2.4px;transform:rotate(45deg)}
.chamada{margin:0 0 6px;font-weight:700;color:var(--hot-ink)}.chamada+h2{font-size:28px;line-height:1.06}
.linha{display:flex;justify-content:space-between;align-items:center;gap:12px;min-height:60px;padding:14px 0;border-top:1px solid var(--line);color:var(--ink);text-decoration:none}.linha>span:first-child{font-weight:600}.linha>span:last-child:not(:first-child){flex:none;max-width:45%;font-size:15px;color:var(--soft);text-align:right}
.linha.grande{display:block}.linha.grande strong{display:block;font-size:18px;font-weight:800}.linha.grande>span:last-child{display:block;max-width:none;font-size:15px;font-weight:400;color:var(--soft);text-align:left}
#avisoInicio .linha{min-height:48px;margin:-10px 0 20px;padding:4px 0 10px;border-top:0;border-bottom:1px solid var(--line)}
#problema h1{font-size:30px;font-weight:800;font-stretch:108%;line-height:1.05}#problema .chamada{margin:10px 0 0}
.grupo{margin:28px 0 8px;font-size:17px}
.recado{margin:22px 0 0;padding:18px;border-radius:18px;background:var(--panel);color:#fff;box-shadow:inset 0 1px 0 rgba(255,255,255,.18),0 18px 28px -14px rgba(18,22,26,.7)}.recado h2{font-size:16px;font-weight:700;font-stretch:100%;color:#ffc49b}.recado p{margin:8px 0 0;font-size:17px;color:#fff}.recado button{width:100%;margin:16px 0 0;box-shadow:0 3px 0 #8596a8}
.escolha{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px;margin-top:10px;padding:6px;border-radius:16px;background:var(--well);box-shadow:inset 0 2px 5px rgba(18,22,26,.22)}.escolha button{min-height:50px;margin:0;padding:8px;border-radius:11px;background:transparent;box-shadow:none;color:#414d5a}.escolha button[aria-pressed=true]{background:linear-gradient(#fff,#f1f5f9);color:var(--ink);box-shadow:inset 0 1px 0 #fff,0 5px 10px -3px rgba(18,22,26,.45)}
.urgente{margin:22px 0 10px;padding:20px;border-radius:20px;background:linear-gradient(160deg,#ff9553,#f06a1c);color:#2b0e00;box-shadow:inset 0 1px 0 rgba(255,255,255,.5),0 22px 30px -16px rgba(168,60,3,.75)}.urgente p{color:#2b0e00}.urgente .botao{width:100%;margin:8px 0 0;background:#2b0e00;color:#fff;box-shadow:0 3px 0 #120500}
.copia{margin:16px 0;padding:2px 16px 16px;border-radius:16px;background:#fff;box-shadow:0 0 0 1px var(--line)}.copia dt{margin-top:12px;font-size:14px;color:var(--soft)}.copia dd{margin:2px 0 0;font:15px/1.4 ui-monospace,Menlo,Consolas,monospace;word-break:break-all;user-select:all}.copia dl{margin:0}.copia dd button{font-family:Archivo,system-ui,sans-serif;margin-top:8px}
.segredo:not(:empty){padding:14px 16px;border-radius:12px;background:#fff;color:var(--ink);box-shadow:0 0 0 1px var(--line);word-break:break-all;user-select:all}
#overviewStats{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));column-gap:24px}
.plans{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}.plans li{padding:18px;border:0;border-radius:16px;background:#fff;box-shadow:0 0 0 1px var(--line),0 14px 20px -16px rgba(18,22,26,.5)}.plans .wanted{box-shadow:0 0 0 3px #4f8fd6}.plans strong{display:block;font-size:20px;font-weight:800}
#chat li{margin:10px 0;padding:14px 16px;border:0;border-radius:16px;background:#fff;box-shadow:0 0 0 1px var(--line);white-space:pre-wrap}#chat li.me{margin-left:14%;background:var(--panel);color:#fff;box-shadow:none}
#suggestions button{display:flex;width:100%;min-height:58px;margin:0;padding:0;justify-content:flex-start;border-radius:0;border-top:1px solid var(--line);background:none;color:var(--ink);box-shadow:none;text-align:left}
/* Coming from the sales page to sign up: the form goes first */
.novo #loginForm,.novo #login>h2,.novo #login>details:not(#signupBox){display:none}body:not(.novo) #haveAccount{display:none}.novo #login{display:flex;flex-direction:column}.novo #signupBox{order:-1;margin:0 0 28px;padding-bottom:28px;border-top:0;border-bottom:1px solid var(--line)}.novo #signupBox>summary{min-height:0;padding:0;list-style:none;font-size:24px;font-weight:800;font-stretch:108%;line-height:1.1}.novo #signupBox>summary::-webkit-details-marker{display:none}
#login~#provision{margin-top:44px;padding-top:28px;border-top:1px solid var(--line)}
#rodape{margin-top:36px;padding-top:16px;border-top:1px solid var(--line);font-size:15px}#rodape a{display:inline-block;padding:10px 16px 10px 0}
/* Navigation */
#dock{position:fixed;z-index:5;left:0;right:0;bottom:0;display:grid;grid-template-columns:repeat(5,minmax(0,1fr));align-items:center;height:calc(78px + env(safe-area-inset-bottom));padding:0 6px calc(8px + env(safe-area-inset-bottom));background:linear-gradient(#2b333c,var(--deep));box-shadow:inset 0 1px 0 rgba(255,255,255,.2),0 -14px 26px -8px rgba(8,11,14,.45)}
#dock a{position:relative;display:flex;align-items:center;justify-content:center;gap:5px;min-height:56px;font-size:15px;font-weight:500;color:#b4c5d8;text-decoration:none}#dock a[aria-current]{font-weight:800;color:#fff}
#dock .auditar,#dock .auditar[aria-current]{justify-self:center;width:72px;height:72px;margin-top:-34px;border-radius:22px;background:linear-gradient(#fff,#ccd8e4);color:var(--deep);font-weight:900;box-shadow:inset 0 2px 0 #fff,0 5px 0 #6f8093,0 18px 24px -6px rgba(8,11,14,.7);transition:transform .12s}#dock .auditar:active{transform:translateY(3px)}
#avisosN{position:absolute;top:3px;left:calc(50% + 12px);min-width:21px;padding:1px 6px;border-radius:11px;background:var(--hot);color:#2b0e00;font-size:14px;font-weight:800;line-height:19px;text-align:center}#avisosN:empty{display:none}
/* Messages */
#message{position:fixed;z-index:9;left:12px;right:12px;top:12px;max-width:560px;margin:0 auto;display:flex;flex-wrap:wrap;align-items:center;gap:4px 12px;padding:14px 16px;border-radius:16px;background:var(--ink);color:#fff;font-weight:600;box-shadow:inset 0 1px 0 rgba(255,255,255,.2),0 20px 34px -10px rgba(8,11,14,.75)}#message:empty{display:none}#message span{flex:1 1 200px;overflow-wrap:anywhere}#message.erro{background:#7d1420}#message a,#message button{min-height:44px;margin:0;padding:6px 14px;border-radius:10px;background:#fff;color:var(--ink);font-weight:800;box-shadow:none;text-decoration:none;display:inline-flex;align-items:center}#message button{background:transparent;color:#fff}
dialog{width:min(440px,calc(100vw - 32px));padding:24px;border:0;border-radius:22px;background:var(--sheet);color:var(--ink);box-shadow:0 30px 60px rgba(8,11,14,.6)}dialog::backdrop{background:rgba(18,22,26,.62)}dialog form{max-width:none}
/* Small hero in a problem, no hero in work screens */
body[data-hero=menor] #placar{display:none}body[data-hero=menor] #hero{height:262px}body[data-hero=menor] #bloco{transform:scale(.6);margin-top:-2px}
@media(max-width:899px){.dentro #message{top:auto;bottom:calc(122px + env(safe-area-inset-bottom))}body[data-hero=nao] #placar,body[data-hero=nao] #bloco{display:none}body[data-hero=nao] #hero{padding-bottom:36px}#hero{transition:height .55s var(--glide)}}
@media(min-width:900px){
 body{display:grid;grid-template-columns:clamp(380px,34vw,480px) minmax(0,1fr);min-height:100vh}
 #hero,body[data-hero=menor] #hero{position:sticky;top:0;height:100vh;display:flex;flex-direction:column}
 #marca{padding:22px 52px 0 32px}#placar,body[data-hero=menor] #placar{display:flex;padding:16px 52px 0 32px}
 #bloco,body[data-hero=menor] #bloco{flex:none;margin:auto auto auto calc(50% - 153px);transform:scale(min(.96,calc((100vh - 330px)/300px)))}
 #folha{margin:0 0 0 -26px;min-height:100vh;padding:48px clamp(32px,5vw,72px) 72px;border-radius:26px 0 0 26px;box-shadow:-18px 0 40px -12px rgba(8,11,14,.55)}
 #folha>*{max-width:760px}
 #dock{position:relative;order:3;flex:none;height:92px;margin-right:26px;padding:0 20px 14px 14px;background:none;box-shadow:none}#dock .auditar{margin-top:0}
 body:not(.dentro) #hero{padding-bottom:40px}
 #message{left:auto;right:32px;top:24px;width:520px}
 h1{font-size:44px}#problema h1{font-size:38px}.botao.hot,button.hot{width:auto;min-width:300px}
 .escolha{grid-template-columns:repeat(4,minmax(0,1fr))}
}
@media(prefers-reduced-motion:reduce){*,*:before{animation:none!important;transition:none!important}}`;
