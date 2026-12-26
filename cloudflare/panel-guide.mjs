// What the customer panel says about each protection it can recognise. The full explanation comes from KNOWLEDGE, so
// the panel and the downloadable report always agree. "tool" is the module that checks the protection: when it ran and
// raised no alert, the panel shows the plate in place.
import {KNOWLEDGE} from "./friendly.mjs";
const HOST="Mande para a sua hospedagem",DEV="Mande para quem fez o site";
const GUIDE={
 tls_legacy:{tool:"testssl",title:"O site aceita conexões antigas",who:HOST,message:"Olá! O site {site} aceita TLS 1.0 ou 1.1. Podem deixar o mínimo em TLS 1.2 e me avisar quando estiver pronto?"},
 zap_10038:{tool:"zap",title:"Falta limitar scripts de fora",who:DEV,message:"Olá! O site {site} está sem Content-Security-Policy. Podem começar em Report-Only, testar e depois ativar o bloqueio?"},
 zap_10035:{tool:"zap",title:"A conexão segura pode ser reforçada",who:HOST,message:"Olá! Podem ativar o HSTS em {site}, aos poucos, conferindo antes se os subdomínios usam HTTPS?"},
 zap_10063:{tool:"zap",title:"Câmera e localização sem restrição",who:DEV,message:"Olá! Podem adicionar o cabeçalho Permissions-Policy em {site}, liberando só o que o site usa?"},
 zap_90003:{tool:"zap",title:"Arquivos de outros sites sem conferência",who:DEV,message:"Olá! O site {site} carrega arquivos externos sem o atributo integrity (SRI). Podem adicionar onde for possível ou hospedar esses arquivos no próprio site?"},
 zap_10202:{tool:"zap",title:"Formulário talvez sem proteção",who:DEV,message:"Olá! A auditoria não achou proteção anti-CSRF em {site}. Podem conferir se algum formulário com login altera dados sem essa proteção? Pode ser alarme falso."},
 zap_90004:{tool:"zap",title:"Isolamento de recursos não definido",who:DEV,message:"Olá! O site {site} não envia Cross-Origin-Embedder-Policy. Podem avaliar se ele precisa desse isolamento?"},
 zap_10049:{tool:"zap",title:"Vale conferir as regras de cache",who:DEV,message:"Olá! Podem conferir se as regras de cache de {site} estão como deveriam? Pode já estar certo."},
 zap_10109:{tool:"zap",title:"Site feito com tecnologia moderna",who:"",message:""}
};
/** The six protections drawn as plates, top to bottom. */
export const PLATES=["zap_10063","tls_legacy","zap_90003","zap_10038","zap_10035","zap_10202"];
/** Line icons in a 200 x 200 box, drawn like the layers of the sales page. */
export const ICONS={
 zap_10063:"M46 68h26l12-18h32l12 18h26v76H46zM100 84a21 21 0 1 0 .1 0",
 tls_legacy:"M78 84V64a22 22 0 0 1 44 0v20M66 84h68v50H66zM100 102v14",
 zap_90003:"M62 44h50l26 26v86H62zM112 44v26h26M82 112l14 14 24-28",
 zap_10038:"M76 66l-34 34 34 34M124 66l34 34-34 34M111 56l-22 88",
 zap_10035:"M100 40l48 18v40c0 34-24 54-48 64-24-10-48-30-48-64V58zM80 100l14 14 28-28",
 zap_10202:"M44 54h112v28H44zM44 100h112v28H44zM44 148h50",
 other:"M100 42l54 28v60l-54 28-54-28V70zM46 70l54 28 54-28M100 98v60"
};
export const guideData=()=>Object.fromEntries(Object.entries(GUIDE).map(([key,g])=>{
 const k=KNOWLEDGE[key];
 return [key,{...g,report:k.title,priority:k.priority,what:k.description,risk:k.impact,fix:k.recommendation}];
}));
