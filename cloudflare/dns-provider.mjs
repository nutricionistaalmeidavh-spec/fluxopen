// Where the domain is managed, found by its public name servers, and the steps to create the TXT record there.
// Only a hint for the person: it never proves control of the domain and never changes the authorization rule.
export const PROVIDERS={
 registrobr:{name:"Registro.br",ns:/(?:^|\.)dns\.br$/,steps:["Entre em registro.br e toque no domínio.","Desça até DNS e abra Configurar zona DNS. Se aparecer Configurar endereçamento, abra e escolha Modo avançado.","Toque em Nova entrada e escolha o tipo TXT.","Copie o nome e o valor daqui, toque em Adicionar e depois em Salvar alterações."]},
 hostinger:{name:"Hostinger",ns:/(?:^|\.)(?:dns-parking\.com|hostinger\.[a-z.]+)$/,steps:["Entre na Hostinger, abra Domínios e escolha o domínio.","Abra DNS / Nameservers.","Em Adicionar registro, escolha o tipo TXT.","Copie o nome e o valor daqui, deixe o TTL como está e salve."]},
 godaddy:{name:"GoDaddy",ns:/(?:^|\.)domaincontrol\.com$/,steps:["Entre na GoDaddy, abra o Portfólio de domínios e escolha o domínio.","Abra DNS.","Toque em Adicionar novo registro e escolha TXT.","Copie o nome e o valor daqui e toque em Salvar."]},
 locaweb:{name:"Locaweb",ns:/(?:^|\.)locaweb\.com\.br$/,steps:["Entre em painel-dns.locaweb.com.br, ache o domínio e toque em Administrar.","Toque em Nova entrada.","Escolha o tipo TXT.","Copie o nome e o valor daqui e toque em Salvar alterações."]},
 hostgator:{name:"HostGator",ns:/(?:^|\.)hostgator\.[a-z.]+$/,steps:["Entre na HostGator e abra Domínios, Editor de zona DNS.","Toque em Adicionar registro.","Escolha o tipo TXT.","Copie o nome e o valor daqui e confirme em Adicionar registro."]},
 cloudflare:{name:"Cloudflare",ns:/(?:^|\.)ns\.cloudflare\.com$/,steps:["Entre na Cloudflare e escolha o domínio.","Abra DNS, Registros.","Toque em Adicionar registro e escolha o tipo TXT.","Copie o nome e o valor daqui e salve."]}
};
export const OTHER={name:"Outro lugar",steps:["Entre no site onde o domínio é administrado. Costuma ser a empresa onde ele foi comprado ou a hospedagem.","Procure por DNS, Zona DNS ou Registros DNS.","Adicione um registro do tipo TXT.","Copie o nome e o valor daqui e salve."]};
/** Asks for the name servers of the host and then of each parent, down to two labels. */
export async function findProvider(host,lookup){
 const parts=host.split(".");
 for(let i=0;i<=Math.min(parts.length-2,4);i++){
  const zone=parts.slice(i).join("."),servers=(await lookup(zone)).map(x=>String(x).toLowerCase().replace(/\.$/,"")).filter(Boolean);
  if(servers.length)return {zone,provider:Object.keys(PROVIDERS).find(k=>servers.some(s=>PROVIDERS[k].ns.test(s)))||""};
 }
 return {zone:"",provider:""};
}
export const providerSteps=()=>Object.fromEntries([...Object.entries(PROVIDERS),["other",OTHER]].map(([k,p])=>[k,{name:p.name,steps:p.steps}]));
