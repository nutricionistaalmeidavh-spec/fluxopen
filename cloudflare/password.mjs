// One password rule for sign-up, change, recovery, team and provisioning.
export const MIN_PASSWORD=10;
const COMMON=new Set(("senha senhas password passwd pass admin administrador administrator root user usuario teste test mudar mudeme trocar changeme welcome bemvindo letmein login acesso entrar "+
 "brasil brazil flamengo corinthians palmeiras santos vasco gremio cruzeiro botafogo fluminense saopaulo inter atletico timao mengao futebol "+
 "jesus deus deusefiel jesuscristo euamojesus deusnocomando gloriaadeus familia amor amorzinho amoreterno teamo euteamo meuamor iloveyou felicidade princesa gatinha gatinho "+
 "maria joao jose ana pedro lucas gabriel junior carlos paulo rafael bruno felipe amanda juliana fernanda "+
 "qwerty qwertyuiop asdf asdfgh asdfghjkl zxcvbnm qwer abc abcd abcde abcdef dragon monkey superman batman pokemon naruto football master secret segredo "+
 "blindora artisys seguranca security internet computador empresa site janeiro fevereiro marco abril maio junho julho agosto setembro outubro novembro dezembro").split(" "));
const ROWS=["01234567890123456789","09876543210987654321","abcdefghijklmnopqrstuvwxyz","qwertyuiopasdfghjklzxcvbnm"];
const LEET={0:"o",1:"i",3:"e",4:"a",5:"s",7:"t","@":"a","$":"s"};
const letters=s=>s.replace(/[^a-z]/g,"");
/** True when nothing but common words is left: "senha12345", "Fl4mengo2026!", "brasilbrasil1". */
function onlyCommon(text,own){
 if(!text)return false;
 let rest=text;
 for(const w of [...COMMON,...own].filter(w=>w.length>2).sort((a,b)=>b.length-a.length))rest=rest.split(w).join("");
 return rest.length<3&&rest!==text;
}
/** Returns the reason in Portuguese, or "" when the password is accepted. */
export function weakPassword(password,email=""){
 if(typeof password!=="string"||password.length<MIN_PASSWORD||password.length>128)return "Use uma senha com pelo menos "+MIN_PASSWORD+" caracteres";
 const easy="Esta senha é fácil de adivinhar. Junte palavras que só você usaria";
 const s=password.normalize("NFKD").replace(/[\u0300-\u036f]/g,"").toLowerCase();
 if(new Set(s).size<5||/^\d+$/.test(s))return easy;
 const plain=s.replace(/[^a-z0-9]/g,"");
 if(ROWS.some(r=>r.includes(plain)))return easy;
 if(password.length>=20)return "";
 const own=[letters(String(email).split("@")[0].toLowerCase())].filter(w=>w.length>3);
 const leet=letters(s.replace(/[^a-z@$]+$/,"").replace(/[013457@$]/g,c=>LEET[c]));
 return onlyCommon(letters(s),own)||onlyCommon(leet,own)?easy:"";
}
