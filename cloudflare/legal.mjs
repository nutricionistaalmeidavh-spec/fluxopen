// Drafts for the operator's review. Identity comes from Worker variables: LEGAL_NAME, LEGAL_DOCUMENT, LEGAL_ADDRESS, LEGAL_EMAIL.
export const TERMS_VERSION="2026-12-26";
const esc=x=>String(x??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const page=(title,body)=>`<!doctype html><html lang="pt-BR"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${title} · Blindora</title><style>*{box-sizing:border-box}body{margin:0;background:#f5f7f9;color:#17263a;font:16px/1.65 system-ui,sans-serif}main{max-width:760px;margin:24px auto;padding:28px;background:#fff;border:1px solid #dbe3ea;border-radius:14px}h1{font-size:24px;line-height:1.25;margin:0 0 4px}h2{font-size:18px;margin:28px 0 6px}a{color:#0b6b60}.meta{color:#56677a;font-size:14px}@media(max-width:800px){main{margin:0;border:0;border-radius:0;padding:20px}}</style><main>${body}<p class="meta"><a href="/blindora">Voltar para a Blindora</a></p></main></html>`;
export function operator(env){
 const name=esc(env.LEGAL_NAME||"ArtiSys"),doc=env.LEGAL_DOCUMENT?", "+esc(env.LEGAL_DOCUMENT):"",address=env.LEGAL_ADDRESS?", "+esc(env.LEGAL_ADDRESS):"";
 const contact=env.LEGAL_EMAIL?`pelo e-mail <a href="mailto:${esc(env.LEGAL_EMAIL)}">${esc(env.LEGAL_EMAIL)}</a>`:"pelo canal de atendimento informado na contratação";
 return {who:name+doc+address,contact};
}
export function termsPage(env){
 const {who,contact}=operator(env);
 return page("Termos de uso",`<h1>Termos de uso</h1><p class="meta">Versão ${TERMS_VERSION}</p>
<p>A Blindora é oferecida por ${who}. Ao criar uma conta você concorda com estes termos.</p>
<h2>1. O que o serviço faz</h2><p>A Blindora organiza ativos, recebe alertas de segurança, importa relatórios e executa auditorias automáticas em sites que você controla.</p>
<h2>2. Autorização é obrigatória</h2><p>Só audite sites, sistemas e códigos que são seus ou para os quais você tem autorização por escrito do responsável. A verificação de domínio confirma controle técnico, mas não substitui essa autorização. Você responde pelos alvos que cadastrar. Testar sistemas de terceiros sem permissão pode ser crime.</p>
<h2>3. Uso proibido</h2><p>É proibido usar o serviço para invadir, derrubar ou sobrecarregar sistemas, coletar dados de terceiros, contornar os limites da conta ou revender o acesso sem acordo.</p>
<h2>4. Limites do resultado</h2><p>Auditorias automáticas geram falsos positivos e não encontram todas as falhas. Um relatório sem alertas não é certificado de segurança. As respostas do assistente de IA podem conter erros: confirme antes de aplicar uma mudança.</p>
<h2>5. Impacto no seu site</h2><p>Toda auditoria gera acessos ao site. Os testes ativos podem criar registros, disparar alertas ou afetar sistemas frágeis. Tenha backup e prefira horários de pouco movimento.</p>
<h2>6. Planos e pagamento</h2><p>O plano grátis tem limites informados no painel. Nos planos pagos, cada pagamento libera 32 dias de uso. Não há renovação nem cobrança automática: para continuar, você faz um novo pagamento no painel. Se não pagar, a conta volta ao plano grátis. Você pode desistir da contratação em até 7 dias depois do pagamento e receber o valor de volta: é só pedir ${contact}.</p>
<h2>7. Suspensão</h2><p>Podemos suspender contas que violem estes termos ou coloquem terceiros em risco.</p>
<h2>8. Encerramento</h2><p>Você pode exportar e excluir sua organização no painel, em Minha conta.</p>
<h2>9. Contato e foro</h2><p>Fale conosco ${contact}. Aplica-se a lei brasileira, no foro do domicílio do consumidor quando houver relação de consumo.</p>`);
}
export function privacyPage(env){
 const {who,contact}=operator(env);
 return page("Política de privacidade",`<h1>Política de privacidade</h1><p class="meta">Versão ${TERMS_VERSION}</p>
<p>Esta política explica como ${who} trata dados pessoais na Blindora, conforme a LGPD (Lei 13.709/2018).</p>
<h2>1. Dados que tratamos</h2><ul><li>Conta: e-mail, nome da organização e senha protegida (guardamos apenas um resumo criptográfico).</li><li>Uso: projetos, sites, autorizações, achados, incidentes e relatórios.</li><li>Segurança: resumo criptográfico do endereço IP para limitar tentativas de acesso.</li><li>Cobrança: o e-mail da conta e os dados que você informa para pagar são tratados pelo provedor de pagamento. CPF ou CNPJ não ficam guardados na Blindora e não recebemos dados de cartão.</li></ul>
<h2>2. Para que usamos</h2><p>Para prestar o serviço contratado, proteger as contas, cobrar os planos e cumprir obrigações legais. Não vendemos dados.</p>
<h2>3. Quem processa os dados</h2><ul><li>Cloudflare: hospedagem, banco de dados e o assistente de IA (Workers AI).</li><li>Modal: execução das auditorias web, com o endereço do site e o resultado.</li><li>Mercado Pago ou Asaas: pagamentos, quando você contrata um plano.</li><li>GitHub: somente se você conectar um repositório.</li></ul><p>Esses provedores podem processar dados fora do Brasil.</p>
<h2>4. Assistente de IA</h2><p>Quando você faz uma pergunta, o texto e os achados do projeto aberto são enviados ao Workers AI. O histórico da conversa não é guardado no banco da Blindora. Não escreva senhas no assistente.</p>
<h2>5. Por quanto tempo</h2><p>Mantemos os dados enquanto a conta existir. Eventos antigos de coletores são apagados automaticamente ao atingir o limite do projeto. Ao excluir a organização, os dados saem do banco ativo; cópias de segurança expiram depois.</p>
<h2>6. Seus direitos</h2><p>Você pode acessar, corrigir, exportar e excluir seus dados. A exportação e a exclusão estão em Minha conta. Para outros pedidos, fale conosco ${contact}.</p>
<h2>7. Cookies</h2><p>Usamos somente o cookie de login, necessário para o funcionamento. Não há cookies de publicidade.</p>`);
}
