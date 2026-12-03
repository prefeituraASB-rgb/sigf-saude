import {db} from './db.js';
export const reportPermissions=['relatorios_visualizar','painel_executivo'];
const definitions={
 orcamento:{collection:'dotacoes',permission:'orcamento_visualizar',fields:{ficha:'Ficha',aplicacao:'Aplicação',classificacao:'Classificação',especificacao:'Especificação',unidade:'Unidade',acao:'Ação',inicial:'Dotação inicial',suplementado:'Suplementações',anulado:'Anulações',atualizado:'Dotação atualizada',reservado:'Reservado',empenhado:'Empenhado'}},
 financeiro:{collection:'contas_bancarias',permission:'financeiro_visualizar',fields:{descricao:'Conta (descrição)',origem:'Origem',corrente:'Saldo corrente',investimento:'Aplicações',active:'Ativa'}},
 despesas:{collection:'despesas',permission:'despesas_visualizar',scoped:true,fields:{sector:'Setor',description:'Descrição',status:'Situação',total:'Valor',dataPagamento:'Data pagamento'}},
 contratos:{collection:'instrumentos_aquisicao',permission:'compras_visualizar',scoped:true,fields:{numero:'Número',tipo:'Tipo',objeto:'Objeto',sector:'Setor',inicio:'Início',fim:'Fim',original:'Original',atualizado:'Atualizado',reservado:'Reservado',utilizado:'Utilizado'}},
 recursos:{collection:'recursos_vinculados',permission:'recursos_visualizar',scoped:true,fields:{numero:'Número',tipo:'Tipo',origem:'Origem',sector:'Setor',finalidade:'Finalidade',previsto:'Previsto',prazo:'Prazo'}}
};
const monetary=new Set(['inicial','suplementado','anulado','atualizado','reservado','empenhado','corrente','investimento','total','original','utilizado','previsto']);
const has=(u,p)=>u.permissions?.includes(p)===true;
const allowed=(u,d)=>u.role==='admin'||has(u,d.permission);
const scope=(u,d)=>({exercise:2027,...(d.scoped&&u.role!=='admin'?{sector:{$in:u.sectors||[]}}:{})});
async function rows(u,d){return db.collection(d.collection).find(scope(u,d),{projection:{_id:0,...Object.fromEntries(Object.keys(d.fields).map(k=>[k,1]))}}).limit(10001).toArray();}
export function registerReports(app,auth,full){
 const read=(q,r,n)=>q.user.role==='admin'||has(q.user,'relatorios_visualizar')?n():r.status(403).json({error:'Sem permissão de relatórios'});
 app.get('/api/reports',auth,full,read,async(q,r)=>r.json(Object.keys(definitions).filter(k=>allowed(q.user,definitions[k]))));
 app.get('/api/reports/:kind',auth,full,read,async(q,r)=>{const d=Object.hasOwn(definitions,q.params.kind)?definitions[q.params.kind]:null;if(!d||!allowed(q.user,d))return r.status(403).json({error:'Relatório indisponível'});const data=await rows(q.user,d);if(data.length>10000)return r.status(413).json({error:'Relatório excede 10 mil registros'});r.json({fields:d.fields,monetary:[...monetary],rows:data,generatedAt:new Date(),scope:d.scoped&&q.user.role!=='admin'?'Setores autorizados':'Exercício 2027'});});
 app.get('/api/executive',auth,full,async(q,r)=>{const u=q.user;if(u.role!=='executivo'||!has(u,'painel_executivo')||!q.session.verified)return r.status(403).json({error:'Painel exclusivo do perfil Executivo autorizado com 2FA'});const [budget,expenses,accounts]=await Promise.all([rows(u,definitions.orcamento),rows(u,definitions.despesas),rows(u,definitions.financeiro)]);if([budget,expenses,accounts].some(x=>x.length>10000))return r.status(413).json({error:'Limite de registros excedido'});r.json({budget,expenses,accounts});});
}
