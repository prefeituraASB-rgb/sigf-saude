import {db,client} from './db.js';
import {ObjectId} from 'mongodb';
import {cents} from './budget.js';
export const intelligencePermissions=['inteligencia_visualizar','inteligencia_planejar'];
const plans=db.collection('planejamento_financeiro');
const exercise=2027;
const fail=(message,status=400)=>{throw Object.assign(Error(message),{status});};
const text=(v,n=200)=>typeof v==='string'&&v.trim()&&v.trim().length<=n?v.trim():fail('Campo inválido');
export function budgetMetrics(b){const committed=(b.reservado||0)+(b.empenhado||0);return {...b,committed,free:b.atualizado-committed,percent:b.atualizado>0?100*committed/b.atualizado:committed>0?100:0};}
export async function initIntelligence(){await plans.createIndex({exercise:1,kind:1,sector:1,reference:1},{unique:true});}
export function registerIntelligence(app,auth,full){
 const read=(q,r,n)=>q.user.role==='admin'||q.user.permissions?.includes('inteligencia_visualizar')?n():r.status(403).json({error:'Sem permissão de inteligência financeira'});
 const write=(q,r,n)=>q.user.role!=='admin'&&q.session.verified&&q.user.permissions?.includes('inteligencia_planejar')?n():r.status(403).json({error:'Permissão individual e 2FA necessários'});
 const wrap=f=>async(q,r)=>{try{await f(q,r);}catch(e){if(e.status||e.code===11000)return r.status(e.status||409).json({error:e.code===11000?'Referência já cadastrada neste setor e tipo':e.message});throw e;}};
 const scope=q=>q.user.role==='admin'?{}:{sector:{$in:q.user.sectors||[]}};
 const tx=async f=>{const s=client.startSession();try{return await s.withTransaction(()=>f(s));}finally{await s.endSession();}};
 app.get('/api/intelligence',auth,full,read,wrap(async(q,r)=>{
 const global=q.user.role==='admin'||(['gestor','financeiro','executivo','controle'].includes(q.user.role)&&q.user.permissions?.includes('orcamento_visualizar')&&q.user.permissions?.includes('financeiro_visualizar'));
 const filter={exercise,...scope(q)};
 const [budget,accounts,expenses,entries,instruments,resources]=await Promise.all([
 global?db.collection('dotacoes').find({exercise},{projection:{ficha:1,aplicacao:1,especificacao:1,atualizado:1,reservado:1,empenhado:1}}).toArray():[],
 global?db.collection('contas_bancarias').find({exercise,active:true},{projection:{corrente:1,investimento:1}}).toArray():[],
 db.collection('despesas').find(filter,{projection:{sector:1,total:1,status:1,dataPagamento:1}}).toArray(),plans.find({...filter,active:true}).toArray(),
 db.collection('instrumentos_aquisicao').find(filter,{projection:{numero:1,tipo:1,sector:1,fim:1}}).toArray(),db.collection('recursos_vinculados').find(filter,{projection:{numero:1,tipo:1,sector:1,prazo:1,fim:1,prestacao:1}}).toArray()]);
 r.json({global,budget:budget.map(budgetMetrics),accounts,expenses,entries,instruments,resources});}));
 app.post('/api/intelligence/plans',auth,full,read,write,wrap(async(q,r)=>{const b=q.body,sector=text(b.sector,80),kind=b.kind,reference=text(b.reference,100),description=text(b.description,300),amount=cents(b.valor);if(!q.user.sectors?.includes(sector))fail('Setor não autorizado',403);if(!['receita','recorrente','meta','agenda'].includes(kind)||(!amount&&kind!=='agenda'))fail('Tipo ou valor inválido');const date=b.date;if(typeof date!=='string'||!/^2027-\d{2}-\d{2}$/.test(date)||!Number.isFinite(Date.parse(date))||new Date(date).toISOString().slice(0,10)!==date)fail('Data de 2027 inválida');const end=kind==='recorrente'?b.end:date;if(typeof end!=='string'||!/^2027-\d{2}-\d{2}$/.test(end)||!Number.isFinite(Date.parse(end))||new Date(end).toISOString().slice(0,10)!==end||end<date)fail('Fim inválido');const origin=kind==='receita'?b.origin:null;if(kind==='receita'&&!['Municipal','Estadual','Federal'].includes(origin))fail('Origem inválida');await tx(async s=>{const x=await plans.insertOne({exercise,sector,kind,reference,description,amount,date,end,origin,active:true,createdAt:new Date(),userId:q.user._id},{session:s});await db.collection('auditoria').insertOne({userId:q.user._id,action:'planejamento_criado:'+x.insertedId,date:new Date()},{session:s});});r.status(201).json({ok:true});}));
 app.post('/api/intelligence/plans/:id/close',auth,full,read,write,wrap(async(q,r)=>{if(!/^[a-f0-9]{24}$/i.test(q.params.id))fail('Identificador inválido');const reason=text(q.body.reason,300);await tx(async s=>{const x=await plans.updateOne({_id:new ObjectId(q.params.id),exercise,...scope(q),active:true},{$set:{active:false,closedAt:new Date(),reason,closedBy:q.user._id}},{session:s});if(!x.matchedCount)fail('Registro indisponível',409);await db.collection('auditoria').insertOne({userId:q.user._id,action:'planejamento_encerrado:'+q.params.id,date:new Date()},{session:s});});r.json({ok:true});}));
}
