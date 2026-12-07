import {randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
import {BSON} from 'mongodb';
import {db,client} from './db.js';
import rateLimit from 'express-rate-limit';
import {gzipSync} from 'node:zlib';
let busy=false;
export function registerManualBackup(app,auth,full,verifyPassword,decrypt,authenticator){
 app.post('/api/backup/manual',auth,full,rateLimit({windowMs:300000,limit:5}),async(req,res)=>{
 const keyText=process.env.SIGF_MANUAL_BACKUP_KEY||'';
 if(!/^[a-f0-9]{64}$/i.test(keyText))return res.status(503).json({error:'Backup manual ainda não configurado pela TI'});
 const {username,password,code}=req.body||{};
 if(typeof username!=='string'||username.length>80||typeof password!=='string'||password.length>256||typeof code!=='string'||!/^\d{6}$/.test(code))return res.status(400).json({error:'Informe usuário, senha e código do administrador'});
 const users=db.collection('usuarios'),audit=db.collection('auditoria');
 const u=await users.findOne({username:username.trim().toLowerCase(),role:'admin',active:true});
 if(!u?.totp||!verifyPassword(password,u.passwordHash)||!authenticator.check(code,decrypt(u.totp))){await audit.insertOne({userId:req.user._id,action:'backup_manual_autorizacao_negada',date:new Date()});return res.status(403).json({error:'Autorização inválida'});}
 if(busy)return res.status(409).json({error:'Outro backup está em andamento'});
 busy=true;
 let snapshot;
 try{
 const counter=Math.floor(Date.now()/30000);
 const result=await users.updateOne({_id:u._id,active:true,role:'admin',passwordHash:u.passwordHash,totp:u.totp,$or:[{lastTotp:{$lt:counter}},{lastTotp:{$exists:false}}]},{$set:{lastTotp:counter}});
 if(!result.modifiedCount)return res.status(409).json({error:'Aguarde o próximo código do autenticador'});
 await audit.insertOne({userId:req.user._id,action:'backup_manual_autorizado',authorizedBy:u._id,date:new Date()});
 const lines=[];let bytes=0;const deadline=Date.now()+65000;
 function add(obj){if(Date.now()>deadline)throw Error('tempo');const line=BSON.EJSON.stringify(obj,{relaxed:false})+'\n';bytes+=Buffer.byteLength(line);if(bytes>16*1024*1024)throw Error('limite');lines.push(line);}
 add({format:'SIGFLOG1',database:db.databaseName,date:new Date(),excluded:['sessoes']});
 snapshot=client.startSession({snapshot:true});
 for(const info of await db.listCollections().toArray()){
 if(info.type!=='collection'||info.name==='sessoes'||info.name.startsWith('system.'))continue;
 const col=db.collection(info.name);add({collection:info.name,options:info.options,indexes:await col.indexes()});
 const cursor=col.find({},{session:snapshot,promoteValues:false,promoteLongs:false,batchSize:100,maxTimeMS:60000});try{for await(const document of cursor)add({collection:info.name,document});}finally{await cursor.close();}
 }
 add({complete:true});const key=Buffer.from(keyText,'hex'),iv=randomBytes(12),magic=Buffer.from('SIGFLOG1');const cipher=createCipheriv('aes-256-gcm',key,iv);cipher.setAAD(magic);const payload=Buffer.concat([cipher.update(gzipSync(lines.join(''))),cipher.final()]);const tag=cipher.getAuthTag();const check=createDecipheriv('aes-256-gcm',key,iv);check.setAAD(magic);check.setAuthTag(tag);check.update(payload);check.final();
 await audit.insertOne({userId:req.user._id,action:'backup_manual_gerado',authorizedBy:u._id,date:new Date(),bytes:payload.length+36});
 res.set({'Content-Type':'application/octet-stream','Content-Disposition':`attachment; filename="sigf-manual-${new Date().toISOString().replace(/[:.]/g,'-')}.enc"`});res.send(Buffer.concat([magic,iv,payload,tag]));
 }catch(e){await audit.insertOne({userId:req.user._id,action:'backup_manual_falhou',authorizedBy:u._id,date:new Date()}).catch(()=>{});if(!res.headersSent)res.status(500).json({error:'Backup não concluído. Use o backup local e contate a TI.'});}finally{try{if(snapshot)await snapshot.endSession();}finally{busy=false;}}
 });
}
