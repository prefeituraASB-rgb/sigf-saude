import 'dotenv/config';
import {MongoClient} from 'mongodb';
import {randomBytes,scryptSync,timingSafeEqual,createCipheriv,createDecipheriv,createHash} from 'node:crypto';
if(process.env.NODE_ENV==='production'&&(!process.env.MONGODB_URI||!process.env.DB_NAME))throw Error('MONGODB_URI e DB_NAME obrigatórios');
export const client=new MongoClient(process.env.MONGODB_URI || 'mongodb://127.0.0.1:27017');
export const db=client.db(process.env.DB_NAME || 'sigf_saude_teste');
export const hashToken=t=>createHash('sha256').update(t).digest('hex');
export function passwordHash(p){const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(p,salt,64).toString('hex');}
export function verifyPassword(p,h){try{const [s,v]=h.split(':');return timingSafeEqual(Buffer.from(v,'hex'),scryptSync(p,s,64));}catch{return false;}}
function key(){const k=Buffer.from(process.env.TOTP_KEY||'','hex');if(!/^[a-f0-9]{64}$/i.test(process.env.TOTP_KEY||'')||k.length!==32)throw Error('TOTP_KEY deve ter 32 bytes em hexadecimal');return k;}
export function encrypt(s){const iv=randomBytes(12),c=createCipheriv('aes-256-gcm',key(),iv);return [iv.toString('hex'),c.update(s,'utf8','hex')+c.final('hex'),c.getAuthTag().toString('hex')].join(':');}
export function decrypt(s){const [iv,v,t]=s.split(':').map(x=>Buffer.from(x,'hex'));const c=createDecipheriv('aes-256-gcm',key(),iv);c.setAuthTag(t);return c.update(v).toString('utf8')+c.final('utf8');}
export async function init(){key();await client.connect();await db.collection('usuarios').createIndex({username:1},{unique:true});await db.collection('sessoes').createIndex({expiresAt:1},{expireAfterSeconds:0});await db.collection('setores').createIndex({key:1},{unique:true});await db.collection('auditoria').createIndex({date:-1});}
