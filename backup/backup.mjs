import {createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {createReadStream,createWriteStream} from 'node:fs';
import {mkdir,rename,unlink,stat,open} from 'node:fs/promises';
import {pipeline} from 'node:stream/promises';
import {spawn} from 'node:child_process';
import {join} from 'node:path';
import {homedir} from 'node:os';
const root=join(homedir(),'SIGF-Backup');
const key=Buffer.from(process.env.SIGF_BACKUP_KEY||'','hex');
if(key.length!==32 || !/^[a-f0-9]{64}$/i.test(process.env.SIGF_BACKUP_KEY||'')) throw Error('Chave de backup inválida');
await mkdir(root,{recursive:true});
const magic=Buffer.from('SIGFBK01');
async function verify(file){const f=await open(file,'r');let header=Buffer.alloc(20),tag=Buffer.alloc(16);const size=(await f.stat()).size;try{if(size<=36)throw Error('Arquivo incompleto');await f.read(header,0,20,0);await f.read(tag,0,16,size-16);}finally{await f.close();}if(!header.subarray(0,8).equals(magic))throw Error('Formato inválido');const d=createDecipheriv('aes-256-gcm',key,header.subarray(8));d.setAuthTag(tag);for await(const chunk of createReadStream(file,{start:20,end:size-17}))d.update(chunk);d.final();}
if(process.argv[2]==='verify'){await verify(process.argv[3]);console.log('Integridade confirmada');}else{
const config=process.env.SIGF_DUMP_CONFIG;if(!config)throw Error('Defina SIGF_DUMP_CONFIG');
const stamp=new Date().toISOString().replace(/[:.]/g,'-');const file=join(root,`sigf-${stamp}.enc`),tmp=file+'.partial';const iv=randomBytes(12);const c=createCipheriv('aes-256-gcm',key,iv);const out=createWriteStream(tmp,{flags:'wx',mode:0o600});const child=spawn('mongodump',['--config',config,'--db','sigf_saude','--excludeCollection','sessoes','--archive','--gzip'],{stdio:['ignore','pipe','ignore'],windowsHide:true});const done=new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',code=>code===0?resolve():reject(Error('mongodump falhou: '+code)));});try{out.write(Buffer.concat([magic,iv]));await Promise.all([pipeline(child.stdout,c,out),done]);const f=await open(tmp,'a');try{await f.write(c.getAuthTag());}finally{await f.close();}await verify(tmp);await rename(tmp,file);console.log('Backup verificado: '+file);}catch(e){child.kill();out.destroy();await unlink(tmp).catch(()=>{});throw e;}}
