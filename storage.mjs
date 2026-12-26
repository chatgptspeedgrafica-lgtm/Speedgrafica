import {createHash,createHmac,randomUUID,randomBytes,createCipheriv,createDecipheriv} from 'node:crypto';
const LIMIT=1024*1024*1024;
let activeConfig=null;
const parseConfig=(b)=>{
 const region=String(b.region||'').trim(),bucket=String(b.bucket||'').trim(),key=String(b.key||'').trim(),secret=String(b.secret||'').trim();
 if(!/^[a-z]{2}(?:-[a-z0-9]+)+-\d{3}$/.test(region)||!/^[a-zA-Z0-9][a-zA-Z0-9-]{4,62}$/.test(bucket)||!key||!secret)return null;
 return {region,bucket,key,secret,host:'s3.'+region+'.backblazeb2.com'};
};
const cfg=()=>activeConfig||parseConfig({region:process.env.B2_REGION,bucket:process.env.B2_BUCKET,key:process.env.B2_KEY_ID,secret:process.env.B2_APPLICATION_KEY});
const encryptionKey=()=>/^[a-f0-9]{64}$/.test(process.env.B2_CONFIG_KEY||'')?Buffer.from(process.env.B2_CONFIG_KEY,'hex'):null;
function encrypt(c){const key=encryptionKey();if(!key)throw Error('Storage encryption key missing');const iv=randomBytes(12),cipher=createCipheriv('aes-256-gcm',key,iv);const data=Buffer.concat([cipher.update(JSON.stringify(c)),cipher.final()]);return [iv,cipher.getAuthTag(),data].map(x=>x.toString('base64')).join('.')}
function decrypt(s){const key=encryptionKey();if(!key)throw Error('Storage encryption key missing');const [iv,tag,data]=s.split('.').map(x=>Buffer.from(x,'base64'));const cipher=createDecipheriv('aes-256-gcm',key,iv);cipher.setAuthTag(tag);return JSON.parse(Buffer.concat([cipher.update(data),cipher.final()]).toString())}
const sha=x=>createHash('sha256').update(x).digest('hex');
const mac=(key,x)=>createHmac('sha256',key).update(x).digest();
const enc=x=>encodeURIComponent(x).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
export function signedUrl(c,method,object,seconds=300,extra={},now=new Date()){
 const date=now.toISOString().replace(/[:-]|\.\d{3}/g,''),day=date.slice(0,8),scope=day+'/'+c.region+'/s3/aws4_request';
 const uri='/'+[c.bucket,...object.split('/')].map(enc).join('/');
 const headers={host:c.host}; if(method==='PUT'){headers['content-type']='application/octet-stream';headers['content-length']=String(extra.size)}
 const names=Object.keys(headers).sort(),signed=names.join(';'),canonicalHeaders=names.map(k=>k+':'+headers[k]+'\n').join('');
 const params={...(extra.params||{}),'X-Amz-Algorithm':'AWS4-HMAC-SHA256','X-Amz-Credential':c.key+'/'+scope,'X-Amz-Date':date,'X-Amz-Expires':String(seconds),'X-Amz-SignedHeaders':signed};
 const query=Object.entries(params).map(([k,v])=>[enc(k),enc(v)]).sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0).map(([k,v])=>k+'='+v).join('&');
 const canonical=[method,uri,query,canonicalHeaders,signed,'UNSIGNED-PAYLOAD'].join('\n');
 const sign=mac(mac(mac(mac('AWS4'+c.secret,day),c.region),'s3'),'aws4_request');
 return 'https://'+c.host+uri+'?'+query+'&X-Amz-Signature='+mac(sign,['AWS4-HMAC-SHA256',date,scope,sha(canonical)].join('\n')).toString('hex');
}
export function initializeStorage(db){
 db.exec(`CREATE TABLE IF NOT EXISTS print_files(id TEXT PRIMARY KEY, object_key TEXT NOT NULL UNIQUE, name TEXT NOT NULL, size INTEGER NOT NULL, description TEXT NOT NULL, order_id INTEGER, owner_id INTEGER NOT NULL REFERENCES users(id), owner_name TEXT NOT NULL, created_at TEXT NOT NULL, ready INTEGER NOT NULL DEFAULT 0);CREATE TABLE IF NOT EXISTS print_storage_config(id INTEGER PRIMARY KEY CHECK(id=1),encrypted TEXT NOT NULL);`);
 const saved=db.prepare('SELECT encrypted FROM print_storage_config WHERE id=1').get();if(saved){try{activeConfig=parseConfig(decrypt(saved.encrypted))}catch{console.error('Não foi possível decifrar configuração de arquivos.');}}
}
export function storageCsp(){let c=cfg();return c?' https://'+c.host:''}
const fail=(message,status=400)=>{throw Object.assign(new Error(message),{status})};
const clean=(x,max)=>String(x??'').trim().slice(0,max);
const info=r=>({id:r.id,name:r.name,size:r.size,description:r.description,orderId:r.order_id,owner:r.owner_name,createdAt:r.created_at,ready:!!r.ready});
export async function storageRoute({db,u,p,method,req,res,body,send,get,owns}){
 if(p==='/api/files'&&method==='GET'){
  const rows=u.role==='admin'?db.prepare('SELECT * FROM print_files WHERE ready=1 ORDER BY created_at DESC LIMIT 5000').all():db.prepare('SELECT * FROM print_files WHERE ready=1 AND owner_id=? ORDER BY created_at DESC LIMIT 5000').all(u.id);
  return send(res,{configured:!!cfg(),canConfigure:u.role==='admin'&&!!encryptionKey(),bucket:u.role==='admin'?cfg()?.bucket||'':undefined,region:u.role==='admin'?cfg()?.region||'':undefined,limit:LIMIT,files:rows.map(info)});
 }
 if(p==='/api/files/config'&&method==='POST'){
  if(u.role!=='admin')fail('Acesso restrito ao administrador.',403);
  if(!encryptionKey())fail('Configuração de armazenamento indisponível.',503);
  const b=await body(req),candidate=parseConfig(b);if(!candidate)fail('Confira o nome do bucket, região, Key ID e Application Key.');
  const old=cfg(),hasFiles=db.prepare('SELECT 1 FROM print_files LIMIT 1').get();
  if(hasFiles&&(!old||candidate.bucket!==old.bucket||candidate.region!==old.region))fail('O bucket não pode ser alterado depois de enviar arquivos.');
  let resB2;try{resB2=await fetch(signedUrl(candidate,'GET','',60,{params:{'list-type':'2','max-keys':'1'}}),{signal:AbortSignal.timeout(20000)})}catch{fail('Não foi possível conectar à Backblaze. Confira a região.',502)}
  if(!resB2.ok){await resB2.body?.cancel();fail('A Backblaze não autorizou a conexão. Confira as chaves, o bucket e permissões de leitura e escrita.',400)}
  await resB2.body?.cancel();
  let acl;try{acl=await fetch(signedUrl(candidate,'GET','',60,{params:{acl:''}}),{signal:AbortSignal.timeout(20000)})}catch{fail('Não foi possível verificar se o bucket é privado.',502)}
  if(!acl.ok){await acl.body?.cancel();fail('Não foi possível verificar as permissões do bucket. Use uma chave de leitura e escrita restrita ao bucket.',400)}
  const aclText=await acl.text();if(/AllUsers|AuthenticatedUsers|public-read/i.test(aclText))fail('O bucket deve ser Privado. Altere a configuração na Backblaze.',400);
  db.prepare('INSERT OR REPLACE INTO print_storage_config VALUES(1,?)').run(encrypt(candidate));activeConfig=candidate;
  return send(res,{ok:true});
 }
 const c=cfg();if(!c)fail('Armazenamento Backblaze ainda não configurado.',503);
 if(p==='/api/files/start'&&method==='POST'){
  const b=await body(req),name=clean(b.name,200),description=clean(b.description,500),size=Number(b.size),orderId=b.orderId?Number(b.orderId):null;
  if(!name||name==='.'||name==='..'||/[\/\\\x00-\x1f\x7f]/.test(name)||!Number.isSafeInteger(size)||size<1||size>LIMIT)fail('Informe um arquivo válido de até 1 GB.');
  if(orderId){const order=get('orders',orderId);if(!order||!owns(u,order))fail('Ordem de serviço não encontrada.',404)}
  // Reuse a pending upload for retries, never create an unbounded number of upload URLs.
  let row=db.prepare('SELECT * FROM print_files WHERE ready=0 AND owner_id=? AND name=? AND size=? AND description=? AND order_id IS ? AND created_at>? ORDER BY created_at DESC LIMIT 1').get(u.id,name,size,description,orderId,new Date(Date.now()-3600000).toISOString());
  if(!row){
   const recent=db.prepare('SELECT count(*) n FROM print_files WHERE ready=0 AND owner_id=? AND created_at>?').get(u.id,new Date(Date.now()-3600000).toISOString()).n;
   if(recent>=12)fail('Muitos envios pendentes. Tente novamente mais tarde.',429);
   const id=randomUUID(),object='speedgrafica/print/'+id+'/'+name;
   db.prepare('INSERT INTO print_files(id,object_key,name,size,description,order_id,owner_id,owner_name,created_at) VALUES(?,?,?,?,?,?,?,?,?)').run(id,object,name,size,description,orderId,u.id,u.name,new Date().toISOString());
   row=db.prepare('SELECT * FROM print_files WHERE id=?').get(id);
  }
  return send(res,{id:row.id,url:signedUrl(c,'PUT',row.object_key,3600,{size:row.size})});
 }
 const match=p.match(/^\/api\/files\/([a-f0-9-]{36})\/(complete|download)$/);
 if(!match)fail('Não encontrado.',404);
 const r=db.prepare('SELECT * FROM print_files WHERE id=?').get(match[1]);if(!r||(u.role!=='admin'&&r.owner_id!==u.id))fail('Arquivo não encontrado.',404);
 if(match[2]==='complete'&&method==='POST'){
  if(!r.ready){
   let remote;try{remote=await fetch(signedUrl(c,'HEAD',r.object_key),{method:'HEAD',signal:AbortSignal.timeout(20000)})}catch{fail('Não foi possível verificar o arquivo na Backblaze.',502)}
   if(!remote.ok||Number(remote.headers.get('content-length'))!==r.size)fail('O arquivo ainda não foi confirmado na Backblaze. Confira o envio e tente novamente.',409);
   db.prepare('UPDATE print_files SET ready=1 WHERE id=?').run(r.id);
  }
  return send(res,{file:info({...r,ready:1})});
 }
 if(match[2]==='download'&&method==='GET'){
  if(!r.ready)fail('Arquivo ainda não confirmado.',404);
  res.writeHead(302,{'Location':signedUrl(c,'GET',r.object_key,300),'Cache-Control':'no-store'});return res.end();
 }
 fail('Não encontrado.',404);
}
