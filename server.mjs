import http from 'node:http';
import {initializeStorage,storageCsp,storageRoute} from './storage.mjs';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,scryptSync,timingSafeEqual,createHash} from 'node:crypto';
const base=path.dirname(fileURLToPath(import.meta.url)),dataDir=process.env.DATA_DIR||path.join(base,'data');
fs.mkdirSync(dataDir,{recursive:true});
const db=new DatabaseSync(path.join(dataDir,'speedgrafica.sqlite'));
db.exec(`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL,username TEXT NOT NULL UNIQUE COLLATE NOCASE,password TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','seller')));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS records(kind TEXT NOT NULL,id INTEGER NOT NULL,data TEXT NOT NULL,PRIMARY KEY(kind,id));
CREATE UNIQUE INDEX IF NOT EXISTS one_sale_per_order ON records(json_extract(data,'$.orderId')) WHERE kind='sales' AND json_extract(data,'$.source')='OS';
CREATE TABLE IF NOT EXISTS settings(id INTEGER PRIMARY KEY CHECK(id=1),data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS messages(id TEXT PRIMARY KEY,room TEXT NOT NULL,sender_id INTEGER NOT NULL REFERENCES users(id),sender_name TEXT NOT NULL,text TEXT NOT NULL,time INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS msg_time ON messages(time);
`);
initializeStorage(db);
const port=Number(process.env.PORT||3000),isProduction=process.env.NODE_ENV==='production',setupToken=process.env.SETUP_TOKEN||'';
const html=fs.readFileSync(path.join(base,'index.html'));
const kinds=['customers','products','orders','sales'];
const fail=(msg,status=400)=>{throw Object.assign(new Error(msg),{status});};
const clean=(x,max=200)=>String(x??'').trim().slice(0,max);
const positive=(v,name,min=0)=>{const n=Number(v);if(!Number.isFinite(n)||n<min||n>1e9)fail('Valor inválido: '+name);return n};
const money=n=>Math.round(positive(n,'valor')*100)/100;
const norm=x=>clean(x).toLowerCase();
const hash=x=>createHash('sha256').update(x).digest('hex');
function passHash(password){if(typeof password!=='string'||password.length<8||password.length>128)fail('Use uma senha de 8 a 128 caracteres.');const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(password,salt,64).toString('hex')}
function verifyPass(password,stored){try{if(typeof password!=='string'||password.length>128)return false;const [salt,h]=stored.split(':');const a=scryptSync(password,salt,64),b=Buffer.from(h,'hex');return a.length===b.length&&timingSafeEqual(a,b)}catch{return false}}
function publicUser(u){return {id:u.id,name:u.name,user:u.username,role:u.role}}
function requireAdmin(u){if(u.role!=='admin')fail('Acesso restrito ao administrador.',403)}
function list(kind){return db.prepare('SELECT data FROM records WHERE kind=? ORDER BY id').all(kind).map(r=>JSON.parse(r.data))}
function get(kind,id){const r=db.prepare('SELECT data FROM records WHERE kind=? AND id=?').get(kind,Number(id));return r?JSON.parse(r.data):null}
function save(kind,obj){db.prepare('INSERT INTO records(kind,id,data) VALUES(?,?,?) ON CONFLICT(kind,id) DO UPDATE SET data=excluded.data').run(kind,obj.id,JSON.stringify(obj));return obj}
function nextId(kind){const n=db.prepare('SELECT MAX(id) n FROM records WHERE kind=?').get(kind).n||0;return Math.max(n,kind==='sales'?1000:0)+1}
function transaction(fn){db.exec('BEGIN IMMEDIATE');try{const r=fn();db.exec('COMMIT');return r}catch(e){db.exec('ROLLBACK');throw e}}
function stamp(){const now=new Date(),dateKey=new Intl.DateTimeFormat('en-CA',{timeZone:'America/Bahia',year:'numeric',month:'2-digit',day:'2-digit'}).format(now);return{createdAt:now.toISOString(),date:now.toLocaleString('pt-BR',{timeZone:'America/Bahia'}),dateKey}}
function getSettings(){return JSON.parse(db.prepare('SELECT data FROM settings WHERE id=1').get()?.data||'{}')}
function listUsers(){return db.prepare('SELECT id,name,username,role FROM users ORDER BY name').all().map(publicUser)}
const owns=(u,r)=>u.role==='admin'||String(r.sellerId)===String(u.id);
function productNorm(x){return String(x??'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/×/g,'x').replace(/\s+/g,' ').trim()}
function state(u){return {user:publicUser(u),customers:list('customers'),products:list('products'),orders:list('orders').filter(r=>owns(u,r)),sales:list('sales').filter(r=>owns(u,r)),sellers:listUsers(),settings:getSettings()}}
function userFor(req){const token=(req.headers.cookie||'').match(/(?:^|;\s*)sg_session=([a-f0-9]{64})(?:;|$)/)?.[1];return token?db.prepare('SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token=? AND s.expires>?').get(hash(token),Date.now()):null}
function cookie(res,token){res.setHeader('Set-Cookie','sg_session='+token+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+(token?43200:0)+(isProduction?'; Secure':''))}
function signIn(res,u){db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());const token=randomBytes(32).toString('hex');db.prepare('INSERT INTO sessions VALUES(?,?,?)').run(hash(token),u.id,Date.now()+43200000);cookie(res,token);return state(u)}
const attempts=new Map();
function throttle(req){const k=req.socket.remoteAddress||'unknown',now=Date.now(),r=attempts.get(k);if(r&&r.until>now&&r.n>=12)fail('Muitas tentativas. Aguarde alguns minutos.',429);attempts.set(k,{n:r&&r.until>now?r.n+1:1,until:r&&r.until>now?r.until:now+300000});if(attempts.size>5000)for(const [a,b] of attempts)if(b.until<now)attempts.delete(a)}
function addUser(b,role){const name=clean(b.name),username=norm(b.user);if(!name||!username||!/^[\p{L}\p{N}_.-]{2,64}$/u.test(username))fail('Informe nome e usuário válido (2 a 64 caracteres, sem espaços).');if(db.prepare('SELECT 1 FROM users WHERE username=?').get(username))fail('Usuário já cadastrado.');const id=db.prepare('INSERT INTO users(name,username,password,role) VALUES(?,?,?,?)').run(name,username,passHash(b.pass),role).lastInsertRowid;return db.prepare('SELECT * FROM users WHERE id=?').get(Number(id))}
function contact(customerId){const c=get('customers',customerId);return {customerId:c?.id||null,customer:c?.name||'Cliente não informado',customerDoc:c?.doc||'',customerPhone:c?.phone||'',customerEmail:c?.email||''}}
const payments=new Set(['Pix','Dinheiro','Cartão de débito','Cartão de crédito','A prazo','Não informado']);
const payment=x=>payments.has(x)?x:'Não informado';
function trackedOrder(o){return typeof o.entry==='number'&&Number.isFinite(o.entry)&&Array.isArray(o.payments)}
function orderPaymentFields(o){return trackedOrder(o)?{entry:o.entry,received:o.received,balance:o.balance,payments:o.payments}:{}}
function receiptMethod(v){const method=payment(v);if(method==='A prazo')fail('Selecione uma forma de recebimento para o valor pago.');return method}
function validateOrderItems(raw){
   if(!Array.isArray(raw)||!raw.length||raw.length>50)fail('Informe de 1 a 50 itens.');
   return raw.map(item=>{
    const name=clean(item?.name,500),unit=clean(item?.unit,50)||'Serviço';
    if(!name||item.qty===null||item.qty===undefined||String(item.qty).trim()===''||item.price===null||item.price===undefined||String(item.price).trim()==='')fail('Preencha a descrição, quantidade e valor de todos os itens.');
    const qty=positive(item.qty,'quantidade',.01),price=money(item.price);
    if(qty>1000000)fail('Quantidade acima do limite.');
    return{name,unit,qty,price};
   });
}
function totalOrderItems(items){return money(items.reduce((sum,i)=>sum+Math.round(i.price*i.qty*100)/100,0))}
function summarizeOrderItems(items){return items.slice(0,3).map(i=>(i.qty!==1?i.qty+' × ':'')+i.name).join(' + ').slice(0,500)+(items.length>3?' + '+(items.length-3)+' item(ns)':'')}
function orderItems(o){return Array.isArray(o.items)&&o.items.length?o.items:[{name:o.service,unit:'Serviço',qty:1,price:o.value}]}
function orderSale(o){if(o.cancelledAt||o.status==='Cancelada')fail('Esta ordem foi cancelada.',409);const existing=db.prepare("SELECT data FROM records WHERE kind='sales' AND json_extract(data,'$.source')='OS' AND json_extract(data,'$.orderId')=?").get(o.id);if(existing)return{sale:JSON.parse(existing.data),created:false};const s={id:nextId('sales'),source:'OS',orderId:o.id,customer:o.customer,customerId:o.customerId,customerDoc:o.customerDoc||'',customerPhone:o.customerPhone||'',customerEmail:o.customerEmail||'',seller:o.seller,sellerId:o.sellerId,items:orderItems(o),total:o.value,discount:0,payment:o.payment,...orderPaymentFields(o),...stamp()};save('sales',s);return{sale:s,created:true}}
function roomFor(u,room){if(room==='general')return room;const m=String(room).match(/^dm:(\d+):(\d+)$/);if(!m||m[1]===m[2]||![m[1],m[2]].includes(String(u.id)))fail('Conversa inválida.',403);if(!db.prepare('SELECT id FROM users WHERE id=?').get(Number(m[1]===String(u.id)?m[2]:m[1])))fail('Vendedor não encontrado.');return'dm:'+ [m[1],m[2]].sort().join(':')}
function messages(u){return db.prepare("SELECT id,room,sender_id senderId,sender_name senderName,text,time FROM messages WHERE room='general' OR room LIKE ? OR room LIKE ? ORDER BY time DESC,id DESC LIMIT 3000").all('dm:'+u.id+':%','dm:%:'+u.id).reverse()}
async function body(req){let n=0,parts=[];for await(const c of req){n+=c.length;if(n>10*1024*1024)fail('Arquivo muito grande.',413);parts.push(c)}try{return JSON.parse(Buffer.concat(parts).toString('utf8')||'{}')}catch{fail('Dados inválidos.')} }
function send(res,obj,status=200){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj))}
function safeImport(b,u){
 requireAdmin(u);if(kinds.some(k=>list(k).length))fail('Importação inicial só é permitida com banco vazio. Exporte um backup antes de outras alterações.');
 const source=b.data||b,oldSellers=Array.isArray(source.sellers)?source.sellers:[],users=listUsers(),map=new Map();
 for(const v of oldSellers){const found=users.find(x=>norm(x.user)===norm(v.user));if(found)map.set(String(v.id),found)}
 for(const kind of kinds){
  const arr=source[kind]||[];if(!Array.isArray(arr)||arr.length>30000)fail('Arquivo inválido: '+kind);
  const seen=new Set();for(const raw of arr){if(!raw||!Number.isSafeInteger(Number(raw.id))||Number(raw.id)<=0||seen.has(Number(raw.id)))fail('Identificador inválido em '+kind);seen.add(Number(raw.id));}
 }
 return transaction(()=>{const counts={};for(const kind of kinds){counts[kind]=0;for(const raw of source[kind]||[]){const obj={...raw,id:Number(raw.id)};if(kind==='sales'||kind==='orders'){const originalOrder=kind==='sales'&&raw.source==='OS'?(source.orders||[]).find(o=>String(o.id)===String(raw.orderId)):null;const v=map.get(String(raw.sellerId??originalOrder?.sellerId));obj.sellerId=v?v.id:null;obj.seller=v?v.name:clean(raw.seller||'Não informado');if(kind==='sales'){obj.total=money(raw.total||0);obj.discount=money(raw.discount||0);if(raw.orderId!=null)obj.orderId=Number(raw.orderId)}else obj.value=money(raw.value||0);}save(kind,obj);counts[kind]++;}}if(source.settings&&typeof source.settings==='object')db.prepare('INSERT OR REPLACE INTO settings VALUES(1,?)').run(JSON.stringify(source.settings));return counts;});
}
const server=http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','same-origin');res.setHeader('X-Frame-Options','DENY');
 res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'" + storageCsp() + "; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'");
 try{
  const url=new URL(req.url,'http://localhost'),p=url.pathname,method=req.method;
  if(method==='GET'&&p==='/'){res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});return res.end(html)}
  if(method==='GET'&&p==='/health')return send(res,{ok:true});
  if(!p.startsWith('/api/'))return send(res,{error:'Não encontrado.'},404);
  // SameSite cookie plus reject cross-site write requests. Hosting should terminate HTTPS.
  if(method!=='GET'&&req.headers['sec-fetch-site']==='cross-site')fail('Origem inválida.',403);
  if(method!=='GET'&&!String(req.headers['content-type']||'').startsWith('application/json'))fail('Envie JSON.',415);
  if(p==='/api/catalog/prices'&&method==='GET')return send(res,{products:list('products').filter(x=>x.catalogPublic===true&&typeof x.price==='number'&&Number.isFinite(x.price)&&x.price>=0).map(x=>({name:x.name,unit:x.unit,price:x.price}))});
  if(p==='/api/status'&&method==='GET')return send(res,{needsSetup:!db.prepare('SELECT 1 FROM users LIMIT 1').get()});
  if(p==='/api/setup'&&method==='POST'){throttle(req);const b=await body(req);if(db.prepare('SELECT 1 FROM users LIMIT 1').get())fail('O administrador já foi criado.',409);if(!setupToken||hash(String(b.setupKey||''))!==hash(setupToken))fail('Código de instalação incorreto.',403);const u=transaction(()=>{if(db.prepare('SELECT 1 FROM users LIMIT 1').get())fail('O administrador já foi criado.',409);return addUser(b,'admin')});return send(res,signIn(res,u))}
  if(p==='/api/login'&&method==='POST'){throttle(req);const b=await body(req),login=norm(b.user);let u=db.prepare('SELECT * FROM users WHERE username=?').get(login);if(!u){const matches=db.prepare('SELECT * FROM users WHERE lower(name)=?').all(login);if(matches.length===1)u=matches[0]}if(!u||!verifyPass(b.pass,u.password))fail('Usuário ou senha incorretos.',401);attempts.delete(req.socket.remoteAddress||'unknown');return send(res,signIn(res,u))}
  const u=userFor(req);if(!u)fail('Faça login para continuar.',401);
  if(p==='/api/files'||p.startsWith('/api/files/'))return await storageRoute({db,u,p,method,req,res,body,send,get,owns});
  if(p==='/api/logout'&&method==='POST'){const t=(req.headers.cookie||'').match(/sg_session=([a-f0-9]{64})/)?.[1];if(t)db.prepare('DELETE FROM sessions WHERE token=?').run(hash(t));cookie(res,'');return send(res,{ok:true})}
  if(p==='/api/state'&&method==='GET')return send(res,state(u));
  if(p==='/api/chat'&&method==='GET')return send(res,{messages:messages(u)});
  if(p==='/api/chat'&&method==='POST'){const b=await body(req),room=roomFor(u,b.room),text=clean(b.text,2000);if(!text)fail('Mensagem vazia.');db.prepare('INSERT INTO messages VALUES(?,?,?,?,?,?)').run(randomBytes(16).toString('hex'),room,u.id,u.name,text,Date.now());return send(res,{messages:messages(u)})}
  if(p==='/api/backup'&&method==='GET'){requireAdmin(u);return send(res,{format:'speedgrafica-v9',exportedAt:new Date().toISOString(),data:{...Object.fromEntries(kinds.map(k=>[k,list(k)])),sellers:listUsers(),settings:getSettings()}})}
  if(p==='/api/import'&&method==='POST'){const b=await body(req),counts=safeImport(b,u);return send(res,{...state(u),counts})}
  const b=method==='GET'?{}:await body(req);let result;
  if(p==='/api/vendors'&&method==='POST'){requireAdmin(u);addUser(b,'seller')}
  else if(/^\/api\/vendors\/\d+\/password$/.test(p)&&method==='POST'){requireAdmin(u);const id=Number(p.split('/')[3]);if(!db.prepare('SELECT 1 FROM users WHERE id=?').get(id))fail('Vendedor não encontrado.',404);db.prepare('UPDATE users SET password=? WHERE id=?').run(passHash(b.pass),id);db.prepare('DELETE FROM sessions WHERE user_id=?').run(id);if(id===u.id)cookie(res,'')}
  else if(p==='/api/customers'&&method==='POST'){const name=clean(b.name);if(!name)fail('Informe o cliente.');transaction(()=>save('customers',{id:nextId('customers'),name,doc:clean(b.doc),phone:clean(b.phone),email:clean(b.email)}))}
  else if(p==='/api/products'&&method==='POST'){requireAdmin(u);const name=clean(b.name);if(!name)fail('Informe o produto.');transaction(()=>{if(list('products').some(x=>productNorm(x.name)===productNorm(name)))fail('Já existe um produto com esse nome.',409);save('products',{id:nextId('products'),name,category:clean(b.category),price:money(b.price),unit:clean(b.unit),catalogPublic:b.catalogPublic===true})})}
  else if(/^\/api\/products\/\d+$/.test(p)&&method==='PATCH'){
   requireAdmin(u);const id=Number(p.split('/')[3]),name=clean(b.name);
   if(!name)fail('Informe o nome do produto.');
   if(b.price===null||b.price===undefined||String(b.price).trim()==='')fail('Informe o preço.');
   const price=money(b.price),norm=x=>String(x??'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/×/g,'x').replace(/\s+/g,' ').trim();
   transaction(()=>{const item=get('products',id);if(!item)fail('Produto não encontrado.',404);
   if(list('products').some(x=>x.id!==id&&norm(x.name)===norm(name)))fail('Já existe um produto com esse nome.',409);
   save('products',{...item,name,price,...(typeof b.catalogPublic==='boolean'?{catalogPublic:b.catalogPublic}:{})});});
  }
  else if(/^\/api\/(customers|products)\/\d+$/.test(p)&&method==='DELETE'){requireAdmin(u);const [, ,kind,id]=p.split('/');db.prepare('DELETE FROM records WHERE kind=? AND id=?').run(kind,Number(id))}
  else if(p==='/api/orders'&&method==='POST'){
   const items=Object.hasOwn(b,'items')?validateOrderItems(b.items):null;
   const service=items?summarizeOrderItems(items):clean(b.service,500),due=clean(b.due,10);if(!service||!/^\d{4}-\d{2}-\d{2}$/.test(due))fail('Informe serviço e prazo.');
   if(!items&&(b.value===undefined||b.value===null||String(b.value).trim()===''))fail('Informe o valor total da OS.');
   const value=items?totalOrderItems(items):money(b.value),hasEntry=Object.hasOwn(b,'entry');
   if(hasEntry&&(b.entry===null||String(b.entry).trim()===''))fail('Informe a entrada, inclusive quando for zero.');
   const entry=hasEntry?money(b.entry):null;if(hasEntry&&entry>value)fail('A entrada não pode ser maior que o valor total.');
   const method=hasEntry&&entry>0?receiptMethod(b.payment):payment(b.payment);
   const control=hasEntry?{entry,received:entry,balance:money(value-entry),payments:entry>0?[{id:randomBytes(16).toString('hex'),amount:entry,payment:method,kind:'Entrada',...stamp(),sellerId:u.id,seller:u.name}]:[]}:{};
   result=transaction(()=>{const o={id:nextId('orders'),...contact(b.customerId),service,...(items?{items}:{}),details:clean(b.details,2000),due,value,payment:method,...control,sellerId:u.id,seller:u.name,status:'Pendente',created:new Date().toISOString()};save('orders',o);const r=orderSale(o);o.cashSaleId=r.sale.id;save('orders',o);return{order:o,result:r}})
  }
  else if(/^\/api\/orders\/\d+$/.test(p)&&method==='PATCH'){
   const id=Number(p.split('/')[3]);
   const items=validateOrderItems(b.items),total=totalOrderItems(items);
   result=transaction(()=>{
    const o=get('orders',id);if(!o||!owns(u,o))fail('Ordem não encontrada.',404);
    if(o.cancelledAt||o.status==='Cancelada')fail('Esta ordem foi cancelada.',409);
    const revision=Number(o.editRevision)||0;
    if(!Number.isSafeInteger(b.expectedRevision)||b.expectedRevision!==revision)fail('Esta OS foi alterada por outro usuário. Feche a edição e abra novamente.',409);
    if(trackedOrder(o)){if(total<Number(o.received))fail('O novo total não pode ser menor que o valor já recebido.',409);}
    else if(total<Number(o.value))fail('OS antiga sem controle de recebimentos: não reduza o total antes de conferir os pagamentos anteriores.',409);
    const oldValue=o.value;
    o.items=items;o.value=total;o.details=clean(b.details,2000);
    o.service=summarizeOrderItems(items);
    if(trackedOrder(o))o.balance=money(total-o.received);
    Object.assign(o,{editRevision:revision+1,editedAt:new Date().toISOString(),editedBy:u.id,editedByName:u.name,previousValue:oldValue});
    const r=orderSale(o);if(r.sale.cancelledAt)fail('A venda vinculada foi cancelada.',409);
    Object.assign(r.sale,{items,total,editedAt:o.editedAt},orderPaymentFields(o));
    save('sales',r.sale);o.cashSaleId=r.sale.id;save('orders',o);
    return{order:o,result:r};
   });
  }
  else if(/^\/api\/orders\/\d+\/payment$/.test(p)&&method==='POST'){
   const o=get('orders',p.split('/')[3]);if(!o||!owns(u,o))fail('Ordem não encontrada.',404);
   if(o.cancelledAt||o.status==='Cancelada')fail('Esta ordem foi cancelada.',409);
   if(!trackedOrder(o))fail('Esta OS antiga não possui controle de entrada. Confira os registros anteriores antes de receber.',409);
   if(b.amount===undefined||b.amount===null||String(b.amount).trim()==='')fail('Informe o valor recebido.');
   const amount=money(b.amount);if(amount<=0)fail('Informe um valor recebido maior que zero.');
   const method=receiptMethod(b.payment),key=clean(b.requestId,80);
   if(!/^[a-zA-Z0-9-]{12,80}$/.test(key))fail('Identificação do pagamento inválida.');
   result=transaction(()=>{
    const previous=o.payments.find(x=>x.id===key);
    if(previous){if(previous.amount!==amount||previous.payment!==method)fail('Identificação de pagamento já utilizada.',409);return{order:o,result:orderSale(o),duplicate:true}}
    if(amount>o.balance)fail('O pagamento não pode ser maior que o saldo a receber.');
    o.payments.push({id:key,amount,payment:method,kind:'Complemento',...stamp(),sellerId:u.id,seller:u.name});
    o.received=money(o.received+amount);o.balance=money(o.value-o.received);
    const r=orderSale(o);Object.assign(r.sale,orderPaymentFields(o));save('sales',r.sale);o.cashSaleId=r.sale.id;save('orders',o);
    return{order:o,result:r,duplicate:false};
   })
  }
  else if(/^\/api\/orders\/\d+\/(status|cash)$/.test(p)&&method==='POST'){
   const parts=p.split('/'),o=get('orders',parts[3]);if(!o||!owns(u,o))fail('Ordem não encontrada.',404);
   if(o.cancelledAt||o.status==='Cancelada')fail('Esta ordem foi cancelada.',409);
   result=transaction(()=>{if(parts[4]==='status'){if(!['Pendente','Em produção','Concluído'].includes(b.status))fail('Status inválido.');if(b.status==='Concluído'){if(o.status!=='Concluído')o.completedAt=new Date().toISOString();}else delete o.completedAt;o.status=b.status;}
    let r=null;if(parts[4]==='cash'||o.status==='Concluído'){r=orderSale(o);o.cashSaleId=r.sale.id;}save('orders',o);return{order:o,result:r}})
  }
  else if(p==='/api/sales'&&method==='POST'){
   if(!Array.isArray(b.items)||!b.items.length||b.items.length>500)fail('Adicione itens à venda.');
   const items=b.items.map(i=>{const prod=get('products',i.productId);if(!prod)fail('Produto não encontrado. Atualize o catálogo.');return{name:prod.name,productId:prod.id,unit:prod.unit,qty:positive(i.qty,'quantidade',.01),price:money(i.price)}});
   const subtotal=Math.round(items.reduce((a,i)=>a+i.price*i.qty,0)*100)/100,discount=money(b.discount||0);if(discount>subtotal)fail('Desconto maior que o subtotal.');
   result=transaction(()=>{const c=contact(b.customerId),s={id:nextId('sales'),source:'PDV',...c,customer:c.customerId?c.customer:'Consumidor não identificado',items,total:money(subtotal-discount),discount,payment:payment(b.payment),sellerId:u.id,seller:u.name,...stamp()};save('sales',s);return{sale:s}})
  }
  else if(/^\/api\/sales\/\d+\/cancel$/.test(p)&&method==='POST'){
   const id=Number(p.split('/')[3]),reason=clean(b.reason,500);
   if(!reason)fail('Informe o motivo do cancelamento.');
   result=transaction(()=>{
    const sale=get('sales',id);if(!sale||!owns(u,sale))fail('Venda não encontrada.',404);
    if(sale.cancelledAt)return{sale,alreadyCancelled:true};
    const audit={cancelledAt:new Date().toISOString(),cancelledBy:u.id,cancelledByName:u.name,cancelReason:reason};
    Object.assign(sale,audit);save('sales',sale);
    if(sale.source==='OS'){
     const o=get('orders',sale.orderId);
     if(o){if(!owns(u,o))fail('Ordem não encontrada.',404);Object.assign(o,audit,{status:'Cancelada'});save('orders',o);}
    }
    return{sale,alreadyCancelled:false};
   })
  }
  else if(p==='/api/settings'&&method==='POST'){requireAdmin(u);const obj={};for(const k of ['name','legalName','cnpj','address','city','phone','email'])obj[k]=clean(b[k],300);db.prepare('INSERT OR REPLACE INTO settings VALUES(1,?)').run(JSON.stringify(obj))}
  else return send(res,{error:'Não encontrado.'},404);
  return send(res,{...state(u),...result});
 }catch(e){if(!e.status)console.error(e);if(!res.headersSent)send(res,{error:e.status?e.message:'Não foi possível concluir a operação.'},e.status||500);else res.end()}
});
server.listen(port,'0.0.0.0',()=>console.log('SpeedGrafica V9 online, porta '+port+(setupToken?'':' - defina SETUP_TOKEN antes do primeiro acesso.')));
