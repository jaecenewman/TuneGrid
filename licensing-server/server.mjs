import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { createHmac, timingSafeEqual, createPublicKey } from 'node:crypto';
import { Licensing } from './licensing.mjs';
import { GitHubUpdates } from './updates.mjs';
const env=process.env;
for(const name of ['SIGNING_KEY_FILE','ENCRYPTION_KEY_HEX','INTEGRATION_SECRET','CATALOG_FILE','DB_PATH']) if(!env[name]) throw new Error(`Missing ${name}`);
if(env.INTEGRATION_SECRET.length<32 || !/^[a-f0-9]{64}$/i.test(env.ENCRYPTION_KEY_HEX)) throw new Error('Use strong integration and encryption secrets');
const privateKey=readFileSync(env.SIGNING_KEY_FILE), publicKey=createPublicKey(privateKey);
if(publicKey.asymmetricKeyType!=='ed25519') throw new Error('Signing key must be Ed25519');
const licensing=new Licensing({path:env.DB_PATH,privateKey,encryptionKey:Buffer.from(env.ENCRYPTION_KEY_HEX,'hex'),catalog:JSON.parse(readFileSync(env.CATALOG_FILE))});
const updates=new GitHubUpdates({config:env.UPDATE_FEEDS_FILE?JSON.parse(readFileSync(env.UPDATE_FEEDS_FILE)):{} });
const counts=new Map();
function rateLimit(address) {const now=Date.now();let r=counts.get(address);if(!r||now-r.start>60000) {r={start:now,count:0};counts.set(address,r);}return ++r.count<=120;}
setInterval(()=>{for(const [k,v] of counts) if(Date.now()-v.start>60000) counts.delete(k);},60000).unref();
const server=createServer(async(req,res)=>{
  const send=(status,obj)=>{res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store'});res.end(JSON.stringify(obj));};
  if(!rateLimit(req.socket.remoteAddress)) return send(429,{error:'Too many requests'});
  if(req.method==='GET' && req.url==='/health') return send(200,{ok:true});
  if(req.method==='GET' && req.url==='/v1/public-key') return send(200,{kid:'tunegrid-1',pem:publicKey.export({type:'spki',format:'pem'})});
  if(req.method!=='POST') return send(404,{error:'Not found'});
  try {
    let size=0;const chunks=[];
    for await(const c of req) {size+=c.length;if(size>65536) return send(413,{error:'Request too large'});chunks.push(c);}
    const raw=Buffer.concat(chunks);
    if(req.url.startsWith('/v1/integration/')) {
      const timestamp=req.headers['x-tunegrid-timestamp'], signature=req.headers['x-tunegrid-signature'];
      if(typeof timestamp!=='string'||!/^\d{10}$/.test(timestamp)||Math.abs(Date.now()/1000-Number(timestamp))>300||typeof signature!=='string'||! /^[a-f0-9]{64}$/i.test(signature)) return send(401,{error:'Invalid integration authentication'});
      const expected=createHmac('sha256',env.INTEGRATION_SECRET).update(`${timestamp}\nPOST\n${req.url}\n`).update(raw).digest();
      if(!timingSafeEqual(expected,Buffer.from(signature,'hex'))) return send(401,{error:'Invalid integration authentication'});
    }
    const input=JSON.parse(raw.toString('utf8'));
    if(!input||typeof input!=='object'||Array.isArray(input)) throw new Error('Expected an object');
    let output;
    switch(req.url) {
      case '/v1/integration/events':output=licensing.event(input);break;
      case '/v1/integration/deliveries':output={deliveries:licensing.deliveries()};break;
      case '/v1/integration/deliveries/ack':output=licensing.acknowledge(input.delivery_id);break;
      case '/v1/activate':output=licensing.activate(input);break;
      case '/v1/refresh':output=licensing.refresh(input);break;
      case '/v1/deactivate':output=licensing.deactivate(input);break;
      case '/v1/updates/check': {
        licensing.updateEligibility(input);
        const update=await updates.check(input);
        const eligibility=licensing.updateEligibility(input);
        output={...eligibility,...update};
        if(update.status==='available')output.update_receipt=licensing.updateOffer(input,update);
        break;
      }
      case '/v1/sessions/start':case '/v1/sessions/renew':case '/v1/sessions/release':
        return send(410,{code:'SESSION_POLICY_REMOVED',error:'Refresh a version 3 entitlement. Both activated computers can run without a session reservation.'});
      default:return send(404,{error:'Not found'});
    }
    send(200,output);
  } catch(e) {send(e.status||400,{error:e.code?.startsWith('SQLITE')?'Request could not be processed':e.message,...(e.code&&!e.code.startsWith('SQLITE')?{code:e.code}:{})});}
});
server.requestTimeout=15000; server.headersTimeout=10000;
const host=env.HOST||'127.0.0.1';
if(!['127.0.0.1','0.0.0.0'].includes(host))throw Error('Invalid HOST');
server.listen(Number(env.PORT||8787),host,()=>console.log('TuneGrid licensing service ready'));
process.on('SIGTERM',()=>{server.close(()=>{licensing.db.close();process.exit(0);});setTimeout(()=>process.exit(1),10000).unref();});
