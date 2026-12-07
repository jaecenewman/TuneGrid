import { DatabaseSync } from 'node:sqlite';
import { randomBytes, randomUUID, createHash, createCipheriv, createDecipheriv, sign } from 'node:crypto';
const hash = x => createHash('sha256').update(x).digest('hex');
const text = (x, name) => { if(typeof x !== 'string' || !x.trim() || x.length > 512) throw new Error(`Invalid ${name}`); return x; };
const conflict = (code, message, expiresAt) => Object.assign(new Error(message), {code, status:409, expires_at:expiresAt});
export class Licensing {
  constructor({path, privateKey, encryptionKey, catalog, issuer='tunegrid', now=()=>Date.now()}) {
    this.db = new DatabaseSync(path); this.privateKey=privateKey; this.key=encryptionKey; this.catalog=catalog; this.issuer=issuer; this.now=now;
    if(encryptionKey.length !== 32) throw new Error('Encryption key must be 32 bytes');
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS licenses(id TEXT PRIMARY KEY, entitlement TEXT UNIQUE, key_hash TEXT UNIQUE, key_enc TEXT, edition TEXT, type TEXT, email TEXT, paid_through INTEGER, cancelled INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS events(id TEXT PRIMARY KEY, digest TEXT);
      CREATE TABLE IF NOT EXISTS payments(id TEXT PRIMARY KEY, digest TEXT);
      CREATE TABLE IF NOT EXISTS activations(license_id TEXT NOT NULL, device TEXT NOT NULL, token_hash TEXT NOT NULL, PRIMARY KEY(license_id,device));
      CREATE TABLE IF NOT EXISTS deliveries(id TEXT PRIMARY KEY, license_id TEXT, order_ref TEXT, email TEXT, acknowledged INTEGER DEFAULT 0);
      CREATE TABLE IF NOT EXISTS subscription_states(entitlement TEXT PRIMARY KEY, cancelled INTEGER, occurred INTEGER);
      CREATE TABLE IF NOT EXISTS sessions(license_id TEXT PRIMARY KEY, device TEXT NOT NULL, session_id TEXT NOT NULL, expires INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS session_ids(license_id TEXT NOT NULL, session_id TEXT NOT NULL, PRIMARY KEY(license_id,session_id));`);
    // Preserve existing activations and their tokens when upgrading the original one-device schema.
    this.transaction(()=>{
      if(this.db.prepare('PRAGMA table_info(activations)').all().filter(c=>c.pk).length===1) {
        this.db.exec(`ALTER TABLE activations RENAME TO activations_v1;
          CREATE TABLE activations(license_id TEXT NOT NULL, device TEXT NOT NULL, token_hash TEXT NOT NULL, PRIMARY KEY(license_id,device));
          INSERT INTO activations SELECT license_id,device,token_hash FROM activations_v1;
          DROP TABLE activations_v1;`);
      }
    });
  }
  encrypt(value) { const iv=randomBytes(12), c=createCipheriv('aes-256-gcm',this.key,iv); return Buffer.concat([iv,c.update(value),c.final(),c.getAuthTag()]).toString('base64'); }
  decrypt(value) { const b=Buffer.from(value,'base64'),d=createDecipheriv('aes-256-gcm',this.key,b.subarray(0,12)); d.setAuthTag(b.subarray(-16)); return Buffer.concat([d.update(b.subarray(12,-16)),d.final()]).toString(); }
  transaction(fn) { this.db.exec('BEGIN IMMEDIATE'); try {const result=fn(); this.db.exec('COMMIT'); return result;} catch(e) {this.db.exec('ROLLBACK'); throw e;} }
  event(e) {
    text(e.event_id,'event_id'); const digest=hash(JSON.stringify(e));
    return this.transaction(()=>{
      const prior=this.db.prepare('SELECT digest FROM events WHERE id=?').get(e.event_id);
      if(prior) { if(prior.digest!==digest) throw new Error('Event ID reused with different content'); return {duplicate:true}; }
      text(e.entitlement_id,'entitlement_id');
      let result;
      if(e.kind==='paid') {
        const product=this.catalog[e.variant_id];
        if(!product || !['PA','Pro'].includes(product.edition) || !['annual','lifetime'].includes(product.type)) throw new Error('Unknown product variant');
        text(e.payment_id,'payment_id'); text(e.order_ref,'order_ref'); text(e.email,'email');
        if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e.email)) throw new Error('Invalid email');
        // Payment identity is order + line + unit, shared by order and renewal notifications.
        const paymentDigest=hash(JSON.stringify([e.entitlement_id,e.variant_id,e.order_ref,e.email,e.paid_through ?? null]));
        const p=this.db.prepare('SELECT digest FROM payments WHERE id=?').get(e.payment_id);
        if(p) {if(p.digest!==paymentDigest) throw new Error('Conflicting payment'); result={duplicate:true};}
        else {
          let end=null;
          if(product.type==='annual') { end=Date.parse(e.paid_through); if(!Number.isFinite(end)) throw new Error('Annual payment requires paid_through timestamp'); }
          let l=this.db.prepare('SELECT * FROM licenses WHERE entitlement=?').get(e.entitlement_id);
          if(l && (l.edition!==product.edition || l.type!==product.type)) throw new Error('Entitlement product cannot change');
          if(!l) {
            const key=`TG-${randomBytes(24).toString('hex')}`,id=randomUUID();
            const state=this.db.prepare('SELECT cancelled FROM subscription_states WHERE entitlement=?').get(e.entitlement_id);
            this.db.prepare('INSERT INTO licenses VALUES(?,?,?,?,?,?,?,?,?)').run(id,e.entitlement_id,hash(key),this.encrypt(key),product.edition,product.type,e.email,end,product.type==='annual' ? (state?.cancelled ?? 0) : 0);
            l=this.db.prepare('SELECT * FROM licenses WHERE id=?').get(id);
          } else if(product.type==='annual') {
            // Use the paid billing period end, not webhook arrival time; retries/late events cannot overextend or shorten access.
            this.db.prepare('UPDATE licenses SET paid_through=MAX(paid_through,?) WHERE id=?').run(end,l.id);
          }
          this.db.prepare('INSERT INTO payments VALUES(?,?)').run(e.payment_id,paymentDigest);
          this.db.prepare('INSERT INTO deliveries VALUES(?,?,?,?,0)').run(randomUUID(),l.id,e.order_ref,e.email);
          result={license_id:l.id};
        }
      } else if(e.kind==='subscription_cancelled' || e.kind==='subscription_resumed') {
        const occurred=Date.parse(e.occurred_at); if(!Number.isFinite(occurred)) throw new Error('Invalid occurred_at');
        const cancelled=e.kind==='subscription_cancelled'?1:0;
        this.db.prepare('INSERT INTO subscription_states VALUES(?,?,?) ON CONFLICT(entitlement) DO UPDATE SET cancelled=excluded.cancelled,occurred=excluded.occurred WHERE excluded.occurred>subscription_states.occurred').run(e.entitlement_id,cancelled,occurred);
        this.db.prepare("UPDATE licenses SET cancelled=(SELECT cancelled FROM subscription_states WHERE entitlement=?) WHERE entitlement=? AND type='annual'").run(e.entitlement_id,e.entitlement_id);
        result={accepted:true};
      } else throw new Error('Unsupported event kind');
      this.db.prepare('INSERT INTO events VALUES(?,?)').run(e.event_id,digest); return result;
    });
  }
  license(key,edition) { text(key,'license_key'); const l=this.db.prepare('SELECT * FROM licenses WHERE key_hash=?').get(hash(key)); if(!l || l.edition!==edition) throw new Error('Invalid license or edition'); return l; }
  receipt(l,device) {
    const now=Math.floor(this.now()/1000), end=l.paid_through===null?null:Math.floor(l.paid_through/1000);
    if(end!==null && end<=now) throw Object.assign(new Error('License paid period has ended'),{code:'LICENSE_EXPIRED',status:403});
    const body={version:3,purpose:'entitlement',requires_session:false,max_devices:2,max_concurrent_devices:2,iss:this.issuer,aud:`TuneGrid-${l.edition}`,license_id:l.id,edition:l.edition,type:l.type,device_id:device,iat:now,paid_through:end,exp:end};
    return this.signed(body,'TG-LICENSE');
  }
  signed(body,type) {
    const header=Buffer.from(JSON.stringify({alg:'EdDSA',typ:type,kid:'tunegrid-1'})).toString('base64url');
    const payload=Buffer.from(JSON.stringify(body)).toString('base64url'), data=`${header}.${payload}`;
    return `${data}.${sign(null,Buffer.from(data),this.privateKey).toString('base64url')}`;
  }
  activate({license_key,edition,device_id}) {text(device_id,'device_id'); return this.transaction(()=>{
    const l=this.license(license_key,edition), old=this.db.prepare('SELECT * FROM activations WHERE license_id=? AND device=?').get(l.id,device_id);
    if(!old && this.db.prepare('SELECT COUNT(*) AS count FROM activations WHERE license_id=?').get(l.id).count>=2) throw conflict('DEVICE_LIMIT','This license already has two activated computers. Deactivate one before adding another.');
    const receipt=this.receipt(l,device_id), token=randomBytes(32).toString('hex');
    this.db.prepare('INSERT INTO activations VALUES(?,?,?) ON CONFLICT(license_id,device) DO UPDATE SET token_hash=excluded.token_hash').run(l.id,device_id,hash(token));
    return {activation_token:token,receipt};
  }); }
  authenticated({license_key,edition,device_id,activation_token}) { const l=this.license(license_key,edition); text(device_id,'device_id'); text(activation_token,'activation_token'); const a=this.db.prepare('SELECT * FROM activations WHERE license_id=? AND device=?').get(l.id,device_id); if(!a || a.token_hash!==hash(activation_token)) throw new Error('Invalid activation'); return l; }
  refresh(input) {const l=this.authenticated(input); return {receipt:this.receipt(l,input.device_id)};}
  deactivate(input) {return this.transaction(()=>{
    const l=this.authenticated(input);
    // Old reservation rows must not block the new two-computer policy.
    this.db.prepare('DELETE FROM sessions WHERE license_id=? AND device=?').run(l.id,input.device_id);
    this.db.prepare('DELETE FROM activations WHERE license_id=? AND device=?').run(l.id,input.device_id);
    return {deactivated:true};
  });}
  updateEligibility(input) {
    const l=this.authenticated(input);
    // Reuse the same expiry rule: cancellation alone never removes paid access.
    const receipt=this.receipt(l,input.device_id);
    return {eligible:true,edition:l.edition,type:l.type,paid_through:l.paid_through===null?null:Math.floor(l.paid_through/1000),receipt};
  }
  updateOffer(input,update) {
    const l=this.authenticated(input);
    this.receipt(l,input.device_id); // Recheck after the repository network request.
    const now=Math.floor(this.now()/1000),end=l.paid_through===null?Infinity:Math.floor(l.paid_through/1000);
    return this.signed({version:1,purpose:'update',iss:this.issuer,aud:`TuneGrid-${l.edition}`,license_id:l.id,device_id:input.device_id,edition:l.edition,iat:now,exp:Math.min(now+900,end),update},'TG-UPDATE');
  }
  deliveries() {return this.db.prepare('SELECT d.*, l.key_enc,l.edition,l.type,l.paid_through FROM deliveries d JOIN licenses l ON d.license_id=l.id WHERE acknowledged=0 LIMIT 100').all().map(({key_enc,...r})=>({...r,license_key:this.decrypt(key_enc)}));}
  acknowledge(id) {text(id,'delivery_id');this.db.prepare('UPDATE deliveries SET acknowledged=1 WHERE id=?').run(id);return {acknowledged:true};}
}
