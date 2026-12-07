import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, randomBytes, verify} from 'node:crypto';
import {Licensing} from '../licensing.mjs';
function fixture(type='annual') {
 const keys=generateKeyPairSync('ed25519'); let now=Date.parse('2026-11-26T00:00:00Z');
 const s=new Licensing({path:':memory:',privateKey:keys.privateKey,encryptionKey:randomBytes(32),catalog:{p:{edition:'Pro',type},a:{edition:'PA',type}},now:()=>now});
 const e={kind:'paid',event_id:'e1',payment_id:'order1:line1:unit1',order_ref:'order1',entitlement_id:'shop:subscription1:line1:unit1',variant_id:'p',email:'test@example.com',paid_through:'2027-11-26T00:00:00Z'};
 s.event(e); const key=s.deliveries()[0].license_key;
 const i={license_key:key,edition:'Pro',device_id:'computer1'};
 return {s,e,i,keys,setNow:v=>now=Date.parse(v)};
}
const claims=r=>JSON.parse(Buffer.from(r.split('.')[1],'base64url'));
test('receipt is signed, edition-bound, and offline access capped',()=>{const {s,i,keys,setNow}=fixture();let a=s.activate(i);const [h,p,sig]=a.receipt.split('.');assert.ok(verify(null,Buffer.from(`${h}.${p}`),keys.publicKey,Buffer.from(sig,'base64url')));assert.equal(claims(a.receipt).exp,Date.parse("2027-11-26T00:00:00Z")/1000);assert.throws(()=>s.activate({...i,edition:'PA'}));setNow('2027-11-25T00:00:00Z');a=s.refresh({...i,activation_token:a.activation_token});assert.equal(claims(a.receipt).exp,claims(a.receipt).paid_through);setNow('2027-11-26T00:00:00Z');assert.throws(()=>s.activate(i));});
test('renewals reuse key; duplicate notifications and older periods never add time',()=>{const {s,e,i}=fixture();assert.equal(s.event(e).duplicate,true);assert.equal(s.event({...e,event_id:'second-notification'}).duplicate,true);s.event({...e,event_id:'e2',payment_id:'order2:line2:unit1',order_ref:'order2',paid_through:'2028-11-26T00:00:00Z'});assert.equal(s.deliveries()[1].license_key,i.license_key);s.event({...e,event_id:'late',payment_id:'late-payment'});assert.equal(claims(s.activate(i).receipt).paid_through,Date.parse('2028-11-26T00:00:00Z')/1000);assert.throws(()=>s.event({...e,email:'other@example.com'}));});
test('cancellation preserves paid term; stale status cannot reverse cancellation',()=>{const {s,e,i}=fixture();s.event({kind:'subscription_cancelled',event_id:'c',entitlement_id:e.entitlement_id,occurred_at:'2026-11-26T00:00:00Z'});s.event({kind:'subscription_resumed',event_id:'old',entitlement_id:e.entitlement_id,occurred_at:'2026-11-25T00:00:00Z'});assert.equal(s.db.prepare('SELECT cancelled FROM licenses').get().cancelled,1);assert.equal(claims(s.activate(i).receipt).paid_through,Date.parse(e.paid_through)/1000);});
test('lifetime never expires',()=>{const {s,i,setNow}=fixture('lifetime');setNow('2099-01-01T00:00:00Z');const c=claims(s.activate(i).receipt);assert.equal(c.exp,null);assert.equal(c.paid_through,null);});
test('two activated computers; third blocked; deactivation preserves the other device',()=>{
 const {s,i}=fixture();const a=s.activate(i),b=s.activate({...i,device_id:'computer2'});
 assert.throws(()=>s.activate({...i,device_id:'computer3'}),{code:'DEVICE_LIMIT'});
 assert.throws(()=>s.deactivate({...i,activation_token:'wrong'}));
 s.deactivate({...i,activation_token:a.activation_token});assert.throws(()=>s.refresh({...i,activation_token:a.activation_token}));
 assert.ok(s.refresh({...i,device_id:'computer2',activation_token:b.activation_token}).receipt);
 assert.ok(s.activate({...i,device_id:'computer3'}).receipt);
});
test('delivery outbox remains until acknowledged',()=>{const {s}=fixture();const d=s.deliveries()[0];s.acknowledge(d.id);assert.equal(s.deliveries().length,0);});
test('invalid paid event rolls back and can be retried',()=>{const {s,e}=fixture();const bad={...e,event_id:'new',payment_id:'new',paid_through:'bad'};assert.throws(()=>s.event(bad));assert.ok(s.event({...bad,paid_through:'2028-11-26T00:00:00Z'}).license_id);});
function devices(f) {
 const a={...f.i,activation_token:f.s.activate(f.i).activation_token};
 const b={...f.i,device_id:'computer2'};b.activation_token=f.s.activate(b).activation_token;
 return {a,b};
}
test('both computers remain authorized beyond twelve hours without reservations',()=>{
 const f=fixture(),{a,b}=devices(f);f.setNow('2027-06-01T00:00:00Z');
 for(const d of [a,b]) {const c=claims(f.s.refresh(d).receipt);assert.equal(c.version,3);assert.equal(c.requires_session,false);assert.equal(c.max_concurrent_devices,2);assert.equal(c.exp,Date.parse(f.e.paid_through)/1000);}
 assert.equal(f.s.db.prepare('SELECT COUNT(*) AS n FROM sessions').get().n,0);
});
test('updates require an authenticated active license and stop exactly at expiry',()=>{
 const f=fixture(),{a,b}=devices(f);assert.throws(()=>f.s.updateEligibility({...a,activation_token:'wrong'}));
 f.setNow('2027-11-25T23:59:59Z');for(const d of [a,b])assert.equal(f.s.updateEligibility(d).eligible,true);
 f.setNow('2027-11-26T00:00:00Z');for(const d of [a,b]) {assert.throws(()=>f.s.updateEligibility(d),{code:'LICENSE_EXPIRED'});assert.throws(()=>f.s.refresh(d),{code:'LICENSE_EXPIRED'});}
 assert.equal(f.s.deactivate(a).deactivated,true);
});
test('renewal extends both computers on the same license',()=>{
 const f=fixture(),{a,b}=devices(f);f.s.event({...f.e,event_id:'renew',payment_id:'renew-payment',order_ref:'renew-order',paid_through:'2028-11-26T00:00:00Z'});
 for(const d of [a,b])assert.equal(claims(f.s.refresh(d).receipt).exp,Date.parse('2028-11-26T00:00:00Z')/1000);
 assert.equal(f.s.deliveries()[1].license_key,f.i.license_key);
});
test('lifetime licenses remain eligible for updates',()=>{const f=fixture('lifetime'),{a,b}=devices(f);f.setNow('2099-01-01T00:00:00Z');for(const d of [a,b])assert.equal(f.s.updateEligibility(d).eligible,true);});
test('update offer is signed, device bound and cannot outlast paid term',()=>{
 const f=fixture(),{a}=devices(f);f.setNow('2027-11-25T23:59:00Z');
 const r=f.s.updateOffer(a,{version:'1.2.0',exp:9999999999}),[h,p,sig]=r.split('.');
 assert.ok(verify(null,Buffer.from(`${h}.${p}`),f.keys.publicKey,Buffer.from(sig,'base64url')));
 const c=claims(r);assert.equal(c.version,1);assert.equal(c.update.version,'1.2.0');assert.equal(c.purpose,'update');assert.equal(c.device_id,a.device_id);assert.equal(c.exp,Date.parse(f.e.paid_through)/1000);
});
