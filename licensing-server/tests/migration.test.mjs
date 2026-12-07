import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync,randomBytes,createHash} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Licensing} from '../licensing.mjs';
test('one-device database migrates without losing tokens; legacy reservations no longer block either computer',()=>{
 const dir=mkdtempSync(join(tmpdir(),'tg-migration-')),path=join(dir,'licenses.sqlite');let s;
 try {
 const db=new DatabaseSync(path);db.exec('CREATE TABLE activations(license_id TEXT PRIMARY KEY,device TEXT,token_hash TEXT)');
 const token='old-activation-secret';db.prepare('INSERT INTO activations VALUES(?,?,?)').run('legacy-license','legacy-device',createHash('sha256').update(token).digest('hex'));db.close();
 const options={path,privateKey:generateKeyPairSync('ed25519').privateKey,encryptionKey:randomBytes(32),catalog:{p:{edition:'Pro',type:'lifetime'}}};
 s=new Licensing(options);assert.equal(s.db.prepare('PRAGMA table_info(activations)').all().filter(c=>c.pk).length,2);
 assert.equal(s.db.prepare('SELECT token_hash FROM activations WHERE license_id=?').get('legacy-license').token_hash,createHash('sha256').update(token).digest('hex'));
 s.db.prepare('INSERT INTO licenses VALUES(?,?,?,?,?,?,?,?,?)').run('legacy-license','legacy-entitlement',createHash('sha256').update('old-key').digest('hex'),s.encrypt('old-key'),'Pro','lifetime','test@example.com',null,0);
 const old={license_key:'old-key',edition:'Pro',device_id:'legacy-device',activation_token:token,session_id:'persisted-session'};
 assert.ok(s.refresh(old).receipt);s.db.prepare('INSERT INTO sessions VALUES(?,?,?,?)').run('legacy-license','legacy-device','old-session',9999999999);s.db.close();s=new Licensing(options);
 const second={license_key:'old-key',edition:'Pro',device_id:'new-device',session_id:'new-session'};second.activation_token=s.activate(second).activation_token;
 assert.ok(s.refresh(second).receipt);assert.ok(s.refresh(old).receipt);assert.equal(s.deactivate(old).deactivated,true);assert.ok(s.refresh(second).receipt);
 } finally {s?.db.close();rmSync(dir,{recursive:true,force:true});}
});
