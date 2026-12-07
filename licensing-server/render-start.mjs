import {mkdirSync,chmodSync,accessSync,constants,statSync} from 'node:fs';
import {dirname,resolve,relative,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';

export function prepareStorage(databasePath, mountPath='/var/data') {
  if(typeof databasePath!=='string'||!isAbsolute(databasePath))throw Error('Persistent /var/data database path required');
  const mount=resolve(mountPath),database=resolve(databasePath),rel=relative(mount,database);
  if(!rel||rel==='..'||rel.startsWith('../')||isAbsolute(rel))throw Error('Database must be inside persistent disk');
  if(!statSync(mount).isDirectory())throw Error('Persistent disk is not a directory');
  const parent=dirname(database);
  // Render manages the mount point. Never chmod it, even when it is writable.
  // A nested directory created/owned by this service may be made private.
  if(parent!==mount){mkdirSync(parent,{recursive:true,mode:0o700});chmodSync(parent,0o700);}
  accessSync(parent,constants.W_OK);
  return database;
}

if(process.argv[1] && resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  process.umask(0o077); // New SQLite database, WAL and SHM files are owner-only.
  process.env.DB_PATH=prepareStorage(process.env.DB_PATH);
  await import('./server.mjs');
}
