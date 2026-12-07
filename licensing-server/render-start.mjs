import {mkdirSync,chmodSync} from 'node:fs';
import {dirname} from 'node:path';
process.umask(0o077);
if(!process.env.DB_PATH?.startsWith('/var/data/'))throw Error('Persistent /var/data database path required');
mkdirSync(dirname(process.env.DB_PATH),{recursive:true,mode:0o700});
chmodSync(dirname(process.env.DB_PATH),0o700);
await import('./server.mjs');
