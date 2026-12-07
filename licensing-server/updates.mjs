// Server-side GitHub release discovery. Never send license keys/tokens to GitHub.
export function parseVersion(value) {
 if(typeof value!=='string'||value.length>100)return null;
 const m=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$/.exec(value);
 if(!m)return null;
 const core=m.slice(1,4).map(Number),pre=m[4]?.split('.')||[];
 if(core.some(x=>!Number.isSafeInteger(x))||pre.some(x=>/^\d+$/.test(x)&&((x.length>1&&x[0]==='0')||!Number.isSafeInteger(Number(x)))))return null;
 return {core,pre};
}
export function compareVersions(a,b) {
 const x=parseVersion(a),y=parseVersion(b);if(!x||!y)throw Error('Invalid version');
 for(let i=0;i<3;i++)if(x.core[i]!==y.core[i])return x.core[i]>y.core[i]?1:-1;
 if(!x.pre.length||!y.pre.length)return x.pre.length===y.pre.length?0:x.pre.length?-1:1;
 for(let i=0;i<Math.max(x.pre.length,y.pre.length);i++) {
  const p=x.pre[i],q=y.pre[i];if(p===q)continue;if(p===undefined)return -1;if(q===undefined)return 1;
  const pn=/^\d+$/.test(p),qn=/^\d+$/.test(q);
  if(pn&&qn)return Number(p)>Number(q)?1:-1;
  if(pn!==qn)return pn?-1:1;return p>q?1:-1;
 }
 return 0;
}
export class GitHubUpdates {
 constructor({config={},fetchImpl=fetch,now=()=>Date.now()}={}) {this.config=config;this.fetch=fetchImpl;this.now=now;this.cache=new Map();}
 async releases(owner,repo) {
  const key=`${owner}/${repo}`,cached=this.cache.get(key);
  if(cached&&cached.until>this.now())return cached.rows;
  const rows=[];
  for(let page=1;page<=5;page++) {
   const r=await this.fetch(`https://api.github.com/repos/${key}/releases?per_page=100&page=${page}`,{headers:{Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2026-03-10','User-Agent':'TuneGrid-Licensing-Updates'},signal:AbortSignal.timeout(5000),redirect:'error'});
   if(!r.ok)throw Error('Repository unavailable');
   // Bound metadata before parsing it. No release scripts are executed.
   const reader=r.body.getReader(),chunks=[];let size=0;
   while(true){const {value,done}=await reader.read();if(done)break;size+=value.length;if(size>2*1024*1024){await reader.cancel();throw Error('Release metadata too large');}chunks.push(Buffer.from(value));}
   const batch=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(!Array.isArray(batch))throw Error('Invalid release metadata');
   rows.push(...batch);
   if(batch.length<100){this.cache.set(key,{rows,until:this.now()+15*60000});return rows;}
  }
  throw Error('Release catalog exceeds configured limit');
 }
 async check({edition,platform,current_version,channel='stable'}) {
  if(!['PA','Pro'].includes(edition)||!['mac','windows-x64'].includes(platform)||!['stable','beta'].includes(channel)||!parseVersion(current_version))throw Error('Invalid update request');
  const c=this.config[edition];if(!c?.enabled)return {status:'not_configured'};
  if(!/^[A-Za-z0-9-]+$/.test(c.owner)||!/^[A-Za-z0-9_.-]+$/.test(c.repo)||!/^[A-Za-z0-9_.-]+$/.test(c.tag_prefix))throw Error('Invalid repository configuration');
  const name=c.assets?.[platform];if(typeof name!=='string'||!name.length||/[\\/]/.test(name))return {status:'not_configured'};
  try {
   const rows=await this.releases(c.owner,c.repo);
   const candidates=rows.filter(r=>r.draft===false&&typeof r.published_at==='string'&&typeof r.tag_name==='string'&&r.tag_name.startsWith(c.tag_prefix)).map(r=>({r,version:r.tag_name.slice(c.tag_prefix.length)})).filter(x=>parseVersion(x.version)&&(channel==='beta'||(!x.r.prerelease&&!parseVersion(x.version).pre.length))).sort((a,b)=>compareVersions(b.version,a.version));
   if(!candidates.length)return {status:'no_release'};
   const {r,version}=candidates[0];
   const a=r.assets?.find(a=>a.name===name&&a.state==='uploaded');
   if(!a||!Number.isSafeInteger(a.size)||a.size<=0||!/^sha256:[a-f0-9]{64}$/.test(a.digest||''))return {status:'release_incomplete'};
   const u=new URL(a.browser_download_url);
   if(u.origin!=='https://github.com'||u.username||u.password||u.search||u.hash||decodeURIComponent(u.pathname)!==`/${c.owner}/${c.repo}/releases/download/${r.tag_name}/${name}`)return {status:'release_incomplete'};
   if(compareVersions(version,current_version)<=0)return {status:'up_to_date',latest_version:version};
   return {status:'available',version,platform,channel,url:u.href,sha256:a.digest.slice(7),bytes:a.size};
  }catch{return {status:'unavailable'};}
 }
}
