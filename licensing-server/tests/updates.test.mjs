import test from 'node:test';
import assert from 'node:assert/strict';
import {GitHubUpdates,compareVersions,parseVersion} from '../updates.mjs';
const config={Pro:{enabled:true,owner:'demo',repo:'TuneGrid',tag_prefix:'pro-v',assets:{mac:'Mac.zip','windows-x64':'Windows.exe'}}};
const request={edition:'Pro',platform:'mac',current_version:'1.0.0'};
function release(v,name='Mac.zip'){return {draft:false,published_at:'2026-12-06T00:00:00Z',prerelease:v.includes('-'),tag_name:`pro-v${v}`,assets:[{name,state:'uploaded',size:100,digest:'sha256:'+'a'.repeat(64),browser_download_url:`https://github.com/demo/TuneGrid/releases/download/pro-v${v}/${name}`}]};}
const client=rows=>new GitHubUpdates({config,fetchImpl:async()=>new Response(JSON.stringify(rows))});
test('semantic ordering excludes downgrade and malformed versions',async()=>{
 assert.equal(parseVersion('01.0.0'),null);assert.equal(compareVersions('1.0.0-beta.200','1.0.0-beta.99'),1);assert.equal(compareVersions('1.0.0','1.0.0-beta.200'),1);assert.equal(compareVersions('1.0.0+a','1.0.0+b'),0);
 assert.equal((await client([release('1.0.0')]).check({...request,current_version:'2.0.0'})).status,'up_to_date');
});
test('release selection respects edition, channel and platform',async()=>{
 const c=client([release('1.1.0'),release('1.2.0-beta.1'),{...release('5.0.0'),draft:true},{...release('9.0.0'),tag_name:'pa-v9.0.0'}]);
 assert.equal((await c.check(request)).version,'1.1.0');assert.equal((await c.check({...request,channel:'beta'})).version,'1.2.0-beta.1');
 assert.equal((await c.check({...request,platform:'windows-x64'})).status,'release_incomplete');assert.equal((await client([release('1.1.0','Windows.exe')]).check({...request,platform:'windows-x64'})).status,'available');
});
test('unpublished or unavailable feed is not reported as current',async()=>{
 assert.equal((await new GitHubUpdates().check(request)).status,'not_configured');assert.equal((await client([]).check(request)).status,'no_release');
 assert.equal((await new GitHubUpdates({config,fetchImpl:async()=>{throw Error('offline');}}).check(request)).status,'unavailable');
 await assert.rejects(()=>client([]).check({...request,current_version:'bad'}));
});
test('offers require correct repository URL, checksum and finished asset',async()=>{
 for(const patch of [{digest:null},{browser_download_url:'https://evil.example/Mac.zip'},{state:'unfinished'},{size:0}]){const r=release('1.1.0');Object.assign(r.assets[0],patch);assert.equal((await client([r]).check(request)).status,'release_incomplete');}
});
test('repository requests contain no customer credentials and reuse cached catalog',async()=>{
 let calls=0;const c=new GitHubUpdates({config,fetchImpl:async(url,options)=>{calls++;assert.equal(options.headers.Authorization,undefined);assert.equal(options.body,undefined);assert.ok(!url.includes('secret'));return new Response(JSON.stringify([release('1.1.0')]));}});
 for(let i=0;i<2;i++)assert.equal((await c.check({...request,license_key:'secret',activation_token:'secret'})).status,'available');assert.equal(calls,1);
});
