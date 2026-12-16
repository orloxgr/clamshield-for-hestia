const {test}=require('node:test'),assert=require('node:assert/strict');
const fs=require('node:fs'),path=require('node:path'),{JSDOM}=require('jsdom');
const script=fs.readFileSync(path.resolve(__dirname,'../../panel/rbls.js'),'utf8');
const settle=()=>new Promise(resolve=>setImmediate(resolve));
function fixture(options={}){
 const dom=new JSDOM('<section id="cs-rbls" data-token="csrf" data-owner="tenant"><form id="cs-rbl-form"><button type="submit" id="cs-rbl-save">Save changes</button><button type="button" id="cs-rbl-refresh">Refresh</button><span id="cs-rbl-status"></span><div id="cs-rbl-providers"></div></form></section><section id="cs-rbl-review-page"><button id="cs-rbl-review-refresh">Refresh</button><p id="cs-rbl-review-status"></p><div id="cs-rbl-review-results"></div></section>',{url:'https://panel.test/plugins/clamshield/',runScripts:'outside-only'});
 const w=dom.window,requests=[],catalog=[['psbl','psbl','PSBL','ip-blocklist'],['spamrats-spam','spamrats','SpamRATS Spam','ip-blocklist'],['spamhaus-dbl','spamhaus','Spamhaus DBL','domain-blocklist'],...(options.mixed?[['mailspike-bl','mailspike','Mailspike BL','ip-blocklist'],['mailspike-wl','mailspike','Mailspike reputation','ip-reputation'],['dnswl','dnswl','DNSWL','ip-reputation'],['iadb','iadb','ISIPP IADB','ip-reputation']]:[])].map(([id,provider,label,group])=>({id,provider,label,group,keyed:['spamrats','spamhaus'].includes(provider),categories:['spam'],requirements:'Connection requirements',purpose:'Reputation',risk:'Moderate',risk_basis:'Reputation signal',guidance:'https://example.test/help',register:'https://example.test/key'}));
 const policy={lists:Object.fromEntries(catalog.map(row=>[row.id,{enabled:row.id==='psbl',scores:{spam:row.group==='ip-reputation'?-2:2}}])),order:Object.fromEntries([...new Set(catalog.map(row=>row.group))].map(group=>[group,catalog.filter(row=>row.group===group).map(row=>row.id)]))};
 const state={catalog,draft:{revision:'a'.repeat(64),policy,credentials:{spamrats:{configured:true},spamhaus:{configured:false}}},runtime:{state:'active',applied:true,revision:'a'.repeat(64)},applied_policy:policy,access:{},dns:{available:true,servers:['127.0.0.53']},transition:{pending:false,latest:null}};
 let submitted=false;w.structuredClone=structuredClone;
 w.ClamShieldApiResponse={fetch:async(url,request)=>{const body=Object.fromEntries(request.body);requests.push(body);
  if(body.action==='rbl-status')return {ok:true,json:async()=>({ok:true,...state})};
  if(body.action==='rbl-test-access')return {ok:!options.testError,json:async()=>options.testError?({ok:false,error:'Resolver query failed'}):({ok:true,access:{state:'passed',preview:true,current:false,selected:JSON.parse(body.dns)[body.list].address||'system',finished:2,attempts:[{selected:'system',state:'failed'},{selected:'127.0.0.1',state:'passed'},{selected:'::1',state:'passed'}]}})};
  if(body.action==='rbl-save-apply'){submitted=true;return {ok:true,json:async()=>({ok:true,draft:state.draft,task_id:'saved-job'})};}
  if(body.action==='rbl-transition-status')return {ok:true,json:async()=>({ok:true,pending:false,latest:{id:'saved-job',action:'rbl-configure',status:options.fail?'failed':'completed',error:options.fail?'<b>Connection failed</b>':null}})};
  if(body.action==='rbl-observations')return {ok:true,json:async()=>({ok:true,catalog,mail:{lists:{psbl:{owned:{latest:{observed:1,state:'skipped-after-match',score:0}}}},sample:{rows:5,limited:true}}})};
  return {ok:false,json:async()=>({ok:false,error:'Unused operation'})};},read:r=>r.json()};
 w.eval(script);w.document.dispatchEvent(new w.CustomEvent('clamshield-tab-change',{detail:'rbls'}));
 return {w,state,requests,get submitted(){return submitted;},close:()=>w.close()};
}

test('settings show only provider accordions with DNS diagnostics confined to failed connections',async()=>{
 const f=fixture();try{await settle();const d=f.w.document,container=d.getElementById('cs-rbl-providers');
  assert.deepEqual([...container.querySelectorAll('[data-provider]')].map(row=>row.dataset.provider),['spamrats','spamhaus','psbl']);
  for(const name of ['spamrats','spamhaus'])assert.equal(container.querySelector('[data-key="'+name+'"]').closest('[data-provider]').dataset.provider,name);
  assert.equal(d.querySelector('[data-rbl-list="spamrats-spam"]').closest('[data-provider]').dataset.provider,'spamrats');
  assert.equal(d.querySelector('[data-rbl-list="spamhaus-dbl"]').closest('[data-provider]').dataset.provider,'spamhaus');
  assert.doesNotMatch(d.getElementById('cs-rbls').textContent,/Migration|New RBL setup|Native SpamAssassin|observations|Restore|Prepare/);
  assert.equal(d.getElementById('cs-rbl-save').closest('details'),null);
  assert.ok([...container.querySelectorAll('[data-provider]')].every(row=>row.tagName==='DETAILS'&&!row.open));
  assert.doesNotMatch(d.getElementById('cs-rbls').textContent,/127\.0\.0\.53|Uses the server DNS|All lists use this resolver/);
  f.state.access.psbl={state:'failed',reason:'dns-unavailable',finished:1,observations:{}};
  d.getElementById('cs-rbl-refresh').click();await settle();
  assert.match(d.querySelector('[data-rbl-list="psbl"]').textContent,/Previous connection test: DNS lookup failed/);
  assert.doesNotMatch(d.querySelector('[data-rbl-list="psbl"]').textContent,/127\.0\.0\.53/);
  assert.equal(container.querySelector('[data-provider="dns"]'),null);
 }finally{f.close();}
});

test('Save is one operation that applies once, retaining keys without exposing them',async()=>{
 const f=fixture();try{await settle();const d=f.w.document;d.querySelector('[data-key="spamrats"]').value='private-fixture-key';
  d.getElementById('cs-rbl-form').dispatchEvent(new f.w.Event('submit',{bubbles:true,cancelable:true}));await settle();await settle();
  const saved=f.requests.filter(row=>row.action==='rbl-save-apply');assert.equal(saved.length,1);
  assert.equal(JSON.parse(saved[0].credentials).spamrats,'private-fixture-key');
  assert.equal(f.requests.some(row=>['rbl-prepare','rbl-apply','rbl-restore'].includes(row.action)),false);
  assert.equal(d.getElementById('cs-rbl-status').textContent,'Settings saved and applied.');
  assert.doesNotMatch(d.body.textContent,/private-fixture-key/);
 }finally{f.close();}
});

test('per-list DNS automatic/manual controls stay inside accordions and save the selected override',async()=>{
 const f=fixture();try{await settle();const d=f.w.document,section=d.querySelector('[data-rbl-list="psbl"]'),mode=section.querySelector('[data-dns-mode]'),address=section.querySelector('[data-dns-address]');
  assert.equal(mode.value,'auto');assert.equal(address.closest('p').hidden,true);
  assert.equal(mode.closest('[data-provider]').dataset.provider,'psbl');
  mode.value='manual';mode.dispatchEvent(new f.w.Event('change',{bubbles:true}));
  assert.equal(address.closest('p').hidden,false);assert.equal(address.required,true);address.value='127.0.0.1';
  d.getElementById('cs-rbl-form').dispatchEvent(new f.w.Event('submit',{bubbles:true,cancelable:true}));await settle();await settle();
  const saved=f.requests.find(row=>row.action==='rbl-save-apply'),dns=JSON.parse(saved.dns);
  assert.deepEqual(dns.psbl,{mode:'manual',address:'127.0.0.1'});
  assert.deepEqual(dns['spamrats-spam'],{mode:'auto',address:''});
  assert.equal(f.requests.some(row=>row.action==='rbl-test-access'),false);
 }finally{f.close();}
});

test('failed application reports failure as text without claiming activation or retrying',async()=>{
 const f=fixture({fail:true});try{await settle();const d=f.w.document;d.getElementById('cs-rbl-save').click();await settle();await settle();
  assert.equal(f.requests.filter(row=>row.action==='rbl-save-apply').length,1);
  assert.match(d.getElementById('cs-rbl-status').textContent,/saved, but not applied: <b>Connection failed/);
  assert.equal(d.getElementById('cs-rbl-status').querySelector('b'),null);
 }finally{f.close();}
});

test('Review RBLs shows prior skipped and incomplete results separately from settings',async()=>{
 const f=fixture();try{await settle();f.w.document.dispatchEvent(new f.w.CustomEvent('clamshield-tab-change',{detail:'rbl-review'}));await settle();
  const d=f.w.document;assert.match(d.getElementById('cs-rbl-review-results').textContent,/Skipped: earlier list matched/);
  assert.match(d.getElementById('cs-rbl-review-results').textContent,/No recorded check/);
  assert.match(d.getElementById('cs-rbl-review-status').textContent,/sample is limited/);
  assert.doesNotMatch(d.getElementById('cs-rbls').textContent,/Skipped: earlier list matched/);
 }finally{f.close();}
});

test('obsolete verification failures do not relabel applied provider choices or request approval',async()=>{
 const f=fixture();try{await settle();const d=f.w.document;
  f.state.transition.verification={state:'review',reason:'verification-failed'};
  d.getElementById('cs-rbl-refresh').click();await settle();
  assert.match(d.querySelector('[data-rbl-list="psbl"]').textContent,/Enabled/);
  assert.equal(d.getElementById('cs-rbl-status').textContent,'Settings are applied.');
  assert.equal(f.requests.some(row=>row.action==='rbl-reverify'),false);
  assert.doesNotMatch(d.getElementById('cs-rbls').textContent,/verification|reapproval|not confirmed active/i);
 }finally{f.close();}
});


test('Test uses the entered manual resolver before Save and replaces old status beside its button',async()=>{
 const f=fixture();try{await settle();const d=f.w.document,section=d.querySelector('[data-rbl-list="psbl"]'),mode=section.querySelector('[data-dns-mode]'),address=section.querySelector('[data-dns-address]');
  mode.value='manual';mode.dispatchEvent(new f.w.Event('change',{bubbles:true}));address.value='127.0.0.1';address.dispatchEvent(new f.w.Event('input',{bubbles:true}));
  const button=section.querySelector('[data-test]');assert.equal(button.disabled,false);button.click();await settle();
  const calls=f.requests.filter(row=>row.action==='rbl-test-access');assert.equal(calls.length,1);assert.deepEqual(JSON.parse(calls[0].dns),{psbl:{mode:'manual',address:'127.0.0.1'}});
  assert.equal(f.requests.some(row=>['rbl-save','rbl-save-apply'].includes(row.action)),false);
  assert.match(section.querySelector('[data-access]').textContent,/Test of form values: Connection works.*127\.0\.0\.1/);
  assert.match(section.textContent,/System default — failed; 127\.0\.0\.1 — works; ::1 — works/);
  assert.match(section.textContent,/Saved settings are unchanged/);
  address.value='127.0.0.2';address.dispatchEvent(new f.w.Event('input',{bubbles:true}));assert.match(section.querySelector('[data-access]').textContent,/Previous connection test/);
 }finally{f.close();}
});

test('Test request errors replace the inline old result instead of leaving it unchanged',async()=>{
 const f=fixture({testError:true});try{await settle();const section=f.w.document.querySelector('[data-rbl-list="psbl"]');section.querySelector('[data-test]').click();await settle();
  assert.equal(section.querySelector('[data-access]').textContent,'Connection test failed: Resolver query failed');
 }finally{f.close();}
});


test('positive and negative sections keep independent priority orders and unique saved controls',async()=>{
 const f=fixture({mixed:true});try{await settle();const d=f.w.document,negative=d.querySelector('[data-reputation-group="negative"]'),positive=d.querySelector('[data-reputation-group="positive"]');
  assert.equal(negative.querySelector('h3').textContent,'Negative reputation');assert.equal(positive.querySelector('h3').textContent,'Positive reputation');
  assert.deepEqual([...negative.querySelectorAll('[data-rbl-list]')].map(row=>row.dataset.rblList),['spamrats-spam','spamhaus-dbl','psbl','mailspike-bl']);
  assert.deepEqual([...positive.querySelectorAll('[data-rbl-list]')].map(row=>row.dataset.rblList),['mailspike-wl','dnswl','iadb']);
  for(const info of f.state.catalog)assert.equal(d.querySelectorAll('[data-rbl-list="'+info.id+'"]').length,1);
  assert.equal(d.querySelectorAll('[data-key="spamrats"]').length,1);assert.equal(d.querySelectorAll('#cs-rbl-save').length,1);
  assert.match(negative.textContent,/Negative priority/);assert.match(positive.textContent,/Positive priority/);
  assert.equal(positive.querySelector('[data-priority="dnswl"]').options.length,3);
  assert.equal(negative.querySelector('[data-priority="psbl"]').value,'1');assert.equal(positive.querySelector('[data-priority="mailspike-wl"]').value,'1');
  d.getElementById('cs-rbl-form').dispatchEvent(new f.w.Event('submit',{bubbles:true,cancelable:true}));await settle();await settle();
  const saved=f.requests.find(row=>row.action==='rbl-save-apply');assert.deepEqual(JSON.parse(saved.policy),f.state.draft.policy);
  const mailspike=[...d.querySelectorAll('[data-provider="mailspike"]')];mailspike[0].open=true;d.getElementById('cs-rbl-refresh').click();await settle();
  assert.equal(d.querySelector('[data-reputation="negative"][data-provider="mailspike"]').open,true);
  assert.equal(d.querySelector('[data-reputation="positive"][data-provider="mailspike"]').open,false);
 }finally{f.close();}
});
