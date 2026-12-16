/* Managed by clamshield; provider accordions grouped by reputation and one explicit Save flow. */
(() => {
 'use strict';
 const root=document.getElementById('cs-rbls');if(!root)return;
 const $=id=>document.getElementById(id),form=$('cs-rbl-form'),save=$('cs-rbl-save');
 const names={spamrats:'SpamRATS',spamhaus:'Spamhaus',psbl:'PSBL',spamcop:'SpamCop',mailspike:'Mailspike',dnswl:'DNSWL',iadb:'ISIPP IADB'};
 const providers=['spamrats','spamhaus','psbl','spamcop','mailspike','dnswl','iadb'];
 let state=null,dirty=false,busy=false,loaded=false;
 const node=(tag,text,props={})=>Object.assign(document.createElement(tag),props,text===undefined?{}:{textContent:text});
 const paragraph=(parent,text)=>parent.append(node('p',text));
 function field(parent,text,input){const label=node('label',text+' ');label.append(input);parent.append(label);return input;}
 function disclosure(text){const details=node('details',undefined,{className:'cs-rbl-provider'}),summary=node('summary',undefined,{className:'button cs-disclosure'});
  summary.append(node('i',undefined,{className:'fas fa-caret-right cs-disclosure-icon'}),node('span',text));details.append(summary);return details;}
 const date=value=>value?new Date(value*1000).toISOString().slice(0,19).replace('T',' ')+' UTC':'—';
 const message=text=>$('cs-rbl-status').textContent=text;
 async function request(action,fields={}){
  const response=await window.ClamShieldApiResponse.fetch(location.pathname,{method:'POST',credentials:'same-origin',body:new URLSearchParams({token:root.dataset.token,owner:root.dataset.owner,action,...fields})});
  const result=await window.ClamShieldApiResponse.read(response,'RBL operation failed');
  if(!response.ok||!result.ok)throw new Error(result.error||'RBL operation failed');return result;
 }
 function controls(){save.disabled=busy||!state?.draft||!!state?.transition?.pending;}
 async function run(action){if(busy)return;busy=true;const original=[...form.querySelectorAll('input,select,button')].map(input=>[input,input.disabled]);for(const [input] of original)input.disabled=true;
  try{await action();}catch(error){message(error.message);}finally{for(const [input,disabled] of original)input.disabled=disabled;busy=false;controls();}}
 function changed(){dirty=true;for(const item of Object.values(state.access||{}))if(item.preview)item.preview=false;message('Unsaved changes. Save changes to apply them.');for(const status of form.querySelectorAll('[data-access]'))status.textContent=accessText(status.dataset.access);}
 function accessText(id){const item=state.access?.[id];if(!item)return dirty?'Save to test and apply these settings.':'Connection not tested';
  const legacy=!Array.isArray(item.attempts),previous=!item.preview&&(dirty||item.current===false||legacy);
  const prefix=item.preview?'Test of form values: ':previous?'Previous connection test: ':'';
  const again=item.preview?' Saved settings are unchanged; Save to apply.':dirty?' Unsaved changes; Save to test and apply.':item.current===false?' Settings changed; run Test connection for the saved settings.':'';
  const attempts=legacy?' Resolver address was not recorded; run Test connection for the saved DNS settings.':
   ' DNS tests: '+item.attempts.map(row=>(row.selected==='system'?'System default':row.selected)+' — '+(row.state==='passed'?'works':'failed')).join('; ')+'.';
  if(item.state==='passed')return prefix+'Connection works'+(item.selected?' · Tested DNS: '+(item.selected==='system'?'System default':item.selected):'')+' · '+date(item.finished)+attempts+again+
   (item.selected&&state.runtime?.applied&&(state.applied_dns_routes?.[id]||'system')!==item.selected?' Save to use this DNS resolver.':'');
  if(item.state==='testing')return prefix+'Connection test did not finish. Refresh before testing again.'+again;
  const denied=Object.values(item.observations||{}).some(row=>row.reason==='provider-access-error'||row.state==='blocked');
  return prefix+(denied?'Provider denied access. Check your key, subscription and DNS resolver.':item.reason==='dns-unavailable'?'DNS lookup failed. Check the server resolver.':'Connection test failed. Check provider access and try Test connection.')+' · '+date(item.finished)+attempts+again;
 }
 function link(parent,text,url){if(!url)return;const a=node('a',text,{href:url,target:'_blank',rel:'noopener noreferrer'});parent.append(a,document.createTextNode(' '));}
 function values(){const policy=structuredClone(state.draft.policy),credentials={},dns={};
  for(const section of form.querySelectorAll('[data-rbl-list]')){const id=section.dataset.rblList;policy.lists[id]={enabled:section.querySelector('[data-enabled]').checked,scores:{}};
   for(const input of section.querySelectorAll('[data-score]'))if(input.value!=='')policy.lists[id].scores[input.dataset.score]=Number(input.value);
   const mode=section.querySelector('[data-dns-mode]').value;dns[id]={mode,address:mode==='manual'?section.querySelector('[data-dns-address]').value.trim():''};}
  for(const [group,ids] of Object.entries(policy.order)){if(ids.length<2)continue;
   const ordered=ids.map(id=>[id,Number(form.querySelector('[data-priority="'+id+'"]').value)]);
   if(new Set(ordered.map(([,position])=>position)).size!==ids.length)throw new Error('Each list must have a different priority within its group.');
   policy.order[group]=ordered.sort((a,b)=>a[1]-b[1]).map(([id])=>id);}
  for(const input of form.querySelectorAll('[data-key]')){
   const provider=input.dataset.key,clear=form.querySelector('[data-clear-key="'+provider+'"]').checked;
   if(state.catalog.some(info=>info.provider===provider&&policy.lists[info.id].enabled)&&(clear||!input.value&&!state.draft.credentials[provider]?.configured)){
    input.closest('[data-provider]').open=true;input.focus();throw new Error(names[provider]+': enter a provider key or disable its lists.');}
   credentials[provider]=clear?null:input.value;
  }
  return {policy:JSON.stringify(policy),credentials:JSON.stringify(credentials),dns:JSON.stringify(dns),revision:state.draft.revision};
 }
 function render(){
  const target=$('cs-rbl-providers'),opened=new Set([...target.querySelectorAll('details[data-provider][open]')].map(row=>row.dataset.reputation+':'+row.dataset.provider));target.replaceChildren();dirty=false;
  if(!state.draft){controls();return;}
  const draft=state.draft,keyEditors=new Set();
  for(const reputation of ['negative','positive']){
   const belongs=info=>(info.group==='ip-reputation'?'positive':'negative')===reputation;
   if(!state.catalog.some(belongs))continue;
   const groupSection=node('section');groupSection.dataset.reputationGroup=reputation;
   groupSection.append(node('h3',reputation==='negative'?'Negative reputation':'Positive reputation'));
   for(const provider of providers){
   const catalog=state.catalog.filter(info=>info.provider===provider&&belongs(info));if(!catalog.length)continue;
   const active=catalog.filter(info=>state.applied_policy?.lists[info.id]?.enabled).length;
   const requested=catalog.filter(info=>draft.policy.lists[info.id].enabled).length;
   const label=state.runtime?.applied?(active?'Enabled':'Disabled'):(requested?'Not applied':'Disabled');
   const details=disclosure(names[provider]+' · '+label);details.dataset.provider=provider;details.dataset.reputation=reputation;details.open=opened.has(reputation+':'+provider);
   const info=catalog[0];paragraph(details,info.requirements);
   if(!state.runtime?.applied)for(const issue of state.installation?.issues?.[provider]||[]){details.open=true;paragraph(details,issue==='key'?'Enter your provider key to use the installed checks.':'Some installed categories have no usable score. Open Scores below and enter the missing values before enabling the list.');}
   const links=node('p');link(links,info.keyed?'Get a key':'Provider information',info.register||info.guidance);link(links,'Terms',info.terms);details.append(links);
   if(info.keyed&&!keyEditors.has(provider)){keyEditors.add(provider);const line=node('p'),key=node('input',undefined,{type:'password',className:'form-control',autocomplete:'new-password',maxLength:63,placeholder:draft.credentials[provider]?.configured?'Key saved — leave blank to keep':'Provider key'});key.dataset.key=provider;field(line,'Key',key);details.append(line);
    const clear=node('input',undefined,{type:'checkbox'});clear.dataset.clearKey=provider;field(details,'Remove saved key',clear);}
   for(const info of catalog){
    const value=draft.policy.lists[info.id],section=node('fieldset',undefined,{className:'cs-rbl-list'});section.dataset.rblList=info.id;
    section.append(node('legend',info.label));const enabled=node('input',undefined,{type:'checkbox',checked:value.enabled});enabled.dataset.enabled=info.id;field(section,'Enabled',enabled);
    paragraph(section,info.purpose+'. False-positive risk: '+info.risk+'. '+info.risk_basis);
    const group=draft.policy.order[info.group];if(group.length>1){const select=node('select',undefined,{className:'form-select'});select.dataset.priority=info.id;
     group.forEach((_,index)=>select.append(node('option',String(index+1),{value:String(index+1)})));select.value=String(group.indexOf(info.id)+1);field(section,reputation==='negative'?'Negative priority':'Positive priority',select);
     paragraph(section,info.group==='ip-blocklist'?'Order within negative IP lists. 1 is checked first; later lists stop after a match.':'Order within positive IP lists. 1 is checked first; later lists stop after a match.');}
    if(info.group==='domain-blocklist')paragraph(section,'Checks each different domain; adds only the greatest category score once per email.');
    const scores=disclosure('Scores');scores.className='';
    for(const category of info.categories){const line=node('p'),score=node('input',undefined,{className:'form-control',type:'number',min:info.group==='ip-reputation'?-100:0,max:info.group==='ip-reputation'?0:100,step:'any',required:value.enabled,value:Object.hasOwn(value.scores,category)?String(value.scores[category]):'',placeholder:'Enter a score'});score.dataset.score=category;field(line,category,score);scores.append(line);}
    const missing=[...scores.querySelectorAll('input')].some(input=>input.value==='');
    if(value.enabled&&missing){scores.open=true;details.open=true;paragraph(section,'Enter the missing category scores before enabling this list. Existing installed scores are kept.');}
    enabled.addEventListener('change',()=>{for(const input of scores.querySelectorAll('input'))input.required=enabled.checked;if(enabled.checked&&missing){scores.open=true;details.open=true;}});
    section.append(scores);
    const preference=draft.dns?.[info.id]||{mode:'auto',address:''},dnsMode=node('select',undefined,{className:'form-select'});
    dnsMode.dataset.dnsMode=info.id;dnsMode.append(node('option','Automatic',{value:'auto'}),node('option','Manual',{value:'manual'}));dnsMode.value=preference.mode;
    field(section,'DNS resolver',dnsMode);
    const dnsAddress=node('input',undefined,{className:'form-control',type:'text',value:preference.address,placeholder:'IPv4 or IPv6 resolver address',maxLength:45});dnsAddress.dataset.dnsAddress=info.id;
    const manual=node('p');field(manual,'Resolver address',dnsAddress);section.append(manual);
    const updateDns=()=>{manual.hidden=dnsMode.value!=='manual';dnsAddress.required=dnsMode.value==='manual';};updateDns();dnsMode.addEventListener('change',updateDns);
    const used=state.applied_dns_routes?.[info.id];
    if(state.applied_policy?.lists[info.id]?.enabled)paragraph(section,'Using DNS: '+(!used||used==='system'?'System default':used));
    const test=node('button','Test connection',{type:'button',className:'button'}),status=node('p',accessText(info.id),{role:'status'});test.dataset.test=info.id;status.dataset.access=info.id;
    test.addEventListener('click',()=>run(async()=>{status.textContent='Testing these DNS settings…';
     const mode=dnsMode.value,credentials={};
     if(info.keyed){const key=form.querySelector('[data-key="'+provider+'"]'),clear=form.querySelector('[data-clear-key="'+provider+'"]').checked;credentials[provider]=clear?null:key.value;}
     try{const result=await request('rbl-test-access',{list:info.id,revision:state.draft.revision,acknowledged:'true',dns:JSON.stringify({[info.id]:{mode,address:mode==='manual'?dnsAddress.value.trim():''}}),credentials:JSON.stringify(credentials)});
      state.access[info.id]=result.access;status.textContent=accessText(info.id);
     }catch(error){status.textContent='Connection test failed: '+error.message;throw error;}}));
    section.append(test,status);details.append(section);
   }
   groupSection.append(details);
   }
   target.append(groupSection);
  }
  controls();
 }
 async function load(){message('Reading settings…');state=await request('rbl-status');
  if(!state.draft){await request('rbl-draft-create');state=await request('rbl-status');}
  loaded=true;render();const task=state.transition?.latest;
  message(!state.draft?'Provider settings could not be read. Refresh or run the normal installer.':state.transition?.pending?'Settings are being applied…':task?.action==='rbl-configure'&&task.status==='failed'?'Settings saved, but not applied: '+(task.error||'Check provider settings.'):
   state.runtime?.applied&&state.runtime.revision===state.draft?.revision?'Settings are applied.':
   state.installation?.state==='attention'&&!state.runtime?.applied?'Some RBL settings could not be applied during installation. Complete the provider settings below and save. Existing mail handling remains in place.':'');
 }
 async function follow(taskId){
  const deadline=Date.now()+90000;
  do{const result=await request('rbl-transition-status');if(!result.pending){await load();const task=result.latest;
    message(task?.id===taskId&&task.status==='completed'?'Settings saved and applied.':task?.id===taskId?'Settings saved, but not applied: '+(task.error||'Check provider settings.'):'Refresh to check the result.');return;}
   if(root.hidden)break;await new Promise(resolve=>setTimeout(resolve,2000));
  }while(Date.now()<deadline);
  message('Settings saved. Application is still queued or running; refresh to check the result.');
 }
 form.addEventListener('invalid',event=>{for(let parent=event.target.parentElement;parent&&parent!==form;parent=parent.parentElement)if(parent.tagName==='DETAILS')parent.open=true;},true);
 form.addEventListener('submit',event=>{event.preventDefault();run(async()=>{const fields=values();message('Saving and checking connections…');const result=await request('rbl-save-apply',fields);
  state.draft=result.draft;dirty=false;message('Settings saved. Applying…');await follow(result.task_id);});});
 for(const name of ['input','change'])form.addEventListener(name,changed);
 $('cs-rbl-refresh').addEventListener('click',()=>run(load));
 async function review(){const status=$('cs-rbl-review-status'),target=$('cs-rbl-review-results');status.textContent='Reading results…';
  try{const result=await request('rbl-observations'),mail=result.mail,table=node('table'),head=node('thead'),header=node('tr');
   for(const title of ['List','Last check (UTC)','Result','Score'])header.append(node('th',title));head.append(header);table.append(head);const body=node('tbody');
   const labels={listed:'Listed','listed-incomplete':'Listed; check incomplete','not-listed':'Not listed',incomplete:'Check unavailable','skipped-after-match':'Skipped: earlier list matched',inapplicable:'No applicable check'};
   for(const info of result.catalog){const views=Object.values(mail.lists[info.id]||{}),latest=views.map(view=>view.latest).filter(Boolean).sort((a,b)=>b.observed-a.observed)[0],row=node('tr');
    for(const text of [info.label,date(latest?.observed),latest?(labels[latest.state]||'Unknown'):'No recorded check',latest?String(latest.score):'—'])row.append(node('td',text));body.append(row);}
   table.append(body);const scroll=node('div',undefined,{className:'scroll'});scroll.append(table);target.replaceChildren(scroll);
   status.textContent='Latest recorded result per list from '+mail.sample.rows+' recent email decisions.'+(mail.sample.limited?' The sample is limited.':'');
  }catch(error){status.textContent=error.message;}}
 $('cs-rbl-review-refresh').addEventListener('click',review);
 document.addEventListener('clamshield-tab-change',event=>{if(event.detail==='rbls'&&(!loaded||state?.transition?.pending))run(load);if(event.detail==='rbl-review')review();});
})();
