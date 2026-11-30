/* Managed by clamshield; native controls, fixed server catalog, no stored keys. */
(() => {
 'use strict';
 const root=document.getElementById('cs-rbls');if(!root)return;
 const $=id=>document.getElementById(id),form=$('cs-rbl-form');
 let state=null,dirty=false,loaded=false,busy=false;
 function node(tag,text,props={}){return Object.assign(document.createElement(tag),props,text===undefined?{}:{textContent:text});}
 function paragraph(parent,text){parent.append(node('p',text));}
 function link(parent,text,url){if(!url)return;parent.append(node('a',text,{href:url,target:'_blank',rel:'noopener noreferrer'}),document.createTextNode(' · '));}
 function field(parent,title,input){const label=node('label',title+' ');label.append(input);parent.append(label);return input;}
 function date(value){return value?new Date(value*1000).toISOString().slice(0,19).replace('T',' ')+' UTC':'Not recorded';}
 function feedback(text){$('cs-rbl-status').textContent=text;}
 async function request(action,fields={}){
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),45000);
  try{
   const response=await window.ClamShieldApiResponse.fetch(location.pathname,{method:'POST',credentials:'same-origin',signal:controller.signal,
    body:new URLSearchParams({token:root.dataset.token,owner:root.dataset.owner,action,...fields})});
   const result=await window.ClamShieldApiResponse.read(response,'RBL operation failed');
   if(!response.ok||!result.ok)throw new Error(result.error||'RBL operation failed');return result;
  }catch(error){if(error.name==='AbortError')throw new Error('Confirmation timed out. Refresh status before retrying.');throw error;}
  finally{clearTimeout(timer);}
 }
 async function run(button,action){
  if(busy)return;busy=true;button.disabled=true;root.setAttribute('aria-busy','true');
  const controls=[...root.querySelectorAll('input,select,textarea,button')].map(control=>[control,control.disabled]);
  for(const [control] of controls)control.disabled=true;
  try{await action();}catch(error){feedback(error.message);}finally{
   for(const [control,disabled] of controls)control.disabled=disabled;
   busy=false;button.disabled=false;root.removeAttribute('aria-busy');
  }
 }
 function accessText(identifier){
  const result=state.access[identifier];if(!result)return 'Access: not tested';
  const status=result.state==='testing'?'Interrupted or pending test — refresh status':result.state==='passed'?'Positive and negative controls passed':('Test failed: '+result.reason);
  return 'Access: '+status+' · '+date(result.finished||result.started)+(result.current?'':' · Older settings')+(result.state==='passed'&&!result.fresh?' · Expired':'');
 }
 function changed(){dirty=true;$('cs-rbl-save-status').textContent='Unsaved changes. Save before testing access.';}
 function renderLegacy(){
  const target=$('cs-rbl-legacy');target.replaceChildren();
  const details=node('details'),summary=node('summary','Existing SpamAssassin DNS settings',{className:'button'});details.append(summary);
  paragraph(details,'These are the existing settings until the reviewed new setup is applied. Saving a new draft does not change them.');
  const legacy=node('form'),policy=state.legacy.policy;
  for(const [key,title] of [['rbl_enabled','Enable installed IP/sender DNS checks'],['uribl_enabled','Enable installed URI/domain DNS checks']]){
   const line=node('p');field(line,title,node('input',undefined,{type:'checkbox',name:key,checked:policy[key]}));legacy.append(line);
  }
  const zones=node('textarea',undefined,{name:'blocked_zones',className:'form-control',rows:5,value:policy.blocked_zones.join('\n'),disabled:!state.legacy.zones_editable});
  field(legacy,'Disabled DNS zones (one per line)',zones);
  paragraph(legacy,state.legacy.zones_editable?'Zone restrictions remain subject to more specific native restrictions.':'Private keyed restrictions are masked and preserved. Review them during migration; shared provider keys belong in the fields below.');
  const save=node('button','Validate and apply existing DNS settings',{className:'button',type:'submit'}),status=node('p','',{role:'status'});legacy.append(save,status);
  save.disabled=state.runtime.state==='active'||state.runtime.state==='review';
  legacy.addEventListener('submit',event=>{event.preventDefault();run(save,async()=>{
   const policy={rbl_enabled:legacy.elements.rbl_enabled.checked,uribl_enabled:legacy.elements.uribl_enabled.checked,
    blocked_zones:state.legacy.zones_editable?zones.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean):null};
   const result=await request('rbl-legacy-save',{policy:JSON.stringify(policy),revision:state.legacy.revision});
   status.textContent='Validation queued: '+result.task_id+'. Check configuration history for the applied result.';
  });});details.append(legacy);target.append(details);
 }
 function render(){
  const runtime=$('cs-rbl-runtime');runtime.replaceChildren();
  paragraph(runtime,'Applied runtime: '+state.runtime.state+' · '+(state.runtime.verified?'Verified':'Not verified'));
  if(state.draft)paragraph(runtime,'Saved draft: '+(state.runtime.revision===state.draft.revision?'Same revision as applied runtime':'Not applied to the current runtime'));
  paragraph(runtime,state.activation_note);
  renderLegacy();const draft=state.draft;form.hidden=!draft;$('cs-rbl-create').hidden=!!draft;
  $('cs-rbl-lists').replaceChildren();$('cs-rbl-credentials').replaceChildren();
  if(!draft){feedback('Existing settings retained. Create a draft to review the new setup.');return;}
  const credentials=$('cs-rbl-credentials');
  for(const provider of ['spamrats','spamhaus']){
   const section=node('fieldset'),title=provider==='spamrats'?'SpamRATS':'Spamhaus DQS',info=state.catalog.find(row=>row.provider===provider);
   section.append(node('legend',title+' — shared key'));paragraph(section,info.requirements);
   const input=node('input',undefined,{type:'password',className:'form-control',autocomplete:'new-password',maxLength:63,
    placeholder:draft.credentials[provider].configured?'Key saved — leave blank to keep it':'No key saved'});input.dataset.key=provider;
   field(section,'Provider key',input);
   const clear=node('input',undefined,{type:'checkbox'});clear.dataset.clearKey=provider;field(section,'Remove saved key',clear);
   const links=node('p');link(links,'Register / subscribe',info.register);link(links,'Terms',info.terms);section.append(links);credentials.append(section);
  }
  const ordered=['ip-blocklist','domain-blocklist','ip-reputation'].flatMap(group=>draft.policy.order[group].map(id=>state.catalog.find(row=>row.id===id)));
  let previousGroup=null;
  for(const info of ordered){
   if(info.group!==previousGroup){$('cs-rbl-lists').append(node('h4',{'ip-blocklist':'IP blocklists — first match','domain-blocklist':'Domain checks — maximum once per email','ip-reputation':'Positive reputation — independent group'}[info.group]));previousGroup=info.group;}
   const value=draft.policy.lists[info.id],details=node('details'),summary=node('summary',info.label+' · Requested: '+(value.enabled?'Enabled':'Disabled'),{className:'button'});
   details.dataset.rblList=info.id;details.append(summary);
   const enabled=node('input',undefined,{type:'checkbox',checked:value.enabled});enabled.dataset.enabled=info.id;field(details,'Enable '+info.label,enabled);
   paragraph(details,'Purpose: '+info.purpose+' · Access: '+info.access);
   paragraph(details,'False-positive risk: '+info.risk+'. '+info.risk_basis);
   paragraph(details,info.requirements);
   paragraph(details,'Access test scope: '+info.test_scope+'. A successful test is not a license or a guarantee for every later query.');
   paragraph(details,'Applied: '+(state.applied_policy?((state.applied_policy.lists[info.id].enabled?'Enabled':'Disabled')+(state.runtime.verified?'':' · not currently verified')):'Legacy configuration — no new setup applied'));
   const group=draft.policy.order[info.group];
   if(group.length>1){const select=node('select',undefined,{className:'form-select'});select.dataset.priority=info.id;
    group.forEach((_,index)=>select.append(node('option',String(index+1),{value:String(index+1)})));select.value=String(group.indexOf(info.id)+1);field(details,info.group==='ip-blocklist'?'IP blocklist priority':'Positive reputation priority',select);
   }
   const scores=node('details');scores.append(node('summary','Category scores',{className:'button'}));
   for(const category of info.categories){const line=node('p'),score=node('input',undefined,{className:'form-control',type:'number',min:info.group==='ip-reputation'?-100:0,max:info.group==='ip-reputation'?0:100,step:'any',required:value.enabled,
     value:Object.hasOwn(value.scores,category)?String(value.scores[category]):'',placeholder:'Installed score unavailable — review'});score.dataset.score=category;field(line,category,score);scores.append(line);}
   enabled.addEventListener('change',()=>{summary.textContent=info.label+' · Requested: '+(enabled.checked?'Enabled':'Disabled');for(const input of scores.querySelectorAll('input'))input.required=enabled.checked;if(enabled.checked&&[...scores.querySelectorAll('input')].some(input=>input.value===''))scores.open=true;});
   details.append(scores);const links=node('p');link(links,'Provider guidance',info.guidance);link(links,'Risk guidance',info.risk_source);link(links,'Terms',info.terms);link(links,'Test controls',info.control_source);details.append(links);
   const eligibility=node('input',undefined,{type:'checkbox'});eligibility.dataset.eligibility='true';field(details,'I confirm this server is eligible under the provider terms and any saved key is authorized for these queries.',eligibility);
   const status=node('p',accessText(info.id),{role:'status'}),test=node('button','Test access',{type:'button',className:'button'});
   test.addEventListener('click',()=>run(test,async()=>{
    if(dirty)throw new Error('Save RBL settings before testing access.');
    if(!eligibility.checked)throw new Error('Confirm provider eligibility and key authorization before testing access.');
    status.textContent='Testing positive and negative controls through the mail resolver…';
    const result=await request('rbl-test-access',{list:info.id,revision:draft.revision,acknowledged:'true'});state.access[info.id]=result.access;status.textContent=accessText(info.id);
   }));details.append(test,status);$('cs-rbl-lists').append(details);
  }
  dirty=false;$('cs-rbl-save-status').textContent='Saved draft loaded. Saving choices does not apply them to running mail checks.';
 }
 async function load(){feedback('Reading RBL status…');state=await request('rbl-status');loaded=true;render();feedback('Status refreshed.');}
 $('cs-rbl-refresh').addEventListener('click',event=>run(event.currentTarget,load));
 document.addEventListener('clamshield-tab-change',event=>{if(event.detail==='rbls'&&!loaded)run($('cs-rbl-refresh'),load);});
 for(const name of ['input','change'])form.addEventListener(name,event=>{if(!event.target.matches('[data-eligibility]'))changed();});
 form.addEventListener('submit',event=>{event.preventDefault();run(form.querySelector('button[type="submit"]'),async()=>{
  const policy=structuredClone(state.draft.policy),credentials={};
  for(const details of root.querySelectorAll('[data-rbl-list]')){
   const id=details.dataset.rblList;policy.lists[id]={enabled:details.querySelector('[data-enabled]').checked,scores:{}};
   for(const input of details.querySelectorAll('[data-score]'))if(input.value!=='')policy.lists[id].scores[input.dataset.score]=Number(input.value);
  }
  for(const [group,ids] of Object.entries(policy.order))if(ids.length>1){
   const positions=ids.map(id=>[id,Number(root.querySelector('[data-priority="'+id+'"]').value)]);
   if(new Set(positions.map(([,position])=>position)).size!==ids.length)throw new Error('Choose each priority position once within '+(group==='ip-blocklist'?'IP blocklists':'positive reputation')+'.');
   policy.order[group]=positions.sort((a,b)=>a[1]-b[1]).map(([id])=>id);
  }
  for(const input of root.querySelectorAll('[data-key]'))credentials[input.dataset.key]=root.querySelector('[data-clear-key="'+input.dataset.key+'"]').checked?null:input.value;
  const result=await request('rbl-save',{policy:JSON.stringify(policy),credentials:JSON.stringify(credentials),revision:state.draft.revision});
  state.draft=result.draft;for(const result of Object.values(state.access))result.current=false;render();
  $('cs-rbl-save-status').textContent='RBL settings saved. Running configuration is unchanged. Access tests must use this saved revision.';feedback('Settings saved.');
 });});
 $('cs-rbl-create').addEventListener('click',event=>run(event.currentTarget,async()=>{
  feedback('Inspecting installed native and ClamShield rule mappings…');const result=await request('rbl-draft-create');
  await load();const review=$('cs-rbl-review');review.replaceChildren();
  if(result.inventory){for(const name of ['native','owned']){
   const item=result.inventory[name];paragraph(review,(name==='native'?'Native':'ClamShield')+': '+item.dependent_rules.length+' dependent composite rules; '+item.unmanaged_dns_rules.length+' independent DNS rules.');
   for(const [id,entry] of Object.entries(item.lists))if(entry.review_required)paragraph(review,id+': missing '+entry.missing.join(', ')+'; ambiguous '+entry.ambiguous.join(', '));
  }paragraph(review,'Some existing rules need review before the new setup can be activated.');}
  feedback('Draft created from installed scores. Existing installation keeps all new lists disabled until reviewed.');
 }));
 $('cs-rbl-diagnostics').addEventListener('click',event=>run(event.currentTarget,async()=>{
  const result=await request('rbl-diagnostics'),target=$('cs-rbl-observations');target.replaceChildren();if(result.error)paragraph(target,result.error);
  for(const [name,rows] of [['Native Exim',result.native],['SpamAssassin',result.spamassassin]]){
   target.append(node('h4',name));for(const row of rows)paragraph(target,row.label+': '+row.state+' · '+date(row.observed||row.observation?.observed));
  }
 }));
})();
