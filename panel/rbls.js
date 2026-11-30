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
 function mailObservations(parent,identifier){
  const views=state.mail_observations?.lists?.[identifier]||{},labels={
   listed:'Listed', 'listed-incomplete':'Listing recorded with incomplete coverage', 'not-listed':'Not listed',
   incomplete:'Incomplete — unavailable checks add no points', 'skipped-after-match':'Not queried: an earlier list matched',
   inapplicable:'No applicable provider check'};
  let found=false;
  for(const scope of ['owned','native','shared']){
   const view=views[scope];if(!view?.latest)continue;found=true;
   const engine=scope==='owned'?'ClamShield':scope==='native'?'Native':'Shared RBL (engine source unrecorded)';
   for(const [kind,item] of [['Latest mail assessment',view.latest],['Last provider evaluation',view.evaluation]]){
    if(!item||kind==='Last provider evaluation'&&view.latest.evaluated)continue;
    paragraph(parent,engine+' / '+kind+': '+(labels[item.state]||item.state)+' · '+date(item.observed)+
     (item.current?' · Applied revision':' · Older or inactive revision')+(item.reasons.length?' · '+item.reasons.join(', '):''));
   }
  }
  if(!found)paragraph(parent,'Mail observations: unknown — no retained evidence in the recent sample.');
  paragraph(parent,'Mail observations describe recorded decisions; they do not replace the access test or confirm current provider access.');
 }
 function changed(){dirty=true;$('cs-rbl-save-status').textContent='Unsaved changes. Save before testing access.';renderTransition();}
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
  dirty=false;
  const runtime=$('cs-rbl-runtime');runtime.replaceChildren();
  const hasApplied=['active','review'].includes(state.runtime.state);
  paragraph(runtime,hasApplied?'Applied runtime: '+state.runtime.state+' · '+(state.runtime.verified?'Verified':'Not verified'):
   'RBL runtime: '+({'restored':'Previous handling restored','not-applied':'New setup not applied'}[state.runtime.state]||state.runtime.state));
  if(state.draft)paragraph(runtime,'Saved draft: '+(hasApplied&&state.runtime.revision===state.draft.revision?'Same revision as applied runtime':'Not applied to the current runtime'));
  paragraph(runtime,state.activation_note);
  renderLegacy();renderTransition();const draft=state.draft;form.hidden=!draft;$('cs-rbl-create').hidden=!!draft;
  $('cs-rbl-key-review').hidden=!draft;$('cs-rbl-key-review-result').replaceChildren();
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
   paragraph(details,state.applied_policy?((state.runtime.verified?'Applied: ':'Last applied selection: ')+(state.applied_policy.lists[info.id].enabled?'Enabled':'Disabled')+(state.runtime.verified?'':' · awaiting runtime verification')):'Applied: Legacy configuration — no new setup applied');
   mailObservations(details,info.id);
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
  const sample=state.mail_observations?.sample;
  if(sample)$('cs-rbl-save-status').textContent+=' Mail observations sample: '+sample.rows+' recently recorded visible decisions'+(sample.limited?' · bounded or incomplete sample':'')+(sample.rejected?' · '+sample.rejected+' invalid evidence record(s) ignored':'')+'.';
 }
 async function load(){feedback('Reading RBL status…');state=await request('rbl-status');loaded=true;render();feedback('Status refreshed.');}
 async function transition(action,fields={}){
  const result=await request(action,fields);feedback('RBL operation queued: '+result.task_id+'.');
  const deadline=Date.now()+90000;
  do{
   state.transition=await request('rbl-transition-status');renderTransition();
   if(!state.transition.pending){
    const task=state.transition.latest;await load();
    feedback(task?.id===result.task_id?(task.status==='completed'?'RBL operation completed.':('RBL operation failed: '+(task.error||'Inspect configuration history.'))):'Refresh configuration history for this operation.');return;
   }
   if(root.hidden)break;
   await new Promise(resolve=>setTimeout(resolve,2000));
  }while(Date.now()<deadline);
  feedback('The operation is still queued or running. Refresh status to check the result. No operation was retried.');
 }
 function renderTransition(){
  const target=$('cs-rbl-transition');target.replaceChildren();if(!state?.activation_available)return;
  target.append(node('h3','Review and apply'));
  if(state.initialization?.state!=='not-recorded'&&state.initialization?.message)paragraph(target,state.initialization.message);
  const current=state.transition||{},task=current.latest;
  const verification=current.verification;
  if(verification&&verification.state!=='not-requested'){
   const currentVerification=['active','review'].includes(state.runtime.state)&&verification.revision===state.runtime.revision;
   paragraph(target,currentVerification?'Runtime verification: '+verification.message+' · '+date(verification.finished||verification.started||verification.requested):
    'Previous setup verification: '+verification.state+' · '+date(verification.finished||verification.started||verification.requested)+' · Not for the current runtime');
   if(verification.state==='review'&&currentVerification){
    const retry=node('button','Verify existing applied setup',{type:'button',className:'button',disabled:!!current.pending});
    retry.addEventListener('click',()=>run(retry,()=>transition('rbl-reverify',{revision:verification.revision,review_token:verification.token})));target.append(retry);
    paragraph(target,'This verifies the previously applied choices and keeps the saved draft unchanged. It does not activate new providers or repeat a provider access test.');
   }
  }
  if(task)paragraph(target,'Latest operation: '+({'rbl-prepare':'Prepare review','rbl-apply':'Apply new setup','rbl-restore':'Restore previous handling','rbl-reverify':'Verify existing runtime'}[task.action]||task.action)+' · '+task.status+(task.error?' · '+task.error:''));
  paragraph(target,'Apply and Restore briefly restart both spam scanners and reload the owned mail integration. Unavailable ClamShield checks use native delivery and remain incomplete. Restore keeps saved choices and provider keys.');
  const prepare=node('button','Prepare RBL review',{type:'button',className:'button',disabled:!state.draft||dirty||!!current.pending});
  prepare.addEventListener('click',()=>run(prepare,()=>transition('rbl-prepare',{revision:state.draft.revision})));target.append(prepare);
  const restore=node('button','Restore previous RBL handling',{type:'button',className:'button',disabled:!!current.pending});
  restore.addEventListener('click',()=>run(restore,()=>transition('rbl-restore')));target.append(document.createTextNode(' '),restore);
  if(current.pending)paragraph(target,'An RBL operation is queued or running. Further changes cannot be queued until it finishes.');
  const review=current.review;if(!review||dirty||review.revision!==state.draft?.revision)return;
  const details=node('details',undefined,{open:true});details.append(node('summary','Prepared changes',{className:'button'}));
  for(const group of ['ip-blocklist','domain-blocklist','ip-reputation']){const ids=review.policy.order[group];
   details.append(node('h4',{'ip-blocklist':'IP blocklists: first match stops later queries','domain-blocklist':'Domain checks: greatest DBL score once per message','ip-reputation':'Independent IP reputation'}[group]||group));
   for(const id of ids){const row=review.policy.lists[id],label=state.catalog.find(item=>item.id===id)?.label||id;
    paragraph(details,label+': '+(row.enabled?'Enabled':'Disabled')+' · '+Object.entries(row.scores).map(([category,score])=>category+' '+score).join(' · '));
   }
  }
  for(const scope of ['native','owned']){
   details.append(node('h4',scope==='native'?'Native SpamAssassin compatibility':'ClamShield SpamAssassin compatibility'));
   paragraph(details,'URL host/nameserver IP rules contribute their greatest applicable weight once per message, separately from DBL. Four installed score sets are preserved below.');
   for(const [name,row] of Object.entries(review.uri[scope].rules))paragraph(details,name+': '+(row.enabled?(review.policy.lists['spamhaus-zen'].enabled?'Enabled':'Preserved enabled rule; inactive because Spamhaus ZEN is disabled'):'Disabled')+' · '+row.modes.join(' + ')+' · scores '+row.scores.join(', ')+(row.administrative?' · access diagnostics only; zero points':''));
   const metas=node('details');metas.append(node('summary','Dependent content and list rules',{className:'button'}));
   if(Object.values(review.replay[scope].rules).some(row=>row.kind==='uri-signal'))paragraph(metas,'URL-IP wrapper rules share the greatest URL-IP contribution once per message. Mixed content rules keep their configured weight when their inputs are verified.');
   for(const [name,row] of Object.entries(review.replay[scope].rules))paragraph(metas,name+': '+row.expression+' · scores '+row.scores.join(', '));details.append(metas);
  }
  paragraph(details,'Native SMTP positive-list conditions remain limited to recipients using native handling. Managed recipients follow their selected email policy. Provider failures add no points.');
  for(const row of review.native_policy.entries){
   const compact=row.condition&&row.condition.codes.length>8;
   paragraph(details,(state.catalog.find(item=>item.id===row.id)?.label||row.id)+' · '+row.categories.join(', ')+(row.condition?' · '+row.condition.operator+' '+(compact?row.condition.codes.length+' reply codes':row.condition.codes.join(', ')):''));
   if(compact){
    const filter=node('details');filter.append(node('summary','Show return-code filter',{className:'button'}),node('pre',row.condition.operator+' '+row.condition.codes.join(', '),{className:'cs-rbl-expression'}));details.append(filter);
   }
  }
  target.append(details);
  const confirm=node('input',undefined,{type:'checkbox'}),line=node('p');field(line,'I reviewed these priorities, scores and compatibility changes',confirm);target.append(line);
  const apply=node('button','Apply new RBL setup',{type:'button',className:'button',disabled:true});
  confirm.disabled=!!current.pending;confirm.addEventListener('change',()=>{apply.disabled=!confirm.checked||!!current.pending;});
  apply.addEventListener('click',()=>run(apply,()=>transition('rbl-apply',{revision:review.revision,review_token:review.review_token,acknowledged:'true'})));target.append(apply);
 }
 function review(inventory,changes=[]){
  const target=$('cs-rbl-review');target.replaceChildren();
  for(const name of ['native','owned']){
   const item=inventory[name];target.append(node('h4',name==='native'?'Native SpamAssassin':'ClamShield SpamAssassin'));
   paragraph(target,item.dependent_rules.length+' dependent rules; '+item.unmanaged_dns_rules.length+' independent DNS rules.');
   for(const [rule,entry] of Object.entries(item.meta_rules||{})){
    paragraph(target,rule+': '+(entry.kind==='category-signal'?(rule.startsWith('__')?'Provider input; no separate score.':'Included once in its list category scores.'):entry.kind==='uri-signal'?'Included in the greatest URL-IP contribution once per message.':entry.kind==='mixed'?'Content and list rule — requires verified inputs.':'Expression needs compatibility review.'));
    if(entry.expression)target.append(node('pre',entry.expression,{className:'cs-rbl-expression'}));
   }
   for(const [id,entry] of Object.entries(item.lists)){
    if(entry.review_required)paragraph(target,
     (state.catalog.find(row=>row.id===id)?.label||id)+': missing '+entry.missing.join(', ')+'; ambiguous '+entry.ambiguous.join(', '));
    for(const rule of entry.rules||[]){
     if(rule.migration==='spamcop-txt-to-a')paragraph(target,rule.name+': proposed migration from the standard SpamCop TXT notice to the documented A listing reply for the connecting sender IP. Installed category scores are preserved.');
     if(!rule.mapped&&rule.dns_allowed)paragraph(target,rule.name+': active '+({
      'uri-host-ip':'URL host IP check','uri-nameserver-ip':'URL nameserver IP check',
      'uri-host-and-nameserver-ip':'URL host and nameserver IP check','uri-domain':'URL domain check',
      'relay-ip':'relay IP predicate','other-envelope':'envelope/header check'}[rule.subject]||'legacy predicate')+' — migration is required before activation. This check is not silently removed.');
    }
   }
  }
  paragraph(target,'Native SMTP rejection conditions apply only to recipients using native handling. Managed recipients follow their saved email policy and the shared RBL score.');
  for(const entry of inventory.exim?.entries||[])if(entry.id){
   const label=state.catalog.find(row=>row.id===entry.id)?.label||entry.id;
   const compact=entry.condition&&entry.condition.codes.length>8;
   paragraph(target,'Native Exim SMTP rejection list: '+label+(entry.condition?' · '+entry.condition.operator+' '+(compact?entry.condition.codes.length+' reply codes':entry.condition.codes.join(', ')):entry.filtered?' · return-code filter needs review':' · all valid listing replies')+(entry.review_required?' · requires review':''));
   if(entry.categories)paragraph(target,'Dataset categories: '+entry.categories.join(', '));
   if(compact){
    const filter=node('details');filter.append(node('summary','Show return-code filter',{className:'button'}),node('pre',entry.condition.operator+' '+entry.condition.codes.join(', '),{className:'cs-rbl-expression'}));target.append(filter);
   }
  }else paragraph(target,'Independent native Exim entry '+entry.position+' is retained'+(entry.review_required?' and needs expression review.':'.'));
  for(const change of changes){
   const line=node('p'),label=state.catalog.find(row=>row.id===change.id)?.label||change.id;
   line.append(document.createTextNode(label+' / '+change.category+': saved '+(change.saved??'not recorded')+' → installed proposal '+change.proposed+' '));
   const use=node('button','Use installed score in draft',{type:'button',className:'button'});
   use.addEventListener('click',()=>{
    const details=[...root.querySelectorAll('[data-rbl-list]')].find(item=>item.dataset.rblList===change.id);
    const input=[...details.querySelectorAll('[data-score]')].find(item=>item.dataset.score===change.category);
    input.value=String(change.proposed);details.open=true;input.closest('details').open=true;input.focus();changed();
   });line.append(use);target.append(line);
  }
  paragraph(target,'Nothing was saved or applied by this inspection. Review proposed changes before saving the draft.');
 }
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
  await load();if(result.inventory)review(result.inventory);
  feedback('Draft created from installed scores. Existing installation keeps all new lists disabled until reviewed.');
 }));
 $('cs-rbl-review-refresh').addEventListener('click',event=>run(event.currentTarget,async()=>{
  feedback('Inspecting current native rules…');const result=await request('rbl-migration-review');review(result.inventory,result.score_proposals);feedback('Migration inspection complete. Nothing was saved or applied.');
 }));
 $('cs-rbl-key-review').addEventListener('click',event=>run(event.currentTarget,async()=>{
  if(dirty)throw new Error('Save or reload your draft before inspecting installed keys.');
  feedback('Inspecting installed provider keys without DNS requests…');
  const result=await request('rbl-key-review',{revision:state.draft.revision}),target=$('cs-rbl-key-review-result');target.replaceChildren();
  const names={native:'Native SpamAssassin',owned:'ClamShield SpamAssassin',exim:'Native Exim'};
  for(const row of result.providers){
   const section=node('fieldset'),title=row.provider==='spamhaus'?'Spamhaus DQS':'SpamRATS';section.append(node('legend',title));
   paragraph(section,row.state==='not-found'?'No documented installed key found. Enter your authorized key above.':row.state==='conflict'?'Different installed keys found. Enter the intended shared key above; none was selected automatically.':row.state==='already-saved'?'The installed key is already saved in this draft.':'One installed key found. Its value stays private.');
   for(const [scope,ids] of Object.entries(row.sources))paragraph(section,names[scope]+': '+ids.map(id=>state.catalog.find(item=>item.id===id)?.label||id).join(', '));
   if(row.state==='available'){
    const adopt=node('button',row.replaces?'Replace saved key with installed key':'Use installed key in saved draft',{type:'button',className:'button'});
    adopt.addEventListener('click',()=>run(adopt,async()=>{
     if(dirty)throw new Error('Save or reload your draft, then inspect installed keys again.');
     const saved=await request('rbl-key-adopt',{provider:row.provider,review_token:row.token,revision:result.revision,acknowledged:String(row.replaces)});
     state.draft=saved.draft;if(saved.saved)for(const access of Object.values(state.access))access.current=false;
     render();$('cs-rbl-save-status').textContent='Installed provider key saved in the draft. Lists, scores and priority are unchanged. Test access before applying.';
     feedback(saved.saved?'Provider key adopted. Running configuration is unchanged.':'The key is already saved.');
    }));section.append(adopt);
   }
   target.append(section);
  }
  paragraph(target,'Review expires at '+date(result.expires)+'. Adoption changes only the saved draft; it does not test access or activate a provider.');
  feedback('Installed key inspection complete. No key was copied or activated.');
 }));
 $('cs-rbl-diagnostics').addEventListener('click',event=>run(event.currentTarget,async()=>{
  const result=await request('rbl-diagnostics'),target=$('cs-rbl-observations');target.replaceChildren();if(result.error)paragraph(target,result.error);
  for(const [name,rows] of [['Native Exim',result.native],['SpamAssassin',result.spamassassin]]){
   target.append(node('h4',name));for(const row of rows)paragraph(target,row.label+': '+row.state+' · '+date(row.observed||row.observation?.observed));
  }
 }));
})();
