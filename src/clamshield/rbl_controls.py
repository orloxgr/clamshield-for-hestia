"""Administrator-only application operations; no implicit runtime activation."""
from copy import deepcopy
import json
import re
import time

from .errors import AccessDenied,ClamShieldError,Conflict
from .rbl_access import RblAccess
from .rbl_info import catalog,controls,public_zone
from .rbl_inventory import collect,proposal
from .rbl_runtime import RblRuntime
from .rbl_settings import RblSettings
from .rbl_transition import RblTransition

TRANSITIONS=('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure')
from .spamassassin import SpamAssassinControls,DEFAULTS,validate


class RblControls:
    def __init__(self,settings,store,hestia):
        self.settings,self.audit,self.hestia=settings,store,hestia
        self.store=RblSettings(settings);self.runtime=RblRuntime(settings);self.access=RblAccess(settings)

    def authorize(self,context):
        live=self.hestia.authorize(context['actor'],context['owner'])
        if not live['admin'] or live['identity']!=context['identity']:raise AccessDenied('Administrator access required')
        return live

    def legacy(self):
        value=SpamAssassinControls(self.settings).configured(allow_legacy=True)
        policy=value['policy'] if value else DEFAULTS
        result={key:deepcopy(policy[key]) for key in ('rbl_enabled','uribl_enabled','blocked_zones')}
        result['blocked_zones']=[public_zone(zone) for zone in policy['blocked_zones']]
        return dict(policy=result,zones_editable=result['blocked_zones']==policy['blocked_zones'],revision=value['revision'] if value else '')

    def status(self,context):
        self.authorize(context);draft=self.store.read()
        with self.store.locked() as directory:applied=self.runtime._read(directory)
        result=dict(draft=draft,catalog=[row|dict(control_source=controls(row['id'])[2]) for row in catalog()],
            runtime=self.runtime.status(),applied_policy=deepcopy(applied['record']['policy']) if applied and applied['state'] in ('active','review') else None,
            access=self.access.status(draft['revision'] if draft else None),legacy=self.legacy(),
            transition=self.transition_status(context),activation_available=True,
            activation_note='Save changes tests provider connections and applies the saved settings.')
        from .rbl_install import RblInstall
        result['installation']=RblInstall(self.settings).status()
        from .rbl_dns import Resolver,DnsError
        try:result['dns']=dict(servers=[str(row[0]) for row in Resolver.system(timeout=.5,maximum_queries=8).servers],available=True)
        except (DnsError,OSError,ValueError):result['dns']=dict(servers=[],available=False)
        from .rbl_defaults import RblDefaults
        result['initialization']=RblDefaults(self.settings).status()
        self.authorize(context);return result

    def create(self,context):
        self.authorize(context)
        if self.store.read() is not None:return dict(draft=self.store.read(),created=False)
        inventory=collect(self.settings,deadline=time.monotonic()+35);self.authorize(context)
        # Existing installations are never assigned fresh-install defaults by a
        # page visit or update. Installer initialization has its separate path.
        from .rbl_defaults import RblDefaults
        defaults=RblDefaults(self.settings)
        if defaults.fresh():
            initialized=defaults.initialize_draft(proposal(inventory['owned'],fresh=True))
            if not initialized['created']:return initialized
            draft=initialized['draft']
        else:draft=self.store.initialize(proposal(inventory['owned'],fresh=False))
        self.audit.audit(context,'rbl.draft_created','server',{'revision':draft['revision']})
        return dict(draft=draft,inventory=inventory,created=True)

    def preview(self,context):
        self.authorize(context);inventory=collect(self.settings,deadline=time.monotonic()+35)
        saved=self.store.read();candidate=proposal(inventory['owned'],fresh=False);changes=[]
        if saved:
            for identifier,row in candidate['lists'].items():
                for category,score in row['scores'].items():
                    existing=saved['policy']['lists'][identifier]['scores'].get(category)
                    if existing!=score:changes.append(dict(id=identifier,category=category,saved=existing,proposed=score))
        self.authorize(context)
        return dict(inventory=inventory,score_proposals=changes,saved=False,applied=False)

    def save(self,context,policy,revision,credentials):
        self.authorize(context)
        draft=self.store.save(policy,expected_revision=revision,credentials=credentials)
        self.audit.audit(context,'rbl.settings_saved','server',{'revision':draft['revision']})
        return dict(draft=draft,saved=True,applied=False)

    def save_apply(self,context,policy,revision,credentials):
        context=self.administrator(context)
        with RblTransition(self.settings).locked():
            self.authorize(context)
            with self.audit.connection() as db:
                pending=db.execute("SELECT 1 FROM maintenance WHERE action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') AND status IN ('queued','running') LIMIT 1").fetchone()
            if pending:raise Conflict('RBL settings are already being applied. Wait for the result before saving again.')
            with self.store.locked() as directory:previous=self.store._read(directory)
            draft=self.store.save(policy,expected_revision=revision,credentials=credentials)
            with self.store.locked() as directory:current=self.store._read(directory)
            self.access.carry(previous,current)
            self.authorize(context)
            task=self.audit.enqueue_task(context,'rbl-configure',dict(revision=draft['revision']))
        self.audit.audit(context,'rbl.settings_saved','server',dict(revision=draft['revision'],task_id=task))
        return dict(draft=draft,saved=True,queued=True,applied=False,task_id=task)

    def observations(self,context):
        self.authorize(context)
        from .rbl_mail_health import RblMailHealth
        result=dict(catalog=catalog(),mail=RblMailHealth(self.audit,self.hestia).status(context,self.runtime.status().get('revision')))
        self.authorize(context);return result

    def key_review(self,context,revision):
        self.authorize(context)
        from .rbl_credentials import KeyMigration
        return KeyMigration(self.settings).inspect(context,revision=revision,authorize=self.authorize)

    def key_adopt(self,context,provider,token,revision,replace):
        self.authorize(context)
        from .rbl_credentials import KeyMigration
        result=KeyMigration(self.settings).adopt(context,provider=provider,token=token,revision=revision,
            replace=replace,authorize=self.authorize)
        if result['saved']:self.audit.audit(context,'rbl.key_adopted','server',dict(provider=provider,revision=result['draft']['revision']))
        return result

    def test(self,context,identifier,revision,acknowledged):
        self.authorize(context)
        result=self.access.test(identifier,expected_revision=revision,acknowledged=acknowledged)
        self.authorize(context)
        return dict(access=result)

    def diagnostics(self,context):
        self.authorize(context)
        from .native_dnsbl_health import NativeDnsblHealth
        native=NativeDnsblHealth(self.settings).status();sa=SpamAssassinControls(self.settings).status()
        self.authorize(context)
        return dict(native=native,spamassassin=sa.get('dns_observations',[]),error=sa.get('error') or sa.get('dns_observations_error'))

    def save_legacy(self,context,policy,revision):
        context=self.authorize(context)
        if self.runtime.required():raise ClamShieldError('Restore the new RBL setup before changing legacy DNS settings')
        if not isinstance(policy,dict) or set(policy)!={'rbl_enabled','uribl_enabled','blocked_zones'}:raise ClamShieldError('Invalid legacy DNS settings')
        manager=SpamAssassinControls(self.settings);current=manager.configured(allow_legacy=True)
        if revision!=(current['revision'] if current else ''):raise Conflict('SpamAssassin settings changed; reload before saving DNS settings')
        self.legacy_policy(current,policy)
        task_context=self.hestia.authorize(context['actor'],context['actor'])
        task=self.audit.enqueue_task(task_context,'rbl-legacy-save',{'policy':policy,'revision':revision})
        self.audit.audit(context,'spamassassin.queued','server',{'task_id':task})
        return dict(task_id=task,queued=True,applied=False)

    @staticmethod
    def legacy_policy(current,policy):
        if policy['blocked_zones'] is not None and (not isinstance(policy['blocked_zones'],list) or
                any(not isinstance(zone,str) or public_zone(zone)!=zone for zone in policy['blocked_zones'])):
            raise ClamShieldError('Put provider keys in the shared key fields; existing private restrictions are preserved')
        incoming=dict(policy)
        if incoming['blocked_zones'] is None:incoming['blocked_zones']=deepcopy((current['policy'] if current else DEFAULTS)['blocked_zones'])
        return validate(dict(current['policy'] if current else DEFAULTS,**incoming))

    def apply_legacy(self,context,policy,revision):
        self.authorize(context)
        if self.runtime.required():raise ClamShieldError('The new RBL transition prevents applying legacy DNS settings')
        manager=SpamAssassinControls(self.settings);current=manager.configured(allow_legacy=True)
        if revision!=(current['revision'] if current else ''):raise Conflict('SpamAssassin settings changed after queuing; reload and save again')
        return manager.apply(self.legacy_policy(current,policy),expected_revision=revision)

    def administrator(self,context):
        self.authorize(context)
        live=self.hestia.authorize(context['actor'],context['actor'])
        if not live['admin']:raise AccessDenied('Administrator access required')
        return live

    @staticmethod
    def reviewer(context):return dict(actor=context['actor'],identity=context['identity'])

    def transition_status(self,context):
        context=self.administrator(context)
        with self.audit.connection() as db:
            pending=db.execute("SELECT 1 FROM maintenance WHERE action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') AND status IN ('queued','running') LIMIT 1").fetchone()
            row=db.execute("SELECT id,action,status,error,result FROM maintenance WHERE owner=? AND identity=? AND action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') ORDER BY created DESC,id DESC LIMIT 1",self.audit.scope(context)).fetchone()
        latest=dict(row) if row else None
        if latest:latest['result']=json.loads(latest['result']) if latest['result'] else None
        review=self.review(context)
        from .rbl_verification import RblVerification
        verification=RblVerification(self.settings).status()
        self.authorize(context)
        return dict(pending=bool(pending),latest=latest,review=review,verification=verification)

    def review(self,context):
        """Only validated key-free projections leave the private journal."""
        from .rbl_native import NativePolicy
        from .rbl_runtime import replays,uri_plans
        value=RblTransition(self.settings).read()
        if (not value or value['phase']!='prepared' or value['state'] not in ('prepared','active') or
                value.get('reviewer')!=self.reviewer(context)):return None
        draft=self.store.read();plan=value['plan'];token=value.get('token')
        if not draft or draft['revision']!=plan['revision']:return None
        if token is None:return None
        if not isinstance(token,str) or not re.fullmatch('[a-f0-9]{32}',token):raise Conflict('Invalid RBL review token')
        replay=replays(plan.get('replay'));uri=uri_plans(plan.get('uri'))
        if replay is None or uri is None:raise Conflict('Prepare a current RBL review before applying')
        result=dict(review_token=token,revision=draft['revision'],policy=draft['policy'],
            native_policy=NativePolicy(plan['native_policy']).plan,
            replay={scope:row.plan for scope,row in replay.items()},uri={scope:row.plan for scope,row in uri.items()})
        if len(json.dumps(result,allow_nan=False).encode())>196608:raise Conflict('RBL review exceeds the presentation limit')
        return result

    def queue_transition(self,context,action,revision=None,token=None,acknowledged=False):
        context=self.administrator(context)
        if action not in TRANSITIONS or action=='rbl-restore':raise ClamShieldError('Save the intended RBL settings; previous settings cannot be restored')
        if action not in ('rbl-restore','rbl-reverify'):self.store.snapshot(expected_revision=revision)
        if action=='rbl-reverify':
            from .rbl_verification import RblVerification
            verification=RblVerification(self.settings).status()
            if verification.get('token')!=token or verification.get('revision')!=revision or verification['state']!='review':
                raise Conflict('Refresh the stopped runtime verification before retrying')
        if action=='rbl-apply':
            if acknowledged is not True:raise ClamShieldError('Review and acknowledge the proposed RBL setup before applying')
            reviewed=self.review(context)
            if not reviewed or token!=reviewed['review_token'] or revision!=reviewed['revision']:
                raise Conflict('Prepare and review the current RBL setup before applying')
        payload={} if action=='rbl-restore' else dict(revision=revision)
        if action in ('rbl-apply','rbl-reverify'):payload['review_token']=token
        with RblTransition(self.settings).locked():
            self.authorize(context)
            with self.audit.connection() as db:
                pending=db.execute("SELECT 1 FROM maintenance WHERE action IN ('rbl-prepare','rbl-apply','rbl-restore','rbl-reverify','rbl-configure') AND status IN ('queued','running') LIMIT 1").fetchone()
            if pending:raise Conflict('An RBL operation is already queued or running; refresh its status')
            task=self.audit.enqueue_task(context,action,payload)
        return dict(task_id=task,queued=True,applied=False)

    def run_transition(self,context,action,payload):
        # Maintenance supplies its original, generation-bound account context.
        self.authorize(context)
        if context['actor']!=context['owner']:raise AccessDenied('RBL jobs require the administrator account scope')
        controller=RblTransition(self.settings);authorize=lambda:self.authorize(context)
        if action=='rbl-configure':
            from .rbl_setup import apply
            return apply(self.settings,payload['revision'],authorize=authorize,reviewer=self.reviewer(context))
        if action=='rbl-prepare':
            controller.prepare(expected_revision=payload['revision'],reviewer=self.reviewer(context))
            authorize();review=self.review(context)
            if review is None:raise Conflict('RBL review changed during preparation; inspect the current status')
            return dict(prepared=True,revision=review['revision'],applied=False)
        if action=='rbl-apply':
            result=controller.apply(expected_revision=payload['revision'],review_token=payload['review_token'],
                reviewer=self.reviewer(context),authorize=authorize)
            return {key:result[key] for key in ('state','verified','revision','applied_at','unchanged') if key in result}
        if action=='rbl-restore':return controller.restore(authorize=authorize)
        if action=='rbl-reverify':
            from .rbl_verification import RblVerification
            result=RblVerification(self.settings).retry(token=payload['review_token'],revision=payload['revision'],authorize=authorize)
            if not result.get('verified'):raise ClamShieldError(result['message'])
            return result
        raise ClamShieldError('Unsupported RBL transition')
