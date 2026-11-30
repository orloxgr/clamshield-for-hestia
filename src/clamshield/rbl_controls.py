"""Administrator-only application operations; no implicit runtime activation."""
from copy import deepcopy
import time

from .errors import AccessDenied,ClamShieldError,Conflict
from .rbl_access import RblAccess
from .rbl_info import catalog,controls,public_zone
from .rbl_inventory import collect,proposal
from .rbl_runtime import RblRuntime
from .rbl_settings import RblSettings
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
            runtime=self.runtime.status(),applied_policy=deepcopy(applied['record']['policy']) if applied and applied['state']=='active' else None,
            access=self.access.status(draft['revision'] if draft else None),legacy=self.legacy(),
            activation_available=False,activation_note='Activation of the new RBL setup is not available in this version. Existing mail settings remain active.')
        self.authorize(context);return result

    def create(self,context):
        self.authorize(context)
        if self.store.read() is not None:return dict(draft=self.store.read(),created=False)
        inventory=collect(self.settings,deadline=time.monotonic()+35);self.authorize(context)
        # Existing installations are never assigned fresh-install defaults by a
        # page visit or update. Installer initialization has its separate path.
        draft=self.store.initialize(proposal(inventory['owned'],fresh=False))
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
