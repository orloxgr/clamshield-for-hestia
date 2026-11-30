"""One first-mail PSBL setup for genuinely new installations only.

An existing installation/draft is never opted in. Failure or interruption stops
automatic attempts. Manual changes and explicit RBL operations supersede defaults.
Provider access and the actual owned transition still need their normal proofs.
"""
import math
import re
import secrets
import subprocess
import time

from .errors import ClamShieldError,Conflict
from .rbl_settings import RblSettings,public,validate_record
from .rbl_transition import RblTransition

FILE='rbl-initialization.json'
MESSAGES={
 'new-installation':'New installation: PSBL alone will be prepared and access-tested when mail integration is ready. Other lists stay disabled.',
 'legacy-preserved':'Existing installation: saved RBL choices are retained. Legacy native handling changes only with an explicit Apply new RBL setup.',
 'setup-applied':'New-installation PSBL setup was applied and verified. Later updates do not reset saved choices.',
 'setup-failed':'New-installation RBL setup stopped. Review Settings / RBLs; no automatic retry will be made. Mail integration remains enabled.',
 'interrupted':'New-installation RBL setup was interrupted. Review its transition; no automatic retry will be made.',
 'choices-changed':'Manual choices or an RBL operation superseded the new-installation defaults. Use explicit review and Apply.',
}
PAIRS={'waiting-mail':('new-installation',),'pending':('new-installation',),'attempting':('new-installation',),
       'legacy':('legacy-preserved',),'complete':('setup-applied',),'review':('setup-failed','interrupted'),
       'cancelled':('choices-changed',)}


class RblDefaults:
    def __init__(self,settings):
        self.settings=settings;self.store=RblSettings(settings);self.controller=RblTransition(settings)

    def read(self,directory):
        value=self.store._read_json(directory,FILE)
        if value is None:return None
        if (set(value)!={'owner','schema','state','revision','requested','started','finished','reason'} or value['owner']!='clamshield' or
                type(value['schema']) is not int or value['schema']!=1 or not isinstance(value['state'],str) or value['state'] not in PAIRS or
                not isinstance(value['reason'],str) or value['reason'] not in PAIRS[value['state']] or
                value['revision'] is not None and (not isinstance(value['revision'],str) or not re.fullmatch('[a-f0-9]{64}',value['revision'])) or
                any(item is not None and (type(item) not in (int,float) or not math.isfinite(item) or not 0<item<=253402300799)
                    for item in (value['requested'],value['started'],value['finished'])) or value['requested'] is None or
                value['state'] in ('waiting-mail','pending','legacy') and (value['started'] is not None or value['finished'] is not None) or
                value['state']=='attempting' and (value['started'] is None or value['finished'] is not None) or
                value['state'] in ('complete','review','cancelled') and value['finished'] is None or
                value['state']=='pending' and value['revision'] is None):
            raise ClamShieldError('Invalid private RBL initialization record')
        return value

    @staticmethod
    def public(value):
        if value is None:return dict(state='not-recorded')
        return dict(value,**{'message':MESSAGES[value['reason']]})

    def status(self):
        with self.store.locked() as directory:return self.public(self.read(directory))

    def initialize(self,*,existing):
        if type(existing) is not bool:raise ClamShieldError('Invalid RBL installation classification')
        from .installation import Installation
        gate=Installation.read(self.settings.state/'install-pending.json')
        if not gate or gate.get('owner')!='clamshield' or gate.get('schema')!=1:
            raise Conflict('RBL defaults require the root installation gate')
        with self.controller.locked():
            required=self.controller.runtime.required()
            with self.store.locked() as directory:return self._initialize(directory,existing or required)

    def _initialize(self,directory,existing):
        previous=self.read(directory)
        if previous is not None:return self.public(previous)
        # Retained choices/history never become a new installation merely
        # because its code pointer was removed or its draft file is absent.
        existing=existing or self.store._read(directory) is not None
        value=dict(owner='clamshield',schema=1,state='legacy' if existing else 'waiting-mail',revision=None,
            requested=time.time(),started=None,finished=None,reason='legacy-preserved' if existing else 'new-installation')
        self.store._write_json(directory,FILE,value);return self.public(value)

    def fresh(self):
        with self.store.locked() as directory:value=self.read(directory)
        return value is not None and value['state']=='waiting-mail' and value['revision'] is None

    def initialize_draft(self,policy):
        with self.store.locked() as directory:
            value=self.read(directory)
            if value is None or value['state'] not in ('waiting-mail','attempting') or value['revision'] is not None:
                raise Conflict('New-installation RBL defaults were superseded')
            record=self.store._read(directory)
            if record is not None:return dict(created=False,draft=public(record))
            record=validate_record(dict(schema=1,generation=secrets.token_hex(32),policy=policy,keys={}))
            self.store._write(directory,record);result=public(record);value.update(revision=result['revision'])
            if value['state']=='waiting-mail':value['state']='pending'
            self.store._write_json(directory,FILE,value)
            return dict(created=True,draft=result)

    def finish(self,value,state,reason):
        with self.store.locked() as directory:
            current=self.read(directory)
            if current is None or current['requested']!=value['requested']:raise Conflict('RBL initialization changed')
            current.update(state=state,reason=reason,finished=time.time());self.store._write_json(directory,FILE,current)
        return dict(worked=True,**self.public(current))

    def once(self,*,manual_pending=False):
        if (self.settings.state/'install-pending.json').exists() or (self.settings.state/'uninstall.json').exists():return None
        from .mail_runtime import mode
        from .rbl_inventory import collect,proposal
        from .rbl_access import RblAccess
        with self.store.locked() as directory:value=self.read(directory)
        if value is None or value['state'] in ('legacy','complete','review','cancelled'):return None
        with self.controller.locked():
            with self.store.locked() as directory:
                value=self.read(directory);record=self.store._read(directory)
            if value['state']=='attempting':return self.finish(value,'review','interrupted')
            if (manual_pending or self.controller.read() is not None or self.controller.runtime.required() or
                    record is not None and public(record)['revision']!=value['revision']):
                return self.finish(value,'cancelled','choices-changed')
            if mode(self.settings)!='active':return None
            try:ready=all(row['active'] for row in self.controller.services().values())
            except Conflict:return None
            if not ready:return None
            value.update(state='attempting',started=time.time())
            with self.store.locked() as directory:self.store._write_json(directory,FILE,value)
        try:
            if record is None:
                inventory=collect(self.settings);policy=proposal(inventory['owned'],fresh=True)
                initialized=self.initialize_draft(policy)
                if not initialized['created']:return self.finish(value,'cancelled','choices-changed')
                created=initialized['draft'];value['revision']=created['revision']
            else:created=public(record)
            # A user-created profile must still be the exact initialized preset;
            # no key or list other than public PSBL can be opted into here.
            with self.store.locked() as directory:record=self.store._read(directory)
            if (record is None or public(record)['revision']!=created['revision'] or record['keys'] or
                    [name for name,row in record['policy']['lists'].items() if row['enabled']]!=['psbl']):
                return self.finish(value,'cancelled','choices-changed')
            tested=RblAccess(self.settings).test('psbl',expected_revision=created['revision'],acknowledged=True)
            if tested['state']!='passed':raise ClamShieldError('New-installation PSBL access controls failed')
            prepared=self.controller.prepare(expected_revision=created['revision'])
            applied=self.controller.apply(expected_revision=created['revision'],review_token=prepared['review_token'])
            if not applied.get('verified'):raise ClamShieldError('New-installation RBL runtime was not verified')
        except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,ClamShieldError):
            return self.finish(value,'review','setup-failed')
        return self.finish(value,'complete','setup-applied')
