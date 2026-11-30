"""One durable local re-attestation attempt for an already approved RBL profile.

No provider controls, key opt-in, draft application, service restart or automatic
retry after failure/interruption. Only current local bindings are re-proven.
"""
from contextlib import contextmanager
import math
import re
import subprocess
import time
import uuid

from .errors import AccessDenied,ClamShieldError,Conflict
from .rbl_runtime import receipt_binding
from .rbl_settings import RblSettings
from .rbl_transition import RblTransition

FILENAME='rbl-verification.json'
INTERVAL=60
MESSAGES={
 'pending':'Runtime verification is pending; existing choices are retained.',
 'waiting-services':'Runtime verification is waiting for the native mail and spam scanners to finish their transition or become available. No attempt has started.',
 'verified':'The existing applied runtime configuration is verified. Provider access tests are separate.',
 'verification-failed':'Runtime verification failed. Review services and the existing applied configuration before retrying.',
 'interrupted':'Runtime verification was interrupted. No automatic retry was made.',
 'authorization-changed':'Administrator authorization changed. Verification was not published.',
 'profile-changed':'The applied profile changed or was restored. The previous verification request was retired.',
}


def binding(value):return receipt_binding(dict(value,state='review'))


class RblVerification:
    def __init__(self,settings):
        self.settings=settings;self.store=RblSettings(settings);self.controller=RblTransition(settings)

    def read(self):
        with self.store.locked() as directory:value=self.store._read_json(directory,FILENAME)
        if value is None:return None
        if (not isinstance(value,dict) or set(value)!={'owner','schema','token','revision','binding','state','requested','started','finished','reason'} or
                value['owner']!='clamshield' or type(value['schema']) is not int or value['schema']!=1 or
                value['state'] not in ('pending','attesting','complete','review','cancelled') or not isinstance(value['reason'],str) or value['reason'] not in MESSAGES or
                value['reason'] not in {'pending':('pending','waiting-services'),'attesting':('pending',),'complete':('verified',),
                    'review':('verification-failed','interrupted','authorization-changed'),'cancelled':('profile-changed',)}[value['state']] or
                any(not isinstance(value[key],str) or not re.fullmatch(pattern,value[key])
                    for key,pattern in (('token','[a-f0-9]{32}'),('revision','[a-f0-9]{64}'),('binding','[a-f0-9]{64}'))) or
                any(item is not None and (type(item) not in (int,float) or not math.isfinite(item) or not 0<item<=253402300799)
                    for item in (value['requested'],value['started'],value['finished'])) or value['requested'] is None or
                value['state']=='pending' and (value['started'] is not None or value['finished'] is not None) or
                value['state']=='attesting' and (value['started'] is None or value['finished'] is not None) or
                value['state'] in ('complete','review','cancelled') and value['finished'] is None):
            raise ClamShieldError('Invalid private RBL verification state')
        return value

    def save(self,value):
        with self.store.locked() as directory:self.store._write_json(directory,FILENAME,value)

    @staticmethod
    def public(value):
        if value is None:return dict(state='not-requested')
        return {key:value[key] for key in ('token','revision','state','requested','started','finished','reason')}|{'message':MESSAGES[value['reason']]}

    def status(self):return self.public(self.read())

    def request(self,*,force=False):
        with self.store.locked() as directory:applied=self.controller.runtime._read(directory)
        if applied is None or applied['state']!='review':raise Conflict('An existing unverified applied RBL snapshot is required')
        previous=self.read();target=binding(applied)
        if previous and previous['binding']==target and previous['state'] in ('pending','attesting','review') and not force:
            return self.public(previous)
        value=dict(owner='clamshield',schema=1,token=uuid.uuid4().hex,revision=applied['revision'],binding=target,
            state='pending',requested=time.time(),started=None,finished=None,reason='pending')
        self.save(value);return self.public(value)

    @contextmanager
    def control(self):
        from .mail_integration import MailIntegration
        from .spamassassin import SpamAssassinControls
        # No AV engine mutation or restart is performed by re-attestation.
        with self.controller.locked(),MailIntegration(self.settings,None,None).locked(blocking=False),SpamAssassinControls(self.settings).locked(blocking=False):yield

    def ready(self):
        try:return all(row['active'] for row in self.controller.services().values())
        except Conflict:return False

    def _run(self,value,authorize=None):
        value=dict(value,state='attesting',started=time.time(),finished=None,reason='pending');self.save(value)
        try:
            if authorize is not None:authorize()
            transition=self.controller.read()
            with self.store.locked() as directory:applied=self.controller.runtime._read(directory)
            if not transition or transition['state']=='restored' or applied is None or applied['state']=='restored' or binding(applied)!=value['binding']:
                value.update(state='cancelled',finished=time.time(),reason='profile-changed');self.save(value)
                return dict(worked=True,verified=False,cancelled=True,**self.public(value))
            if transition['state']!='active' or transition['phase'] not in ('complete','prepared') or transition.get('pending'):
                raise Conflict('The applied RBL ownership transition changed')
            self.controller.consistent(transition)
            if transition.pop('token',None) is not None:self.controller.save(transition)
            result=self.controller.runtime.reverify(expected_revision=value['revision'],expected_binding=value['binding'],authorize=authorize)
        except (OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError,ClamShieldError) as exc:
            value.update(state='review',finished=time.time(),reason='authorization-changed' if isinstance(exc,AccessDenied) else 'verification-failed')
            self.save(value);return dict(worked=True,verified=False,**self.public(value))
        value.update(state='complete',finished=time.time(),reason='verified');self.save(value)
        return dict(worked=True,verified=result['verified'],**self.public(value))

    def once(self):
        if (self.settings.state/'install-pending.json').exists() or (self.settings.state/'uninstall.json').exists():return None
        value=self.read()
        if value and value['state'] in ('complete','cancelled') and 0<=time.time()-value['finished']<INTERVAL:return None
        try:
            with self.control():
                value=self.read()
                with self.store.locked() as directory:applied=self.controller.runtime._read(directory)
                if value and value['state']=='attesting':
                    value.update(state='review',finished=time.time(),reason='interrupted');self.save(value)
                    return dict(worked=True,verified=False,**self.public(value))
                if value and value['state']=='review' and (applied is None or applied['state']!='active' or binding(applied)==value['binding']):return None
                if not value or value['state'] in ('complete','review','cancelled'):
                    transition=self.controller.read()
                    if not transition or transition['state']!='active' or applied is None or applied['state']=='restored':return None
                    if applied['state']=='active' and self.controller.runtime.status().get('verified'):
                        now=time.time();value=dict(owner='clamshield',schema=1,token=uuid.uuid4().hex,revision=applied['revision'],binding=binding(applied),
                            state='complete',requested=now,started=now,finished=now,reason='verified')
                        self.save(value);return None
                    self.controller.runtime.suspend();self.request();value=self.read()
                if value['state']!='pending':return None
                transition=self.controller.read()
                if (not transition or transition['state']!='active' or transition['phase'] not in ('complete','prepared') or transition.get('pending') or
                        applied is None or applied['state']=='restored' or binding(applied)!=value['binding']):return self._run(value)
                if not self.ready():
                    value['reason']='waiting-services';self.save(value);return None
                return self._run(value)
        except (Conflict,BlockingIOError):
            # A controller currently owns the nonblocking RBL lock. No attempt
            # has started and no previous operation is repeated here.
            return None

    def retry(self,*,token,revision,authorize):
        authorize()
        with self.control():
            value=self.read()
            if value is None or value['token']!=token or value['revision']!=revision:
                raise Conflict('RBL verification request changed; refresh its status')
            if value['state'] in ('pending','attesting'):raise Conflict('RBL verification is pending; refresh its current state')
            with self.store.locked() as directory:applied=self.controller.runtime._read(directory)
            if applied is not None and applied['revision']==revision and applied['state']=='active' and self.controller.runtime.status().get('verified'):
                value.update(state='complete',finished=time.time(),reason='verified');self.save(value)
                return dict(verified=True,unchanged=True,**self.public(value))
            if value['state']!='review' or applied is None or binding(applied)!=value['binding']:
                raise Conflict('The previously applied RBL profile changed; review its current state')
            if not self.ready():raise Conflict(MESSAGES['waiting-services'])
            if applied['state']=='active':self.controller.runtime.suspend()
            self.request(force=True)
            return self._run(self.read(),authorize=authorize)
