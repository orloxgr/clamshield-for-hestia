"""Preserve the frozen applied recipe during owned native ACL regeneration.

This publishes no new provider choice and does not attest restarted services.
Only controlled policy-file mutations are adopted; runtime proof becomes review.
"""
from contextlib import contextmanager

from .errors import Conflict
from .rbl_runtime import zones_checked
from .rbl_transition import RblTransition


class RblStartup:
    def __init__(self,settings):
        self.controller=RblTransition(settings);self.value=None;self.applied=None

    @contextmanager
    def guarded(self):
        controller=self.controller;initial=controller.read()
        if initial is None or initial['state']=='restored':
            if controller.runtime.required():raise Conflict('Untracked RBL state prevents native policy regeneration')
            yield None;return
        with controller.locked():
            value=controller.read()
            if not value or value['state'] not in ('active','prepared') or value['phase'] not in ('complete','prepared') or value.get('pending'):
                raise Conflict('Resolve the interrupted RBL transition before native policy regeneration')
            with controller.store.locked() as directory:applied=controller.runtime._read(directory)
            if value['state']=='active':
                if applied is None or applied['state'] not in ('active','review'):
                    raise Conflict('The applied RBL recipe is unavailable for native policy regeneration')
                self.options=dict(rbl_zones=zones_checked(applied['zones']),rbl_revision=applied['revision'])
            else:
                if applied is not None and applied['state']!='restored':
                    raise Conflict('A prepared draft cannot replace the applied RBL recipe')
                self.options=dict(rbl_zones=[],rbl_revision=None)
            actual=controller.files();policy=str(controller.policy)
            if any(actual[name]!=expected for name,expected in value['expected'].items() if name!=policy):
                raise Conflict('Owned RBL scanner files changed before native policy regeneration')
            if actual[policy] is not None and actual[policy]!=value['expected'][policy]:
                raise Conflict('Foreign native policy changes are preserved during RBL regeneration')
            # RuntimeDirectory may have been cleared by the owned native unit.
            # Scanner files and the private ownership receipt must still match.
            self.value,self.applied=value,applied
            controller.runtime.suspend()
            invalidated=value.pop('token',None) is not None
            if actual[policy] is None and value['expected'][policy] is not None:
                value['expected'][policy]=None;invalidated=True
            if invalidated:controller.save(value)
            yield self

    def publish(self,content,permissions,group):
        self.controller.put(self.value,self.controller.policy,content,permissions,group)

    def clear(self):
        self.controller.put(self.value,self.controller.policy,None,0o640,0)

    def result(self):
        return dict(rbl_revision=self.options['rbl_revision'],rbl_verification_required=self.applied is not None and self.applied['state']!='restored')

    def request_verification(self):
        if self.applied is None or self.applied['state']=='restored':return None
        from .rbl_verification import RblVerification
        verification=RblVerification(self.controller.settings);verification.controller=self.controller
        return verification.request()
