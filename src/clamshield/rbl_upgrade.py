"""Root-installer handover of owned RBL producer bytes, never of a saved draft.

The installation gate must remain held through the later mail refresh. Its native
startup regenerates the policy; maintenance re-attests after installation ends.
No failed/uncertain service action is automatically replayed by another install.
"""
import hashlib
import os
from pathlib import Path
import pwd

from .errors import Conflict,EngineError
from .mail_adapter import trusted
from .rbl_inventory import inspect
from .rbl_native import NativePolicy
from .rbl_runtime import replays,require_capacity,uri_plans
from .rbl_sa import render,verify
from .rbl_transition import RblTransition


class RblUpgrade:
    def __init__(self,settings,source):
        self.settings=settings;self.controller=RblTransition(settings,source=Path(source))

    def gate(self):
        from .installation import Installation
        pending=Installation.read(self.settings.state/'install-pending.json')
        if not pending or pending.get('owner')!='clamshield' or pending.get('schema')!=1:
            raise Conflict('RBL code handover requires the root installation gate')

    def producer(self):
        path=self.controller.source;info=trusted(path)
        if info.st_size>65536:raise EngineError('RBL producer exceeds its limit')
        fields=('st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_uid','st_gid','st_mode','st_nlink')
        expected=tuple(getattr(info,name) for name in fields)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            opened=os.fstat(fd)
            if tuple(getattr(opened,name) for name in fields)!=expected:
                raise Conflict('RBL producer changed while opening it')
            with os.fdopen(fd,'rb',closefd=False) as stream:source=stream.read(65537)
        finally:os.close(fd)
        current=trusted(path)
        if len(source)!=info.st_size or tuple(getattr(current,name) for name in fields)!=expected:
            raise Conflict('RBL producer changed during its bounded read')
        if not source.startswith(b'# Managed by clamshield.'):
            raise Conflict('The new RBL producer has no ownership marker')
        return source

    def run(self):
        self.gate();controller=self.controller
        with controller.control():
            self.gate();value=controller.read()
            if value is None or value['state']=='restored':
                if controller.runtime.required():raise Conflict('Untracked RBL files prevent code handover')
                return dict(changed=False,retained=False)
            if value['state'] not in ('active','prepared') or value['phase'] not in ('complete','prepared') or value.get('pending'):
                raise Conflict('Review the stopped RBL transition before updating its producer; no service action was repeated')
            controller.consistent(value)
            with controller.store.locked() as directory:
                prior=controller.runtime._read(directory);draft=controller.store._read(directory)
            if value['state']=='prepared':
                if prior is not None and prior['state']!='restored':raise Conflict('Prepared RBL review cannot replace applied choices')
                if value.pop('token',None) is not None:controller.save(value)
                return dict(changed=False,retained=False)
            if prior is None or prior['state'] not in ('active','review') or not {'replay','native_policy','uri'}<=set(prior):
                raise Conflict('A complete previously applied RBL recipe is required for code handover')
            # The current targets must be the exact bytes authorized by the last
            # completed ownership transaction. The old runtime may already be
            # unverified after a service restart; it must never become clean here.
            if any(value['expected'][str(path)] is None for path in (controller.config,controller.plugin)):
                raise Conflict('Applied RBL producer/configuration is missing')
            source=self.producer();producer=hashlib.sha256(source).hexdigest()
            plans=replays(prior['replay']);uri=uri_plans(prior['uri'])
            preview,zones,_digest=controller.runtime.native_lists()
            if sorted(zones)!=sorted(prior['zones']) or NativePolicy.from_inventory(preview).plan!=prior['native_policy']:
                raise Conflict('Native RBL conditions changed; review before code handover')
            from .spamassassin import SpamAssassinControls
            raw={'native':inspect('native'),'owned':inspect('owned',path=SpamAssassinControls(self.settings).active)}
            for scope,catalog in raw.items():
                verify(catalog['dns_query_blocked']);controller.runtime.validate_frozen(catalog,plans[scope],uri[scope])
            requests={plan.digest:plan.request for plan in plans.values()}
            content=render({**raw['native']['dns_query_blocked'],**raw['owned']['dns_query_blocked']},
                revision=prior['revision'],plugin=str(controller.plugin),replay=list(requests.values()))
            require_capacity(prior['record'],prior['zones'],replay=prior['replay'],native_policy=prior['native_policy'],uri=prior['uri'])
            if len(content.encode())>65536:raise EngineError('Frozen RBL configuration exceeds its limit')
            changed=(value['expected'][str(controller.plugin)]['sha256']!=producer or
                value['expected'][str(controller.config)]['sha256']!=hashlib.sha256(content.encode()).hexdigest())
            services=controller.services() if changed else None
            if services is not None and not all(row['active'] for row in services.values()):
                raise Conflict('Inspect stopped mail/scanner services before RBL code handover')
            with controller.store.locked() as directory:
                if controller.runtime._read(directory)!=prior or controller.store._read(directory)!=draft:
                    raise Conflict('RBL selection changed during code handover preparation')
            controller.consistent(value);controller.runtime.suspend()
            value.pop('token',None)
            if changed:
                value.update(state='applying',action='upgrade',phase='prepared');controller.save(value)
                try:
                    if self.producer()!=source:raise Conflict('RBL producer changed before publication')
                    controller.phase(value,'write-plugin');controller.put(value,controller.plugin,source,0o644,0)
                    controller.phase(value,'write-config');controller.put(value,controller.config,content,0o640,pwd.getpwnam('debian-spamd').pw_gid)
                    for scope in ('native','owned'):
                        current=inspect(scope,**({'path':SpamAssassinControls(self.settings).active} if scope=='owned' else {}))
                        verify(current['dns_query_blocked']);controller.runtime.validate_frozen(current,plans[scope],uri[scope])
                    for kind in ('native','owned'):controller.restart(value,kind,services[kind])
                    value.update(state='active',phase='complete');controller.save(value)
                except Exception as exc:controller.failed(value,exc);raise
            else:controller.save(value)
            from .rbl_verification import RblVerification
            verification=RblVerification(self.settings);verification.controller=controller
            verification.request()
            return dict(changed=changed,retained=True,revision=prior['revision'],verification_required=True)
