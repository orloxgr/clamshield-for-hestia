"""One installer-owned RBL conversion; no user migration or restore workflow.

The native configuration remains the uninstall baseline. An existing saved
selection is never replaced with defaults. Failed conversion is recorded once;
normal mail delivery and a later explicit Save remain available.
"""
import secrets
import fcntl
import os
import subprocess
import time
from .errors import ClamShieldError,Conflict
from .rbl_settings import RblSettings,public,validate_record

FILE='rbl-installation.json'

class RblInstall:
    def __init__(self,settings,*,source=None):self.settings=settings;self.store=RblSettings(settings);self.source=source

    def read(self,directory):
        value=self.store._read_json(directory,FILE)
        if value is not None and (not isinstance(value,dict) or set(value)!={'schema','state','requested','finished','issues'} or
                value['schema']!=1 or type(value['schema']) is not int or value['state'] not in ('pending','attempting','complete','attention') or
                type(value['requested']) not in (int,float) or not 0<value['requested']<=253402300799 or
                not isinstance(value['issues'],dict) or any(key not in ('spamrats','spamhaus','psbl','dnswl','spamcop','mailspike','iadb') or not isinstance(codes,list) or any(code not in ('key','scores') for code in codes) for key,codes in value['issues'].items()) or
                value['finished'] is not None and (type(value['finished']) not in (int,float) or not 0<value['finished']<=253402300799)):
            raise ClamShieldError('Invalid RBL installation state')
        return value

    def register(self):
        from .installation import Installation
        gate=Installation.read(self.settings.state/'install-pending.json')
        if not gate or gate.get('owner')!='clamshield':raise Conflict('RBL conversion requires the root installer')
        with self.store.locked() as directory:
            value=self.read(directory)
            if value is None:
                value=dict(schema=1,state='pending',requested=time.time(),finished=None,issues={})
                self.store._write_json(directory,FILE,value)
        return value

    def status(self):
        with self.store.locked() as directory:return self.read(directory)

    def once(self):
        # Installer and timer can meet immediately after the install gate ends.
        # Observe an in-progress conversion; never reinterpret it as a crash.
        with self.store.locked() as directory:
            fd=os.open('rbl-installation.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600,dir_fd=directory)
        try:
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return None
            return self._once()
        finally:os.close(fd)

    def _once(self):
        if any((self.settings.state/name).exists() for name in ('install-pending.json','uninstall.json')):return None
        value=self.status()
        if value is None or value['state'] in ('complete','attention'):return None
        from .mail_runtime import mode
        if mode(self.settings)!='active':return None
        from .rbl_defaults import RblDefaults
        # Fresh installations retain their existing PSBL-only first-mail setup.
        if RblDefaults(self.settings).status()['state'] in ('waiting-mail','pending','attempting'):return None
        from .rbl_transition import RblTransition
        controller=RblTransition(self.settings,**({'source':self.source} if self.source is not None else {}))
        with controller.locked():
            with self.store.locked() as directory:
                current=self.read(directory)
                if current is None or current['state'] in ('complete','attention'):return None
                interrupted=current['state']=='attempting'
                current.update(state='attention' if interrupted else 'attempting',finished=time.time() if interrupted else None)
                self.store._write_json(directory,FILE,current)
            if interrupted:return dict(worked=True,state='attention')
        state='complete'
        try:
            if not controller.runtime.status().get('verified'):
                if self.store.read() is None:self.import_installed()
                from .rbl_setup import apply
                apply(self.settings,self.store.read()['revision'],**({'source':self.source} if self.source is not None else {}))
        except (ClamShieldError,OSError,ValueError,TypeError,KeyError,subprocess.SubprocessError):state='attention'
        with self.store.locked() as directory:
            current=self.read(directory);current.update(state=state,finished=time.time())
            self.store._write_json(directory,FILE,current)
        return dict(worked=True,state=state)

    def import_installed(self):
        from .rbl_inventory import capture,summarize,proposal
        from .rbl_credentials import discover
        from .rbl_catalog import CATALOG
        from .rbl_policy import CATEGORIES
        raw=capture(self.settings);inventory=summarize(raw['owned']);policy=proposal(inventory,fresh=False)
        discovered=discover(raw);keys={name:next(iter(rows)) for name,rows in discovered.items() if len(rows)==1}
        native=summarize(raw['native'])
        from .rbl_inventory import exim_lists
        exim=exim_lists(raw['exim'])[0]
        incomplete=False;issues={}
        for identifier,row in policy['lists'].items():
            installed=inventory['lists'][identifier]
            selected=any(rule['dns_allowed'] for scope in (inventory,native) for rule in scope['lists'][identifier]['rules']) or any(entry['id']==identifier for entry in exim['entries'])
            # Never guess missing weights/keys, silently enable a new list or
            # suppress an installed check merely to complete the conversion.
            if selected and (set(row['scores'])!=CATEGORIES[identifier] or
                    CATALOG[identifier].keyed and CATALOG[identifier].provider not in keys):
                incomplete=True
                provider=CATALOG[identifier].provider;needed=issues.setdefault(provider,set())
                if set(row['scores'])!=CATEGORIES[identifier]:needed.add('scores')
                if CATALOG[identifier].keyed and provider not in keys:needed.add('key')
                continue
            row['enabled']=selected
        with self.store.locked() as directory:
            if self.store._read(directory) is not None:raise Conflict('RBL settings changed during installation')
            record=validate_record(dict(schema=1,generation=secrets.token_hex(32),policy=policy,keys=keys))
            self.store._write(directory,record)
        if incomplete:
            with self.store.locked() as directory:
                current=self.read(directory)
                if current is not None:
                    current['issues']={key:sorted(codes) for key,codes in issues.items()};self.store._write_json(directory,FILE,current)
            raise ClamShieldError('Some providers need their connection or category scores configured')
