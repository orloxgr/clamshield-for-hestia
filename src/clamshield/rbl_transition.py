"""Owned RBL file/service transaction; no vendor patch or automatic retry.

Internal controller only. Public authorization, provider-access gates and normal
mail/update/removal wiring must invoke it through the root application. Preparing
a review never applies settings. Runtime proof is separate from file ownership.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import os
from pathlib import Path
import pwd
import re
import stat
import subprocess
import tempfile
import time
import uuid

from .atomic import sync_directory
from .errors import AccessDenied,Conflict,EngineError
from .mail_adapter import bounded,sha,trusted
from .mail_runtime import fingerprint,mode,library_path
from .quarantine import rename_noreplace
from .rbl_inventory import collect,inspect
from .rbl_runtime import CONFIG,PLUGIN,SOURCE,RblRuntime,replays,require_capacity,uri_plans
from .rbl_sa import render,verify
from .rbl_settings import RblSettings,public
from .rbl_access import RblAccess
from .rbl_meta_replay import Replay
from .rbl_native import NativePolicy
from .rbl_uri_rules import UriRules
from . import native_acl_runtime as acl

FILENAME='rbl-transition.json'


class RblTransition:
    def __init__(self,settings,*,config=CONFIG,plugin=PLUGIN,source=SOURCE,policy=None):
        self.settings=settings;self.store=RblSettings(settings)
        self.config,self.plugin,self.source=Path(config),Path(plugin),Path(source)
        self.policy=Path(policy) if policy is not None else acl.POLICY
        self.paths=(self.plugin,self.config,self.policy)
        self.runtime=RblRuntime(settings,config=self.config,plugin=self.plugin,source=self.source)

    @contextmanager
    def locked(self):
        self.settings.prepare()
        path=self.settings.state/'rbl-transition.lock'
        fd=os.open(path,os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
        try:
            self.store._trusted(os.fstat(fd));fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
        except BlockingIOError:raise Conflict('Another RBL transition is running') from None
        finally:os.close(fd)

    @staticmethod
    def snapshot(path):
        if not path.exists() and not path.is_symlink():return None
        trusted(path)
        if path.stat().st_size>8*1024**2:raise EngineError('RBL transition file exceeds its limit')
        before=fingerprint(path);digest=sha(path)
        if fingerprint(path)!=before:raise Conflict('RBL transition file changed while inspected')
        return dict(sha256=digest,fingerprint=before)

    def files(self):return {str(path):self.snapshot(path) for path in self.paths}

    def read(self):
        with self.store.locked() as directory:value=self.store._read_json(directory,FILENAME)
        if value is None:return None
        if (not isinstance(value,dict) or value.get('owner')!='clamshield' or type(value.get('schema')) is not int or value.get('schema')!=1 or
                value.get('state') not in ('prepared','applying','active','removing','review','restored') or
                not isinstance(value.get('expected'),dict) or set(value['expected'])!={str(path) for path in self.paths} or
                not isinstance(value.get('phase'),str) or value.get('phase') not in {'prepared','write-plugin','write-config','write-policy','native-restart-intent',
                    'native-restarted','owned-restart-intent','owned-restarted','exim-reload-intent','exim-reloaded','verifying','complete'} or
                value.get('action') not in (None,'apply','restore','upgrade')):
            raise EngineError('Invalid RBL ownership receipt')
        for item in value['expected'].values():
            if item is None:continue
            if (not isinstance(item,dict) or set(item)!={'sha256','fingerprint'} or
                    not isinstance(item['sha256'],str) or not re.fullmatch(r'[a-f0-9]{64}',item['sha256']) or
                    not isinstance(item['fingerprint'],dict) or
                    set(item['fingerprint'])!={'st_dev','st_ino','st_size','st_mtime_ns','st_ctime_ns','st_uid','st_gid','st_mode','st_nlink'} or
                    any(type(number) is not int or number<0 for number in item['fingerprint'].values())):
                raise EngineError('Invalid RBL file ownership identity')
            info=item['fingerprint']
            if info['st_uid']!=0 or info['st_nlink']!=1 or not stat.S_ISREG(info['st_mode']) or info['st_mode']&0o022:
                raise EngineError('Untrusted RBL file ownership identity')
        baseline=value.get('baseline_policy')
        if (not isinstance(baseline,dict) or set(baseline)!={'mode','gid'} or
                any(type(number) is not int or number<0 for number in baseline.values()) or
                baseline['mode']>0o777 or baseline['mode']&0o022 or baseline['gid']>0xffffffff):
            raise EngineError('Invalid native policy restoration permissions')
        if 'reviewer' in value:self.reviewer(value['reviewer'])
        return value

    @staticmethod
    def reviewer(value):
        if value is None:return None
        if (not isinstance(value,dict) or set(value)!={'actor','identity'} or
                any(not isinstance(item,str) or not 1<=len(item)<=256 or any(ord(char)<32 or ord(char)==127 for char in item) for item in value.values())):
            raise EngineError('Invalid RBL review administrator binding')
        return dict(value)

    def save(self,value):
        with self.store.locked() as directory:self.store._write_json(directory,FILENAME,value)

    def phase(self,value,phase):value['phase']=phase;self.save(value)

    def consistent(self,value):
        if self.files()!=value['expected']:raise Conflict('RBL-owned files changed; administrator edits are preserved')

    @staticmethod
    def same(item,expected):
        return (isinstance(item,dict) and isinstance(expected,dict) and item.get('sha256')==expected.get('sha256') and
            {key:number for key,number in item.get('fingerprint',{}).items() if key!='st_ctime_ns'}==
            {key:number for key,number in expected.get('fingerprint',{}).items() if key!='st_ctime_ns'})

    def capture(self,value,path,parent_fd):
        """Atomically preserve the exact displaced entry before validating it."""
        pending=value['pending'];name=pending['capture'];before=value['expected'][str(path)]
        if before is None:return
        rename_noreplace(parent_fd,path.name,parent_fd,name);os.fsync(parent_fd)
        try:
            if not self.same(self.snapshot(path.parent/name),before):raise Conflict('RBL target changed during capture')
        except Exception:
            # Return an unknown entry only into an empty original name. A new
            # administrator entry at that name is never overwritten.
            try:rename_noreplace(parent_fd,name,parent_fd,path.name);os.fsync(parent_fd)
            except OSError:pass
            raise

    def clean_capture(self,value,path):
        pending=value['pending'];capture=path.parent/pending['capture']
        actual=self.snapshot(capture)
        if actual is not None:
            if not self.same(actual,pending['before']):raise Conflict('Captured RBL file changed; retained for review')
            capture.unlink();sync_directory(capture.parent)

    def put(self,value,path,content,permissions,group):
        """Record the exact candidate inode before publishing an atomic replace."""
        if path not in self.paths:raise EngineError('Unknown RBL mutation target')
        self.consistent(value)
        for parent in reversed(path.parents):trusted(parent,directory=True)
        if content is None:
            if value['expected'][str(path)] is None:return
            value['pending']=dict(target=str(path),operation='delete',before=value['expected'][str(path)],capture='.clamshield-rbl-'+uuid.uuid4().hex)
            self.save(value);self.consistent(value)
            parent_fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:self.capture(value,path,parent_fd)
            finally:os.close(parent_fd)
            self.clean_capture(value,path)
        else:
            data=content if isinstance(content,bytes) else content.encode()
            if len(data)>8*1024**2:raise EngineError('RBL candidate exceeds its limit')
            fd,temporary=tempfile.mkstemp(prefix='.clamshield-rbl-',dir=path.parent)
            temporary=Path(temporary)
            try:
                os.fchown(fd,0,group);os.fchmod(fd,permissions)
                if path==self.config:
                    from .rbl_file_access import allow_reader
                    allow_reader(fd,pwd.getpwnam('debian-spamd').pw_uid,preload_uid=pwd.getpwnam('nobody').pw_uid)
                with os.fdopen(fd,'wb',closefd=False) as stream:stream.write(data);stream.flush();os.fsync(fd)
                identity=self.snapshot(temporary)
                value['pending']=dict(target=str(path),operation='write',temporary=temporary.name,identity=identity,
                    before=value['expected'][str(path)],capture='.clamshield-rbl-'+uuid.uuid4().hex)
                self.save(value);self.consistent(value)
                parent_fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:
                    expected=path.parent.stat();actual=os.fstat(parent_fd)
                    if (expected.st_dev,expected.st_ino)!=(actual.st_dev,actual.st_ino):raise Conflict('RBL parent directory changed')
                    self.capture(value,path,parent_fd)
                    rename_noreplace(parent_fd,temporary.name,parent_fd,path.name);os.fsync(parent_fd)
                finally:os.close(parent_fd)
                self.clean_capture(value,path)
            finally:
                try:
                    if temporary.exists():
                        # A failed operation may not erase a replaced foreign file.
                        if 'identity' in locals():owned=self.snapshot(temporary)==identity
                        else:
                            current=os.fstat(fd);actual=temporary.lstat()
                            owned=(stat.S_ISREG(actual.st_mode) and actual.st_nlink==1 and
                                (current.st_dev,current.st_ino)==(actual.st_dev,actual.st_ino) and
                                current.st_size<=len(data) and os.pread(fd,current.st_size+1,0)==data[:current.st_size])
                        if owned:temporary.unlink();sync_directory(temporary.parent)
                finally:os.close(fd)
        value['expected'][str(path)]=self.snapshot(path)
        value.pop('pending',None);self.save(value)

    def reconcile_pending(self,value):
        """Observe a stopped write/delete; never repeat its mutation or restart."""
        pending=value.get('pending')
        if not pending:return
        if not isinstance(pending,dict) or not isinstance(pending.get('target'),str) or pending.get('target') not in value['expected']:
            raise EngineError('Invalid RBL pending operation')
        target=Path(pending['target']);actual=self.snapshot(target)
        if (pending.get('before')!=value['expected'][str(target)] or
                not isinstance(pending.get('capture'),str) or not re.fullmatch(r'\.clamshield-rbl-[A-Za-z0-9_-]{1,100}',pending['capture'])):
            raise EngineError('Invalid RBL capture intent')
        captured=self.snapshot(target.parent/pending['capture'])
        if captured is not None and not self.same(captured,pending['before']):raise Conflict('Captured RBL entry requires manual review')
        if pending.get('operation')=='delete' and set(pending)=={'target','operation','before','capture'}:
            if actual is not None and not self.same(actual,pending['before']):raise Conflict('RBL removal target changed after interruption')
            self.clean_capture(value,target)
        elif pending.get('operation')=='write' and set(pending)=={'target','operation','temporary','identity','before','capture'}:
            if not isinstance(pending['temporary'],str) or not re.fullmatch(r'\.clamshield-rbl-[A-Za-z0-9_-]{1,100}',pending['temporary']):raise EngineError('Invalid RBL temporary identity')
            intended=pending['identity']
            # Rename may change ctime. Device/inode, all other metadata and
            # content must still match the pre-publication candidate identity.
            temporary=target.parent/pending['temporary'];left=self.snapshot(temporary)
            if actual is None and captured is not None:
                parent_fd=os.open(target.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
                try:rename_noreplace(parent_fd,pending['capture'],parent_fd,target.name);os.fsync(parent_fd)
                finally:os.close(parent_fd)
                actual=self.snapshot(target)
            if actual!=value['expected'][str(target)] and not self.same(actual,pending['before']) and not self.same(actual,intended):
                raise Conflict('Uncertain RBL write is not the recorded candidate')
            if left is not None:
                if not self.same(left,intended):raise Conflict('RBL temporary file changed; preserved for review')
                temporary.unlink();sync_directory(temporary.parent)
            self.clean_capture(value,target)
        else:raise EngineError('Invalid RBL pending operation')
        value['expected'][str(target)]=actual;value.pop('pending');self.save(value)

    def services(self):
        from .native_spam_safety import NativeSpamSafety
        from .mail_bridge import process_start
        from .spamassassin import UNIT
        native=NativeSpamSafety(self.settings).service()
        result=bounded(['/usr/bin/systemctl','show',UNIT,'--property=ActiveState,MainPID,Job'],timeout=3)
        fields=dict(line.split('=',1) for line in result.stdout.decode().splitlines() if '=' in line)
        if fields.get('Job','0') not in ('','0'):raise Conflict('Observe the existing owned SpamAssassin service job')
        if fields.get('ActiveState')=='active' and re.fullmatch(r'[1-9][0-9]{0,9}',fields.get('MainPID','')):
            pid=int(fields['MainPID']);owned=dict(active=True,unit=UNIT,pid=pid,birth=process_start(pid))
        elif fields.get('ActiveState') in ('inactive','failed'):owned=dict(active=False,unit=UNIT)
        else:raise Conflict('Owned SpamAssassin is changing state')
        result=bounded(['/usr/bin/systemctl','show','exim4.service','--property=ActiveState,MainPID,Job'],timeout=3)
        fields=dict(line.split('=',1) for line in result.stdout.decode().splitlines() if '=' in line)
        if fields.get('Job','0') not in ('','0'):raise Conflict('Observe the existing Exim service job')
        if fields.get('ActiveState')=='active' and re.fullmatch(r'[1-9][0-9]{0,9}',fields.get('MainPID','')):
            pid=int(fields['MainPID']);birth=process_start(pid)
            executable=(Path('/proc')/str(pid)/'exe').stat();expected=Path('/usr/sbin/exim4').stat()
            if (executable.st_dev,executable.st_ino)!=(expected.st_dev,expected.st_ino) or process_start(pid)!=birth:
                raise Conflict('Exim service executable identity changed')
            exim=dict(active=True,unit='exim4.service',pid=pid,birth=birth)
        elif fields.get('ActiveState') in ('inactive','failed'):exim=dict(active=False,unit='exim4.service')
        else:raise Conflict('Exim is changing state')
        return dict(native=native,owned=owned,exim=exim)

    def restart(self,value,kind,expected):
        before=self.services()[kind]
        if before!=expected:raise Conflict('Scanner service changed since the transition began')
        if not before['active']:raise Conflict('SpamAssassin stopped; inspect before changing its service state')
        self.phase(value,kind+'-restart-intent')
        result=subprocess.run(['/usr/bin/systemctl','try-restart',before['unit']],capture_output=True,timeout=45)
        if result.returncode:raise EngineError('RBL scanner restart failed; no automatic retry')
        after=self.services()[kind]
        if not after['active']:raise EngineError('RBL scanner did not become active')
        if kind=='native':
            from .native_spam_safety import NativeSpamSafety
            NativeSpamSafety(self.settings).wait_listener(after)
        else:
            # Observe the same start, not another restart. A fresh Unix listener
            # must belong to this exact parent before sending the probe message.
            until=time.monotonic()+15
            while True:
                if self.services()[kind]!=after:raise Conflict('Owned scanner changed while starting')
                text=Path('/proc/net/unix').read_text()
                if len(text)>1024**2:raise EngineError('Unix listener inventory exceeds its limit')
                inodes={parts[6] for line in text.splitlines()[1:] if len(parts:=line.split())==8 and
                    parts[3]=='00010000' and parts[7]=='/run/clamshield-mail-spamd/spamd.sock'}
                handles=list((Path('/proc')/str(after['pid'])/'fd').iterdir())
                if len(handles)>4096:raise EngineError('Owned scanner descriptor inventory exceeds its limit')
                if any(os.readlink(path)=='socket:['+inode+']' for path in handles for inode in inodes):break
                if time.monotonic()>=until:raise EngineError('Owned scanner listener did not become ready')
                time.sleep(.05)
        self.phase(value,kind+'-restarted')

    def reload_exim(self,value,expected):
        if self.services()['exim']!=expected:raise Conflict('Exim changed before its configuration reload')
        self.phase(value,'exim-reload-intent')
        result=subprocess.run(['/usr/bin/systemctl','kill','--kill-whom=main','--signal=HUP','exim4.service'],capture_output=True,timeout=5)
        if result.returncode:raise EngineError('Exim configuration reload failed; no automatic retry')
        if self.services()['exim']!=expected:raise Conflict('Exim changed during its configuration reload')
        self.phase(value,'exim-reloaded')

    def source_stamp(self):
        from .native_spam_safety import NativeSpamSafety
        from .spamassassin import SpamAssassinControls
        _preview,_zones,digest=self.runtime.native_lists()
        return dict(native=NativeSpamSafety(self.settings).configuration_stamp(),
                    owned=sha(SpamAssassinControls(self.settings).active),producer=sha(self.source),native_lists=digest)

    def validate_policy(self,content):
        # Validate privately before any global publication or service operation.
        with tempfile.TemporaryDirectory(prefix='.rbl-validate-',dir=self.settings.state) as folder:
            path=Path(folder)/'policy.conf'
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_WRONLY,0o600)
            with os.fdopen(fd,'wb') as stream:stream.write(content.encode())
            bounded(['/usr/sbin/exim4','-C',str(path),'-bV'],timeout=5)

    def plan(self,expected_revision):
        self.store.snapshot(expected_revision=expected_revision)
        if mode(self.settings)!='active':raise Conflict('Enable mail integration before applying RBL setup')
        if trusted(self.source).st_size>65536:raise EngineError('RBL producer exceeds its limit')
        with self.store.locked() as directory:
            prior=self.runtime._read(directory);record=self.store._read(directory)
        previous_uri=None
        if prior and prior['state']!='restored':
            if prior['state']!='active' or not self.runtime.status().get('verified') or 'uri' not in prior:
                raise Conflict('Restore the prior RBL runtime before reviewing changed URI source rules')
            previous_uri=uri_plans(prior['uri'])
        stamp=self.source_stamp()
        inventory=collect(self.settings)
        raw_native=inspect('native');from .spamassassin import SpamAssassinControls
        raw_owned=inspect('owned',path=SpamAssassinControls(self.settings).active)
        preview,zones,digest=self.runtime.native_lists()
        if preview['review_required']:raise Conflict('Native DNSBL expressions require review before delegation')
        uri={scope:self.uri_baseline(raw,previous_uri[scope] if previous_uri else None)
             for scope,raw in (('native',raw_native),('owned',raw_owned))}
        replay={scope:Replay(raw,uri=uri[scope]) for scope,raw in (('native',raw_native),('owned',raw_owned))}
        native_policy=NativePolicy.from_inventory(preview).plan
        require_capacity(record,list(zones),replay={scope:plan.plan for scope,plan in replay.items()},
            native_policy=native_policy,uri={scope:plan.plan for scope,plan in uri.items()})
        requests={plan.digest:plan.request for plan in replay.values()}
        content=render({**raw_native['dns_query_blocked'],**raw_owned['dns_query_blocked']},
                       revision=expected_revision,plugin=str(self.plugin),replay=list(requests.values()))
        candidate=acl.candidate(rbl_zones=list(zones),rbl_revision=expected_revision,library=library_path(self.settings))
        if len(content.encode())>65536 or len(candidate['content'].encode())>8*1024**2:
            raise EngineError('RBL candidate exceeds its activation limit')
        self.validate_policy(candidate['content'])
        if stamp!=self.source_stamp() or digest!=stamp['native_lists']:raise Conflict('RBL source configuration changed during preparation')
        if sha(candidate['native_path'])!=candidate['native_sha256']:raise Conflict('Native source changed during RBL policy validation')
        with self.store.locked() as directory:
            if self.runtime._read(directory)!=prior:raise Conflict('RBL runtime changed during review preparation')
            if self.store._read(directory)!=record or public(record)['revision']!=expected_revision:
                raise Conflict('RBL draft changed during review preparation')
        stamp['source']=candidate['native_sha256']
        return dict(revision=expected_revision,zones=list(zones),stamp=stamp,delegation_sha256=hashlib.sha256(content.encode()).hexdigest(),
            replay={scope:plan.plan for scope,plan in replay.items()},uri={scope:plan.plan for scope,plan in uri.items()},
            native_policy=native_policy),content,candidate['content'],inventory

    @staticmethod
    def uri_baseline(raw,previous):
        """The owned DNS deny is runtime delegation, not an administrator opt-out."""
        current=UriRules.from_catalog(raw)
        if previous is None:return current
        plan=current.plan;baseline=previous.plan
        if set(plan['rules'])!=set(baseline['rules']):raise Conflict('Installed URI rules changed; restore and inspect the new source')
        for name,row in plan['rules'].items():
            original=baseline['rules'][name]
            if {key:value for key,value in row.items() if key!='enabled'}!={key:value for key,value in original.items() if key!='enabled'}:
                raise Conflict('Installed URI predicates or scores changed; restore and inspect the new source')
            row['enabled']=original['enabled']
        return UriRules(plan)

    def prepare(self,*,expected_revision,reviewer=None):
        reviewer=self.reviewer(reviewer)
        with self.locked():
            value=self.read();actual=self.files()
            if value and value['state'] not in ('active','restored','prepared'):raise Conflict('Resolve the stopped RBL transition before preparing another')
            if value and value['state']!='restored':self.consistent(value)
            else:
                if actual[str(self.config)] or actual[str(self.plugin)]:raise Conflict('Existing RBL target files are preserved; ownership is unknown')
                legacy=acl.candidate(library=library_path(self.settings))['content']
                if actual[str(self.policy)] is None or actual[str(self.policy)]['sha256']!=hashlib.sha256(legacy.encode()).hexdigest():
                    raise Conflict('Native policy differs from its owned derivation')
            plan,_cf,_policy,inventory=self.plan(expected_revision)
            if self.files()!=actual:raise Conflict('Owned RBL files changed during review preparation')
            token=uuid.uuid4().hex
            baseline=(value['baseline_policy'] if value and value['state']=='active' else
                      dict(mode=actual[str(self.policy)]['fingerprint']['st_mode']&0o777,gid=actual[str(self.policy)]['fingerprint']['st_gid']))
            value=dict(owner='clamshield',schema=1,state='active' if value and value['state']=='active' else 'prepared',
                phase='prepared',expected=actual,plan=plan,token=token,baseline_policy=baseline)
            if reviewer is not None:value['reviewer']=reviewer
            self.save(value)
            return dict(review_token=token,revision=expected_revision,inventory=inventory,uri_proposal=plan.get('uri'),applied=False)

    @contextmanager
    def control(self):
        from .mail_integration import MailIntegration
        from .spamassassin import SpamAssassinControls
        from .signature_catalog import engine_lock
        with self.locked(),MailIntegration(self.settings,None,None).locked(),SpamAssassinControls(self.settings).locked(), \
                engine_lock(self.settings,exclusive=True,blocking=True):yield

    def failed(self,value,exc):
        value['state']='review';value['failure']={'type':type(exc).__name__}
        if isinstance(exc,OSError):value['failure']['errno']=exc.errno
        self.save(value)

    @staticmethod
    def require_migration(plan,inventory):
        """Only delegate predicates explained by the reviewed frozen plans.

        Native conditions and supported dependent metas are now replayed. Other
        active legacy predicates (including URI-to-IP/TXT checks) still require
        reconciliation; a shared zone deny must not silently erase their policy.
        """
        plans=replays(plan.get('replay'))
        uri=uri_plans(plan.get('uri'))
        if plans is None or 'native_policy' not in plan or 'exim' not in inventory:
            raise Conflict('Frozen native and engine RBL plans are required before applying')
        native=NativePolicy(plan['native_policy'])
        if native.plan!=NativePolicy.from_inventory(inventory['exim']).plan:
            raise Conflict('Native RBL conditions differ from the reviewed plan')
        for scope in ('native','owned'):
            current=inventory.get(scope,{})
            if not isinstance(current.get('lists'),dict) or not isinstance(current.get('meta_rules'),dict):
                raise Conflict('Current parsed RBL inventory is required before applying')
            def covered(identifier,row):
                modes={'uri-host-ip':['a'],'uri-nameserver-ip':['ns'],'uri-host-and-nameserver-ip':['a','ns']}.get(row.get('subject'))
                candidate=uri[scope].plan['rules'].get(row['name']) if uri is not None else None
                return (identifier=='spamhaus-zen' and candidate is not None and modes==candidate['modes'] and row['scores']==candidate['scores'])
            if any(not row['mapped'] and row['dns_allowed'] and not covered(identifier,row)
                    for identifier,entry in current['lists'].items() for row in entry['rules']):
                raise Conflict('Active legacy RBL predicates require migration review before delegation')
            if set(current['meta_rules'])!=set(plans[scope].plan['rules']):
                raise Conflict('Dependent RBL rules differ from the reviewed replay plan')

    def apply(self,*,expected_revision,review_token,reviewer=None,authorize=None):
        reviewer=self.reviewer(reviewer)
        if authorize is not None and not callable(authorize):raise EngineError('Invalid RBL authorization callback')
        authorize=authorize or (lambda:None)
        if not isinstance(review_token,str) or not re.fullmatch(r'[a-f0-9]{32}',review_token):
            raise Conflict('A current RBL review token is required')
        with self.control():
            value=self.read()
            if not value or value['state'] not in ('prepared','active') or value.get('token')!=review_token:
                raise Conflict('Prepare and review the current RBL change before applying')
            if value.get('reviewer')!=reviewer:raise AccessDenied('RBL review belongs to a different administrator identity')
            self.consistent(value);plan,content,policy,_inventory=self.plan(expected_revision)
            if value.get('plan')!=plan:raise Conflict('RBL configuration changed since review; prepare again')
            self.require_migration(plan,_inventory)
            with self.store.locked() as directory:record=self.store._read(directory)
            if record is None or public(record)['revision']!=expected_revision:raise Conflict('RBL settings changed before access verification')
            require_capacity(record,plan['zones'],replay=plan.get('replay'),native_policy=plan.get('native_policy'),uri=plan.get('uri'))
            RblAccess(self.settings).require(record)
            authorize()
            if value['state']=='active':
                current=self.runtime.status()
                if current.get('verified') and current.get('revision')==expected_revision:
                    value['phase']='complete';value.pop('token',None);self.save(value)
                    return dict(current,unchanged=True)
            services=self.services()
            if not all(row['active'] for row in services.values()):raise Conflict('Both scanners must be active before applying RBL setup')
            value.update(state='applying',action='apply',phase='prepared');self.save(value);self.runtime.suspend()
            try:
                group=pwd.getpwnam('debian-spamd').pw_gid
                source=self.source.read_bytes()
                if hashlib.sha256(source).hexdigest()!=plan['stamp']['producer']:raise Conflict('RBL producer changed since review')
                authorize();self.phase(value,'write-plugin');self.put(value,self.plugin,source,0o644,0)
                self.phase(value,'write-config');self.put(value,self.config,content,0o640,group)
                verify(inspect('native')['dns_query_blocked'])
                from .spamassassin import SpamAssassinControls
                verify(inspect('owned',path=SpamAssassinControls(self.settings).active)['dns_query_blocked'])
                for kind in ('native','owned'):
                    authorize();self.restart(value,kind,services[kind])
                current=acl.candidate(rbl_zones=plan['zones'],rbl_revision=expected_revision,library=library_path(self.settings))
                if current['native_sha256']!=plan['stamp']['source'] or current['content']!=policy:
                    raise Conflict('Native configuration changed before RBL policy publication')
                authorize();self.phase(value,'write-policy');self.put(value,self.policy,policy,0o640,pwd.getpwnam('Debian-exim').pw_gid)
                authorize();self.reload_exim(value,services['exim']);self.phase(value,'verifying')
                applied=self.runtime.activate(expected_revision=expected_revision,zones=plan['zones'],replay=plan.get('replay'),
                    native_policy=plan.get('native_policy'),uri=plan.get('uri'),authorize=authorize)
                value.update(state='active',phase='complete');value.pop('token',None);self.save(value)
                return applied
            except Exception as exc:self.failed(value,exc);raise

    def restore(self,*,authorize=None):
        """Explicitly return to current native derivation; do not replay old code."""
        if authorize is not None and not callable(authorize):raise EngineError('Invalid RBL authorization callback')
        authorize=authorize or (lambda:None)
        with self.control():
            authorize()
            value=self.read()
            if value is None or value['state']=='restored':return dict(restored=False)
            if value.get('action')=='restore' and value['phase'].endswith('-intent'):
                raise Conflict('The previous restore service action is uncertain; inspect it before recovery, no retry was attempted')
            self.reconcile_pending(value);self.consistent(value)
            authorize()
            if (value['state']=='prepared' and value['phase']=='prepared' and
                    all(value['expected'][str(path)] is None for path in (self.config,self.plugin)) and
                    self.runtime.status().get('state') in ('not-applied','restored')):
                value.update(state='restored',phase='complete');value.pop('token',None);self.save(value)
                return dict(restored=True,unchanged=True)
            services=self.services()
            if not all(row['active'] for row in services.values()):raise Conflict('Inspect stopped scanner services before restoring RBL configuration')
            self.runtime.suspend();value.update(state='removing',action='restore',phase='prepared');self.save(value)
            try:
                # Render current native input, preserving later native changes.
                policy=acl.candidate(library=library_path(self.settings))['content']
                authorize();baseline=value['baseline_policy'];self.put(value,self.policy,policy,baseline['mode'],baseline['gid'])
                self.put(value,self.config,None,0o640,0);self.put(value,self.plugin,None,0o644,0)
                for kind in ('native','owned'):
                    authorize();self.restart(value,kind,services[kind])
                authorize();self.reload_exim(value,services['exim'])
                authorize()
                self.runtime.retire()
                value.update(state='restored',phase='complete');value.pop('token',None);self.save(value)
                return dict(restored=True)
            except Exception as exc:self.failed(value,exc);raise
