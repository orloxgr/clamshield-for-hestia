"""Private applied RBL snapshots, attested against both real SA services.

This verifier publishes no configuration and restarts no service. The transition
controller must first prepare owned delegation files and the native ACL candidate.
An applied receipt proves runtime binding; it does not confer file ownership for
restoration. Draft Saves never mutate an existing applied message snapshot.
"""
import fcntl
from dataclasses import dataclass,replace
import hashlib
import json
import math
import os
from pathlib import Path
from .mail_runtime import library_path
import pwd
import re
import subprocess
import time

from .errors import AccessDenied,ClamShieldError,Conflict,EngineError
from .rbl_decision import Snapshot
from .rbl_inventory import exim_lists,identify,inspect
from .rbl_sa import MARKER,verify
from .rbl_settings import PRIVATE_LIMITS,RblSettings,public,validate_record
from .rbl_access import RblAccess
from .rbl_meta_replay import Replay
from .rbl_meta_evidence import VerificationError
from .rbl_native import NativePolicy
from .rbl_uri_rules import UriRules
from .rbl_subjects import validate as validate_subjects

CONFIG=Path('/etc/spamassassin/zz-clamshield-rbl.cf')
PLUGIN=Path('/etc/spamassassin/clamshield-rbl.pm')
SOURCE=Path(__file__).resolve().parents[2]/'tools/rbl-subjects.pm'
FILENAME='rbl-applied.json'
PROOF_LIMIT=32768


def local_binding(request):
    """Native non-SMTP/BSMTP input has no incoming SMTP ACL transaction.

    This does not attest a connecting IP or an early native spam result. Only
    the authenticated bridge and a freshly verified runtime may bind it.
    """
    return (type(getattr(request,'flags',None)) is int and request.flags in (0,2,3) and
        not getattr(request,'native_rbl_revision','') and
        getattr(request,'native_spam_score',None) is None and not getattr(request,'native_rbl_subjects',''))


def replays(value):
    if value is None:return None
    if not isinstance(value,dict) or set(value)!={'native','owned'}:raise EngineError('Invalid frozen RBL engine plans')
    return {scope:Replay.from_plan(plan) for scope,plan in value.items()}


def uri_plans(value):
    if value is None:return None
    if not isinstance(value,dict) or set(value)!={'native','owned'}:raise EngineError('Invalid frozen URL-IP engine plans')
    return {scope:UriRules(plan) for scope,plan in value.items()}


def bind_uri(plans,uris):
    if plans is not None:
        for scope,plan in plans.items():plan.bind_uri(uris[scope] if uris is not None else None)


def prove_score(scope,evidence,score):
    expected=evidence['engine_score']
    if scope=='native':expected=evidence['native_score_int']/10 if evidence['schema']==2 else int((expected+.001)*10)/10
    if type(score) not in (int,float) or abs(score)>1e6 or not math.isfinite(score) or abs(expected-score)>0.000501:
        values=dict(expected=expected)
        if type(score) in (int,float) and math.isfinite(score) and abs(score)<=1e6:values['observed']=score
        raise VerificationError('engine-score-mismatch',**values)


def prove_request(plans,evidence):
    requests=[plan.request for plan in plans if plan is not None]
    if (evidence['plans']!=sorted({request['sha256'] for request in requests}) or
            set(evidence['counts'])!=set().union(*(set(request['inputs']) for request in requests)) or
            set(evidence['weights'])!=set().union(*(set(request['rules']) for request in requests))):
        raise VerificationError('input-mismatch')


@dataclass(frozen=True)
class Applied:
    snapshot: Snapshot
    producer_sha256: str
    native_replay: Replay | None = None
    owned_replay: Replay | None = None
    native_policy: NativePolicy | None = None
    native_uri: UriRules | None = None
    owned_uri: UriRules | None = None

    def context(self,request):
        if not local_binding(request):return request
        from .mail_bridge import MailRequest
        if not isinstance(request,MailRequest):raise AccessDenied('Local RBL binding requires the native bridge envelope')
        return replace(request,native_rbl_revision=self.snapshot.revision,
                       native_rbl_eligibility=('exempt',)*len(request.recipients))

    def check(self,request,discovery,*,resolver,deadline):
        return self.snapshot.check_discovered(request,discovery,
            producer_sha256=self.producer_sha256,resolver=resolver,deadline=deadline)

    def views(self,request,discoveries,*,resolver,deadline):
        return self.snapshot.check_views(request,discoveries,producer_sha256=self.producer_sha256,resolver=resolver,deadline=deadline)

    def prove_inputs(self,scope,subjects,score):
        if scope not in ('native','owned'):raise EngineError('Unknown RBL replay engine scope')
        plan=self.native_replay if scope=='native' else self.owned_replay
        if plan is None:
            if 'meta' in subjects:raise VerificationError('missing-plan')
            return None
        evidence=plan.bind(subjects.get('meta'))
        prove_request((self.native_replay,self.owned_replay),evidence)
        prove_score(scope,evidence,score)
        return plan

    def correction(self,scope,report,subjects,score,*,uri=None):
        plan=self.prove_inputs(scope,subjects,score)
        return plan.correct(report,subjects['meta'],uri=uri) if plan is not None else None

    def uri(self,scope,subjects,score,*,resolver,deadline):
        plan=self.native_uri if scope=='native' else self.owned_uri if scope=='owned' else None
        if plan is None:return None
        self.prove_inputs(scope,subjects,score)
        if 'meta' not in subjects:raise EngineError('URL-IP weights require verified engine evidence')
        policy=json.loads(self.snapshot._policy);keys=json.loads(self.snapshot._keys)
        replay=self.native_replay if scope=='native' else self.owned_replay
        return plan.evaluate(revision=self.snapshot.revision,hosts=subjects.get('hosts'),hosts_complete=subjects.get('hosts_complete',False),
            score_set=subjects['meta']['score_set'],enabled=policy['lists']['spamhaus-zen']['enabled'],resolver=resolver,
            key=keys.get('spamhaus'),deadline=deadline,required=replay.uri_inputs or None)


def zones_checked(zones):
    if (not isinstance(zones,(tuple,list)) or len(zones)>128 or
            any(not isinstance(zone,str) or identify(zone) is None or
                zone!=zone.lower() or zone.endswith('.') for zone in zones) or
            len(zones)!=len(set(zones))):
        raise ClamShieldError('Invalid managed native delegation zones')
    return sorted(zones)


def receipt(value):
    if value is None:return None
    if (not isinstance(value,dict) or set(value)-{'replay','native_policy','uri'}!={'owner','schema','state','record','revision','zones','proof','applied_at'} or
            value['owner']!='clamshield' or type(value['schema']) is not int or value['schema']!=1 or
            value['state'] not in ('active','review','restored') or
            type(value['applied_at']) not in (int,float) or not math.isfinite(value['applied_at']) or value['applied_at']<=0 or
            not isinstance(value['proof'],dict) or set(value['proof'])!=
                {'native','owned','files','configuration','owned_policy'}|({'replay'} if 'replay' in value else set())|
                ({'native_policy'} if 'native_policy' in value else set())|({'uri'} if 'uri' in value else set())):
        raise EngineError('Invalid applied RBL receipt')
    record=validate_record(value['record'])
    if value['revision']!=public(record)['revision']:raise EngineError('Applied RBL revision does not match its frozen settings')
    zones_checked(value['zones'])
    if 'replay' in value:
        plans=replays(value['replay'])
        if plans is None or value['proof']['replay']!={scope:plan.digest for scope,plan in plans.items()}:
            raise EngineError('Frozen RBL plans do not match their runtime proof')
    if 'native_policy' in value and value['proof']['native_policy']!=NativePolicy(value['native_policy']).digest:
        raise EngineError('Frozen native RBL policy does not match its runtime proof')
    if 'uri' in value:
        uri=uri_plans(value['uri'])
        if uri is None or 'replay' not in value or value['proof']['uri']!={scope:plan.digest for scope,plan in uri.items()}:
            raise EngineError('Frozen URL-IP plans do not match verified engine proof')
    bind_uri(replays(value.get('replay')),uri_plans(value.get('uri')))
    # The complete proof is compared to newly observed trusted runtime data.
    # Reject unexpected types/oversize data before traversing it or comparing.
    try:encoded=json.dumps(value['proof'],sort_keys=True,allow_nan=False)
    except (ValueError,TypeError,RecursionError):raise EngineError('Invalid applied RBL runtime proof') from None
    if len(encoded)>PROOF_LIMIT:raise EngineError('Applied RBL runtime proof exceeds its limit')
    return value


def require_capacity(record,zones,*,replay=None,native_policy=None,uri=None):
    """Reserve the full permitted runtime proof before any transition mutation."""
    record=validate_record(record);plans=replays(replay);uris=uri_plans(uri)
    bind_uri(plans,uris)
    if uris is not None and plans is None:raise EngineError('URL-IP plans require frozen engine evidence plans')
    value=dict(owner='clamshield',schema=1,state='active',record=record,revision=public(record)['revision'],
        zones=zones_checked(zones),proof={},applied_at=1)
    if plans is not None:value['replay']={scope:plan.plan for scope,plan in plans.items()}
    if native_policy is not None:value['native_policy']=NativePolicy(native_policy).plan
    if uris is not None:value['uri']={scope:plan.plan for scope,plan in uris.items()}
    # Canonical storage is ASCII JSON. Allow the entire proof budget plus ample
    # room for the eventual finite timestamp instead of today's tiny placeholder.
    size=len(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
    if size+PROOF_LIMIT+32>PRIVATE_LIMITS[FILENAME]:
        raise EngineError('Reviewed RBL plans exceed applied storage capacity; reduce the plan before applying')


def receipt_binding(value):
    value=receipt(value)
    if value is None:raise Conflict('No previously applied RBL snapshot is available')
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


class RblRuntime:
    def __init__(self,settings,*,config=CONFIG,plugin=PLUGIN,source=SOURCE,native_list=Path('/etc/exim4/dnsbl.conf')):
        self.settings=settings;self.store=RblSettings(settings)
        self.config,self.plugin,self.source=Path(config),Path(plugin),Path(source)
        self.native_list=Path(native_list)

    def _read(self,directory):return receipt(self.store._read_json(directory,FILENAME))

    def bound_capture(self,revision,zones,*,deadline,replay,native_policy=None,uri=None):
        proof=self._capture(revision,zones,deadline=deadline)
        if replay is not None:proof=dict(proof,replay={scope:plan.digest for scope,plan in replay.items()})
        if native_policy is not None:
            preview,_zones,digest=self.native_lists()
            if (NativePolicy.from_inventory(preview).plan!=native_policy.plan or proof['files'].get(str(self.native_list))!=digest):
                raise EngineError('Native RBL conditions changed since review')
            proof=dict(proof,native_policy=native_policy.digest)
        if uri is not None:proof=dict(proof,uri={scope:plan.digest for scope,plan in uri.items()})
        return proof

    def native_lists(self):
        from .mail_adapter import trusted
        info=trusted(self.native_list)
        if info.st_size>65536:raise EngineError('Native DNSBL list exceeds its limit')
        fd=os.open(self.native_list,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            current=os.fstat(fd)
            if (current.st_dev,current.st_ino,current.st_size,current.st_mtime_ns,current.st_ctime_ns)!=(
                    info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns):
                raise Conflict('Native DNSBL list changed during verification')
            with os.fdopen(fd,'rb',closefd=False) as stream:raw=stream.read(65537)
        finally:os.close(fd)
        if len(raw)>65536:raise EngineError('Native DNSBL list exceeds its limit')
        try:preview,expected=exim_lists(raw.decode('utf-8'))
        except UnicodeError:raise EngineError('Invalid native DNSBL list encoding') from None
        return preview,list(expected),hashlib.sha256(raw).hexdigest()

    def _native_zones(self,zones):
        preview,expected,digest=self.native_lists()
        if preview['review_required'] or sorted(zones)!=expected:
            raise EngineError('Native DNSBL delegation is incomplete or requires review')
        return digest

    def _capture(self,revision,zones,*,deadline):
        from .mail_adapter import bounded,sha,trusted
        from .mail_bridge import process_start
        from .mail_scanners import _remaining,io_timeout
        from .native_spam_safety import NativeSpamSafety
        from .spamassassin import SpamAssassinControls,UNIT
        from .spamassassin_binding import process
        from . import native_acl_runtime as acl
        _remaining(deadline)
        native_list_sha=self._native_zones(zones)
        info=trusted(self.config)
        if info.st_mode&0o007 or info.st_gid!=pwd.getpwnam('debian-spamd').pw_gid:
            raise EngineError('RBL delegation configuration is not private to the mail service')
        for path in (self.config,self.plugin,self.source):
            if trusted(path).st_size>65536:raise EngineError('RBL delegation file exceeds its limit')
        if not self.config.read_text().startswith(MARKER) or sha(self.plugin)!=sha(self.source):
            raise EngineError('RBL delegation source binding changed')
        candidate=acl.candidate(rbl_zones=zones,rbl_revision=revision,library=library_path(self.settings))
        policy_info=trusted(acl.POLICY)
        if policy_info.st_mode&0o007 or policy_info.st_gid!=pwd.getpwnam('Debian-exim').pw_gid:
            raise EngineError('Delegated native policy is not private to Exim')
        if sha(acl.POLICY)!=hashlib.sha256(candidate['content'].encode()).hexdigest():
            raise EngineError('Native ACL has not loaded the reviewed RBL delegation')
        native=NativeSpamSafety(self.settings);service=native.service(deadline=deadline)
        if not service['active']:raise EngineError('Native SpamAssassin must be active for RBL verification')
        result=bounded(['/usr/bin/systemctl','show',UNIT,'--property=ActiveState,MainPID,Job'],
                       timeout=io_timeout(deadline))
        fields=dict(line.split('=',1) for line in result.stdout.decode().splitlines() if '=' in line)
        if (fields.get('ActiveState')!='active' or fields.get('Job','0') not in ('','0') or
                not re.fullmatch(r'[1-9][0-9]{0,9}',fields.get('MainPID',''))):
            raise EngineError('Owned SpamAssassin is not ready for RBL verification')
        pid=int(fields['MainPID']);owned=process(dict(pid=pid,birth=process_start(pid)))
        controls=SpamAssassinControls(self.settings);current=controls.configured()
        if current is None or controls.journal.exists():raise EngineError('Owned SpamAssassin configuration is not verified')
        files={str(path):sha(path) for path in (self.config,self.plugin,self.source,acl.POLICY,
            candidate['native_path'],acl.DEFAULT,Path('/opt/clamshield-mail/local_scan.so'),controls.active,
            Path('/usr/sbin/spamd'),Path('/usr/share/perl5/Mail/SpamAssassin.pm'))}
        if sha(self.native_list)!=native_list_sha:raise Conflict('Native DNSBL list changed during verification')
        files[str(self.native_list)]=native_list_sha
        # Package version binds vendor modules even when the top-level script
        # bytes did not change. No package operation or update is performed.
        version=bounded(['/usr/bin/dpkg-query','-W','-f=${Version}','spamassassin'],
                        timeout=io_timeout(deadline)).stdout.decode().strip()
        if not re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,100}',version):raise EngineError('SpamAssassin package identity is unavailable')
        configuration=dict(native=native.configuration_stamp(deadline=deadline),owned=controls.runtime_stamp(),package=version)
        _remaining(deadline)
        return dict(native=service,owned=owned,files=files,configuration=configuration,owned_policy=current['revision'])

    def _probe(self,revision,proof,*,deadline,replay=None,uri=None):
        from .mail_bridge import SEALS
        from .mail_scanners import SpamAssassin
        from .native_spam_client import NativeSpamAssassin
        from .spamassassin import SpamAssassinControls
        from .spamassassin_binding import process
        controls=SpamAssassinControls(self.settings)
        producer=proof['files'][str(self.source)]
        payload=('From: probe@localhost\r\nTo: probe@localhost\r\nSubject: RBL delegation verification\r\n'
            'X-ClamShield-RBL-Probe: '+revision+'\r\nX-ClamShield-Config: '+proof['owned_policy']+
            '\r\n\r\nClamShield local configuration proof without external links.\r\n').encode()
        fd=os.memfd_create('rbl-runtime-probe',os.MFD_ALLOW_SEALING|os.MFD_CLOEXEC)
        try:
            os.write(fd,payload);fcntl.fcntl(fd,fcntl.F_ADD_SEALS,SEALS)
            native=NativeSpamAssassin().scan(fd,deadline=deadline,rbl_revision=revision,rbl_producer=producer)
            owned=SpamAssassin('/run/clamshield-mail-spamd/spamd.sock',expected_uid=pwd.getpwnam('debian-spamd').pw_uid,
                              timeout=float('inf')).scan(fd,deadline=deadline)
            process(owned.get('_peer'))
            controls.verify_contributions(owned,proof['configuration']['owned'])
            marker='CLAMSHIELD_RBL_READY_'+revision[:16]
            if (not re.search(r'\b'+marker+r'\b',native['report']) or marker not in owned['symbols'] or
                    'CLAMSHIELD_CONFIG_'+proof['owned_policy'][:16] not in owned['symbols']):
                raise EngineError('Both SpamAssassin services must prove the same RBL revision')
            for scope,report in (('native',native),('owned',owned)):
                subjects=validate_subjects(report.get('rbl_subjects'),revision=revision,
                    producer_sha256=producer,require_delegation=True)
                if not subjects['complete'] or subjects['domains']:
                    raise EngineError('RBL verification discovery did not complete')
                if uri is not None and (not subjects.get('hosts_complete') or subjects.get('hosts')!=[]):
                    raise EngineError('URL-IP verification requires complete bound host discovery')
                if replay is not None:
                    meta=replay[scope].bind(subjects.get('meta'));prove_request(replay.values(),meta)
                    prove_score(scope,meta,report['score'])
                elif 'meta' in subjects:
                    raise EngineError('Unexpected RBL replay producer without frozen engine plans')
        finally:os.close(fd)

    def activate(self,*,expected_revision,zones,replay=None,native_policy=None,uri=None,authorize=None):
        """Attest already-prepared files/services, then atomically publish Apply.

        The transition controller supplies only reviewed native zones. No root
        lock is held during network probes; a concurrent Save/suspend aborts the
        final compare-and-swap. This method changes only the private receipt.
        """
        zones=zones_checked(zones);plans=replays(replay);native_policy=NativePolicy(native_policy) if native_policy is not None else None
        if authorize is not None and not callable(authorize):raise EngineError('Invalid RBL authorization callback')
        uri=uri_plans(uri)
        if uri is not None and plans is None:raise EngineError('URL-IP plans require frozen engine evidence plans')
        with self.store.locked() as directory:
            record=self.store._read(directory);prior=self._read(directory)
            if record is None or public(record)['revision']!=expected_revision:
                raise Conflict('RBL draft changed before activation')
        require_capacity(record,zones,replay=replay,native_policy=native_policy.plan if native_policy else None,uri=uri and {scope:plan.plan for scope,plan in uri.items()})
        deadline=float('inf')
        RblAccess(self.settings).require(record)
        before=self._attest(expected_revision,zones,plans,native_policy,uri,deadline=deadline)
        RblAccess(self.settings).require(record)
        value=dict(owner='clamshield',schema=1,state='active',record=record,revision=expected_revision,
            zones=zones,proof=before,applied_at=time.time())
        if plans is not None:value['replay']={scope:plan.plan for scope,plan in plans.items()}
        if native_policy is not None:value['native_policy']=native_policy.plan
        if uri is not None:value['uri']={scope:plan.plan for scope,plan in uri.items()}
        value=receipt(value)
        if authorize is not None:authorize()
        with self.store.locked() as directory:
            if self.store._read(directory)!=record or self._read(directory)!=prior:
                raise Conflict('RBL settings or applied state changed during verification')
            self.store._write_json(directory,FILENAME,value)
        return dict(state='active',revision=expected_revision,applied_at=value['applied_at'],verified=True)

    def _attest(self,revision,zones,plans,native_policy,uri,*,deadline,frozen=False):
        before=self.bound_capture(revision,zones,deadline=deadline,replay=plans,native_policy=native_policy,uri=uri)
        from .spamassassin import SpamAssassinControls
        raw={'native':inspect('native'),'owned':inspect('owned',path=SpamAssassinControls(self.settings).active)}
        for scope,catalog in raw.items():
            verify(catalog['dns_query_blocked'])
            if frozen:self.validate_frozen(catalog,plans[scope],uri[scope])
        self._probe(revision,before,deadline=deadline,replay=plans,uri=uri)
        if self.bound_capture(revision,zones,deadline=deadline,replay=plans,native_policy=native_policy,uri=uri)!=before:
            raise Conflict('RBL runtime changed during activation proof')
        return before

    @staticmethod
    def validate_frozen(catalog,replay,uri):
        from .rbl_transition import RblTransition
        if Replay(catalog,uri=uri).plan!=replay.plan:
            raise Conflict('Dependent RBL rules changed; review the new source before applying')
        if catalog['skip_uribl_checks'] and any(row['enabled'] for row in uri.plan['rules'].values()):
            raise Conflict('Administrator URI opt-out changed; review the new source')
        RblTransition.uri_baseline(catalog,uri)

    def reverify(self,*,expected_revision,expected_binding,authorize=None):
        """Re-attest only the existing frozen selection; never apply a draft.

        The earlier committed Apply established provider/key authorization. This
        operation proves current local service/configuration bindings, not fresh
        provider access, and does not issue provider control queries or opt in.
        """
        if authorize is not None and not callable(authorize):raise EngineError('Invalid RBL authorization callback')
        if authorize is not None:authorize()
        with self.store.locked() as directory:
            prior=self._read(directory);draft=self.store._read(directory)
            if (prior is None or prior['state']!='review' or prior['revision']!=expected_revision or
                    receipt_binding(prior)!=expected_binding):raise Conflict('The applied RBL snapshot changed before verification')
        if not {'replay','native_policy','uri'}<=set(prior):
            raise Conflict('Restore and prepare a current RBL review before verifying older engine plans')
        plans=replays(prior['replay']);native_policy=NativePolicy(prior['native_policy']);uri=uri_plans(prior['uri'])
        require_capacity(prior['record'],prior['zones'],replay=prior['replay'],native_policy=prior['native_policy'],uri=prior['uri'])
        before=self._attest(expected_revision,prior['zones'],plans,native_policy,uri,deadline=float('inf'),frozen=True)
        value=receipt(dict(prior,state='active',proof=before))
        if authorize is not None:authorize()
        with self.store.locked() as directory:
            if self._read(directory)!=prior or self.store._read(directory)!=draft:
                raise Conflict('RBL state or saved draft changed during verification')
            self.store._write_json(directory,FILENAME,value)
        return dict(state='active',revision=expected_revision,applied_at=value['applied_at'],verified=True)

    def suspend(self):
        """Explicit transition gate; do not retry, delete settings or touch mail."""
        with self.store.locked() as directory:
            value=self._read(directory)
            if value is not None:
                value=dict(value,state='review');self.store._write_json(directory,FILENAME,value)

    def retire(self):
        """Controller acknowledgement after owned delegation has been removed."""
        with self.store.locked() as directory:
            value=self._read(directory)
            if value is not None:
                value=dict(value,state='restored');self.store._write_json(directory,FILENAME,value)

    def required(self):
        """Partial transitions and old SMTP sessions must not use legacy scores."""
        with self.store.locked(blocking=False) as directory:
            applied=self._read(directory)
            transition=self.store._read_json(directory,'rbl-transition.json')
        if transition is not None:
            if (transition.get('owner')!='clamshield' or type(transition.get('schema')) is not int or
                    transition['schema']!=1 or not isinstance(transition.get('state'),str) or transition.get('state') not in
                    ('prepared','applying','active','removing','review','restored')):
                raise EngineError('Invalid RBL transition gate')
            if transition['state'] not in ('prepared','restored'):return True
        return bool(applied and applied['state']!='restored' or
                    self.config.exists() or self.config.is_symlink() or self.plugin.exists() or self.plugin.is_symlink())

    def load(self,request,*,deadline):
        if (type(getattr(request,'peer_pid',None)) is not int or request.peer_pid<1 or
                type(getattr(request,'peer_start',None)) is not int or request.peer_start<1):
            raise AccessDenied('Applied RBL settings require authenticated native transport')
        with self.store.locked(blocking=False) as directory:value=self._read(directory)
        if (value is None or value['state']!='active' or
                value['revision']!=getattr(request,'native_rbl_revision',None) and not local_binding(request)):
            raise EngineError('No verified applied RBL snapshot matches the native transaction')
        plans=replays(value.get('replay'))
        native_policy=NativePolicy(value['native_policy']) if 'native_policy' in value else None
        uri=uri_plans(value.get('uri'))
        if self.bound_capture(value['revision'],value['zones'],deadline=deadline,replay=plans,native_policy=native_policy,uri=uri)!=value['proof']:
            raise EngineError('Applied RBL runtime changed; explicit verification is required')
        with self.store.locked(blocking=False) as directory:
            if self._read(directory)!=value:raise Conflict('Applied RBL state changed during runtime verification')
        record=value['record']
        return Applied(Snapshot(record['policy'],record['keys'],value['revision']),
                       value['proof']['files'][str(self.source)],
                       native_replay=plans['native'] if plans is not None else None,
                       owned_replay=plans['owned'] if plans is not None else None,native_policy=native_policy,
                       native_uri=uri['native'] if uri is not None else None,owned_uri=uri['owned'] if uri is not None else None)

    def status(self):
        with self.store.locked() as directory:value=self._read(directory)
        if value is None:return dict(state='not-applied',verified=False)
        verified=False
        if value['state']=='active':
            try:
                native_policy=NativePolicy(value['native_policy']) if 'native_policy' in value else None
                uri=uri_plans(value.get('uri'))
                verified=self.bound_capture(value['revision'],value['zones'],deadline=float('inf'),
                    replay=replays(value.get('replay')),native_policy=native_policy,uri=uri)==value['proof']
                with self.store.locked() as directory:verified=verified and self._read(directory)==value
            except (ClamShieldError,OSError,ValueError,subprocess.SubprocessError):pass
        return dict(state='review' if value['state']=='active' and not verified else value['state'],verified=verified,
            revision=value['revision'],applied_at=value['applied_at'])
