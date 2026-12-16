"""Saved RBL selections and decision recipes, independent of service identity.

An update/restart does not revoke administrator choices. Legacy runtime proofs
are read only for format compatibility; they never gate message evaluation.
Per-message engine inputs still describe the score actually being corrected.
"""
from dataclasses import dataclass,replace
import hashlib
import json
import math
import os
from pathlib import Path
import time

from .errors import AccessDenied,ClamShieldError,Conflict,EngineError
from .rbl_decision import Snapshot
from .rbl_inventory import exim_lists,identify,inspect
from .rbl_settings import PRIVATE_LIMITS,RblSettings,public,validate_record
from .rbl_meta_replay import Replay
from .rbl_meta_evidence import VerificationError
from .rbl_native import NativePolicy
from .rbl_uri_rules import UriRules

CONFIG=Path('/etc/spamassassin/zz-clamshield-rbl.cf')
PLUGIN=Path('/etc/spamassassin/clamshield-rbl.pm')
SOURCE=Path(__file__).resolve().parents[2]/'tools/rbl-subjects.pm'
FILENAME='rbl-applied.json'


def local_binding(request):
    """Native non-SMTP/BSMTP input has no incoming SMTP ACL transaction.

    This does not attest a connecting IP or an early native spam result. Only
    the authenticated bridge and the saved selection may bind it.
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
    if not isinstance(value,dict):raise EngineError('Invalid applied RBL selection')
    legacy=value.get('schema')==1
    fields={'owner','schema','state','record','revision','zones','applied_at'}
    if legacy:fields.add('proof')
    if (set(value)-{'replay','native_policy','uri'}!=fields or
            value['owner']!='clamshield' or type(value['schema']) is not int or value['schema'] not in (1,2) or
            value['state'] not in (('active','review','restored') if legacy else ('active','restored')) or
            type(value['applied_at']) not in (int,float) or not math.isfinite(value['applied_at']) or value['applied_at']<=0):
        raise EngineError('Invalid applied RBL selection')
    record=validate_record(value['record'])
    if value['revision']!=public(record)['revision']:raise EngineError('Applied RBL revision does not match its saved settings')
    zones_checked(value['zones'])
    plans=replays(value.get('replay'));uris=uri_plans(value.get('uri'))
    if 'native_policy' in value:NativePolicy(value['native_policy'])
    if uris is not None and plans is None:raise EngineError('URL-IP plans require saved engine plans')
    bind_uri(plans,uris)
    if legacy:
        # These are old local observations, not current provider availability.
        # Discard them without comparing daemon PIDs, hashes, paths or canaries.
        value={key:item for key,item in value.items() if key!='proof'}
        value.update(schema=2,state='restored' if value['state']=='restored' else 'active')
    return value


def require_capacity(record,zones,*,replay=None,native_policy=None,uri=None):
    """Check actual recipe storage before publishing an administrator change."""
    record=validate_record(record);plans=replays(replay);uris=uri_plans(uri)
    bind_uri(plans,uris)
    if uris is not None and plans is None:raise EngineError('URL-IP plans require saved engine plans')
    value=dict(owner='clamshield',schema=2,state='active',record=record,revision=public(record)['revision'],
        zones=zones_checked(zones),applied_at=1)
    if plans is not None:value['replay']={scope:plan.plan for scope,plan in plans.items()}
    if native_policy is not None:value['native_policy']=NativePolicy(native_policy).plan
    if uris is not None:value['uri']={scope:plan.plan for scope,plan in uris.items()}
    size=len(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode())
    if size+32>PRIVATE_LIMITS[FILENAME]:
        raise EngineError('Saved RBL plans exceed applied storage capacity; reduce the plan before applying')


class RblRuntime:
    def __init__(self,settings,*,config=CONFIG,plugin=PLUGIN,source=SOURCE,native_list=Path('/etc/exim4/dnsbl.conf')):
        self.settings=settings;self.store=RblSettings(settings)
        self.config,self.plugin,self.source=Path(config),Path(plugin),Path(source)
        self.native_list=Path(native_list)

    def _read(self,directory):return receipt(self.store._read_json(directory,FILENAME))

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

    def activate(self,*,expected_revision,zones,replay=None,native_policy=None,uri=None,authorize=None):
        """Publish the selected recipe once its owned configuration is installed.

        No synthetic email, daemon identity proof or runtime approval is required.
        The controller owns configuration publication and administrator authority.
        """
        if authorize is not None and not callable(authorize):raise EngineError('Invalid RBL authorization callback')
        if authorize is not None:authorize()
        with self.store.locked() as directory:
            record=self.store._read(directory)
            if record is None or public(record)['revision']!=expected_revision:
                raise Conflict('RBL settings changed before application')
            require_capacity(record,zones,replay=replay,native_policy=native_policy,uri=uri)
            value=dict(owner='clamshield',schema=2,state='active',record=record,revision=expected_revision,
                zones=zones_checked(zones),applied_at=time.time())
            if replay is not None:value['replay']=replay
            if native_policy is not None:value['native_policy']=native_policy
            if uri is not None:value['uri']=uri
            value=receipt(value)
            if authorize is not None:authorize()
            self.store._write_json(directory,FILENAME,value)
        return dict(state='active',revision=expected_revision,applied_at=value['applied_at'],applied=True)

    def retain(self):
        """Upgrade old storage without re-approving choices or applying a draft."""
        with self.store.locked() as directory:
            raw=self.store._read_json(directory,FILENAME);value=receipt(raw)
            if value is not None and value!=raw:self.store._write_json(directory,FILENAME,value)
        return self.status()

    @staticmethod
    def validate_frozen(catalog,replay,uri):
        from .rbl_transition import RblTransition
        if Replay(catalog,uri=uri).plan!=replay.plan:
            raise Conflict('Dependent RBL rules changed; review the new source before applying')
        if catalog['skip_uribl_checks'] and any(row['enabled'] for row in uri.plan['rules'].values()):
            raise Conflict('Administrator URI opt-out changed; review the new source')
        RblTransition.uri_baseline(catalog,uri)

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
        if (value is None or value['state']=='restored' or
                value['revision']!=getattr(request,'native_rbl_revision',None) and not local_binding(request)):
            raise EngineError('No saved RBL selection matches the native transaction')
        plans=replays(value.get('replay'))
        native_policy=NativePolicy(value['native_policy']) if 'native_policy' in value else None
        uri=uri_plans(value.get('uri'))
        record=value['record']
        return Applied(Snapshot(record['policy'],record['keys'],value['revision'],routes=record.get('routes',{})),
                       hashlib.sha256(self.source.read_bytes()).hexdigest(),
                       native_replay=plans['native'] if plans is not None else None,
                       owned_replay=plans['owned'] if plans is not None else None,native_policy=native_policy,
                       native_uri=uri['native'] if uri is not None else None,owned_uri=uri['owned'] if uri is not None else None)

    def status(self):
        with self.store.locked() as directory:value=self._read(directory)
        if value is None:return dict(state='not-applied',applied=False)
        return dict(state=value['state'],applied=value['state']=='active',
            revision=value['revision'],applied_at=value['applied_at'])
