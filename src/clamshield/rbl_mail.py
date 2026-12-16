"""One authenticated RBL evaluation per native message, before recipient policy.

Unavailable delegation never suppresses independent AV/YARA findings. Scores
without a matching delegation proof are discarded rather than double-counted.
"""
from copy import deepcopy
import json
import subprocess
import time

from .errors import ClamShieldError,EngineError
from .rbl_dns import Answer,DnsError,Resolver,MessageResolver
from .rbl_runtime import RblRuntime
from .rbl_subjects import decode,parse,validate
from .rbl_meta_evidence import VerificationError,corrected_native_score

ERRORS=frozenset({'runtime-unverified','native-session-unbound','subjects-unverified','meta-unverified','evaluation-unavailable','deadline'})
FAILURES=(ClamShieldError,DnsError,OSError,ValueError,subprocess.SubprocessError)
STAGES={'runtime','native-subjects','owned-subjects','native-inputs','owned-inputs','evaluation','owned-correction','native-policy','native-correction'}
CODES={'verification-failed','invalid-engine-evidence','plan-mismatch','rule-weight-mismatch','input-mismatch','engine-score-mismatch','missing-plan'}


def valid_error(error):
    import math,re
    if (not isinstance(error,dict) or set(error)-{'diagnostic'}!={'reason','revision'} or
            not isinstance(error['reason'],str) or error['reason'] not in ERRORS or
            not (error['revision'] is None or isinstance(error['revision'],str) and re.fullmatch('[a-f0-9]{64}',error['revision']))):return False
    if 'diagnostic' not in error:return True
    item=error['diagnostic']
    return (isinstance(item,dict) and {'stage','code'}<=set(item) and not set(item)-{'stage','code','rule','expected','observed'} and
        isinstance(item['stage'],str) and item['stage'] in STAGES and isinstance(item['code'],str) and item['code'] in CODES and
        ('rule' not in item or isinstance(item['rule'],str) and re.fullmatch('[A-Za-z_][A-Za-z0-9_]{0,127}',item['rule'])) and
        all(type(item[key]) in (int,float) and abs(item[key])<=1e6 and math.isfinite(item[key]) for key in ('expected','observed') if key in item))


class UnavailableResolver:
    sent_queries=0
    def lookup(self,_name,*,deadline):return Answer('failed',reason='resolver-unavailable')
    lookup_ns=lookup


class MessageRbl:
    def __init__(self,settings,request,*,deadline):
        self.request=request;self.runtime=RblRuntime(settings)
        self.deadline=deadline
        self.context=request
        self.required=bool(getattr(request,'native_rbl_revision',''));self.error=None
        self.finished=False;self.early_verified=False
        try:self.required=self.required or self.runtime.required()
        except FAILURES:self.required=True;self.error='runtime-unverified'

    def native(self,scan,*,threshold,deadline):
        """Reuse a proven early native result; never repeat an unbound old scan."""
        score=self.request.native_spam_score
        if not self.required:
            value=dict(score=score,source='native-exim-acl') if score is not None else scan(self.request.fd,deadline=deadline)
        elif score is not None:
            payload=getattr(self.request,'native_rbl_subjects','')
            if not payload:
                self.error='native-session-unbound'
                return dict(complete=False,source='native-rbl-unverified')
            value=dict(score=score,source='native-exim-acl',_rbl_payload=payload)
        else:value=scan(self.request.fd,deadline=deadline)
        return dict(value,threshold=threshold,complete=True)

    @staticmethod
    def discard(scan,native,reason,revision,diagnostic=None):
        scan['complete']=False;scan.setdefault('errors',[]).append('RblUnavailable')
        scan['rbl_error']=dict(reason=reason,revision=revision or None)
        if diagnostic is not None and valid_error(scan['rbl_error']|dict(diagnostic=diagnostic)):
            scan['rbl_error']['diagnostic']=diagnostic
        # An unbound score may already contain managed/admin RBL points. Keep
        # confirmed malware while refusing this score and its contribution table.
        scan['spam_score']=None;scan['spam_symbols']=[]
        for key in ('spam_report','spam_threshold','spamassassin_revision'):scan.pop(key,None)
        if native is not None:
            native.clear();native.update(complete=False,source='native-rbl-unverified')

    def finish(self,scan,native,*,allow_ip_only=False):
        """Mutate trusted engine results once, never once per recipient."""
        if self.finished:raise EngineError('RBL message decision was already evaluated')
        self.finished=True
        owned=scan.get('spam_report',{}).get('rbl_subjects')
        if not self.required and (owned is not None or native and native.get('rbl_subjects') is not None):
            self.required=True
        if not self.required:return
        reason=self.error or 'runtime-unverified';stage='runtime'
        try:
            if self.error:raise EngineError('RBL native context is not bound')
            limit=self.deadline
            if time.monotonic()>=limit:
                reason='deadline';raise EngineError('RBL stage time budget is exhausted')
            applied=self.runtime.load(self.request,deadline=limit)
            self.context=applied.context(self.request)
            revision=applied.snapshot.revision;producer=applied.producer_sha256
            reason='subjects-unverified';subjects=None;source=None;owned_subjects=None;native_subjects=None
            # Even when only the owned score is needed, an earlier native scan
            # must prove it suppressed managed queries in this same message.
            if self.request.native_spam_score is not None:
                stage='native-subjects'
                payload=getattr(self.request,'native_rbl_subjects','')
                if not payload:
                    reason='native-session-unbound';raise EngineError('Unbound early native scan')
                subjects=decode(payload,revision=revision,producer_sha256=producer);native_subjects=subjects
                reason='meta-unverified';stage='native-inputs';applied.prove_inputs('native',subjects,self.request.native_spam_score)
                source='native-spamd';self.early_verified=True
            if scan.get('spam_score') is not None:
                stage='owned-subjects'
                reason='subjects-unverified';subjects=validate(owned,revision=revision,producer_sha256=producer,require_delegation=True)
                reason='meta-unverified';stage='owned-inputs';applied.prove_inputs('owned',subjects,scan['spam_score']);owned_subjects=subjects
                source='owned-spamd'
            if native is not None:
                stage='native-subjects'
                if not native.get('complete'):raise EngineError('Native spam check did not complete')
                if '_rbl_payload' in native:
                    native_subjects=decode(native['_rbl_payload'],revision=revision,producer_sha256=producer)
                else:
                    native_subjects=parse(native.get('report'),revision=revision,producer_sha256=producer)
                reason='meta-unverified';stage='native-inputs';applied.prove_inputs('native',native_subjects,native['score'])
                native['rbl_subjects']=native_subjects
                if subjects is None:subjects=native_subjects;source='native-spamd'
            ip_only=subjects is None and allow_ip_only and native is None and scan.get('spam_score') is None and self.request.native_spam_score is None
            if subjects is None and not ip_only:raise EngineError('No verified MIME subjects are available')
            if ip_only:source='native-ip-only'
            reason='evaluation-unavailable';stage='evaluation'
            selected=json.loads(applied.snapshot._routes)
            try:
                resolver=MessageResolver(Resolver.system(maximum_queries=24))
            except FAILURES:
                # Emit actual unavailable coverage without network requests.
                # Dependent !LIST rules still need correction on this path.
                resolver=MessageResolver(UnavailableResolver())
                if not selected:
                    scan['complete']=False;scan.setdefault('errors',[]).append('RblUnavailable')
                    scan['rbl_error']=dict(reason=reason,revision=revision)
            if selected:
                from .rbl_resolvers import RoutedResolver
                resolver=RoutedResolver(resolver._resolver,selected)
            if ip_only:
                # No content engine was requested for these unmanaged recipients.
                # Domain discovery remains explicitly unavailable, never empty/
                # clean, while the authenticated peer's native IP policy runs.
                report=applied.snapshot.check(self.context,domains=None,domains_complete=False,resolver=resolver,deadline=limit)
            else:
                discoveries={}
                if owned_subjects is not None:discoveries['owned']=owned_subjects
                if native_subjects is not None and (native is not None or not discoveries):discoveries['native']=native_subjects
                views=applied.views(self.context,discoveries,resolver=resolver,deadline=limit)
                report=views.get('owned',views.get('native'))
            reason='meta-unverified'
            if owned_subjects is not None:
                stage='owned-correction'
                uri=None
                try:
                    uri=applied.uri('owned',owned_subjects,scan['spam_score'],resolver=resolver,deadline=limit)
                    if uri is not None:
                        scan['rbl_uri']=uri
                        if not uri['complete']:scan['complete']=False
                except FAILURES:
                    scan['rbl_uri_error']='unverified-uri-policy';scan['complete']=False
                correction=applied.correction('owned',report,owned_subjects,scan['spam_score'],uri=uri)
                if correction is not None:scan['rbl_meta']=correction
            scan['rbl_report']=report;scan['rbl_subject_source']=source
            if applied.native_policy is not None:
                stage='native-policy'
                states=getattr(self.context,'native_rbl_eligibility',()) or ('unknown',)*len(self.request.recipients)
                if (not isinstance(states,tuple) or len(states)!=len(self.request.recipients) or
                        any(state not in ('eligible','exempt','unknown') for state in states)):
                    raise EngineError('Native RBL eligibility does not match the envelope')
                scan['rbl_native']={state:applied.native_policy.evaluate(report,state) for state in set(states)}
            if native is not None:
                stage='native-correction'
                native_report=views['native']
                native['content_score']=native['score'];native['score']+=native_report['score']
                uri=None
                try:
                    uri=applied.uri('native',native_subjects,native['content_score'],resolver=resolver,deadline=limit)
                    if uri is not None:
                        native['rbl_uri']=uri;native['score']+=uri['score'];native['complete']=native['complete'] and uri['complete']
                except FAILURES:
                    native['rbl_uri_error']='unverified-uri-policy';native['complete']=False
                correction=applied.correction('native',native_report,native_subjects,native['content_score'],uri=uri)
                if correction is not None:
                    native['rbl_meta']=correction
                    native['score']=corrected_native_score(correction)+native_report['score']+(uri['score'] if uri else 0)
                    native['complete']=native['complete'] and correction['complete']
                native['rbl']=deepcopy(native_report);native['rbl_subject_source']='native-spamd'
                native['complete']=native['complete'] and native_report['complete']
                native.pop('_rbl_payload',None)
        except FAILURES as error:
            self.early_verified=False
            scan.pop('rbl_meta',None);scan.pop('rbl_report',None)
            scan.pop('rbl_native',None)
            scan.pop('rbl_uri',None)
            diagnostic=dict(stage=stage,**(error.diagnostic if isinstance(error,VerificationError) else dict(code='verification-failed')))
            self.discard(scan,native,reason,getattr(self.request,'native_rbl_revision',''),diagnostic)
