"""One authenticated RBL evaluation per native message, before recipient policy.

Unavailable delegation never suppresses independent AV/YARA findings. Scores
without a matching delegation proof are discarded rather than double-counted.
"""
from copy import deepcopy
import subprocess
import time

from .errors import ClamShieldError,EngineError
from .rbl_dns import DnsError,Resolver
from .rbl_runtime import RblRuntime
from .rbl_subjects import decode,parse,validate

ERRORS=frozenset({'runtime-unverified','native-session-unbound','subjects-unverified','evaluation-unavailable','deadline'})
FAILURES=(ClamShieldError,DnsError,OSError,ValueError,subprocess.SubprocessError)


class MessageRbl:
    def __init__(self,settings,request,*,deadline):
        self.request=request;self.runtime=RblRuntime(settings)
        # Leave time for decision/custody durability, and bound this stage even
        # when all engines finished quickly. It runs after independent scanning.
        self.deadline=min(deadline-4,time.monotonic()+20)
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
    def discard(scan,native,reason,revision):
        scan['complete']=False;scan.setdefault('errors',[]).append('RblUnavailable')
        scan['rbl_error']=dict(reason=reason,revision=revision or None)
        # An unbound score may already contain managed/admin RBL points. Keep
        # confirmed malware while refusing this score and its contribution table.
        scan['spam_score']=None;scan['spam_symbols']=[]
        for key in ('spam_report','spam_threshold','spamassassin_revision'):scan.pop(key,None)
        if native is not None:
            native.clear();native.update(complete=False,source='native-rbl-unverified')

    def finish(self,scan,native):
        """Mutate trusted engine results once, never once per recipient."""
        if self.finished:raise EngineError('RBL message decision was already evaluated')
        self.finished=True
        owned=scan.get('spam_report',{}).get('rbl_subjects')
        if not self.required and (owned is not None or native and native.get('rbl_subjects') is not None):
            self.required=True
        if not self.required:return
        reason=self.error or 'runtime-unverified'
        try:
            if self.error:raise EngineError('RBL native context is not bound')
            limit=min(self.deadline,time.monotonic()+3)
            if time.monotonic()>=limit:
                reason='deadline';raise EngineError('RBL stage time budget is exhausted')
            applied=self.runtime.load(self.request,deadline=limit)
            revision=applied.snapshot.revision;producer=applied.producer_sha256
            reason='subjects-unverified';subjects=None;source=None
            # Even when only the owned score is needed, an earlier native scan
            # must prove it suppressed managed queries in this same message.
            if self.request.native_spam_score is not None:
                payload=getattr(self.request,'native_rbl_subjects','')
                if not payload:
                    reason='native-session-unbound';raise EngineError('Unbound early native scan')
                subjects=decode(payload,revision=revision,producer_sha256=producer)
                source='native-spamd';self.early_verified=True
            if scan.get('spam_score') is not None:
                subjects=validate(owned,revision=revision,producer_sha256=producer,require_delegation=True)
                source='owned-spamd'
            if native is not None:
                if not native.get('complete'):raise EngineError('Native spam check did not complete')
                if '_rbl_payload' in native:
                    native_subjects=decode(native['_rbl_payload'],revision=revision,producer_sha256=producer)
                else:
                    native_subjects=parse(native.get('report'),revision=revision,producer_sha256=producer)
                native['rbl_subjects']=native_subjects
                if subjects is None:subjects=native_subjects;source='native-spamd'
            if subjects is None:raise EngineError('No verified MIME subjects are available')
            reason='evaluation-unavailable'
            try:
                report=applied.check(self.request,subjects,resolver=Resolver.system(timeout=.5,maximum_queries=24),deadline=limit)
            except FAILURES:
                # Delegation and content are verified. An unavailable resolver
                # contributes no RBL score without erasing this content result.
                scan['complete']=False;scan.setdefault('errors',[]).append('RblUnavailable')
                scan['rbl_error']=dict(reason=reason,revision=revision)
                if native is not None:
                    native.update(complete=False);native.pop('_rbl_payload',None)
                return
            scan['rbl_report']=report;scan['rbl_subject_source']=source
            if native is not None:
                native['content_score']=native['score'];native['score']+=report['score']
                native['rbl']=deepcopy(report);native['rbl_subject_source']=source
                native['complete']=native['complete'] and report['complete']
                native.pop('_rbl_payload',None)
        except FAILURES:
            self.discard(scan,native,reason,getattr(self.request,'native_rbl_revision',''))
