from copy import deepcopy
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from clamshield.errors import AccessDenied,ClamShieldError,Conflict,EngineError
from clamshield.rbl_policy import draft
from clamshield.rbl_runtime import RblRuntime,receipt
from clamshield.rbl_settings import RblSettings
from test_rbl import DnsFixture,reply
from test_rbl_inventory import catalog
from clamshield.rbl_meta_replay import Replay

def oversized_uri_plans():
    from test_rbl_uri_rules import plan
    row=plan().plan['rules']['URL_SBL'];row['scores']=[1.1234567890123456]*4
    large=dict(schema=1,aggregation='maximum-per-message',rules={
        'URL_'+'X'*120+str(index).zfill(4):deepcopy(row) for index in range(64)})
    return {scope:deepcopy(large) for scope in ('native','owned')}


class FixtureRuntime(RblRuntime):
    """External service observations are injected; private storage is real."""
    def __init__(self,settings):
        super().__init__(settings);self.captures=0;self.probes=0;self.during_probe=lambda:None
        self.observed=dict(native=dict(active=True,pid=123,birth=456),owned=dict(pid=789,birth=101),
            files={'fixture-config':'a'*64,str(self.source):'d'*64},
            configuration={'native':'b'*64,'owned':{},'package':'fixture-1'},owned_policy='c'*64)
    def _capture(self,*args,**kwargs):self.captures+=1;return deepcopy(self.observed)
    def _probe(self,*args,**kwargs):self.probes+=1;self.during_probe()


@unittest.skipUnless(os.geteuid()==0,'Descriptor-relative private RBL state requires root')
class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.settings=SimpleNamespace(state=self.root);self.store=RblSettings(self.settings)
        self.policy=draft({'spamrats-spam':{'spam':2}},fresh=False)
        saved=self.store.initialize(self.policy);self.policy['lists']['spamrats-spam']['enabled']=True
        self.saved=self.store.save(self.policy,expected_revision=saved['revision'],credentials={'spamrats':'first-key'})
        self.runtime=FixtureRuntime(self.settings)

    def request(self,**changes):
        return SimpleNamespace(**(dict(peer_pid=os.getpid(),peer_start=1,native_rbl_revision=self.saved['revision'],
            flags=1,authenticated_id='',remote_ip='8.8.8.8',native_spam_score=None,native_rbl_subjects='',
            recipients=('inbox@example.test',))|changes))

    def activate(self):return self.runtime.activate(expected_revision=self.saved['revision'],zones=[])

    def legacy(self,*,state='review'):
        self.activate()
        with self.store.locked() as directory:
            value=self.store._read_json(directory,'rbl-applied.json')
            value.update(schema=1,state=state,proof=dict(native=dict(pid=123,birth=1),owned=dict(pid=456,birth=2),
                files={'/opt/clamshield.releases/old/tools/rbl-subjects.pm':'e'*64,'/run/clamshield-exim/policy.conf':'f'*64},
                configuration={'package':'old'},owned_policy='a'*64))
            self.store._write_json(directory,'rbl-applied.json',value)
        return value

    def test_new_selection_requires_no_daemon_probes_or_runtime_approval(self):
        self.assertEqual({'state':'not-applied','applied':False},self.runtime.status())
        result=self.activate();self.assertTrue(result['applied']);self.assertTrue(self.runtime.status()['applied'])
        with self.store.locked() as directory:value=self.store._read_json(directory,'rbl-applied.json')
        self.assertEqual(2,value['schema']);self.assertNotIn('proof',value)
        self.assertEqual(0,self.runtime.captures);self.assertEqual(0,self.runtime.probes)
        self.assertEqual(0o600,(self.root/'rbl-applied.json').stat().st_mode&0o777)
        self.assertNotIn('first-key',str(result)+str(self.runtime.status()))

    def test_old_review_and_stale_runtime_proof_do_not_prevent_actual_dns_queries(self):
        from test_rbl_subjects import evidence
        value=self.legacy()
        # A failed/malformed old verification record is irrelevant to operation.
        (self.root/'rbl-verification.json').write_text('{obsolete-failed-verification')
        before=(self.root/'rbl-applied.json').read_bytes()
        applied=self.runtime.load(self.request(),deadline=float('inf'))
        producer=hashlib.sha256(self.runtime.source.read_bytes()).hexdigest()
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.38'])) as dns:
            result=applied.check(self.request(),evidence(revision=self.saved['revision'],producer_sha256=producer,domains=[]),
                resolver=dns.resolver(),deadline=time.monotonic()+2)
        self.assertEqual(2,result['score']);self.assertEqual(1,len(dns.events));self.assertTrue(result['complete'])
        self.assertEqual('active',self.runtime.status()['state']);self.assertEqual(before,(self.root/'rbl-applied.json').read_bytes())
        retained=self.runtime.retain();self.assertTrue(retained['applied'])
        with self.store.locked() as directory:current=self.store._read_json(directory,'rbl-applied.json')
        self.assertEqual(value['record'],current['record']);self.assertEqual(value['applied_at'],current['applied_at'])
        self.assertNotIn('proof',current);self.assertEqual(2,current['schema'])

    def test_restart_policy_rebuild_and_code_release_path_do_not_disable_selected_lists(self):
        self.legacy(state='active');before=(self.root/'rbl-applied.json').read_bytes()
        self.runtime.observed['owned']['pid']=9876
        self.runtime.observed['files']['fixture-config']='f'*64
        source=self.root/'next-release'/'tools'/'rbl-subjects.pm';source.parent.mkdir(parents=True)
        source.write_bytes(self.runtime.source.read_bytes());self.runtime.source=source
        with patch('subprocess.run',side_effect=AssertionError('No runtime commands in message path')):
            snapshot=self.runtime.load(self.request(),deadline=float('inf'));status=self.runtime.status()
        self.assertTrue(status['applied']);self.assertEqual(self.saved['revision'],snapshot.snapshot.revision)
        self.assertEqual(before,(self.root/'rbl-applied.json').read_bytes());self.assertEqual(0,self.runtime.captures)

    def test_old_review_in_message_path_queries_first_match_and_advances_on_provider_error(self):
        from clamshield.rbl_mail import MessageRbl
        for row in self.policy['lists'].values():row['enabled']=False
        for identifier,score in (('psbl',2),('spamcop',4)):
            self.policy['lists'][identifier].update(enabled=True,scores={'spam':score})
        order=self.policy['order']['ip-blocklist'];order.remove('psbl');order.remove('spamcop')
        self.policy['order']['ip-blocklist']=['psbl','spamcop']+order
        self.saved=self.store.save(self.policy,expected_revision=self.saved['revision'],credentials={})
        self.legacy()
        for failure,expected in ((False,2),(True,4)):
            def answer(data,name,*_):
                return reply(data,['127.255.255.252'] if failure and name.endswith('.psbl.surriel.com') else ['127.0.0.2'])
            with self.subTest(provider_error=failure),DnsFixture(answer) as dns:
                scan=dict(complete=True,errors=[],spam_score=None)
                with patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver()):
                    message=MessageRbl(self.settings,self.request(),deadline=float('inf'))
                    message.finish(scan,None,allow_ip_only=True)
                self.assertNotIn('rbl_error',scan);self.assertEqual(expected,scan['rbl_report']['score'])
                self.assertEqual(2 if failure else 1,len(dns.events))
                observations=scan['rbl_report']['checks'][0]['observations']
                self.assertEqual('listed' if failure else 'skipped-after-match',observations[1]['state'])

    def test_newer_unsaved_or_unapplied_draft_does_not_replace_selected_keys_and_scores(self):
        self.legacy();before=self.store.read();changed=deepcopy(self.policy);changed['lists']['spamrats-spam']['scores']['spam']=9
        draft=self.store.save(changed,expected_revision=self.saved['revision'],credentials={'spamrats':'replacement-key'})
        self.runtime.retain();snapshot=self.runtime.load(self.request(),deadline=float('inf'))
        from test_rbl_subjects import evidence
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.38'])) as dns:
            result=snapshot.check(self.request(),evidence(revision=self.saved['revision'],producer_sha256=snapshot.producer_sha256,domains=[]),
                                  resolver=dns.resolver(),deadline=time.monotonic()+2)
        self.assertEqual(2,result['score']);self.assertIn('.first-key.',dns.events[0][1]);self.assertEqual(draft,self.store.read())
        self.assertNotIn('first-key',repr(snapshot)+json.dumps(result))

    def test_real_recipe_storage_limit_precedes_publication(self):
        empty=Replay(catalog()).plan
        with patch.dict('clamshield.rbl_runtime.PRIVATE_LIMITS',{'rbl-applied.json':4096}), self.assertRaisesRegex(EngineError,'storage capacity'):
            self.runtime.activate(expected_revision=self.saved['revision'],zones=[],
                replay={scope:empty for scope in ('native','owned')},uri=oversized_uri_plans())
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_administrator_authority_and_current_save_revision_still_required(self):
        def revoked():raise AccessDenied('Administrator identity changed')
        with self.assertRaises(AccessDenied):self.runtime.activate(expected_revision=self.saved['revision'],zones=[],authorize=revoked)
        with self.assertRaises(Conflict):self.runtime.activate(expected_revision='f'*64,zones=[])
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_smtp_reads_never_wait_for_settings_lock(self):
        self.activate()
        with self.store.locked():
            with self.assertRaises(BlockingIOError):self.runtime.required()
            with self.assertRaises(BlockingIOError):self.runtime.load(self.request(),deadline=float('inf'))

    def test_local_messages_do_not_require_incoming_smtp_metadata(self):
        from clamshield.mail_bridge import MailRequest
        from dataclasses import replace
        self.legacy()
        local=MailRequest('local-control','', '', '', 'local',('inbox@example.test',),0,99,peer_pid=os.getpid(),peer_start=1)
        for flags in (0,2,3):
            request=replace(local,flags=flags);applied=self.runtime.load(request,deadline=float('inf'))
            context=applied.context(request);self.assertEqual(self.saved['revision'],context.native_rbl_revision)
            self.assertEqual(('exempt',),context.native_rbl_eligibility);self.assertEqual('',request.native_rbl_revision)
        for request in (replace(local,flags=1),replace(local,native_spam_score=0),replace(local,native_rbl_revision='f'*64)):
            with self.assertRaises(EngineError):self.runtime.load(request,deadline=float('inf'))

    def test_wrong_envelope_revision_or_untrusted_transport_is_not_an_authorized_ip(self):
        self.activate()
        for request,kind in ((self.request(native_rbl_revision='d'*64),EngineError),
                             (self.request(native_rbl_revision=''),EngineError),(self.request(peer_pid=None),AccessDenied)):
            with self.assertRaises(kind):self.runtime.load(request,deadline=float('inf'))

    def test_removal_keeps_choices_but_does_not_reenable_retired_integration(self):
        self.legacy(state='restored');saved=self.store.read();self.runtime.retain()
        self.assertEqual('restored',self.runtime.status()['state']);self.assertFalse(self.runtime.status()['applied'])
        self.assertEqual(saved,self.store.read())
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=float('inf'))

    def test_unsafe_or_malformed_settings_are_not_silently_adopted(self):
        self.activate();path=self.root/'rbl-applied.json';path.chmod(0o644)
        with self.assertRaises(ClamShieldError):self.runtime.status()
        path.chmod(0o600);path.write_text('null')
        with self.assertRaises(ClamShieldError):self.runtime.status()
        path.write_text('{"schema":2,"schema":2}')
        with self.assertRaises(ClamShieldError):self.runtime.status()


if __name__=='__main__':unittest.main()
