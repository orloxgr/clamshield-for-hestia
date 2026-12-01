from copy import deepcopy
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
from clamshield.rbl_runtime import RblRuntime
from clamshield.rbl_settings import RblSettings
from clamshield.rbl_sa import ZONES
from test_rbl import DnsFixture,reply
from test_rbl_inventory import catalog,rule
from clamshield.rbl_meta_replay import Replay
from clamshield.rbl_native import NativePolicy
from clamshield.rbl_inventory import exim_lists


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
    def test_oversized_valid_plans_refuse_before_runtime_observation_or_network_probes(self):
        empty=Replay(catalog()).plan
        with self.assertRaisesRegex(EngineError,'storage capacity'):
            self.runtime.activate(expected_revision=self.saved['revision'],zones=[],
                replay={scope:empty for scope in ('native','owned')},uri=oversized_uri_plans())
        self.assertEqual(0,self.runtime.captures);self.assertEqual(0,self.runtime.probes)
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_revoked_authorization_after_probes_cannot_publish_an_applied_receipt(self):
        def revoked():raise AccessDenied('Administrator identity changed')
        with self.assertRaises(AccessDenied):self.runtime.activate(expected_revision=self.saved['revision'],zones=[],authorize=revoked)
        self.assertEqual(1,self.runtime.probes);self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_applied_uri_plans_are_frozen_and_cannot_be_changed_with_an_old_proof(self):
        from test_rbl_uri_rules import plan
        empty=Replay(catalog());current=plan()
        self.runtime.activate(expected_revision=self.saved['revision'],zones=[],replay={scope:empty.plan for scope in ('native','owned')},
            uri={scope:current.plan for scope in ('native','owned')})
        applied=self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertEqual(current.digest,applied.owned_uri.digest);self.assertEqual(current.digest,applied.native_uri.digest)
        captures=self.runtime.captures
        with self.store.locked() as directory:
            value=self.store._read_json(directory,'rbl-applied.json');value['uri']['owned']['rules']['URL_SBL']['scores'][1]=7
            self.store._write_json(directory,'rbl-applied.json',value)
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertEqual(captures,self.runtime.captures)

    def test_native_filter_snapshot_and_current_file_are_bound_to_the_applied_receipt(self):
        preview,zones=exim_lists('zen.spamhaus.org!=127.255.255.252');native=NativePolicy.from_inventory(preview)
        self.runtime.observed['files'][str(self.runtime.native_list)]='e'*64
        with patch.object(self.runtime,'native_lists',return_value=(preview,list(zones),'e'*64)):
            self.runtime.activate(expected_revision=self.saved['revision'],zones=list(zones),native_policy=native.plan)
            applied=self.runtime.load(self.request(),deadline=time.monotonic()+2)
            self.assertEqual(native.digest,applied.native_policy.digest)
        original=(self.root/'rbl-applied.json').read_bytes()
        changed=exim_lists('zen.spamhaus.org=127.0.0.3')[0]
        with patch.object(self.runtime,'native_lists',return_value=(changed,list(zones),'e'*64)):
            with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)
            self.assertFalse(self.runtime.status()['verified'])
        self.assertEqual(original,(self.root/'rbl-applied.json').read_bytes())
    def test_private_applied_receipt_freezes_distinct_engine_plans_and_rejects_changed_plan(self):
        native=Replay(catalog(rule('PSBL',rbl=['check_rbl',['p','psbl.surriel.com']]),
            rule('META',[0,1,0,1],meta='HEADER && PSBL',dependencies=['HEADER','PSBL'])))
        owned=Replay(catalog())
        self.runtime.activate(expected_revision=self.saved['revision'],zones=[],replay={'native':native.plan,'owned':owned.plan})
        applied=self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertEqual(native.digest,applied.native_replay.digest);self.assertEqual(owned.digest,applied.owned_replay.digest)
        captures=self.runtime.captures
        with self.store.locked() as directory:
            value=self.store._read_json(directory,'rbl-applied.json')
            value['replay']['native']['rules']['META']['scores'][1]=9
            self.store._write_json(directory,'rbl-applied.json',value)
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertEqual(captures,self.runtime.captures)

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.settings=SimpleNamespace(state=self.root);self.store=RblSettings(self.settings)
        self.policy=draft({'spamrats-spam':{'spam':2}},fresh=False)
        saved=self.store.initialize(self.policy);self.policy['lists']['spamrats-spam']['enabled']=True
        self.saved=self.store.save(self.policy,expected_revision=saved['revision'],credentials={'spamrats':'first-key'})
        self.runtime=FixtureRuntime(self.settings)
        self.maps=patch('clamshield.rbl_runtime.inspect',return_value={'dns_query_blocked':dict.fromkeys(ZONES,1)})
        self.maps.start();self.addCleanup(self.maps.stop)
        self.access=patch('clamshield.rbl_runtime.RblAccess.require')
        self.access.start();self.addCleanup(self.access.stop)

    def activate(self):return self.runtime.activate(expected_revision=self.saved['revision'],zones=[])

    def test_provider_access_gate_precedes_runtime_probes_and_receipt_publication(self):
        self.access.stop()
        with patch('clamshield.rbl_access.Resolver.system',return_value=SimpleNamespace(servers=[('127.0.0.1',5353,2)])):
            with self.assertRaises(ClamShieldError):self.activate()
        self.assertEqual(0,self.runtime.captures);self.assertEqual(0,self.runtime.probes)
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_access_becoming_stale_during_runtime_proof_cannot_publish_active(self):
        with patch('clamshield.rbl_runtime.RblAccess.require',side_effect=[None,ClamShieldError('Access changed')]) as gate:
            with self.assertRaises(ClamShieldError):self.activate()
        self.assertEqual(2,gate.call_count);self.assertEqual(1,self.runtime.probes)
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_smtp_reads_never_wait_for_a_settings_or_transition_lock(self):
        self.activate()
        with self.store.locked():
            with self.assertRaises(BlockingIOError):self.runtime.required()
            with self.assertRaises(BlockingIOError):self.runtime.load(self.request(),deadline=time.monotonic()+2)


    def test_partial_delegation_and_transition_gate_old_native_sessions(self):
        self.runtime.config=self.root/'owned.cf';self.runtime.plugin=self.root/'owned.pm'
        self.assertFalse(self.runtime.required())
        self.runtime.config.write_text('partial delegation')
        self.assertTrue(self.runtime.required());self.runtime.config.unlink()
        for state,required in (('prepared',False),('applying',True),('active',True),('review',True),('restored',False)):
            with self.store.locked() as directory:
                self.store._write_json(directory,'rbl-transition.json',dict(owner='clamshield',schema=1,state=state))
            self.assertIs(required,self.runtime.required())
        self.activate();self.assertTrue(self.runtime.required())
        self.runtime.retire();self.assertFalse(self.runtime.required())

    def request(self,**changes):
        return SimpleNamespace(**(dict(peer_pid=os.getpid(),peer_start=1,native_rbl_revision=self.saved['revision'],
            flags=1,authenticated_id='',remote_ip='8.8.8.8')|changes))

    def test_missing_smtp_revision_only_binds_verified_native_local_input(self):
        from clamshield.mail_bridge import MailRequest
        from dataclasses import replace
        self.activate()
        local=MailRequest('local-control','', '', '', 'local',('inbox@example.test',),0,99,
                          peer_pid=os.getpid(),peer_start=1)
        for flags in (0,2,3):
            request=replace(local,flags=flags)
            applied=self.runtime.load(request,deadline=float('inf'))
            context=applied.context(request)
            self.assertEqual(self.saved['revision'],context.native_rbl_revision)
            self.assertEqual(('exempt',),context.native_rbl_eligibility)
            self.assertEqual('',request.native_rbl_revision)
        for request in (replace(local,flags=1),replace(local,native_spam_score=0),
                        replace(local,native_rbl_subjects='unbound'),replace(local,native_rbl_revision='f'*64)):
            with self.assertRaises(EngineError):self.runtime.load(request,deadline=float('inf'))
        self.runtime.observed['files']['fixture-config']='f'*64
        with self.assertRaises(EngineError):self.runtime.load(local,deadline=float('inf'))

    def test_saved_draft_is_not_applied_until_both_probes_and_capture_stability_pass(self):
        self.assertEqual({'state':'not-applied','verified':False},self.runtime.status())
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)
        result=self.activate()
        self.assertTrue(result['verified']);self.assertEqual(1,self.runtime.probes)
        self.assertEqual(2,self.runtime.captures)
        self.assertEqual(0o600,(self.root/'rbl-applied.json').stat().st_mode&0o777)
        self.assertTrue(self.runtime.status()['verified'])
        self.assertNotIn('first-key',str(result)+str(self.runtime.status()))

    def test_later_save_preserves_frozen_keys_and_scores_in_applied_snapshot(self):
        self.activate()
        changed=deepcopy(self.policy);changed['lists']['spamrats-spam']['scores']['spam']=9
        self.store.save(changed,expected_revision=self.saved['revision'],credentials={'spamrats':'replacement-key'})
        snapshot=self.runtime.load(self.request(),deadline=time.monotonic()+2)
        with DnsFixture(lambda data,*_:reply(data,['127.0.0.38'])) as dns:
            from test_rbl_subjects import evidence
            result=snapshot.check(self.request(),evidence(revision=self.saved['revision'],producer_sha256='d'*64,domains=[]),
                                  resolver=dns.resolver(),deadline=time.monotonic()+2)
            self.assertEqual(2,result['score']);self.assertIn('.first-key.',dns.events[0][1])
        self.assertNotIn('first-key',repr(snapshot)+json.dumps(result))

    def test_draft_change_during_probe_aborts_compare_and_swap_without_publishing(self):
        self.runtime.during_probe=lambda:self.store.save(self.policy,expected_revision=self.saved['revision'],credentials={'spamrats':'second-key'})
        with self.assertRaises(Conflict):self.activate()
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_runtime_change_and_failed_probe_cannot_publish_active(self):
        def changed():self.runtime.observed['owned']['birth']+=1
        self.runtime.during_probe=changed
        with self.assertRaises(Conflict):self.activate()
        self.assertFalse((self.root/'rbl-applied.json').exists())
        def failed():raise EngineError('Unverified daemon')
        self.runtime.during_probe=failed
        with self.assertRaises(EngineError):self.activate()
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_later_allow_in_either_parsed_map_prevents_activation(self):
        self.maps.stop()
        for index in (0,1):
            maps=[{'dns_query_blocked':dict.fromkeys(ZONES,1)} for _ in range(2)]
            maps[index]['dns_query_blocked']['private-key.zen.dq.spamhaus.net']=0
            with self.subTest(path=index),patch('clamshield.rbl_runtime.inspect',side_effect=maps),self.assertRaises(EngineError):self.activate()
        self.assertEqual(0,self.runtime.probes)

    def test_wrong_native_revision_or_unverified_peer_never_loads_a_snapshot(self):
        self.activate();count=self.runtime.captures
        for request,kind in ((self.request(native_rbl_revision='d'*64),EngineError),
                             (self.request(native_rbl_revision=''),EngineError),(self.request(peer_pid=None),AccessDenied)):
            with self.assertRaises(kind):self.runtime.load(request,deadline=time.monotonic()+2)
        self.assertEqual(count,self.runtime.captures)

    def test_runtime_drift_fails_without_retries_or_mutating_receipt(self):
        self.activate();before=(self.root/'rbl-applied.json').read_bytes()
        self.runtime.observed['files']['fixture-config']='f'*64
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertFalse(self.runtime.status()['verified'])
        self.assertEqual(before,(self.root/'rbl-applied.json').read_bytes())
        self.assertEqual(1,self.runtime.probes)

    def test_explicit_suspend_during_verification_cannot_be_overwritten(self):
        self.activate();self.runtime.during_probe=self.runtime.suspend
        with self.assertRaises(Conflict):self.activate()
        self.assertEqual('review',self.runtime.status()['state'])
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)

    def test_unsafe_private_receipt_or_unknown_record_name_is_rejected(self):
        self.activate();path=self.root/'rbl-applied.json';path.chmod(0o644)
        with self.assertRaises(ClamShieldError):self.runtime.status()
        path.chmod(0o600)
        with self.store.locked() as directory:
            with self.assertRaises(ClamShieldError):self.store._write_json(directory,'../other.json',{})

    def test_real_verifier_does_not_adopt_absent_delegation_files_or_change_services(self):
        runtime=RblRuntime(self.settings,config=self.root/'absent.cf')
        with self.assertRaises((OSError,EngineError)):runtime.activate(expected_revision=self.saved['revision'],zones=[])
        self.assertFalse((self.root/'rbl-applied.json').exists())

    def test_null_or_duplicate_private_records_are_not_treated_as_missing_defaults(self):
        path=self.root/'rbl-applied.json';path.write_text('null');path.chmod(0o600)
        with self.assertRaises(ClamShieldError):self.runtime.status()
        path=self.root/'rbl-settings.json';path.write_text('null')
        with self.assertRaises(ClamShieldError):self.store.initialize(self.policy)
        self.assertEqual('null',path.read_text())
        path.write_text('{"schema":1,"schema":2}')
        with self.assertRaises(ClamShieldError):self.store.read()

    def probe_reports(self,native_change=None,owned_change=None,*,replay=None):
        from test_rbl_subjects import evidence
        from clamshield.mail_bridge import validate_snapshot
        revision=self.saved['revision'];marker='CLAMSHIELD_RBL_READY_'+revision[:16]
        metadata=evidence(revision=revision,producer_sha256='d'*64,domains=[])
        if replay is not None:
            metadata.update(schema=2,meta=dict(schema=1,plans=sorted({plan.digest for plan in replay.values()}),score_set=1,
                complete=True,reason=None,engine_score=1.5,counts={},weights={},hits={},charges={}))
        native=dict(report=marker,rbl_subjects=deepcopy(metadata))
        owned=dict(symbols=[marker,'CLAMSHIELD_CONFIG_'+('c'*16)],rbl_subjects=deepcopy(metadata),_peer={'pid':123,'birth':456})
        if replay is not None:native['score']=owned['score']=1.5
        if native_change:native_change(native)
        if owned_change:owned_change(owned)
        seen=[]
        def scan(report):
            def receive(fd,**kwargs):
                validate_snapshot(fd);seen.append(fd)
                self.assertIn(('X-ClamShield-RBL-Probe: '+revision).encode(),os.pread(fd,4096,0))
                return report
            return receive
        real=RblRuntime(self.settings)
        with patch('clamshield.native_spam_client.NativeSpamAssassin.scan',side_effect=scan(native)), \
             patch('clamshield.mail_scanners.SpamAssassin.scan',side_effect=scan(owned)), \
             patch('clamshield.spamassassin_binding.process',return_value={}), \
             patch('clamshield.spamassassin.SpamAssassinControls.verify_contributions'):
            real._probe(revision,self.runtime.observed,deadline=time.monotonic()+2,replay=replay)
        self.assertEqual(2,len(seen))
        with self.assertRaises(OSError):os.fstat(seen[0])

    def test_real_probe_logic_requires_both_sources_and_the_owned_configuration_canary(self):
        self.probe_reports()
        for field,change in (('native',lambda report:report['rbl_subjects'].update(producer_sha256='f'*64)),
                            ('owned',lambda report:report['rbl_subjects'].update(revision='f'*64)),
                            ('owned',lambda report:report['symbols'].pop()),
                            ('native',lambda report:report.update(report='No canary'))):
            with self.subTest(field=field),self.assertRaises((ClamShieldError,EngineError)):
                self.probe_reports(change if field=='native' else None,change if field=='owned' else None)

    def test_probe_requires_frozen_replay_plans_exact_inputs_and_original_engine_score(self):
        plan=Replay(catalog());plans={'native':plan,'owned':plan}
        self.probe_reports(replay=plans)
        for change in (lambda report:report.update(score=4),
                lambda report:report['rbl_subjects']['meta'].update(plans=['f'*64]),
                lambda report:report['rbl_subjects']['meta']['counts'].update(UNREQUESTED=0),
                lambda report:report['rbl_subjects']['meta'].update(complete=False,reason='evidence-limit')):
            with self.assertRaises((ClamShieldError,EngineError)):self.probe_reports(native_change=change,replay=plans)
        def unexpected(report):
            report['rbl_subjects'].update(schema=2,meta=dict(schema=1,plans=[plan.digest],score_set=1,
                complete=True,reason=None,engine_score=1.5,counts={},weights={},hits={},charges={}))
        with self.assertRaises(EngineError):self.probe_reports(native_change=unexpected)

    def test_incomplete_probe_never_proves_runtime_readiness(self):
        def incomplete(report):report['rbl_subjects'].update(complete=False,reason='parser-incomplete')
        with self.assertRaises(EngineError):self.probe_reports(owned_change=incomplete)

    def test_native_delegation_cannot_omit_a_managed_list_or_hide_an_expression(self):
        path=self.root/'dnsbl.conf';path.write_text('private-key.zen.dq.spamhaus.net!=127.255.255.252\ncustom.example\n')
        runtime=RblRuntime(self.settings,native_list=path)
        self.assertEqual(64,len(runtime._native_zones(['private-key.zen.dq.spamhaus.net'])))
        with self.assertRaises(EngineError):runtime._native_zones([])
        path.write_text('${lookup{private-key}lsearch{/private/file}}\n')
        with self.assertRaises(EngineError):runtime._native_zones([])

    def test_transition_beginning_during_runtime_capture_cannot_load_a_snapshot(self):
        self.activate();capture=self.runtime._capture
        def suspended(*args,**kwargs):
            observed=capture(*args,**kwargs);self.runtime.suspend();return observed
        self.runtime._capture=suspended
        with self.assertRaises(Conflict):self.runtime.load(self.request(),deadline=time.monotonic()+2)
        self.assertFalse(self.runtime.status()['verified'])

    def test_retirement_preserves_saved_choices_and_cannot_load_a_runtime_snapshot(self):
        self.activate();saved=self.store.read();self.runtime.retire()
        self.assertEqual('restored',self.runtime.status()['state'])
        self.assertEqual(saved,self.store.read())
        with self.assertRaises(EngineError):self.runtime.load(self.request(),deadline=time.monotonic()+2)


if __name__=='__main__':unittest.main()
