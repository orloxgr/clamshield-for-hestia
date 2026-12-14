from contextlib import contextmanager
from copy import deepcopy
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import AccessDenied,ClamShieldError,Conflict,EngineError
from clamshield.rbl_policy import draft
from clamshield.rbl_settings import RblSettings
from clamshield.rbl_transition import RblTransition
from clamshield.rbl_inventory import exim_lists


def engine_plan():return dict(schema=1,leaves={},rules={},order=[],inputs=[])


class FixtureTransition(RblTransition):
    """Real private ownership/files; explicit fake service/probe observations."""
    @contextmanager
    def control(self):
        with self.locked():yield
    def plan(self,expected_revision):
        self.store.snapshot(expected_revision=expected_revision)
        return (dict(revision=expected_revision,zones=[],stamp={'producer':hashlib.sha256(self.source.read_bytes()).hexdigest(),'source':'f'*64},
                     replay={scope:engine_plan() for scope in ('native','owned')},native_policy=dict(schema=1,entries=[]),
                     fixture=self.fixture_generation),'private delegation config','delegated native policy',
                     dict(exim=exim_lists('')[0],native=dict(lists={},meta_rules={}),owned=dict(lists={},meta_rules={})))
    def services(self):return {kind:dict(active=True,pid=index+10,birth=100,unit=kind) for index,kind in enumerate(('native','owned','exim'))}
    def restart(self,value,kind,expected):
        self.phase(value,kind+'-restart-intent');self.actions.append('restart-'+kind)
        if self.fail==kind:raise EngineError('Private diagnostic must not be retained')
        self.phase(value,kind+'-restarted')
    def reload_exim(self,value,expected):
        self.phase(value,'exim-reload-intent');self.actions.append('reload-exim')
        if self.fail=='exim':raise EngineError('Private diagnostic must not be retained')
        self.phase(value,'exim-reloaded')


@unittest.skipUnless(os.geteuid()==0,'Owned transition files require root')
class TransitionTests(unittest.TestCase):
    def test_restoration_preserves_saved_policy_keys_and_pending_unapplied_draft(self):
        self.apply(self.prepare())
        changed=self.store.save(self.saved['policy'],expected_revision=self.saved['revision'],credentials={'spamrats':'saved-fixture-key'})
        before=(self.state/'rbl-settings.json').read_bytes()
        self.controller.restore()
        self.assertEqual(before,(self.state/'rbl-settings.json').read_bytes())
        self.assertEqual(changed,self.store.read());self.assertFalse(self.controller.config.exists())

    def test_applied_storage_budget_is_checked_before_files_services_and_access_queries(self):
        from test_rbl_runtime import oversized_uri_plans
        original=self.controller.plan
        def huge(revision):
            plan,content,policy,inventory=original(revision);plan['uri']=oversized_uri_plans()
            return plan,content,policy,inventory
        self.controller.plan=huge
        review=self.prepare()
        with patch('clamshield.rbl_transition.RblAccess.require') as access, patch.dict('clamshield.rbl_runtime.PRIVATE_LIMITS',{'rbl-applied.json':4096}):
            with self.assertRaisesRegex(EngineError,'storage capacity'):self.apply(review)
            access.assert_not_called()
        self.assertEqual([],self.controller.actions);self.assertFalse(self.controller.config.exists())
        self.controller.runtime.suspend.assert_not_called()

    def test_review_token_is_bound_to_the_preparing_administrator_generation(self):
        reviewer=dict(actor='admin',identity='original-generation')
        review=self.controller.prepare(expected_revision=self.saved['revision'],reviewer=reviewer)
        for binding in (None,reviewer|dict(identity='recreated-generation'),reviewer|dict(actor='other')):
            with self.assertRaises(AccessDenied):self.controller.apply(expected_revision=self.saved['revision'],review_token=review['review_token'],reviewer=binding)
        self.assertEqual([],self.controller.actions);self.assertFalse(self.controller.config.exists())
        self.assertTrue(self.controller.apply(expected_revision=self.saved['revision'],review_token=review['review_token'],reviewer=reviewer)['applied'])

    def test_authorization_revoked_after_preparation_cannot_mutate_files_or_services(self):
        review=self.prepare()
        def revoked():raise AccessDenied('Administrator identity changed')
        with self.assertRaises(AccessDenied):self.controller.apply(expected_revision=self.saved['revision'],review_token=review['review_token'],authorize=revoked)
        self.assertEqual([],self.controller.actions);self.assertFalse(self.controller.config.exists());self.controller.runtime.suspend.assert_not_called()

    def test_restore_authorization_is_required_before_any_file_or_service_mutation(self):
        self.apply(self.prepare());before=self.controller.config.read_bytes();self.controller.actions.clear()
        def revoked():raise AccessDenied('Administrator identity changed')
        with self.assertRaises(AccessDenied):self.controller.restore(authorize=revoked)
        self.assertEqual(before,self.controller.config.read_bytes());self.assertEqual([],self.controller.actions)
        self.controller.runtime.retire.assert_not_called()

    def test_uri_baseline_survives_owned_dns_denies_without_resetting_admin_opt_outs(self):
        from clamshield.rbl_uri_rules import UriRules
        from test_rbl_inventory import catalog,rule
        raw=catalog(rule('URI',[0,1.5,0,1.8],uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,
            subtest='2130706434-2130706434'),flags='net a'))
        original=UriRules.from_catalog(raw);shadowed=deepcopy(raw);shadowed['dns_query_blocked']={'zen.spamhaus.org':1}
        self.assertFalse(UriRules.from_catalog(shadowed).plan['rules']['URI']['enabled'])
        self.assertTrue(self.controller.uri_baseline(shadowed,original).plan['rules']['URI']['enabled'])
        disabled=UriRules.from_catalog(raw|dict(skip_uribl_checks=1))
        self.assertFalse(self.controller.uri_baseline(shadowed,disabled).plan['rules']['URI']['enabled'])
        shadowed['rules'][0]['scores'][1]=9
        with self.assertRaises(Conflict):self.controller.uri_baseline(shadowed,original)

    def test_reviewed_uri_plan_covers_only_its_exact_subject_scope_and_weights(self):
        from test_rbl_uri_rules import plan as make_uri
        original=self.controller.plan;uri=make_uri().plan
        def supported(revision):
            plan,content,policy,inventory=original(revision);plan['uri']={scope:uri for scope in ('native','owned')}
            inventory['native']['lists']={'spamhaus-zen':{'rules':[dict(name='URL_SBL',mapped=False,dns_allowed=True,
                subject='uri-host-ip',scores=[0,1.5,0,1.8])]}}
            return plan,content,policy,inventory
        self.controller.plan=supported
        self.assertTrue(self.apply(self.prepare())['applied'])
        self.assertEqual(uri,self.controller.runtime.activate.call_args.kwargs['uri']['native'])
        plan,_cf,_policy,inventory=supported(self.saved['revision'])
        inventory['native']['lists']['spamhaus-zen']['rules'][0]['subject']='other-envelope'
        with self.assertRaises(Conflict):self.controller.require_migration(plan,inventory)

    def setUp(self):
        # Mutation parents must all be root-owned without writable ancestors.
        # /tmp intentionally fails that deployment rule even with a safe child.
        self.temp=tempfile.TemporaryDirectory(dir='/root');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.root.chmod(0o700)
        self.state=self.root/'state';self.state.mkdir(mode=0o700)
        self.settings=SimpleNamespace(state=self.state,prepare=lambda:None)
        self.store=RblSettings(self.settings)
        self.saved=self.store.initialize(draft({'psbl':{'spam':2.7}},fresh=True))
        self.policy=self.root/'policy.conf';self.policy.write_text('current legacy policy')
        self.source=self.root/'source.pm';self.source.write_text('fixture producer')
        self.controller=FixtureTransition(self.settings,config=self.root/'owned.cf',plugin=self.root/'owned.pm',
            source=self.source,policy=self.policy)
        self.controller.fixture_generation=1;self.controller.actions=[];self.controller.fail=None
        self.controller.runtime=Mock();self.controller.runtime.status.return_value={'state':'not-applied','applied':False}
        self.controller.runtime.activate.return_value={'applied':True,'state':'active'}
        self.parser=patch('clamshield.rbl_transition.inspect',return_value={'dns_query_blocked':{}})
        self.parser.start();self.addCleanup(self.parser.stop)
        self.verifier=patch('clamshield.rbl_transition.verify');self.verifier.start();self.addCleanup(self.verifier.stop)
        self.native=patch('clamshield.rbl_transition.acl.candidate',side_effect=lambda **options:
            dict(content='delegated native policy' if options.get('rbl_revision') else 'current legacy policy',native_sha256='f'*64))
        self.native.start();self.addCleanup(self.native.stop)
        self.access=patch('clamshield.rbl_transition.RblAccess.require')
        self.access.start();self.addCleanup(self.access.stop)

    def prepare(self):return self.controller.prepare(expected_revision=self.saved['revision'])
    def apply(self,plan):return self.controller.apply(expected_revision=self.saved['revision'],review_token=plan['review_token'])

    def test_missing_provider_controls_abort_before_any_file_or_service_action(self):
        plan=self.prepare();self.access.stop()
        with patch('clamshield.rbl_access.Resolver.system',return_value=SimpleNamespace(servers=[('127.0.0.1',5353,2)])):
            with self.assertRaises(ClamShieldError):self.apply(plan)
        self.assertEqual([],self.controller.actions);self.controller.runtime.suspend.assert_not_called()
        self.assertFalse(self.controller.config.exists());self.assertFalse(self.controller.plugin.exists())
        self.assertEqual('current legacy policy',self.policy.read_text())

    def test_unreconciled_native_or_mixed_rules_cannot_be_silently_disabled(self):
        original=self.controller.plan
        for native in (False,True):
            def incompatible(revision):
                plan,content,policy,inventory=original(revision)
                if native:plan['zones']=['zen.spamhaus.org']
                else:inventory['native']['meta_rules']={'CONTENT':{'kind':'mixed'}}
                if native:plan['native_policy']=dict(schema=1,entries=[dict(position=1,id='psbl',categories=['spam'],condition=None)])
                return plan,content,policy,inventory
            with self.subTest(native=native):
                self.controller.plan=incompatible;review=self.prepare()
                with self.assertRaises(Conflict):self.apply(review)
                self.assertEqual([],self.controller.actions);self.controller.runtime.suspend.assert_not_called()
                self.assertFalse(self.controller.config.exists())
        self.controller.plan=original

    def test_only_unmapped_active_predicates_require_further_reconciliation(self):
        original=self.controller.plan
        def incompatible(revision):
            plan,content,policy,inventory=original(revision)
            inventory['native']['lists']={'spamcop':{'rules':[dict(mapped=False,dns_allowed=True)]}}
            return plan,content,policy,inventory
        self.controller.plan=incompatible;review=self.prepare()
        with self.assertRaises(Conflict):self.apply(review)
        self.assertEqual([],self.controller.actions);self.assertFalse(self.controller.config.exists())
        self.controller.plan=original

    def test_verified_native_conditions_and_mixed_replay_can_pass_internal_gate(self):
        original=self.controller.plan
        def supported(revision):
            plan,content,policy,inventory=original(revision)
            inventory['exim']=exim_lists('psbl.surriel.com=127.0.0.2')[0]
            plan['zones']=['psbl.surriel.com']
            from clamshield.rbl_native import NativePolicy
            plan['native_policy']=NativePolicy.from_inventory(inventory['exim']).plan
            replay=dict(schema=1,leaves={'LIST':dict(id='psbl',categories=['spam'])},
                rules={'CONTENT':dict(expression='LIST && BODY',scores=[1]*4,kind='mixed')},order=['CONTENT'],inputs=['BODY'])
            plan['replay']['native']=replay
            inventory['native']['meta_rules']={'CONTENT':dict(kind='mixed')}
            return plan,content,policy,inventory
        self.controller.plan=supported
        self.assertTrue(self.apply(self.prepare())['applied'])
        self.assertEqual(['restart-native','restart-owned','reload-exim'],self.controller.actions)
        self.assertEqual(['psbl.surriel.com'],self.controller.runtime.activate.call_args.kwargs['zones'])

    def test_preparation_is_read_only_for_runtime_and_apply_has_explicit_service_order(self):
        plan=self.prepare();self.assertFalse(plan['applied']);self.assertEqual([],self.controller.actions)
        self.assertFalse(self.controller.config.exists());self.assertEqual('current legacy policy',self.policy.read_text())
        self.assertEqual(0,self.controller.runtime.suspend.call_count)
        self.assertTrue(self.apply(plan)['applied'])
        self.assertEqual(['restart-native','restart-owned','reload-exim'],self.controller.actions)
        self.assertEqual('active',self.controller.read()['state'])
        self.assertEqual(0o640,self.controller.config.stat().st_mode&0o777)
        self.assertEqual(0o640,self.controller.policy.stat().st_mode&0o777)
        self.assertEqual('private delegation config',self.controller.config.read_text())
        self.assertEqual('delegated native policy',self.policy.read_text())

    def test_restore_rebuilds_current_native_policy_and_only_removes_owned_files(self):
        self.policy.chmod(0o640)
        self.apply(self.prepare())
        with patch('clamshield.rbl_transition.acl.candidate',return_value={'content':'new administrator native source'}):
            self.assertTrue(self.controller.restore()['restored'])
        self.assertEqual('new administrator native source',self.policy.read_text())
        self.assertEqual(0o640,self.policy.stat().st_mode&0o777)
        self.assertFalse(self.controller.config.exists());self.assertFalse(self.controller.plugin.exists())
        self.assertEqual('restored',self.controller.read()['state'])
        self.controller.runtime.retire.assert_called_once()
        count=len(self.controller.actions);self.assertFalse(self.controller.restore()['restored'])
        self.assertEqual(count,len(self.controller.actions))

    def test_foreign_existing_targets_and_later_edits_are_preserved(self):
        self.controller.config.write_text('foreign administrator file')
        with self.assertRaises(Conflict):self.prepare()
        self.assertEqual('foreign administrator file',self.controller.config.read_text())
        self.controller.config.unlink();self.apply(self.prepare())
        self.controller.config.write_text('later administrator edit')
        count=len(self.controller.actions)
        with self.assertRaises(Conflict):self.controller.restore()
        self.assertEqual(count,len(self.controller.actions));self.assertEqual('later administrator edit',self.controller.config.read_text())

    def test_a_stale_review_or_missing_token_cannot_change_files(self):
        plan=self.prepare();self.controller.fixture_generation+=1
        with self.assertRaises(Conflict):self.apply(plan)
        with self.assertRaises(Conflict):self.controller.apply(expected_revision=self.saved['revision'],review_token=None)
        self.assertEqual([],self.controller.actions);self.assertFalse(self.controller.config.exists())
        self.store.save(draft({'psbl':{'spam':3}},fresh=True),expected_revision=self.saved['revision'])
        with self.assertRaises(Conflict):self.apply(plan)
        self.assertFalse(self.controller.plugin.exists())

    def test_service_failure_stops_once_without_a_retry_or_private_exception_text(self):
        plan=self.prepare();self.controller.fail='native'
        with self.assertRaises(EngineError):self.apply(plan)
        self.assertEqual(['restart-native'],self.controller.actions)
        value=self.controller.read();self.assertEqual('review',value['state'])
        self.assertNotIn('Private diagnostic',str(value))
        with self.assertRaises(Conflict):self.apply(plan)
        self.assertEqual(['restart-native'],self.controller.actions)
        self.controller.fail=None;self.controller.restore()
        self.assertFalse(self.controller.config.exists())

    def test_a_failed_restore_action_is_not_automatically_repeated(self):
        self.apply(self.prepare());self.controller.fail='owned'
        with self.assertRaises(EngineError):self.controller.restore()
        count=len(self.controller.actions)
        with self.assertRaises(Conflict):self.controller.restore()
        self.assertEqual(count,len(self.controller.actions))

    def test_symlink_hardlink_and_replaced_policy_are_not_mutation_targets(self):
        foreign=self.root/'foreign';foreign.write_text('foreign')
        self.controller.config.symlink_to(foreign)
        with self.assertRaises(EngineError):self.prepare()
        self.controller.config.unlink();os.link(foreign,self.controller.plugin)
        with self.assertRaises(EngineError):self.prepare()
        self.controller.plugin.unlink();plan=self.prepare()
        self.policy.unlink();self.policy.write_text('current legacy policy')
        with self.assertRaises(Conflict):self.apply(plan)
        self.assertEqual('foreign',foreign.read_text())

    def test_active_unchanged_apply_verifies_without_restarting(self):
        self.apply(self.prepare())
        self.controller.runtime.status.return_value=dict(applied=True,state='active',revision=self.saved['revision'])
        count=len(self.controller.actions);result=self.apply(self.prepare())
        self.assertTrue(result['unchanged']);self.assertEqual(count,len(self.controller.actions))

    def test_completed_atomic_write_can_be_observed_without_replaying_it(self):
        self.prepare();value=self.controller.read();original=self.controller.save
        def crash_after_rename(record):
            if 'pending' not in record and record['expected'][str(self.controller.plugin)] is not None:
                raise OSError(28,'Crash fixture')
            original(record)
        with patch.object(self.controller,'save',side_effect=crash_after_rename),self.assertRaises(OSError):
            self.controller.put(value,self.controller.plugin,b'candidate bytes',0o644,0)
        stopped=self.controller.read();self.assertIn('pending',stopped)
        inode=self.controller.plugin.stat().st_ino
        self.controller.reconcile_pending(stopped)
        self.assertEqual(inode,self.controller.plugin.stat().st_ino)
        self.assertNotIn('pending',self.controller.read())

    def test_completed_delete_and_foreign_candidate_replacement_are_distinguished(self):
        self.apply(self.prepare());value=self.controller.read()
        before=value['expected'][str(self.controller.plugin)]
        value['pending']=dict(target=str(self.controller.plugin),operation='delete',before=before,capture='.clamshield-rbl-captured')
        self.controller.save(value);self.controller.plugin.unlink()
        self.controller.reconcile_pending(value);self.assertIsNone(value['expected'][str(self.controller.plugin)])
        value['pending']=dict(target=str(self.controller.plugin),operation='write',temporary='.clamshield-rbl-fixture',identity=before,
                             before=None,capture='.clamshield-rbl-captured')
        self.controller.save(value);self.controller.plugin.write_text('foreign replacement')
        with self.assertRaises(Conflict):self.controller.reconcile_pending(value)
        self.assertEqual('foreign replacement',self.controller.plugin.read_text())

    def test_target_appearing_at_the_publication_boundary_is_never_overwritten(self):
        from clamshield.quarantine import rename_noreplace
        plan=self.prepare();raced=False
        def race(source_fd,source,target_fd,target):
            nonlocal raced
            if target==self.controller.plugin.name and not raced:
                raced=True;self.controller.plugin.write_text('concurrent administrator file')
            return rename_noreplace(source_fd,source,target_fd,target)
        with patch('clamshield.rbl_transition.rename_noreplace',side_effect=race),self.assertRaises(FileExistsError):self.apply(plan)
        self.assertEqual('concurrent administrator file',self.controller.plugin.read_text())
        self.assertEqual([],self.controller.actions)

    def test_existing_target_changed_at_capture_boundary_is_returned_without_data_loss(self):
        from clamshield.quarantine import rename_noreplace
        plan=self.prepare();raced=False
        def race(source_fd,source,target_fd,target):
            nonlocal raced
            if source==self.policy.name and not raced:
                raced=True;self.policy.write_text('concurrent native policy edit')
            return rename_noreplace(source_fd,source,target_fd,target)
        with patch('clamshield.rbl_transition.rename_noreplace',side_effect=race),self.assertRaises(Conflict):self.apply(plan)
        self.assertEqual('concurrent native policy edit',self.policy.read_text())
        self.assertNotIn('reload-exim',self.controller.actions)

    def test_interrupted_replacement_restores_the_captured_inode_without_replaying_apply(self):
        from clamshield.quarantine import rename_noreplace
        plan=self.prepare();inode=self.policy.stat().st_ino
        def interrupted(source_fd,source,target_fd,target):
            if target==self.policy.name and source.startswith('.clamshield-rbl-'):
                raise OSError(28,'Interrupted before publication')
            return rename_noreplace(source_fd,source,target_fd,target)
        with patch('clamshield.rbl_transition.rename_noreplace',side_effect=interrupted),self.assertRaises(OSError):self.apply(plan)
        self.assertFalse(self.policy.exists());count=len(self.controller.actions)
        self.controller.reconcile_pending(self.controller.read())
        self.assertEqual(inode,self.policy.stat().st_ino)
        self.assertEqual('current legacy policy',self.policy.read_text())
        self.assertEqual(count,len(self.controller.actions))

    def test_unknown_journal_phases_are_not_reinterpreted_as_retryable_operations(self):
        self.prepare();value=self.controller.read()
        for phase in ('unknown-service-action',[]):
            value['phase']=phase;self.controller.save(value)
            with self.assertRaises(EngineError):self.controller.restore()
        self.assertEqual([],self.controller.actions)

    def test_canceling_an_unapplied_review_does_not_restart_any_service(self):
        self.prepare();result=self.controller.restore()
        self.assertTrue(result['unchanged']);self.assertEqual([],self.controller.actions)
        self.controller.runtime.suspend.assert_not_called();self.controller.runtime.retire.assert_not_called()

    def test_real_exim_parser_rejects_invalid_private_candidate_without_publishing(self):
        with self.assertRaises(EngineError):self.controller.validate_policy('This is not Exim configuration\n')
        self.assertFalse(self.controller.config.exists());self.assertEqual([],self.controller.actions)
        self.assertEqual('current legacy policy',self.policy.read_text())

    def test_native_source_change_before_publication_stops_without_overwriting_policy(self):
        plan=self.prepare()
        with patch('clamshield.rbl_transition.acl.candidate',return_value={'content':'changed source','native_sha256':'e'*64}),self.assertRaises(Conflict):
            self.apply(plan)
        self.assertEqual('current legacy policy',self.policy.read_text())
        self.assertNotIn('reload-exim',self.controller.actions)


if __name__=='__main__':unittest.main()
