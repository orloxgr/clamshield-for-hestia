from copy import deepcopy
import json
from unittest.mock import patch
import unittest

from clamshield.errors import ClamShieldError,Conflict,EngineError
from clamshield.rbl_runtime import replays
from clamshield.rbl_sa import render
from clamshield.rbl_startup import RblStartup
from clamshield.rbl_upgrade import RblUpgrade
import test_rbl_verification as verification_fixtures


class UpgradeTests(unittest.TestCase):
    setUp_base=verification_fixtures.VerificationTests.setUp_base
    prepare=verification_fixtures.VerificationTests.prepare
    apply=verification_fixtures.VerificationTests.apply
    read_applied=verification_fixtures.VerificationTests.read_applied

    def setUp(self):
        verification_fixtures.VerificationTests.setUp(self)
        self.gate=self.state/'install-pending.json';self.gate.write_text(json.dumps(dict(owner='clamshield',schema=1)))
        self.gate.chmod(0o600)
        self.new_source=self.root/'next-producer.pm';self.new_source.write_bytes(b'# Managed by clamshield.\nnew fixture producer\n')
        self.upgrade=RblUpgrade(self.settings,self.new_source);self.upgrade.controller=self.controller
        self.controller.source=self.new_source;self.controller.runtime.source=self.new_source
        self.controller.actions.clear();self.actions=self.controller.actions
        self.inspector=patch('clamshield.rbl_upgrade.inspect',side_effect=lambda *a,**k:deepcopy(self.raw))
        self.inspector.start();self.addCleanup(self.inspector.stop)
        # Use the actual immutable recipe to generate a canonical owned config.
        plans=replays(self.applied['replay']);requests={plan.digest:plan.request for plan in plans.values()}
        self.content=render(self.raw['dns_query_blocked'],revision=self.applied['revision'],
            plugin=str(self.controller.plugin),replay=list(requests.values()))
        value=self.controller.read();self.controller.put(value,self.controller.config,self.content,0o640,0)
        self.policy_bytes=self.policy.read_bytes();self.probes=self.runtime.probes

    def test_published_producer_handover_keeps_old_selection_keys_and_newer_draft(self):
        result=self.upgrade.run()
        self.assertTrue(result['changed']);self.assertTrue(result['verification_required'])
        self.assertEqual(self.saved['revision'],result['revision']);self.assertEqual(['restart-native','restart-owned'],self.actions)
        self.assertEqual(self.new_source.read_bytes(),self.controller.plugin.read_bytes())
        self.assertEqual(self.content,self.controller.config.read_text());self.assertEqual(self.policy_bytes,self.policy.read_bytes())
        current=self.read_applied();self.assertEqual('review',current['state']);self.assertEqual(self.applied['record'],current['record'])
        self.assertEqual(self.applied['applied_at'],current['applied_at']);self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())
        self.assertEqual(self.probes,self.runtime.probes);self.assertEqual('pending',self.manager.status()['state'])
        self.assertNotIn('original-fixture-key',json.dumps(result));self.controller.consistent(self.controller.read())

    def test_same_producer_and_frozen_config_need_no_service_restart(self):
        value=self.controller.read();self.controller.put(value,self.controller.plugin,self.new_source.read_bytes(),0o644,0)
        result=self.upgrade.run();self.assertFalse(result['changed']);self.assertEqual([],self.actions)
        self.assertEqual('review',self.read_applied()['state']);self.assertEqual('pending',self.manager.status()['state'])

    def test_completed_handover_is_repeatable_and_still_restorable(self):
        self.upgrade.run();token=self.manager.status()['token'];count=len(self.actions)
        repeated=self.upgrade.run();self.assertFalse(repeated['changed'])
        self.assertEqual(count,len(self.actions));self.assertEqual(token,self.manager.status()['token'])
        self.controller.restore();self.assertFalse(self.controller.config.exists());self.assertFalse(self.controller.plugin.exists())
        self.assertEqual('restored',self.read_applied()['state']);self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_draft_change_during_preparation_aborts_before_mutation_and_is_retained(self):
        before=self.controller.files();services=self.controller.services
        def changed():
            self.store.save(self.draft['policy'],expected_revision=self.draft['revision'],credentials={'spamrats':'concurrent-fixture-key'})
            return services()
        with patch.object(self.controller,'services',side_effect=changed),self.assertRaises(Conflict):self.upgrade.run()
        self.assertEqual(before,self.controller.files());self.assertEqual([],self.actions)
        self.assertEqual('active',self.read_applied()['state']);self.assertNotEqual(self.draft['revision'],self.store.read()['revision'])

    def test_no_root_installation_gate_means_no_file_receipt_or_service_change(self):
        self.gate.unlink();before=self.controller.files()
        with self.assertRaises(Conflict):self.upgrade.run()
        self.assertEqual(before,self.controller.files());self.assertEqual([],self.actions)
        self.assertEqual('active',self.read_applied()['state'])

    def test_foreign_target_changes_are_preserved_before_any_runtime_suspend(self):
        self.controller.plugin.write_text('foreign administrator change')
        with self.assertRaises(Conflict):self.upgrade.run()
        self.assertEqual('foreign administrator change',self.controller.plugin.read_text());self.assertEqual([],self.actions)
        self.assertEqual('active',self.read_applied()['state'])

    def test_changed_native_conditions_and_engine_predicates_refuse_before_mutation(self):
        from test_rbl_inventory import exim_lists,rule
        before=self.controller.files()
        with patch.object(self.runtime,'native_lists',return_value=(*exim_lists('bl.spamcop.net'),'e'*64)):
            with self.assertRaises(Conflict):self.upgrade.run()
        self.raw['rules'].append(rule('NEW_URI',[0,1.5,0,1.8],uri=dict(zone='zen.spamhaus.org',type='A',is_rhsbl=0,
            subtest='2130706434-2130706434'),flags='net a'))
        with self.assertRaises(Conflict):self.upgrade.run()
        self.assertEqual(before,self.controller.files());self.assertEqual([],self.actions)
        self.assertEqual('active',self.read_applied()['state'])

    def test_failed_service_handover_stops_once_and_never_uses_apply_or_provider_controls(self):
        self.controller.fail='native'
        with patch('clamshield.rbl_access.RblAccess.require') as access,patch.object(self.controller,'apply') as apply:
            with self.assertRaises(EngineError):self.upgrade.run()
            with self.assertRaises(Conflict):self.upgrade.run()
        access.assert_not_called();apply.assert_not_called();self.assertEqual(['restart-native'],self.actions)
        self.assertEqual('review',self.read_applied()['state']);self.assertEqual('native-restart-intent',self.controller.read()['phase'])
        self.assertNotIn('Private diagnostic',str(self.controller.read()));self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_interruption_after_owned_write_never_replays_a_service_intent(self):
        original=self.controller.restart
        def interrupted(value,kind,expected):
            self.controller.phase(value,kind+'-restart-intent');raise KeyboardInterrupt()
        self.controller.restart=interrupted
        with self.assertRaises(KeyboardInterrupt):self.upgrade.run()
        self.controller.restart=original
        with self.assertRaises(Conflict):self.upgrade.run()
        self.assertEqual([],self.actions);self.assertEqual('review',self.read_applied()['state'])

    def test_never_initializes_legacy_or_applies_an_unapplied_review(self):
        for state in ('prepared','restored',None):
            value=self.controller.read()
            if state is not None:value.update(state=state,phase='prepared',token='a'*32)
            with patch.object(self.controller,'read',return_value=value if state else None), \
                    patch.object(self.runtime,'_read',return_value=None),patch.object(self.runtime,'required',return_value=False):
                result=self.upgrade.run()
            self.assertFalse(result['retained']);self.assertFalse(result['changed'])
        self.assertEqual([],self.actions);self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_handover_is_followed_by_controlled_startup_with_the_old_applied_revision(self):
        self.upgrade.run();startup=RblStartup(self.settings);startup.controller=self.controller
        with startup.guarded() as guard:
            self.assertEqual(self.saved['revision'],guard.options['rbl_revision'])
            guard.publish('next native policy for same frozen selection',0o640,0)
            requested=guard.request_verification();self.assertEqual(self.saved['revision'],requested['revision'])
        self.controller.consistent(self.controller.read());self.assertEqual(self.draft_bytes,(self.state/'rbl-settings.json').read_bytes())

    def test_current_parser_change_after_write_stops_before_a_service_restart(self):
        count=0
        def changed(*args,**kwargs):
            nonlocal count
            count+=1
            raw=deepcopy(self.raw)
            if count>2:raw['skip_uribl_checks']=True;raw['rules'].append({'invalid':'not silently accepted'})
            return raw
        with patch('clamshield.rbl_upgrade.inspect',side_effect=changed),self.assertRaises((ClamShieldError,KeyError)):
            self.upgrade.run()
        self.assertEqual([],self.actions);self.assertEqual('review',self.controller.read()['state'])
        self.assertEqual('review',self.read_applied()['state'])

    def test_linked_or_oversized_new_producer_is_not_published(self):
        import os
        original=self.new_source.read_bytes();before=self.controller.files()
        foreign=self.root/'foreign.pm';foreign.write_bytes(original)
        self.new_source.unlink();self.new_source.symlink_to(foreign)
        with self.assertRaises(EngineError):self.upgrade.run()
        self.new_source.unlink();os.link(foreign,self.new_source)
        with self.assertRaises(EngineError):self.upgrade.run()
        self.new_source.unlink();self.new_source.write_bytes(original+b'x'*65536)
        with self.assertRaises(EngineError):self.upgrade.run()
        self.assertEqual(before,self.controller.files());self.assertEqual([],self.actions)
        self.assertEqual('active',self.read_applied()['state'])


if __name__=='__main__':unittest.main()
