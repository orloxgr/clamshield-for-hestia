import unittest
from unittest.mock import patch

from clamshield.errors import Conflict
from clamshield.rbl_startup import RblStartup
import test_rbl_transition as transition_fixtures
from test_rbl_runtime import FixtureRuntime
from test_rbl_decision import policy


class StartupTests(unittest.TestCase):
    setUp=transition_fixtures.TransitionTests.setUp
    prepare=transition_fixtures.TransitionTests.prepare
    apply=transition_fixtures.TransitionTests.apply

    def startup(self):
        startup=RblStartup(self.settings);startup.controller=self.controller;return startup

    def active(self):
        self.apply(self.prepare());runtime=FixtureRuntime(self.settings)
        with patch('clamshield.rbl_runtime.inspect',return_value={'dns_query_blocked':{}}),patch('clamshield.rbl_runtime.verify'):
            runtime.activate(expected_revision=self.saved['revision'],zones=['psbl.surriel.com'])
        self.controller.runtime=runtime;return runtime

    def test_native_regeneration_keeps_applied_recipe_not_newer_draft_or_review(self):
        runtime=self.active()
        draft=self.store.save(policy('spamcop'),expected_revision=self.saved['revision'],credentials={'spamrats':'saved-fixture-key'})
        self.controller.prepare(expected_revision=draft['revision'],reviewer=dict(actor='admin',identity='generation'))
        before=(self.state/'rbl-settings.json').read_bytes()
        with self.startup().guarded() as startup:
            self.assertEqual({'rbl_zones':['psbl.surriel.com'],'rbl_revision':self.saved['revision']},startup.options)
            startup.publish('regenerated applied native policy',0o640,0)
            self.assertTrue(startup.result()['rbl_verification_required'])
        self.assertEqual(before,(self.state/'rbl-settings.json').read_bytes())
        self.assertEqual(draft,self.store.read());self.assertNotIn('token',self.controller.read())
        self.controller.consistent(self.controller.read())
        with self.store.locked() as directory:self.assertEqual('review',runtime._read(directory)['state'])

    def test_cleared_runtime_policy_is_recreated_and_remains_restorable(self):
        runtime=self.active();self.policy.unlink()
        with self.startup().guarded() as startup:
            self.assertIsNone(self.controller.read()['expected'][str(self.policy)])
            startup.publish('new owned runtime policy',0o640,0)
        self.assertEqual('new owned runtime policy',self.policy.read_text());self.controller.consistent(self.controller.read())
        self.controller.restore();self.assertFalse(self.controller.config.exists())
        with self.store.locked() as directory:self.assertEqual('restored',runtime._read(directory)['state'])

    def test_foreign_policy_and_scanner_changes_are_not_adopted_or_erased(self):
        runtime=self.active()
        for path in (self.policy,self.controller.config):
            previous=path.read_bytes();path.write_bytes(b'foreign administrator content')
            with self.subTest(path=path),self.assertRaises(Conflict):
                with self.startup().guarded():self.fail('Foreign bytes admitted')
            self.assertEqual(b'foreign administrator content',path.read_bytes())
            with self.store.locked() as directory:self.assertEqual('active',runtime._read(directory)['state'])
            path.write_bytes(previous)
            # Restore test fixture identity, never something production adopts.
            value=self.controller.read();value['expected'][str(path)]=self.controller.snapshot(path);self.controller.save(value)

    def test_interrupted_or_busy_transition_cannot_be_regenerated(self):
        runtime=self.active()
        with self.controller.locked(),self.assertRaises(Conflict):
            with self.startup().guarded():self.fail('Concurrent regeneration admitted')
        value=self.controller.read();value.update(state='applying',phase='write-config');self.controller.save(value)
        with self.assertRaises(Conflict):
            with self.startup().guarded():self.fail('Interrupted transition admitted')
        with self.store.locked() as directory:self.assertEqual('active',runtime._read(directory)['state'])

    def test_prepared_unapplied_recipe_is_not_enabled_by_native_startup(self):
        self.prepare();self.controller.runtime._read.return_value=None
        with self.startup().guarded() as startup:
            self.assertEqual({'rbl_zones':[],'rbl_revision':None},startup.options)
            startup.publish('native policy without new RBL setup',0o644,0)
            self.assertFalse(startup.result()['rbl_verification_required'])
        self.assertNotIn('token',self.controller.read());self.assertFalse(self.controller.config.exists())
        self.controller.consistent(self.controller.read())

    def test_failed_hook_compatibility_can_clear_only_the_owned_policy(self):
        self.active()
        with self.startup().guarded() as startup:startup.clear()
        self.assertFalse(self.policy.exists());self.controller.consistent(self.controller.read())
        self.assertTrue(self.controller.config.exists());self.assertTrue(self.controller.plugin.exists())

    def test_no_rbl_state_keeps_ordinary_startup_path(self):
        self.controller.runtime.required.return_value=False
        with self.startup().guarded() as startup:self.assertIsNone(startup)
        self.controller.runtime.suspend.assert_not_called()


if __name__=='__main__':unittest.main()
