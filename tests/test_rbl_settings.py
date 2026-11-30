from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from clamshield.errors import AccessDenied, ClamShieldError, Conflict
from clamshield.rbl_policy import draft, validate

if os.name == 'posix':
    from clamshield.rbl_settings import RblSettings


class PolicyTests(unittest.TestCase):
    def test_fresh_psbl_only_preserves_installed_score(self):
        value = draft({'psbl': {'spam': 2.7}, 'spamcop': {'spam': 1.246}}, fresh=True)
        self.assertEqual([k for k, v in value['lists'].items() if v['enabled']], ['psbl'])
        self.assertEqual(value['lists']['psbl']['scores'], {'spam': 2.7})
        self.assertEqual(value['lists']['spamcop']['scores'], {'spam': 1.246})
        self.assertEqual(value['lists']['spamrats-spam']['scores'], {'spam': 2.0})

    def test_upgrade_draft_does_not_activate_or_reset_scores(self):
        value = draft({'spamrats-spam': {'spam': 3.2}}, fresh=False)
        self.assertFalse(any(v['enabled'] for v in value['lists'].values()))
        self.assertEqual(value['lists']['spamrats-spam']['scores']['spam'], 3.2)

    def test_approved_initial_order_is_visible_even_for_disabled_lists(self):
        value = draft({}, fresh=False)
        self.assertEqual(value['order']['ip-blocklist'], ['psbl', 'spamrats-spam',
            'spamhaus-zen', 'mailspike-bl', 'spamcop', 'spamrats-dyna', 'spamrats-noptr'])

    def test_missing_installed_score_is_not_guessed(self):
        with self.assertRaises(ClamShieldError):
            draft({}, fresh=True)
        with self.assertRaises(ClamShieldError):
            draft({'psbl': []}, fresh=False)

    def test_order_cannot_duplicate_omit_or_cross_groups(self):
        for mutation in ('duplicate', 'omit', 'cross', 'unknown'):
            value = draft({}, fresh=False)
            order = value['order']['ip-blocklist']
            if mutation == 'duplicate': order[0] = order[1]
            if mutation == 'omit': order.pop()
            if mutation == 'cross': order[0] = 'dnswl'
            if mutation == 'unknown': order[0] = 'custom.example'
            with self.subTest(mutation=mutation), self.assertRaises(ClamShieldError):
                validate(value)

    def test_scores_and_enabled_types_are_strict(self):
        for score in (True, float('nan'), float('inf'), -1, 101, '2'):
            value = draft({}, fresh=False)
            value['lists']['psbl']['scores'] = {'spam': score}
            with self.subTest(score=score), self.assertRaises(ClamShieldError):
                validate(value)
        value = draft({}, fresh=False)
        value['lists']['psbl']['enabled'] = 1
        with self.assertRaises(ClamShieldError): validate(value)
        value['lists']['psbl']['enabled'] = False
        value['lists']['psbl']['scores'] = {'invented': 2}
        with self.assertRaises(ClamShieldError): validate(value)

    def test_reputation_cannot_add_spam_points_and_requires_all_categories(self):
        value = draft({}, fresh=False)
        value['lists']['dnswl'] = dict(enabled=True, scores={'high': -5})
        with self.assertRaises(ClamShieldError): validate(value)
        value['lists']['dnswl']['enabled'] = False
        value['lists']['dnswl']['scores'] = {'high': 5}
        with self.assertRaises(ClamShieldError): validate(value)


@unittest.skipUnless(os.name == 'posix' and getattr(os, 'geteuid', lambda: -1)() == 0,
                     'Root-private filesystem contract requires Linux root')
class SettingsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='rbl-settings-test-')
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name)
        self.store = RblSettings(SimpleNamespace(state=self.state))
        self.policy = draft({'psbl': {'spam': 2.7}}, fresh=True)
        self.original = self.store.initialize(self.policy)

    def save(self, policy=None, credentials=None, revision=None):
        return self.store.save(self.policy if policy is None else policy,
                               expected_revision=revision or self.store.read()['revision'],
                               credentials=credentials)

    def test_initialize_preserves_saved_policy_and_credentials(self):
        value = self.save(credentials={'spamrats': 'fixture-key'})
        again = self.store.initialize(draft({}, fresh=False))
        self.assertEqual(value, again)
        self.assertEqual(again['activation'], 'draft')
        self.assertEqual((self.state/'rbl-settings.json').stat().st_mode & 0o777, 0o600)

    def test_key_never_echoed_and_blank_preserves_null_removes(self):
        value = self.save(credentials={'spamrats': 'fixture-key'})
        self.assertNotIn('fixture-key', json.dumps(value))
        self.assertNotIn('generation', value)
        self.assertTrue(value['credentials']['spamrats']['configured'])
        self.assertTrue(self.save(credentials={'spamrats': ''})['credentials']['spamrats']['configured'])
        self.assertFalse(self.save(credentials={'spamrats': None})['credentials']['spamrats']['configured'])

    def test_key_change_invalidates_stale_form(self):
        self.save(credentials={'spamrats': 'fixture-key'})
        with self.assertRaises(Conflict):
            self.save(revision=self.original['revision'])

    def test_frozen_private_snapshot_keeps_its_revision_and_key_without_activating(self):
        saved = self.save(credentials={'spamrats': 'fixture-key'})
        snapshot = self.store.snapshot(expected_revision=saved['revision'])
        changed = self.save(credentials={'spamrats': 'replacement-key'})
        self.assertEqual(snapshot.revision, saved['revision'])
        self.assertNotEqual(snapshot.revision, changed['revision'])
        self.assertEqual(changed['activation'], 'draft')
        self.assertNotIn('fixture-key', repr(snapshot))
        with self.assertRaises(Conflict): self.store.snapshot(expected_revision=saved['revision'])

    def test_shared_key_required_and_cannot_remove_while_enabled(self):
        value = deepcopy(self.policy)
        value['lists']['spamrats-spam']['enabled'] = True
        with self.assertRaises(ClamShieldError): self.save(value)
        result = self.save(value, credentials={'spamrats': 'fixture-key'})
        with self.assertRaises(ClamShieldError): self.save(value, credentials={'spamrats': None})
        self.assertEqual(self.store.read(), result)

    def test_invalid_key_cannot_write_partial_settings(self):
        for key in ('bad.key', 'has space', '\nsecret', [], 42):
            with self.subTest(key=key), self.assertRaises(ClamShieldError):
                self.save(credentials={'spamhaus': key})
            self.assertEqual(self.store.read(), self.original)

    def test_only_root_can_access_store(self):
        with patch('clamshield.rbl_settings.os.geteuid', return_value=1000):
            with self.assertRaises(AccessDenied): self.store.read()
            with self.assertRaises(AccessDenied): self.save()

    def test_symlinks_and_hardlinks_rejected(self):
        target = self.state/'rbl-settings.json'
        backup = self.state/'original'
        target.rename(backup)
        target.symlink_to(backup)
        with self.assertRaises(OSError): self.store.read()
        target.unlink()
        os.link(backup, target)
        with self.assertRaises(ClamShieldError): self.store.read()
        target.unlink()
        backup.rename(target)
        alias = self.state/'alias'
        alias.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(OSError): RblSettings(SimpleNamespace(state=alias)).read()

    def test_foreign_permissions_and_nonregular_files_rejected(self):
        target = self.state/'rbl-settings.json'
        target.chmod(0o644)
        with self.assertRaises(ClamShieldError): self.store.read()
        target.unlink()
        os.mkfifo(target)
        with self.assertRaises(ClamShieldError): self.store.read()

    def test_oversized_malformed_and_unknown_schema_rejected(self):
        target = self.state/'rbl-settings.json'
        for content in ('x' * 65537, '{invalid', '{"schema":2}'):
            target.write_text(content)
            with self.assertRaises(ClamShieldError): self.store.read()

    def test_concurrent_stale_save_cannot_erase_key(self):
        # Two browser forms share a revision; only the first is allowed to save.
        self.save(credentials={'spamrats': 'fixture-key'}, revision=self.original['revision'])
        value = deepcopy(self.policy)
        value['lists']['psbl']['enabled'] = False
        with self.assertRaises(Conflict): self.save(value, revision=self.original['revision'])
        self.assertTrue(self.store.read()['credentials']['spamrats']['configured'])
        self.assertTrue(self.store.read()['policy']['lists']['psbl']['enabled'])


if __name__ == '__main__':
    unittest.main()
