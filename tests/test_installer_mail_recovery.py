from contextlib import nullcontext
import copy
import tempfile
from pathlib import Path
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import Conflict,EngineError
from clamshield.installer_mail_recovery import revalidate_native
from clamshield.native_configuration import digest


class InstallerMailRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.settings=Mock();self.native=Mock()
        self.native.locked.side_effect=lambda:nullcontext()
        self.native.editor.locked.side_effect=lambda:nullcontext()
        self.native.journal.exists.return_value=False
        self.native.editor.journal.exists.return_value=False
        self.record=dict(phase='active',generation='generation-test',identity=[1,2],
                         configuration_fingerprint=[1,2,3,4,5],required={'MaxThreads':'12'})
        self.snapshot=dict(text='MaxThreads 12\n',mode=0o644,gid=0,attributes={})
        self.native.read.side_effect=lambda:copy.deepcopy(self.record)
        self.native.editor.snapshot.side_effect=lambda:copy.deepcopy(self.snapshot)
        self.native.editor.read.return_value={'target_sha256':digest(self.snapshot['text'])}
        self.native.ready.return_value=(3,4)
        self.manifest=dict(generation='generation-test')
        for target,kwargs in (
            ('clamshield.native_integration.NativeIntegration',dict(return_value=self.native)),
            ('clamshield.native_integration.config_fingerprint',dict(return_value=[1,2,3,4,6])),
            ('clamshield.native_clamav.configuration',dict(return_value={'MaxThreads':'12'})),
            ('clamshield.signature_catalog.engine_lock',dict(side_effect=lambda *a,**k:nullcontext())),
            ('clamshield.signatures.Signatures',{}),
            ('clamshield.atomic.write_json',{})):
            replacement=patch(target,**kwargs);mock=replacement.start();self.addCleanup(replacement.stop)
            if target.endswith('Signatures'):self.signatures=mock;mock.return_value.manifest.return_value=self.manifest
            if target.endswith('write_json'):self.write=mock

    def test_ctime_only_recovery_proves_owned_bytes_and_loaded_generation_without_restart(self):
        self.assertTrue(revalidate_native(self.settings))
        self.native.ready.assert_called_once_with(self.manifest)
        self.native.verify_arguments.assert_called_once_with((3,4))
        self.write.assert_called_once_with(self.native.record,dict(self.record,identity=(3,4),configuration_fingerprint=[1,2,3,4,6]))
        self.native.system.assert_not_called()

    def test_repeated_recovery_is_a_noop_after_identity_receipt_is_saved(self):
        self.record['configuration_fingerprint']=[1,2,3,4,6]
        self.assertFalse(revalidate_native(self.settings))
        self.native.ready.assert_not_called();self.write.assert_not_called()

    def test_replaced_or_edited_configuration_is_not_blessed(self):
        for field in range(4):
            with self.subTest(field=field):
                self.record['configuration_fingerprint']=[1,2,3,4,5]
                self.record['configuration_fingerprint'][field]+=10
                with self.assertRaises(Conflict):revalidate_native(self.settings)
        self.native.ready.assert_not_called();self.write.assert_not_called()

    def test_unrelated_byte_changes_and_unsafe_permissions_require_review(self):
        for change in (dict(text='MaxThreads 12\n# changed\n'),dict(mode=0o666),dict(gid=123),dict(attributes={'user.unknown':'x'})):
            with self.subTest(change=change):
                original=copy.deepcopy(self.snapshot);self.snapshot.update(change)
                with self.assertRaises(Conflict):revalidate_native(self.settings)
                self.snapshot=original
        self.native.ready.assert_not_called();self.write.assert_not_called()

    def test_pending_native_edits_and_wrong_generation_are_not_recovered(self):
        self.native.editor.journal.exists.return_value=True
        with self.assertRaises(Conflict):revalidate_native(self.settings)
        self.native.editor.journal.exists.return_value=False
        self.manifest['generation']='generation-other'
        with self.assertRaises(Conflict):revalidate_native(self.settings)
        self.native.ready.assert_not_called();self.write.assert_not_called()

    def test_canary_failure_and_concurrent_identity_change_do_not_save_receipt(self):
        self.native.ready.side_effect=EngineError('Generation not loaded')
        with self.assertRaises(EngineError):revalidate_native(self.settings)
        self.native.ready.side_effect=lambda manifest:self.record.update(identity=[9,9]) or (3,4)
        with self.assertRaises(Conflict):revalidate_native(self.settings)
        self.write.assert_not_called()
