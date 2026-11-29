import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from clamshield.atomic import write_json
from clamshield.errors import EngineError
from clamshield.settings import Settings
from clamshield.signatures import Signatures
from clamshield.signature_storage import SignatureStorage
from clamshield.native_integration import NativeIntegration


class Interrupted(BaseException):
    pass


class SignatureStorageTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.settings = Settings(state=self.root/'state'); self.settings.prepare()
        self.manager = Signatures(self.settings); self.manager.base.mkdir(mode=0o755)
        self.manager.validate = Mock()
        self.storage = SignatureStorage(self.settings)
        self.active, _ = self.generation('active')
        self.manager.pointer('current', self.active)

    def generation(self, name, *, profiles=False):
        folder = self.manager.base/('generation-'+name); folder.mkdir(mode=0o755)
        path = folder/'main.cvd'; path.write_bytes(b'inert-owned-generation-fixture'); path.chmod(0o644)
        row = dict(provider='official',name=path.name,size=path.stat().st_size,sha256=hashlib.sha256(path.read_bytes()).hexdigest())
        manifest = dict(generation=folder.name,files=[row])
        if profiles:manifest['profiles'] = {'website':[path.name], 'mail':[path.name]}
        result = self.manager.complete_stage(folder, manifest)
        self.manager.staging.commit(folder)  # Historical fixture, no live builder.
        return result

    def collect(self):
        with self.manager.locked(), self.manager.activation_lock():return self.storage.collect()

    def test_only_one_generation_remains_after_many_updates_and_legacy_previous_link_is_removed(self):
        previous = None
        for number in range(12):
            folder, _ = self.generation(str(number), profiles=number%2==0)
            if previous:self.manager.pointer('previous', previous)
            self.manager.pointer('current', folder)
            result = self.collect()
            self.assertEqual([],result['retained'])
            self.assertFalse((self.manager.base/'previous').is_symlink())
            self.assertEqual([folder],list(self.manager.base.glob('generation-*')))
            previous = folder
        self.assertEqual(0,self.collect()['removed_generations'])

    def test_existing_accumulation_of_232_generations_is_removed_in_one_pass(self):
        for number in range(231):self.generation('obsolete-%d' % number)
        result = self.collect()
        self.assertEqual(231,result['removed_generations']);self.assertEqual([],result['retained'])
        self.assertEqual([self.active],list(self.manager.base.glob('generation-*')))

    def test_a_file_replaced_after_snapshot_but_before_unlink_is_retained(self):
        folder, _ = self.generation('racing')
        record = self.storage.plan(folder.name);write_json(self.storage.journal,record)
        original = os.stat; changed = False
        def observed(name,*args,**kwargs):
            nonlocal changed
            if name=='main.cvd' and kwargs.get('dir_fd') is not None and not changed:
                (folder/'main.cvd').write_bytes(b'concurrent replacement');changed = True
            return original(name,*args,**kwargs)
        with patch('clamshield.signature_storage.os.stat',side_effect=observed),self.assertRaises(EngineError):self.collect()
        self.assertEqual(b'concurrent replacement',(folder/'main.cvd').read_bytes())

    def test_foreign_files_symlinks_hardlinks_and_special_files_are_never_removed(self):
        for kind in ('extra','symlink','hardlink','fifo'):
            folder, _ = self.generation(kind)
            path = folder/'main.cvd'
            if kind=='extra':(folder/'administrator.txt').write_text('keep')
            elif kind=='symlink':path.unlink();path.symlink_to(self.active/'main.cvd')
            elif kind=='hardlink':os.link(path,self.root/'extra-link')
            else:path.unlink();os.mkfifo(path)
            before = sorted(p.name for p in folder.iterdir())
            result = self.collect()
            self.assertIn(folder.name,[x['generation'] for x in result['retained']])
            self.assertEqual(before,sorted(p.name for p in folder.iterdir()))
        self.assertTrue((self.active/'main.cvd').is_file())

    def test_generations_outside_root_and_unsafe_pointers_cannot_be_followed(self):
        outside = self.root/'outside'; outside.mkdir();(outside/'keep').write_text('keep')
        (self.manager.base/'generation-outside').symlink_to(outside, target_is_directory=True)
        result = self.collect();self.assertTrue(result['retained']);self.assertTrue((outside/'keep').exists())
        (self.manager.base/'current').unlink();(self.manager.base/'current').symlink_to(outside)
        with self.assertRaises(EngineError):self.collect()
        self.assertTrue(self.active.exists())

    def test_interrupted_cleanup_resumes_from_receipt_after_manifest_has_disappeared(self):
        folder, _ = self.generation('interrupted',profiles=True)
        record = self.storage.plan(folder.name); write_json(self.storage.journal,record)
        original = os.unlink
        def unlink(name, *args, **kwargs):
            original(name,*args,**kwargs)
            if name=='manifest.json':raise Interrupted()
        with patch('clamshield.signature_storage.os.unlink',side_effect=unlink),self.assertRaises(Interrupted):
            self.collect()
        self.assertTrue(self.storage.journal.exists());self.assertFalse((folder/'manifest.json').exists())
        result = self.collect()
        self.assertFalse(folder.exists());self.assertFalse(self.storage.journal.exists())
        self.assertEqual(1,result['removed_generations']);self.assertTrue(self.active.exists())

    def test_replaced_file_or_directory_after_receipt_is_not_deleted(self):
        for changed in ('file','directory'):
            with self.subTest(changed=changed):
                folder, _ = self.generation(changed)
                write_json(self.storage.journal,self.storage.plan(folder.name))
                if changed=='file':(folder/'main.cvd').write_bytes(b'changed content')
                else:
                    folder.rename(self.root/'original-directory')
                    folder.mkdir();(folder/'keep').write_text('foreign replacement')
                with self.assertRaises(EngineError):self.collect()
                self.assertTrue(folder.exists());self.storage.journal.unlink()

    def test_active_generation_never_becomes_a_cleanup_target_even_after_receipt_was_written(self):
        folder, _ = self.generation('becomes-active')
        record = self.storage.plan(folder.name);write_json(self.storage.journal,record)
        self.manager.pointer('current',folder)
        with self.assertRaises(EngineError):self.collect()
        self.assertTrue((folder/'main.cvd').exists())

    def test_pending_transition_prevents_any_cleanup(self):
        folder, _ = self.generation('pending')
        for name in ('signature-activation.json','native-clamav-transition.json'):
            path = self.settings.state/name;write_json(path,{})
            with self.assertRaises(EngineError):self.collect()
            self.assertTrue(folder.exists());path.unlink()

    def test_modified_manifest_cannot_claim_foreign_contents(self):
        folder, manifest = self.generation('invalid')
        manifest['files'][0]['sha256'] = '0'*64
        write_json(folder/'manifest.json',manifest,0o644)
        result = self.collect();self.assertEqual(1,len(result['retained']))
        self.assertTrue((folder/'main.cvd').exists())

    def test_finished_directory_removal_before_journal_cleanup_is_recoverable(self):
        folder, _ = self.generation('finished')
        record = self.storage.plan(folder.name);write_json(self.storage.journal,record)
        original = Path.unlink
        def unlink(path,*args,**kwargs):
            if path==self.storage.journal:raise Interrupted()
            return original(path,*args,**kwargs)
        with patch.object(Path,'unlink',unlink),self.assertRaises(Interrupted):self.collect()
        self.assertFalse(folder.exists());self.assertTrue(self.storage.journal.exists())
        self.assertEqual(1,self.collect()['removed_generations'])
        self.assertFalse(self.storage.journal.exists())

    def native_candidate(self):
        folder = self.manager.base/'generation-native'; folder.mkdir(mode=0o755)
        folder, manifest = self.manager.complete_stage(folder,dict(generation=folder.name,files=[],
                                      profiles={'website':[],'mail':[]},engine_mode='native-shared'))
        native = NativeIntegration(self.settings, runtime=self.root/'runtime')
        native.system = Mock(); native.ready = Mock(return_value={'fixture':True});native.active=Mock(return_value=True)
        native.verify_arguments=Mock()
        native.frontend_ready=Mock()
        write_json(native.record,dict(owner='clamshield',schema=1,phase='active',generation=self.active.name))
        return native, folder, manifest

    def test_native_activation_removes_old_generations_only_after_verified_commit(self):
        native, folder, manifest = self.native_candidate()
        old = self.active
        def ready(_manifest):
            self.assertTrue(old.exists());self.assertTrue(native.journal.exists())
            return {'fixture':True}
        native.ready.side_effect = ready
        native.activate(folder,manifest)
        self.assertEqual(folder,(self.manager.base/'current').resolve())
        self.assertFalse(old.exists());self.assertFalse((self.manager.base/'previous').is_symlink())
        self.assertEqual('active',json.loads(native.record.read_text())['phase'])

    def test_cleanup_failure_after_native_commit_never_reverts_to_old_generation(self):
        native, folder, manifest = self.native_candidate()
        with patch.object(SignatureStorage,'remove',side_effect=EngineError('fixture cleanup failure')):
            with self.assertRaises(EngineError):native.activate(folder,manifest)
        self.assertEqual(folder,(self.manager.base/'current').resolve())
        native.ready.assert_called_once();native.system.assert_called_once()
        self.assertEqual('active',json.loads(native.record.read_text())['phase'])
        self.assertTrue(self.storage.journal.exists())
        self.collect();self.assertFalse(self.active.exists())
