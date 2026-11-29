import fcntl
import errno
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch

from clamshield.atomic import write_json
from clamshield.errors import Conflict, EngineError
from clamshield.settings import Settings
from clamshield.signatures import Signatures
from clamshield.signature_catalog import engine_lock
from clamshield.signature_staging import SignatureStaging
from clamshield.signature_storage import SignatureStorage


class SignatureStagingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name);self.settings = Settings(state=self.root/'state');self.settings.prepare()
        self.manager = Signatures(self.settings);self.manager.base.mkdir(mode=0o755)
        self.manager.validate = Mock();self.staging = self.manager.staging;self.storage = SignatureStorage(self.settings)
        self.source = self.root/'main.cvd';self.source.write_bytes(b'inert source fixture')

    def build(self):
        stage = self.staging.create();digest = self.staging.copy(self.source,stage/'main.cvd')
        manifest = dict(generation=stage.name,files=[dict(provider='official',name='main.cvd',
                              size=self.source.stat().st_size,sha256=digest)],profiles={'website':['main.cvd'],'mail':['main.cvd']})
        return self.manager.complete_stage(stage,manifest)

    def dead_builder(self, operation):
        pid = os.fork()
        if pid == 0:
            try:
                operation()
                os._exit(71)  # Real process death: no Python exception/finally cleanup.
            except BaseException:
                os._exit(72)
        _,status = os.waitpid(pid,0)
        self.assertEqual(71,os.waitstatus_to_exitcode(status))

    def test_record_is_durable_before_any_payload_copy(self):
        stage = self.staging.create()
        def copy(source,destination,**kwargs):
            record = self.staging.read(stage)
            self.assertEqual([],list(stage.iterdir()));self.assertIn('main.cvd',record['files'])
            self.assertEqual([stage.stat().st_dev,stage.stat().st_ino],record['directory'])
            destination.write_bytes(b'partial')
            raise EngineError('interrupted capture')
        with patch('clamshield.provider_fetch.regular_copy',side_effect=copy),self.assertRaises(EngineError):
            self.staging.copy(self.source,stage/'main.cvd')
        self.assertTrue(self.storage.discard(stage));self.assertFalse(stage.exists())
        self.assertFalse(self.staging.record_path(stage).exists())

    def test_dead_builder_partial_copy_validation_and_catalog_outputs_are_reclaimed_without_manifest(self):
        def crashed():
            stage = self.staging.create()
            self.staging.save(stage,['main.cvd','.validation-clean','signature-catalog.sqlite3','signature-catalog.sqlite3-journal',
                                     'website/main.cvd','website/.validation-canary'])
            (stage/'main.cvd').write_bytes(b'partial signature data')
            (stage/'.validation-clean').write_bytes(b'validation')
            (stage/'signature-catalog.sqlite3').write_bytes(b'incomplete index')
            (stage/'signature-catalog.sqlite3-journal').write_bytes(b'sqlite journal')
            (stage/'website').mkdir();(stage/'website/main.cvd').write_bytes(b'partial profile')
            (stage/'website/.validation-canary').write_bytes(b'canary')
            (stage/'.clamshield-abcdefgh').write_bytes(b'partial atomic metadata')
        self.dead_builder(crashed)
        with self.manager.locked():self.storage.collect_builds()
        self.assertEqual([],list(self.manager.base.glob('generation-*')))
        self.assertEqual([],list(self.staging.records.glob('generation-*.json')))

    def test_completed_unactivated_build_is_reclaimed_after_process_death(self):
        self.dead_builder(self.build)
        self.assertEqual(1,len(list(self.manager.base.glob('generation-*'))))
        with self.manager.locked():self.storage.collect_builds()
        self.assertEqual([],list(self.manager.base.glob('generation-*')))

    def test_process_death_during_the_actual_copy_is_reclaimed(self):
        self.source.write_bytes(b'x'*(2*1024**2));original = os.read
        def crashed():
            stage = self.staging.create();calls = 0
            def read(fd,size):
                nonlocal calls
                calls += 1
                if calls == 2:os._exit(71)
                return original(fd,size)
            with patch('clamshield.provider_fetch.os.read',side_effect=read):
                self.staging.copy(self.source,stage/'main.cvd')
        self.dead_builder(crashed)
        stage = next(self.manager.base.glob('generation-*'))
        self.assertEqual(1024**2,(stage/'main.cvd').stat().st_size)
        with self.manager.locked():self.storage.collect_builds()
        self.assertFalse(stage.exists())

    def test_process_death_during_actual_sqlite_build_is_reclaimed(self):
        def crashed():
            stage = self.staging.create();name = 'local--fixture.ndb'
            digest = self.staging.copy(self.source,stage/name)
            manifest = dict(generation=stage.name,files=[dict(provider='local',name=name,
                                  size=self.source.stat().st_size,sha256=digest)])
            with patch('clamshield.signature_catalog._names',side_effect=lambda *a:os._exit(71)):
                self.manager.complete_stage(stage,manifest)
        self.dead_builder(crashed)
        stage = next(self.manager.base.glob('generation-*'))
        self.assertTrue((stage/'signature-catalog.sqlite3').exists());self.assertFalse((stage/'manifest.json').exists())
        with self.manager.locked():self.storage.collect_builds()
        self.assertFalse(stage.exists())

    def test_live_builder_is_not_collected(self):
        stage = self.staging.create();self.staging.copy(self.source,stage/'main.cvd')
        with self.manager.locked():self.storage.collect_builds()
        self.assertTrue((stage/'main.cvd').exists())

    def test_unreadable_or_malformed_process_identity_never_authorizes_collection(self):
        stage = self.staging.create();self.staging.copy(self.source,stage/'main.cvd')
        self.staging.prepare();private = self.staging.pool/'generation-private';private.mkdir()
        self.staging.save(private)
        read = Path.read_text
        for failure in (PermissionError('unreadable proc'), OSError(errno.EIO,'proc I/O failure'), 'malformed stat'):
            def observed(path,*args,**kwargs):
                if path == Path('/proc')/str(os.getpid())/'stat':
                    if isinstance(failure,Exception):raise failure
                    return failure
                return read(path,*args,**kwargs)
            with self.subTest(failure=type(failure).__name__),patch.object(Path,'read_text',observed):
                with self.manager.locked():self.storage.collect_builds()
                self.assertEqual(b'inert source fixture',(stage/'main.cvd').read_bytes())
                self.assertTrue(private.exists());self.assertTrue(self.staging.record_path(private).exists())
                self.assertFalse(self.storage.journal.exists())
        # Once the kernel birth marker proves PID reuse, the old build can go.
        for candidate in (stage,private):
            record=self.staging.read(candidate);record['birth']+=1;write_json(self.staging.record_path(candidate),record)
        with self.manager.locked():self.storage.collect_builds()
        self.assertFalse(stage.exists());self.assertFalse(private.exists())

    def test_manifest_does_not_allow_collection_of_a_live_uncommitted_builder(self):
        stage,manifest = self.build()
        active,manifest = self.build();self.manager.pointer('current',active);self.staging.commit(active)
        with self.manager.locked(),self.manager.activation_lock():result = self.storage.collect()
        self.assertEqual([stage.name],[row['generation'] for row in result['retained']])
        self.assertTrue((stage/'manifest.json').exists())

    def test_foreign_extra_symlink_hardlink_fifo_and_replaced_directory_are_retained(self):
        for kind in ('extra','symlink','hardlink','fifo','directory'):
            with self.subTest(kind=kind):
                stage = self.staging.create();self.staging.copy(self.source,stage/'main.cvd')
                if kind=='extra':(stage/'foreign.txt').write_text('keep')
                elif kind=='symlink':(stage/'main.cvd').unlink();(stage/'main.cvd').symlink_to(self.source)
                elif kind=='hardlink':os.link(stage/'main.cvd',self.root/('extra-'+kind))
                elif kind=='fifo':(stage/'main.cvd').unlink();os.mkfifo(stage/'main.cvd')
                else:stage.rename(self.root/'original');stage.mkdir();(stage/'keep').write_text('keep')
                with self.assertRaises(EngineError):self.storage.discard(stage)
                self.assertTrue(stage.exists())

    def test_current_pending_and_committed_generations_are_not_discarded(self):
        stage,manifest = self.build();self.manager.pointer('current',stage)
        self.assertFalse(self.storage.discard(stage))
        (self.manager.base/'current').unlink()
        for name in ('signature-activation.json','native-clamav-transition.json'):
            path = self.settings.state/name;write_json(path,{})
            self.assertFalse(self.storage.discard(stage));path.unlink()
        self.staging.commit(stage);self.assertFalse(self.storage.discard(stage))
        self.assertTrue((stage/'manifest.json').exists())
        with self.assertRaises(EngineError):self.staging.copy(self.source,stage/'another.cvd')

    def test_full_disk_before_first_copy_or_during_catalog_build_preserves_active_data(self):
        old,manifest = self.build();self.manager.pointer('current',old);self.staging.commit(old)
        with patch('clamshield.signature_staging.write_json',side_effect=OSError(errno.ENOSPC,'fixture full disk')):
            with self.assertRaises(OSError):self.staging.create()
        self.assertEqual([old],list(self.manager.base.glob('generation-*')))
        self.staging.private_orphans()  # Pre-record private directory has no payload.
        cache = self.root/'cache';cache.mkdir()
        for name in ('main','daily','bytecode'):(cache/(name+'.cvd')).write_bytes(b'inert official fixture')
        config = self.manager.providers.read()
        for name in ('local','securiteinfo','sanesecurity'):config[name]['enabled'] = False
        with patch.object(self.manager.fetch,'cache',return_value=cache), \
                patch('clamshield.signatures.build_catalog',side_effect=OSError(errno.ENOSPC,'fixture full disk')):
            with self.assertRaises(OSError):self.manager.stage(config)
        self.assertEqual(old,(self.manager.base/'current').resolve())
        self.assertEqual([old],list(self.manager.base.glob('generation-*')))

    def test_full_disk_cannot_trigger_unjournaled_deletion(self):
        stage,manifest = self.build()
        with patch('clamshield.signature_storage.write_json',side_effect=OSError(errno.ENOSPC,'fixture full disk')):
            with self.assertRaises(OSError):self.storage.discard(stage)
        self.assertTrue((stage/'main.cvd').exists());self.assertTrue((stage/'manifest.json').exists())
        self.assertTrue(self.storage.discard(stage));self.assertFalse(stage.exists())

    def test_unexpected_native_output_does_not_get_claimed(self):
        stage = self.manager.base/'generation-foreign';stage.mkdir();(stage/'keep').write_text('foreign')
        with self.assertRaises(EngineError):self.manager.complete_stage(stage,dict(generation=stage.name,files=[]))
        self.assertFalse(self.staging.record_path(stage).exists());self.assertTrue((stage/'keep').exists())

    def test_ownership_record_cannot_claim_replaced_input(self):
        stage,manifest = self.build()
        self.staging.record_path(stage).unlink()
        # Claiming is only for the captured source set before new output exists.
        with self.assertRaises(EngineError):self.manager.complete_stage(stage,manifest)

    def test_early_empty_private_directory_is_reclaimed_but_foreign_files_are_retained(self):
        self.staging.prepare()
        empty = self.staging.pool/'generation-empty';empty.mkdir()
        foreign = self.staging.pool/'generation-foreign';foreign.mkdir();(foreign/'keep').write_text('keep')
        self.staging.private_orphans();self.assertFalse(empty.exists());self.assertTrue((foreign/'keep').exists())

    def test_private_publication_is_serialized_against_empty_directory_collection(self):
        self.staging.prepare()
        with patch('clamshield.signature_staging.rename_noreplace',side_effect=EngineError('publication interrupted')):
            with self.assertRaises(EngineError):self.staging.create()
        stage = next(self.staging.pool.glob('generation-*'))
        self.staging.private_orphans();self.assertTrue(stage.exists())  # Creator still alive.
        record = self.staging.read(stage);record['birth'] += 1;write_json(self.staging.record_path(stage),record)
        self.staging.private_orphans();self.assertFalse(stage.exists())

    def test_crash_before_ownership_and_before_publication_leaves_no_payload(self):
        for point in ('before-record','before-publication'):
            def crashed():
                target = ('clamshield.signature_staging.SignatureStaging.save' if point=='before-record'
                          else 'clamshield.signature_staging.rename_noreplace')
                with patch(target,side_effect=lambda *a,**kw:os._exit(71)):self.staging.create()
            self.dead_builder(crashed)
            self.assertEqual([],list(self.manager.base.glob('generation-*')))
            self.assertEqual(1,len(list(self.staging.pool.glob('generation-*'))))
            self.staging.private_orphans()
            self.assertEqual([],list(self.staging.pool.glob('generation-*')))

    def test_private_pool_lock_protects_the_pre_record_window(self):
        self.staging.prepare();empty = self.staging.pool/'generation-empty';empty.mkdir()
        fd = os.open(self.staging.pool,os.O_RDONLY|os.O_DIRECTORY);self.addCleanup(os.close,fd)
        fcntl.flock(fd,fcntl.LOCK_EX)
        self.staging.private_orphans();self.assertTrue(empty.exists())
        fcntl.flock(fd,fcntl.LOCK_UN)
        self.staging.private_orphans();self.assertFalse(empty.exists())

    def test_missing_committed_generation_forgets_metadata_without_recreating_data(self):
        stage,manifest = self.build();self.staging.commit(stage)
        # Model complete external deletion using the test-owned temp directory.
        import shutil
        shutil.rmtree(stage)
        with self.manager.locked():self.storage.collect_builds()
        self.assertFalse(self.staging.record_path(stage).exists());self.assertFalse(stage.exists())

    def test_interrupted_disposal_resumes_from_outside_receipt_even_without_current(self):
        stage,manifest = self.build();original = os.unlink
        def unlink(name,*args,**kwargs):
            original(name,*args,**kwargs)
            if name=='manifest.json':raise KeyboardInterrupt()
        with patch('clamshield.signature_storage.os.unlink',side_effect=unlink),self.assertRaises(KeyboardInterrupt):
            self.storage.discard(stage)
        with self.manager.locked():self.storage.collect_builds()
        self.assertFalse(stage.exists());self.assertFalse(self.storage.journal.exists())

    def test_completed_generation_with_lost_manifest_is_collected_after_a_verified_replacement(self):
        old,manifest = self.build();self.staging.commit(old);(old/'manifest.json').unlink()
        stage,manifest = self.build();self.manager.pointer('current',stage);self.staging.commit(stage)
        with self.manager.locked(),self.manager.activation_lock():result = self.storage.collect()
        self.assertEqual([],result['retained']);self.assertFalse(old.exists());self.assertTrue(stage.exists())

    def test_worker_wait_is_finite_and_does_not_exclude_mail(self):
        fd = os.open(self.settings.state/'worker.lock',os.O_CREAT|os.O_RDWR,0o600);fcntl.flock(fd,fcntl.LOCK_EX)
        self.addCleanup(os.close,fd);self.manager.worker_wait = 0.08
        failures = [];started = time.monotonic()
        def wait():
            try:
                with self.manager.activation_lock():self.fail('entered while worker locked')
            except Conflict as exc:failures.append(str(exc))
        thread = threading.Thread(target=wait);thread.start()
        with engine_lock(self.settings):thread.join(1)
        self.assertFalse(thread.is_alive());self.assertEqual(1,len(failures));self.assertLess(time.monotonic()-started,1)
        self.assertIn('website scan',failures[0])

    def test_engine_wait_is_finite_and_releases_the_worker_lock(self):
        self.manager.engine_wait = 0.05
        with engine_lock(self.settings):
            with self.assertRaisesRegex(Conflict,'email check'):
                with self.manager.activation_lock():self.fail('entered while mail locked')
        with self.manager.activation_lock():pass

    def test_update_wait_is_finite_and_original_legacy_lock_permissions_are_accepted(self):
        path = self.settings.state/'signature-update.lock'
        fd = os.open(path,os.O_CREAT|os.O_RDWR,0o644);os.chmod(path,0o644);fcntl.flock(fd,fcntl.LOCK_EX)
        self.addCleanup(os.close,fd);self.manager.update_wait = 0.05
        with self.assertRaisesRegex(Conflict,'Another signature update'):
            with self.manager.locked():self.fail('entered while update locked')
        fcntl.flock(fd,fcntl.LOCK_UN)
        with self.manager.locked():pass

    def test_activation_lock_timeout_does_not_leak_a_new_generation_or_change_current(self):
        old,manifest = self.build();self.manager.pointer('current',old);self.staging.commit(old)
        candidate,manifest = self.build();self.manager.worker_wait = 0.05
        fd = os.open(self.settings.state/'worker.lock',os.O_CREAT|os.O_RDWR,0o600);fcntl.flock(fd,fcntl.LOCK_EX)
        self.addCleanup(os.close,fd)
        def activate(*args):
            with self.manager.activation_lock():self.fail('activation must wait for worker')
        with patch.object(self.manager,'stage',return_value=(candidate,manifest)),patch.object(self.manager,'seed_official'), \
                patch.object(self.manager,'activate',side_effect=activate), \
                self.assertRaisesRegex(Conflict,'website scan'):
            self.manager.update(acquire=False)
        self.assertEqual(old,(self.manager.base/'current').resolve());self.assertFalse(candidate.exists())
        self.assertFalse((self.settings.state/'signature-activation.json').exists())


if __name__ == '__main__':unittest.main()
