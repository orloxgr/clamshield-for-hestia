"""Generated signature data loss is repairable without resetting provider policy."""
import json
import hashlib
from pathlib import Path
import shutil
import unittest
from unittest.mock import Mock, patch

from clamshield.atomic import write_json
from clamshield.errors import EngineError,ClamShieldError
from clamshield.native_integration import UNIT,GATE
from clamshield.signature_catalog import SignatureCatalog
from clamshield.signature_storage import SignatureStorage
from clamshield.mail_generation import GenerationMailScanner
from clamshield.mail_policy import evaluate,DEFAULTS
from clamshield.engines import sealed_file
from test_signature_storage import SignatureStorageTests, Interrupted


@unittest.skipUnless(Path('/usr/bin/sigtool').is_file(),'Ubuntu APT sigtool')
class SignatureRebuildTests(unittest.TestCase):
    setUp_storage=SignatureStorageTests.setUp
    generation=SignatureStorageTests.generation
    native_candidate=SignatureStorageTests.native_candidate

    def setUp(self):
        self.setUp_storage();self.root.chmod(0o755)
        self.native,_,_=self.native_candidate()
        self.source=self.root/'native-data';self.source.mkdir(mode=0o755)
        for name in ('main.cvd','daily.cvd','bytecode.cvd'):(self.source/name).write_bytes(b'inert native data fixture')
        record=json.loads(self.native.record.read_text());record['original_directory']=str(self.source)
        write_json(self.native.record,record)
        local=self.settings.state/'local-signatures';local.mkdir()
        (local/'fixture.ndb').write_text('Rebuilt.Local.Fixture:0:*:4142434445464748\n')
        self.manager.providers.save({'local':{'enabled':True},'securiteinfo':{'enabled':False},'sanesecurity':{'enabled':False}})
        self.provider_bytes=self.manager.providers.path.read_bytes()
        replacement=patch('clamshield.native_integration.NativeIntegration',return_value=self.native)
        replacement.start();self.addCleanup(replacement.stop)

    def rebuild(self):return self.manager.update('local',acquire=False)

    def assert_ready(self,result):
        current=(self.manager.base/'current').resolve()
        self.assertTrue((current/'manifest.json').is_file());self.assertFalse(self.manager.missing_data())
        self.assertEqual(result['generation'],current.name)
        self.assertEqual(self.provider_bytes,self.manager.providers.path.read_bytes())
        self.assertTrue(json.loads(self.native.record.read_text())['data_ready'])
        self.assertFalse(self.native.journal.exists())
        with SignatureCatalog(current,self.manager.manifest()) as catalog:
            origin=catalog.resolve('Rebuilt.Local.Fixture.UNOFFICIAL')
            self.assertEqual('local',origin['provider']);self.assertEqual('malware',origin['category'])

    def test_entire_directory_loss_rebuilds_one_generation_without_old_manifest_or_download(self):
        shutil.rmtree(self.manager.base)
        self.assertTrue(self.manager.status()['data_missing'])
        self.assert_ready(self.rebuild())
        self.assertEqual(1,len(list(self.manager.base.glob('generation-*'))))
        self.native.system.assert_called_once_with('reload',UNIT)

    def test_recreated_root_is_owned_for_the_next_normal_install(self):
        shutil.rmtree(self.manager.base);self.assert_ready(self.rebuild())
        self.assertEqual('clamshield\n',(self.manager.base/'.clamshield-owner').read_text())
        import importlib.util
        source=Path(__file__).resolve().parents[1]/'tools/install.py'
        spec=importlib.util.spec_from_file_location('rebuild_installer',source)
        installer=importlib.util.module_from_spec(spec);spec.loader.exec_module(installer)
        installer.owned_directory(self.manager.base)

    def test_lost_target_with_dangling_current_link_is_rebuildable(self):
        shutil.rmtree(self.active)
        self.assertIsNone(self.manager.manifest())
        self.assert_ready(self.rebuild())

    def test_stopped_native_daemon_is_started_with_new_data_instead_of_reloaded(self):
        shutil.rmtree(self.manager.base);self.native.active.return_value=False
        self.assert_ready(self.rebuild())
        self.assertEqual([('start','clamav-daemon.socket',UNIT),('start',GATE)],
                         [call.args for call in self.native.system.call_args_list])
        self.native.frontend_ready.assert_called_once()

    def test_inactive_gateway_is_started_only_after_the_new_backend_identity_is_published(self):
        self.native.active.side_effect=lambda unit:unit==UNIT
        self.native.ready.return_value={'new_process':True}
        def frontend(value):
            current=json.loads(self.native.record.read_text())
            self.assertEqual('active',current['phase']);self.assertEqual({'new_process':True},current['identity'])
            self.assertTrue(current['data_ready']);self.assertEqual(current,value)
        self.native.frontend_ready.side_effect=frontend
        self.assert_ready(self.rebuild())
        self.assertEqual([('reload',UNIT),('start',GATE)],[call.args for call in self.native.system.call_args_list])

    def test_failed_gateway_after_data_loss_is_unavailable_without_a_retry_journal(self):
        shutil.rmtree(self.manager.base);self.native.active.return_value=False
        self.native.frontend_ready.side_effect=EngineError('fixture frontend unavailable')
        with self.assertRaisesRegex(EngineError,'frontend unavailable'):self.rebuild()
        value=json.loads(self.native.record.read_text())
        self.assertFalse(value['data_ready']);self.assertFalse(self.native.journal.exists())
        self.assertFalse(self.native.recover());self.assertTrue((self.manager.base/'current').exists())

    def test_interrupted_recovery_starts_stopped_daemon_and_gateway_and_refreshes_identity(self):
        self.native.ready.side_effect=Interrupted()
        with self.assertRaises(Interrupted):self.rebuild()
        self.native.ready.side_effect=None;self.native.ready.return_value={'restarted':True}
        self.native.active.return_value=False;self.native.system.reset_mock()
        self.assertTrue(self.native.recover())
        value=json.loads(self.native.record.read_text())
        self.assertEqual(self.active.name,value['generation']);self.assertEqual({'restarted':True},value['identity'])
        self.assertTrue(value['data_ready']);self.native.frontend_ready.assert_called_once()
        self.assertEqual([('start','clamav-daemon.socket',UNIT),('start',GATE)],
                         [call.args for call in self.native.system.call_args_list])

    def test_missing_catalog_and_partial_data_do_not_prevent_rebuild_or_retain_old_copy(self):
        first=self.rebuild();old=(self.manager.base/'current').resolve()
        (old/'signature-catalog.sqlite3').unlink();(old/'local--fixture.ndb').unlink()
        self.assertTrue(self.manager.missing_data())
        self.assertFalse(self.manager.status()['configured'])
        result=self.rebuild();self.assert_ready(result)
        self.assertNotEqual(first['generation'],result['generation']);self.assertFalse(old.exists())

    def test_failed_activation_without_old_data_is_visible_and_not_automatically_retried(self):
        shutil.rmtree(self.manager.base);self.native.ready.side_effect=EngineError('fixture activation failed')
        with self.assertRaises(EngineError):self.rebuild()
        current=(self.manager.base/'current').resolve()
        self.assertFalse(json.loads(self.native.record.read_text())['data_ready'])
        self.assertFalse(self.native.journal.exists());self.assertFalse(self.native.recover())
        self.assertNotEqual('current',current.name)
        self.native.ready.side_effect=None
        result=self.rebuild();self.assert_ready(result)
        self.assertTrue(result['recovered']);self.assertEqual(current,(self.manager.base/'current').resolve())

    def test_interrupted_loss_rebuild_can_finish_without_a_previous_generation(self):
        shutil.rmtree(self.manager.base);self.native.ready.side_effect=Interrupted()
        with self.assertRaises(Interrupted):self.rebuild()
        self.assertIsNone(json.loads(self.native.journal.read_text())['previous_generation'])
        self.native.ready.side_effect=None
        self.assertTrue(self.native.recover());self.assertFalse(self.native.journal.exists())
        self.assertTrue(json.loads(self.native.record.read_text())['data_ready'])

    def test_failed_interrupted_rebuild_is_terminal_and_explicit_update_can_rebuild_again(self):
        shutil.rmtree(self.manager.base);self.native.ready.side_effect=Interrupted()
        with self.assertRaises(Interrupted):self.rebuild()
        shutil.rmtree(self.manager.base)
        with self.assertRaisesRegex(EngineError,'update enabled providers'):self.native.recover()
        self.assertFalse(self.native.journal.exists());self.assertFalse(self.native.recover())
        self.native.ready.side_effect=None
        self.assert_ready(self.rebuild())

    def test_directory_loss_during_an_existing_update_is_rebuilt_by_one_explicit_update(self):
        self.rebuild()
        local=self.settings.state/'local-signatures/fixture.ndb'
        local.write_text('Rebuilt.Local.Fixture:0:*:4142434445464749\n')
        self.native.ready.side_effect=Interrupted()
        with self.assertRaises(Interrupted):self.rebuild()
        self.assertIsNotNone(json.loads(self.native.journal.read_text())['previous_generation'])
        shutil.rmtree(self.manager.base);self.native.ready.side_effect=None
        self.assert_ready(self.rebuild())

    def test_replaced_root_or_pointer_is_not_overwritten_by_repair(self):
        shutil.rmtree(self.manager.base);outside=self.root/'foreign';outside.mkdir()
        (outside/'keep').write_text('keep');self.manager.base.symlink_to(outside,target_is_directory=True)
        with self.assertRaises(ClamShieldError):self.rebuild()
        self.assertEqual('keep',(outside/'keep').read_text())
        self.manager.base.unlink();self.manager.base.mkdir();(self.manager.base/'current').write_text('foreign file')
        with self.assertRaises(EngineError):self.rebuild()
        self.assertEqual('foreign file',(self.manager.base/'current').read_text())

    def test_regular_installer_compatibility_step_also_rebuilds_missing_data(self):
        shutil.rmtree(self.manager.base)
        with patch.object(self.manager.fetch,'refresh',return_value={'used_cache':True}) as refresh:
            result=self.manager.migrate_current()
        self.assertTrue(result['recovered_missing']);refresh.assert_called_once()
        self.assertFalse(self.manager.missing_data())

    def enable_provider(self):
        self.manager.providers.save({'securiteinfo':dict(enabled=True,key='a'*128,plan='professional',
                                          website_databases=[],mail_databases=['securiteinfo.hdb'])})
        self.provider_bytes=self.manager.providers.path.read_bytes()

    def download(self,name,config):
        self.assertEqual('securiteinfo',name)
        folder=self.manager.fetch.cache(name)
        (folder/'securiteinfo.hdb').write_text(hashlib.md5(b'ABCDEFGH').hexdigest()+':8:Rebuilt.Provider.Fixture\n')
        (folder/'securiteinfo.ign2').write_text('# inert provider support fixture\n')
        return folder

    def test_missing_provider_cache_is_downloaded_without_resetting_credentials_or_profiles(self):
        self.enable_provider();shutil.rmtree(self.manager.base)
        with patch('clamshield.native_updates.NativeUpdates.check',return_value={'state':'downloaded','check_completed':True}),\
             patch.object(self.manager.fetch,'freshclam',side_effect=self.download) as download:
            self.assert_ready(self.manager.update('all'))
        download.assert_called_once()
        stage=(self.manager.base/'current').resolve();manifest=self.manager.manifest()
        with SignatureCatalog(stage,manifest) as catalog:
            self.assertIsNone(catalog.selected('Rebuilt.Provider.Fixture.UNOFFICIAL',sources=manifest['profiles']['website']))
            self.assertEqual('securiteinfo',catalog.selected('Rebuilt.Provider.Fixture.UNOFFICIAL',sources=manifest['profiles']['mail'])['provider'])

    def test_download_failure_is_visible_and_does_not_bypass_the_provider_interval_on_retry(self):
        self.enable_provider();shutil.rmtree(self.manager.base)
        with patch('clamshield.native_updates.NativeUpdates.check',return_value={'state':'downloaded','check_completed':True}),\
             patch.object(self.manager.fetch,'freshclam',side_effect=ClamShieldError('fixture download failed')) as download:
            with self.assertRaises(ClamShieldError):self.manager.update('all')
            with self.assertRaisesRegex(ClamShieldError,'missing; update this provider'):
                self.manager.update('all')
        download.assert_called_once();self.native.ready.assert_not_called()
        self.assertTrue(self.manager.status()['data_missing'])
        self.assertEqual(self.provider_bytes,self.manager.providers.path.read_bytes())

    def test_missing_shared_data_never_becomes_legacy_clean_mail_and_selected_delivery_is_preserved(self):
        sample=self.root/'mail.txt';sample.write_bytes(b'inert message fixture')
        shutil.rmtree(self.manager.base)
        clam=Mock(all_matches=True);spam=Mock()
        with sealed_file(sample) as fd:result=GenerationMailScanner(self.settings,clam,spam).scan(fd)
        self.assertFalse(result['complete']);clam.scan.assert_not_called();spam.scan.assert_not_called()
        decision=evaluate(dict(DEFAULTS,enabled=True,malware_action='deliver'),result,sender='',sha256=result['sha256'])
        self.assertEqual('deliver',decision['action']);self.assertFalse(decision['scan_complete'])

    def test_existing_root_owned_readable_update_lock_is_compatible_but_writable_or_linked_locks_are_not(self):
        path=self.settings.state/'signature-update.lock';path.write_bytes(b'');path.chmod(0o644)
        with self.manager.locked():pass
        self.assertEqual(0o644,path.stat().st_mode&0o777)
        path.chmod(0o666)
        with self.assertRaises(EngineError):
            with self.manager.locked():pass
        path.unlink();outside=self.root/'foreign-lock';outside.write_bytes(b'keep')
        path.symlink_to(outside)
        with self.assertRaises(OSError):
            with self.manager.locked():pass
        self.assertEqual(b'keep',outside.read_bytes())
