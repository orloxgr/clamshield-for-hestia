"""Public checkout and archive must carry the runtime validation helper."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def load(name, file):
    spec = importlib.util.spec_from_file_location(name, ROOT / file)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class DistributionTests(unittest.TestCase):
    def test_maintenance_allows_supported_dnsbl_api_custom_configuration_directory(self):
        # Hestia's supported API must create and remove dnsbl.conf; binding an
        # absent leaf read-write cannot grant the required parent operation.
        unit=(ROOT/'systemd/clamshield-maintenance.service').read_text()
        writable={path for line in unit.splitlines() if line.startswith('ReadWritePaths=') for path in line.partition('=')[2].split()}
        self.assertIn('/usr/local/hestia/conf',writable)
        self.assertIn('ProtectSystem=strict',unit)
    def test_plain_installer_automatically_shares_legacy_special_choices_under_update_gate(self):
        from clamshield.providers import Providers
        from clamshield.settings import Settings
        installer=load('shared_selection_installer','tools/install.py')
        with tempfile.TemporaryDirectory() as temp:
            settings=Settings(state=Path(temp)/'state');providers=Providers(settings)
            value=providers.initialize(existing=False)
            value['securiteinfo'].update(enabled=True,plan='professional',key='a'*128)
            value['securiteinfo']['mail_databases']+=['securiteinfo.pdb','securiteinfo.wdb']
            providers.path.write_text(json.dumps(value));before=providers.path.read_bytes()
            with patch('clamshield.settings.Settings',return_value=settings), \
                 patch('clamshield.installation.Installation') as lifecycle, \
                 patch.object(installer,'install',return_value={'installed':True}) as install, \
                 patch.object(installer.os,'geteuid',return_value=0),patch.dict(os.environ,{'SUDO_USER':'root'}):
                lifecycle.return_value.settings=settings
                @contextlib.contextmanager
                def update(*args,**kwargs):
                    self.assertEqual(before,providers.path.read_bytes())
                    yield
                lifecycle.return_value.update.side_effect=update
                self.assertEqual({'installed':True},installer.perform(SimpleNamespace()))
                lifecycle.return_value.update.assert_called_once();install.assert_called_once()
                after=providers.read()['securiteinfo']
                for purpose in ('website','mail'):
                    self.assertTrue({'securiteinfo.pdb','securiteinfo.wdb'}<=set(after[purpose+'_databases']))
                self.assertEqual('a'*128,after['key'])

    def test_plain_installer_and_legacy_flag_use_the_same_automatic_sharing_path(self):
        installer=load('shared_selection_cli','tools/install.py')
        with patch.object(installer,'perform',return_value={}) as perform, \
             patch.object(installer.progress,'execute',side_effect=lambda operation,**kw:operation()):
            installer.main([]);self.assertFalse(perform.call_args.args[0].share_existing_databases)
            installer.main(['--share-existing-databases']);self.assertTrue(perform.call_args.args[0].share_existing_databases)

    def test_installer_rejects_incomplete_checkout_and_accepts_runtime_helper(self):
        installer = load('distribution_installer', 'tools/install.py')
        with tempfile.TemporaryDirectory() as temp, patch.object(installer, 'SOURCE', Path(temp)):
            with self.assertRaisesRegex(RuntimeError, 'spamassassin-config.pl is missing'):
                installer.validate_source()
            helper = Path(temp) / 'tools/spamassassin-config.pl'
            helper.parent.mkdir()
            shutil.copyfile(ROOT / 'tools/spamassassin-config.pl', helper)
            with self.assertRaisesRegex(RuntimeError, 'spamassassin-report.pm is missing'):
                installer.validate_source()
            shutil.copyfile(ROOT / 'tools/spamassassin-report.pm', helper.with_name('spamassassin-report.pm'))
            with self.assertRaisesRegex(RuntimeError,'rbl-subjects.pm is missing'):installer.validate_source()
            shutil.copyfile(ROOT/'tools/rbl-subjects.pm',helper.with_name('rbl-subjects.pm'))
            with self.assertRaisesRegex(RuntimeError,'signature-memory-probe.py is missing'):installer.validate_source()
            shutil.copyfile(ROOT/'tools/signature-memory-probe.py',helper.with_name('signature-memory-probe.py'))
            for name in ('native-spam-config.pl','native-spam-safety.pm','rbl-inventory.pl'):
                with self.assertRaisesRegex(RuntimeError,name+' is missing'):installer.validate_source()
                shutil.copyfile(ROOT/'tools'/name,helper.with_name(name))
            installer.validate_source()

    def test_source_archive_retains_exact_runtime_helper_bytes(self):
        package = load('distribution_package', 'tools/package.py')
        # Build a real archive in temporary storage without writing release outputs.
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name in ('README.md', 'LICENSE', 'pyproject.toml', 'entry.py', 'tools/install.py',
                         'tools/uninstall.py', 'tools/package.py', 'tools/spamassassin-config.pl', 'tools/spamassassin-report.pm','tools/rbl-subjects.pm','tools/signature-memory-probe.py',
                         'tools/native-spam-config.pl','tools/native-spam-safety.pm','tools/rbl-inventory.pl','src/clamshield/__init__.py'):
                destination = root / name
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / name, destination)
            output = io.StringIO()
            with patch.object(package, 'ROOT', root), contextlib.redirect_stdout(output):
                package.main()
            result = json.loads(output.getvalue())
            with tarfile.open(result['archive'], 'r:gz') as archive:
                prefix = 'clamshield-hestia-' + result['version']
                member = archive.getmember(prefix + '/tools/spamassassin-config.pl')
                self.assertTrue(member.isfile())
                self.assertEqual((ROOT / 'tools/spamassassin-config.pl').read_bytes(),
                                 archive.extractfile(member).read())
                reporter = archive.getmember(prefix + '/tools/spamassassin-report.pm')
                self.assertEqual((ROOT / 'tools/spamassassin-report.pm').read_bytes(), archive.extractfile(reporter).read())
                subjects=archive.getmember(prefix+'/tools/rbl-subjects.pm')
                self.assertEqual((ROOT/'tools/rbl-subjects.pm').read_bytes(),archive.extractfile(subjects).read())
                probe=archive.getmember(prefix+'/tools/signature-memory-probe.py')
                self.assertEqual((ROOT/'tools/signature-memory-probe.py').read_bytes(),archive.extractfile(probe).read())
                for name in ('native-spam-config.pl','native-spam-safety.pm','rbl-inventory.pl'):
                    self.assertEqual((ROOT/'tools'/name).read_bytes(),archive.extractfile(prefix+'/tools/'+name).read())
