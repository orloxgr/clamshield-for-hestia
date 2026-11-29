"""Validated immutable data generations shared by the owned website/mail daemons."""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import time
import uuid

from .atomic import sync_directory, write, write_json
from .engines import ClamAV, engine_identity
from .errors import ClamShieldError, Conflict, EngineError
from .provider_fetch import Fetch, regular_copy
from .providers import Providers
from .provider_catalog import MAX_DATABASE_BYTES
from .signature_catalog import build as build_catalog, POLICY as CATALOG_POLICY, READ_POLICIES, SignatureCatalog, engine_lock
from . import signature_profiles as profiles
from .signature_staging import SignatureStaging
from .signature_storage import SignatureStorage
from .signature_locks import acquire as acquire_lock


# This exact informational warning does not mean a database failed to load.
# Other stderr, including the same warning alongside a load error, stays fatal.
STALE_WARNING = (b'LibClamAV Warning: **************************************************\n'
                 b'LibClamAV Warning: ***  The virus database is older than 7 days!  ***\n'
                 b'LibClamAV Warning: ***   Please update it as soon as possible.    ***\n'
                 b'LibClamAV Warning: **************************************************\n')


class Signatures:
    website_config = Path('/etc/clamshield/clamd.conf')
    mail_config = Path('/etc/clamshield/mail-clamd.conf')
    update_wait = 30
    worker_wait = 60
    engine_wait = 30

    def __init__(self, settings):
        self.settings = settings
        self.base = settings.signatures
        self.providers = Providers(settings)
        self.fetch = Fetch(settings, self.providers)
        self.staging = SignatureStaging(settings)

    @contextmanager
    def locked(self):
        self.settings.prepare()
        if self.base.is_symlink():
            raise ClamShieldError('Unexpected signatures directory')
        created=False
        try:self.base.mkdir(mode=0o755);created=True
        except FileExistsError:pass
        from .paths import directory
        from .signature_storage import trusted
        with directory(self.base) as folder:
            trusted(os.fstat(folder),folder=True)
            if created:
                # A later normal install must still recognize a root rebuilt
                # after complete external deletion. Never claim/overwrite a
                # marker in an existing directory.
                marker=os.open('.clamshield-owner',os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o644,dir_fd=folder)
                with os.fdopen(marker,'wb') as stream:
                    stream.write(b'clamshield\n');stream.flush();os.fsync(stream.fileno())
                os.fsync(folder)
        lock=os.open(self.settings.state/'signature-update.lock',os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            trusted(os.fstat(lock))
            acquire_lock(lock, fcntl.LOCK_EX, timeout=self.update_wait,
                         message='Another signature update is still running; this update stopped without changing active data')
            yield
        finally:os.close(lock)

    @contextmanager
    def activation_lock(self):
        # A website job can be long. Keep mail on its current generation while
        # waiting for that job, then acquire mail exclusion immediately before
        # changing engines/data. No mail request takes the website worker lock.
        fd = os.open(self.settings.state / 'worker.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022:
                raise EngineError('Website engine lock is not trusted')
            acquire_lock(fd, fcntl.LOCK_EX, timeout=self.worker_wait,
                         message='A website scan is still using the active signatures; this update stopped without interrupting it')
            with engine_lock(self.settings, exclusive=True, blocking=True, timeout=self.engine_wait):
                yield
        finally:
            os.close(fd)

    def seed_official(self):
        cache = self.fetch.cache('official')
        if any(cache.glob('main.c[vl]d')):
            return
        import pwd
        identity = pwd.getpwnam('clamav')
        for source in Path('/var/lib/clamav').iterdir():
            if re.fullmatch(r'(?:main|daily|bytecode)(?:-\d+)?\.(?:cvd|cld)(?:\.sign)?', source.name):
                destination = cache / source.name
                if not destination.exists():
                    regular_copy(source, destination)
                    os.chown(destination, identity.pw_uid, identity.pw_gid)

    def collect_locked(self):
        """After commit, while update and all reader exclusion locks are held."""
        from .signature_storage import SignatureStorage
        try:
            result = SignatureStorage(self.settings).collect()
        except (OSError, ValueError, KeyError, TypeError, EngineError):
            self.providers.status('storage', state='error', error='Old signature cleanup did not finish; review maintenance history before deleting files')
            raise
        self.providers.status('storage', state='attention' if result['retained'] else 'ready',
                              last_success=time.time(), removed_generations=result['removed_generations'],
                              removed_bytes=result['removed_bytes'], retained=result['retained'],error=None)
        return result

    def discard_stage(self, stage):
        try:return SignatureStorage(self.settings).discard(stage)
        except (OSError,ValueError,KeyError,TypeError,EngineError):
            self.providers.status('storage',state='attention',error='An interrupted signature build was retained because its ownership could not be verified')
            return False

    def stage(self, config, *, reuse_current=False, native_directory=None):
        from .native_integration import NativeIntegration,enabled
        if native_directory is None and enabled(self.settings):
            native=NativeIntegration(self.settings).read()
            if native is None:raise Conflict('Native ClamAV transition is pending')
            native_directory=native['original_directory']
        stage = self.staging.create()
        manifest = {'files': [], 'providers': [], 'generation': stage.name, 'created': time.time()}
        manifest['profiles'] = {name: [] for name in profiles.PROFILES}
        if native_directory is not None:manifest['engine_mode']='native-shared'
        try:
            for name in ('official', 'securiteinfo', 'sanesecurity', 'local'):
                if not config[name]['enabled']:
                    continue
                if name == 'official':
                    cache = Path(native_directory) if native_directory is not None else self.fetch.cache(name)
                    files = []
                    for stem in ('main', 'daily', 'bytecode'):
                        chosen = next((p for ext in ('.cld', '.cvd') if (p := cache / (stem + ext)).is_file()), None)
                        if chosen is None:
                            raise ClamShieldError('Official ClamAV databases have not been downloaded')
                        files.append(chosen.name)
                    files.extend(p.name for p in cache.iterdir() if re.fullmatch(r'(main|daily|bytecode)-\d+\.cvd\.sign', p.name))
                elif name == 'local':
                    cache = self.settings.state / 'local-signatures'
                    if cache.is_symlink():raise EngineError('Local signature directory is not trusted')
                    files = sorted(p.name for p in cache.iterdir()) if cache.exists() else []
                else:
                    cache = self.fetch.cache(name)
                    files = config[name]['databases']
                for filename in files:
                    if '/' in filename or '\\' in filename or filename.startswith('.'):
                        raise ClamShieldError('Invalid signature filename')
                    destination = stage / (filename if name == 'official' else name + '--' + filename)
                    source=cache/filename
                    if not source.exists() and not source.is_symlink():
                        raise ClamShieldError(name+' database '+filename+' is missing; update this provider when its next download is permitted')
                    digest = self.staging.copy(source, destination)
                    if name == 'sanesecurity':
                        signature = stage / (destination.name + '.sig')
                        self.staging.copy(cache / (filename + '.sig'), signature, maximum=1024**2)
                        self.fetch.verify_sane(destination, signature)
                    manifest['files'].append({'provider': name, 'name': destination.name, 'sha256': digest,
                                              'size': destination.stat().st_size})
                    for profile in profiles.PROFILES:
                        if name in ('official', 'local') or filename in config[name].get(profile + '_databases', config[name]['databases']):
                            manifest['profiles'][profile].append(destination.name)
                manifest['providers'].append(name)
            if native_directory is not None:
                official={row['name'] for row in manifest['files'] if row['provider']=='official'}
                extensions={'.cvd','.cld','.ndb','.ldb','.hdb','.hsb','.mdb','.msb','.cdb','.pdb','.wdb',
                            '.ign','.ign2','.fp','.sfp','.ftm','.yar','.yara','.cbc','.crb','.idb','.db'}
                for source in sorted(Path(native_directory).iterdir()):
                    if (source.name in official or re.fullmatch(r'(main|daily|bytecode)\.(cvd|cld)',source.name) or
                            source.suffix not in extensions):continue
                    if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,159}',source.name):
                        raise EngineError('A pre-existing native database has an unsupported filename')
                    name='native--'+source.name;target=stage/name
                    checksum=self.staging.copy(source,target)
                    manifest['files'].append(dict(provider='native',name=name,sha256=checksum,size=target.stat().st_size))
                    for purpose in profiles.PROFILES:manifest['profiles'][purpose].append(name)
            if not any(row['provider'] == 'official' for row in manifest['files']):
                raise ClamShieldError('Official signatures are required')
            manifest['profiles'] = {name: sorted(files) for name, files in manifest['profiles'].items()}
            return self.complete_stage(stage, manifest, reuse_current=reuse_current)
        except BaseException:
            self.discard_stage(stage)
            raise

    def complete_stage(self, stage, manifest, *, reuse_current=False):
        self.staging.outputs(stage, manifest)
        manifest['content_sha256'] = profiles.identity(manifest, CATALOG_POLICY)
        payload = b'ClamShield generation validation ' + stage.name.encode()
        signature_name = 'ClamShield.Generation.' + stage.name.removeprefix('generation-')
        (stage / 'clamshield-generation.hdb').write_text(
            hashlib.md5(payload).hexdigest() + ':' + str(len(payload)) + ':' + signature_name + '\n')
        (stage / 'clamshield-generation.hdb').chmod(0o644)
        manifest['canary'] = {'payload': payload.decode(), 'signature': signature_name}
        profiles.materialize(stage, manifest)
        self.validate_generation(stage, manifest)
        # Always validate freshly captured data with the installed engine. Only
        # the expensive name/catalog build can be reused, after verifying both
        # active data and its immutable catalog. Never mutate an old generation.
        if reuse_current:
            previous=self.manifest()
            same_data=(previous and previous.get('engine_mode')==manifest.get('engine_mode') and
                previous.get('profiles')==manifest.get('profiles') and previous.get('providers')==manifest.get('providers') and
                {row['name']:row for row in previous['files']}=={row['name']:row for row in manifest['files']})
            if (same_data and
                    previous.get('catalog',{}).get('policy')==CATALOG_POLICY and not self.missing_data(previous)):
                active=(self.base/'current').resolve()
                self.verify_data(active,previous)
                with SignatureCatalog(active,previous):pass
                self.discard_stage(stage)
                return None,previous
        manifest['catalog'] = build_catalog(stage, manifest)
        write_json(stage / 'manifest.json', manifest, 0o644)
        for folder, _dirs, names in os.walk(stage):
            for name in names:
                path = Path(folder) / name; path.chmod(0o644)
                with path.open('rb') as stream:
                    os.fsync(stream.fileno())
            sync_directory(Path(folder))
        sync_directory(stage)
        return stage, manifest

    def stage_native_refresh(self):
        """Refresh native data while preserving the active supplemental choices."""
        from .native_updates import NativeUpdates
        previous=self.manifest()
        if not previous or not profiles.shared(previous):raise Conflict('Shared native signatures are not active')
        active=(self.base/'current').resolve();self.verify_data(active,previous)
        stage=self.staging.create()
        manifest=dict(previous,generation=stage.name,created=time.time(),files=[],profiles={name:[] for name in profiles.PROFILES})
        for field in ('catalog','canary','content_sha256','validation_warnings'):manifest.pop(field,None)
        try:
            for row in previous['files']:
                if row['provider'] in ('official','native'):continue
                if self.staging.copy(active/row['name'],stage/row['name'])!=row['sha256']:
                    raise EngineError('Active supplemental database changed during native refresh')
                if row['provider']=='sanesecurity':
                    self.staging.copy(active/(row['name']+'.sig'),stage/(row['name']+'.sig'),maximum=1024**2)
                    self.fetch.verify_sane(stage/row['name'],stage/(row['name']+'.sig'))
                manifest['files'].append(dict(row))
                for purpose in profiles.PROFILES:
                    if row['name'] in previous['profiles'][purpose]:manifest['profiles'][purpose].append(row['name'])
            for provider,name,source in NativeUpdates(self.settings).sources():
                target=stage/name;checksum=self.staging.copy(source,target)
                manifest['files'].append(dict(provider=provider,name=name,sha256=checksum,size=target.stat().st_size))
                for purpose in profiles.PROFILES:manifest['profiles'][purpose].append(name)
            manifest['profiles']={name:sorted(files) for name,files in manifest['profiles'].items()}
            manifest['files'].sort(key=lambda row:(row['provider'],row['name']))
            return self.complete_stage(stage,manifest,reuse_current=True)
        except BaseException:
            self.discard_stage(stage)
            raise

    def upgrade_archive(self, stage, manifest):
        """Rebuild old retained data without changing an immutable generation."""
        target = self.staging.create()
        rebuilt = json.loads(json.dumps(manifest)); rebuilt.pop('catalog', None)
        rebuilt.update(generation=target.name, created=time.time(), rebuilt_from=stage.name)
        try:
            for row in manifest['files']:
                if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}', row['name']):
                    raise EngineError('Invalid archived signature filename')
                if self.staging.copy(stage / row['name'], target / row['name']) != row['sha256']:
                    raise EngineError('Archived signature generation changed')
                if row['provider'] == 'sanesecurity':
                    self.staging.copy(stage / (row['name'] + '.sig'), target / (row['name'] + '.sig'), maximum=1024**2)
                    self.fetch.verify_sane(target / row['name'], target / (row['name'] + '.sig'))
            return self.complete_stage(target, rebuilt)
        except BaseException:
            self.discard_stage(target); raise

    def validate_generation(self, stage, manifest):
        if 'profiles' not in manifest or profiles.shared(manifest):
            return self.validate(stage, manifest)
        for profile in profiles.PROFILES:
            self.validate(profiles.directory(stage, manifest, profile), dict(manifest, canary=profiles.canary(manifest, profile)))

    def validate(self, stage, manifest):
        clean, canary = stage / '.validation-clean', stage / '.validation-canary'
        clean.write_bytes(b'ClamShield clean database compatibility fixture')
        canary.write_text(manifest['canary']['payload'])
        clean.chmod(0o644); canary.chmod(0o644)
        try:
            def limits():
                import resource
                resource.setrlimit(resource.RLIMIT_AS, (2 * 1024**3, 2 * 1024**3))
                resource.setrlimit(resource.RLIMIT_CPU, (120, 120))
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            result = subprocess.run(['/usr/bin/clamscan', '--stdout', '--no-summary',
                '--database=' + str(stage), str(clean), str(canary)], **engine_identity(),
                preexec_fn=limits, capture_output=True, timeout=150,
                env={'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
            detections = [line for line in result.stdout.decode(errors='replace').splitlines() if line.endswith(' FOUND')]
            stderr = result.stderr.replace(STALE_WARNING, b'')
            expected = str(canary) + ': ' + manifest['canary']['signature'] + '.UNOFFICIAL FOUND'
            if (result.returncode != 1 or detections != [expected] or stderr.strip() or
                    str(clean) + ': OK' not in result.stdout.decode(errors='replace').splitlines()):
                # Private diagnostics contain only validation fixture output,
                # never freshclam's credential-bearing provider URLs.
                if self.settings.state.is_dir():
                    write(self.settings.state / 'signature-validation.private.txt',
                          result.stderr[-16384:] + b'\n' + result.stdout[-16384:])
                raise EngineError('ClamAV rejected the staged databases or their validation scan')
            if STALE_WARNING in result.stderr:
                manifest.setdefault('validation_warnings', {})['official_database_age'] = 'Older than seven days; update official databases'
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EngineError('ClamAV database validation failed or timed out') from exc
        finally:
            clean.unlink(missing_ok=True)
            canary.unlink(missing_ok=True)

    def manifest(self, path=None):
        from .signature_storage import read_json, GENERATION
        pointer = path or self.base / 'current'
        if not pointer.is_symlink():
            if pointer.exists():raise EngineError('Unexpected signature generation pointer; left unchanged')
            return None
        link=pointer.lstat()
        if link.st_uid!=os.geteuid() or self.base.resolve()!=self.base:
            raise EngineError('Signature generation pointer is not trusted')
        target=Path(os.readlink(pointer))
        if not target.is_absolute():target=self.base/target
        if target.parent != self.base or not GENERATION.fullmatch(target.name) or target.is_symlink():
            raise ClamShieldError('Unexpected signatures generation pointer')
        try:
            from .paths import directory
            from .signature_storage import trusted
            with directory(target) as fd:trusted(os.fstat(fd),folder=True)
            manifest=read_json(target/'manifest.json')
        except FileNotFoundError:return None
        if not isinstance(manifest,dict) or manifest.get('generation')!=target.name:
            raise EngineError('Signature generation manifest does not match its directory')
        return manifest

    def missing_data(self, manifest=None):
        """Missing generated data can be rebuilt; hostile paths remain errors."""
        from .signature_storage import FILENAME_PATTERN, trusted
        manifest=self.manifest() if manifest is None else manifest
        if manifest is None:return True
        if not manifest.get('catalog'):return True
        if manifest['catalog'].get('name')!='signature-catalog.sqlite3':raise EngineError('Invalid signature catalog filename')
        required={'manifest.json','clamshield-generation.hdb',manifest['catalog']['name']}
        names=manifest.get('files',[])
        if not isinstance(names,list):raise EngineError('Invalid signature generation file list')
        for row in names:
            if not isinstance(row,dict) or not isinstance(row.get('name'),str) or not FILENAME_PATTERN.fullmatch(row['name']):
                raise EngineError('Invalid signature generation filename')
            required.add(row['name'])
            if row.get('provider')=='sanesecurity':required.add(row['name']+'.sig')
        if 'profiles' in manifest and not profiles.shared(manifest):
            profiles.validate_selection(manifest)
            for purpose, selected in manifest['profiles'].items():
                required.update(purpose+'/'+name for name in selected+['clamshield-generation.hdb'])
                required.update(purpose+'/'+row['name']+'.sig' for row in names
                                if row.get('provider')=='sanesecurity' and row['name'] in selected)
        stage=self.base/manifest['generation']
        from .paths import parent
        for name in required:
            try:
                with parent(stage,name) as (fd,leaf):trusted(os.stat(leaf,dir_fd=fd,follow_symlinks=False))
            except FileNotFoundError:return True
        return False

    def pointer(self, name, target):
        path = self.base / name
        if path.exists() and not path.is_symlink():
            raise ClamShieldError('Unexpected signatures generation pointer')
        temporary = self.base / ('.pointer-' + uuid.uuid4().hex)
        temporary.symlink_to(target.name)
        os.replace(temporary, path)
        sync_directory(self.base)

    def daemon_ready(self, manifest, timeout=60):
        manifest = dict(manifest, canary=profiles.canary(manifest, 'website'))
        with tempfile.NamedTemporaryFile(dir=self.settings.snapshots) as sample:
            sample.write(manifest['canary']['payload'].encode()); sample.flush()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    hits = ClamAV(self.settings.clamd_socket, timeout=3).scan(Path(sample.name))
                    if any(h['signature'].removesuffix('.UNOFFICIAL') == manifest['canary']['signature'] for h in hits):
                        return
                except EngineError:
                    pass
                time.sleep(0.5)
        raise EngineError('Website ClamAV did not load the selected database generation')

    def daemon_version_ready(self, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            try:
                ClamAV(self.settings.clamd_socket, timeout=3).version()
                return
            except EngineError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)

    def mail_ready(self, manifest, timeout=60):
        manifest = dict(manifest, canary=profiles.canary(manifest, 'mail'))
        # Readiness must work even while the broker is stopped and its protected
        # ALLMATCH scan directory is absent. Stream only the owned canary bytes.
        client = ClamAV('/run/clamshield-mail-clamd/clamd.sock', timeout=3)
        with tempfile.NamedTemporaryFile(dir=self.settings.snapshots) as sample:
            sample.write(manifest['canary']['payload'].encode()); sample.flush()
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                try:
                    if any(hit['signature'] == manifest['canary']['signature'] + '.UNOFFICIAL' for hit in client.scan(Path(sample.name))):
                        return
                except EngineError:
                    pass
                time.sleep(.5)
        raise EngineError('Mail ClamAV did not load the selected database generation')

    def mail_version_ready(self, timeout=60):
        deadline = time.monotonic() + timeout
        while True:
            try:
                ClamAV('/run/clamshield-mail-clamd/clamd.sock').version()
                return
            except EngineError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(.5)

    @staticmethod
    def mail_active():
        return subprocess.run(['/usr/bin/systemctl', 'is-active', 'clamshield-mail-clamd.service'],
                              capture_output=True, timeout=10).returncode == 0

    @staticmethod
    def restart_mail():
        subprocess.run(['/usr/bin/systemctl', 'restart', 'clamshield-mail-clamd.service'],
                       capture_output=True, check=True, timeout=120)

    @staticmethod
    def stop_owned(mail_active):
        # Stop before changing a pointer: a legacy daemon may still watch that
        # pointer with SelfCheck and start a concurrent, memory-heavy reload.
        units = ['clamshield-clamd.service']
        if mail_active:
            units.append('clamshield-mail-clamd.service')
        for unit in units:
            subprocess.run(['/usr/bin/systemctl', 'stop', unit], capture_output=True, check=True, timeout=120)

    def daemon_config(self, content, stage=None):
        matches = re.findall(r'^DatabaseDirectory\s+(.+)$', content, re.M)
        if len(matches) != 1 or '# Managed by clamshield' not in content:
            raise ClamShieldError('Owned ClamAV configuration ownership or database directory is invalid')
        return re.sub(r'^DatabaseDirectory\s+.+$', 'DatabaseDirectory ' + str(stage or self.base / 'current'), content, flags=re.M)

    def read_daemon_config(self, path):
        if path.parent.resolve(strict=True) != path.parent:
            raise ClamShieldError('Unexpected ClamAV configuration directory')
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1 or
                info.st_mode & 0o022 or info.st_size > 65536):
                raise ClamShieldError('ClamAV configuration is not trusted')
            content = os.pread(fd, 65537, 0).decode('utf-8')
            self.daemon_config(content)
            return content
        finally:
            os.close(fd)

    def verify_data(self, stage, manifest):
        if (stage.parent != self.base or stage.is_symlink() or not stage.name.startswith('generation-') or
            manifest.get('generation') != stage.name):
            raise EngineError('Unexpected signature data generation')
        folder = stage.stat()
        if not stat.S_ISDIR(folder.st_mode) or folder.st_uid != os.geteuid() or folder.st_mode & 0o022:
            raise EngineError('Signature generation directory is untrusted')
        policy = manifest.get('catalog', {}).get('policy', CATALOG_POLICY)
        if type(policy) is not int or policy not in READ_POLICIES or profiles.identity(manifest, policy) != manifest['content_sha256']:
            raise EngineError('Signature generation manifest identity changed')
        names = set()
        for row in manifest['files']:
            name = row['name']
            if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}', name) or name in names:
                raise EngineError('Invalid signature data filename')
            names.add(name); fd = os.open(stage / name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                before = os.fstat(fd)
                if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1 or
                    before.st_mode & 0o022 or before.st_size != row['size'] or before.st_size > MAX_DATABASE_BYTES):
                    raise EngineError('Signature data identity changed')
                with os.fdopen(os.dup(fd), 'rb') as stream:
                    digest = hashlib.file_digest(stream, 'sha256').hexdigest()
                after = os.fstat(fd)
                if (digest != row['sha256'] or
                    (before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) !=
                    (after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)):
                    raise EngineError('Signature data changed after validation')
            finally:
                os.close(fd)

        profiles.verify(stage, manifest)

    def activate(self, stage, manifest, *, legacy_website_active=True):
        from .native_integration import NativeIntegration,enabled
        if enabled(self.settings):return NativeIntegration(self.settings).activate(stage,manifest)
        from .website_policy import website_policy
        if type(legacy_website_active) is not bool:raise EngineError('Invalid retained website service state')
        self.verify_data(stage, manifest)
        with SignatureCatalog(stage, manifest):
            pass
        config_path = self.website_config
        before = self.read_daemon_config(config_path)
        mail_before = self.read_daemon_config(self.mail_config) if self.mail_config.exists() or self.mail_config.is_symlink() else None
        mail_active = self.mail_active() if mail_before is not None else False
        if mail_before is not None:
            self.daemon_config(mail_before)  # Ownership and exactly one directory.
        current = self.base / 'current'
        previous = current.resolve() if current.is_symlink() else None
        journal = self.settings.state / 'signature-activation.json'
        # Scan workers hold the same lock through every engine request, so a
        # database switch cannot interrupt a currently running website scan.
        with self.activation_lock():
            policy=website_policy(self.settings)
            website_active=legacy_website_active if policy is None else policy['enabled']
            write_json(journal, {'previous': str(previous) if previous else None,
                                 'candidate': str(stage), 'configuration': before,
                                 'mail_configuration': mail_before, 'mail_active': mail_active,
                                 'website_active':website_active})
            try:
                self.stop_owned(mail_active)
                self.pointer('current', stage)
                write(config_path, self.daemon_config(before, profiles.directory(stage, manifest, 'website')), 0o644)
                if mail_before is not None:
                    write(self.mail_config, self.daemon_config(mail_before, profiles.directory(stage, manifest, 'mail')), 0o644)
                if website_active:
                    subprocess.run(['/usr/bin/systemctl', 'restart', 'clamshield-clamd.service'], check=True,
                                   capture_output=True, timeout=120)
                if mail_active:
                    self.restart_mail()
                if website_active:self.daemon_ready(manifest)
                if mail_active:
                    self.mail_ready(manifest)
                self.staging.commit(stage)
                journal.unlink(); sync_directory(journal.parent)
            except Exception as failure:
                try:
                    self.stop_owned(mail_active)
                    if previous:
                        self.pointer('current', previous)
                    else:
                        current.unlink(missing_ok=True)
                    write(config_path, before, 0o644)
                    if mail_before is not None:
                        write(self.mail_config, mail_before, 0o644)
                    if website_active:
                        subprocess.run(['/usr/bin/systemctl', 'restart', 'clamshield-clamd.service'],
                                       capture_output=True, check=True, timeout=120)
                    if mail_active:
                        self.restart_mail()
                    if website_active:
                        if previous:self.daemon_ready(self.manifest())
                        else:self.daemon_version_ready()
                    if mail_active:
                        if previous:
                            self.mail_ready(self.manifest())
                        else:
                            self.mail_version_ready()
                    journal.unlink(missing_ok=True)
                except Exception:
                    raise EngineError('Database activation failed; the durable recovery journal requires attention') from None
                if isinstance(failure, ClamShieldError):
                    raise failure
                raise EngineError('Database activation failed; the previous database generation was restored') from None
            # Cleanup is outside the activation abort handler: once the new
            # generation is committed, no error may restore already-deleted data.
            self.collect_locked()
            return manifest

    def migrate_current(self):
        """Rebuild a retained legacy generation without downloads or in-place edits."""
        from .native_integration import NativeIntegration,enabled
        if enabled(self.settings):
            current=self.manifest();native=NativeIntegration(self.settings).read()
            missing=current is None or (current.get('catalog') and self.missing_data(current))
            if native and native.get('phase')=='active' and (missing or native.get('data_ready',True) is False):
                result=self.update('all')
                return dict(generation=result['generation'],catalog_policy=result['catalog']['policy'],recovered_missing=True)
        with self.locked():
            if (self.settings.state/'signature-activation.json').exists():
                raise Conflict('Recover interrupted database activation before catalog migration')
            manifest=self.manifest()
            if manifest is None:return None
            if manifest.get('catalog',{}).get('policy')==CATALOG_POLICY:
                with self.activation_lock():
                    self.verify_data((self.base/'current').resolve(),manifest)
                    with SignatureCatalog((self.base/'current').resolve(),manifest):pass
                    self.collect_locked()
                return None
            original=(self.base/'current').resolve()
            stage,rebuilt=self.upgrade_archive(original,manifest)
            active=subprocess.run(['/usr/bin/systemctl','is-active','--quiet','clamshield-clamd.service'],capture_output=True,timeout=30).returncode==0
            try:self.activate(stage,rebuilt,legacy_website_active=active)
            except BaseException:
                self.discard_stage(stage)
                raise
            self.providers.status('activation',state='active',last_success=time.time(),generation=stage.name,error=None,migrated_from=original.name)
            return dict(previous=original.name,generation=stage.name,catalog_policy=CATALOG_POLICY)

    def update(self, provider='all', acquire=True):
        if provider not in ('all', 'official', 'securiteinfo', 'sanesecurity', 'local'):
            raise ClamShieldError('Unknown signature provider')
        with self.locked():
            if (self.settings.state / 'signature-activation.json').exists():
                raise Conflict('An interrupted database activation requires recovery')
            from .native_integration import enabled,NativeIntegration
            native_mode=enabled(self.settings)
            if native_mode:
                native=NativeIntegration(self.settings)
                if native.journal.exists() or native.journal.is_symlink():
                    try:native.recover()
                    except EngineError:
                        # Lost transition data is not an activation retry: the
                        # old attempt is terminal and this explicit update can
                        # construct a fresh candidate. Retain real activation
                        # failures for review rather than retrying them here.
                        if native.journal.exists() or not self.missing_data():raise
                    if native.read() is None:raise Conflict('Reconnect native ClamAV before rebuilding signatures')
            SignatureStorage(self.settings).collect_builds()
            config = self.providers.read()
            if not native_mode:self.seed_official()
            if acquire:
                for name in ('official', 'securiteinfo', 'sanesecurity'):
                    if config[name]['enabled'] and provider in ('all', name):
                        self.fetch.refresh(name, config[name])
            native_source=None
            if native_mode:
                from .native_updates import NativeUpdates
                native_updates=NativeUpdates(self.settings);native_source=native_updates.fingerprint()
            stage, manifest = self.stage(config, reuse_current=True)
            if stage is None:
                recovered=False
                if native_mode:
                    from .native_integration import NativeIntegration
                    if NativeIntegration(self.settings).read().get('data_ready',True) is False:
                        self.activate((self.base/'current').resolve(),manifest);recovered=True
                if native_mode and native_updates.fingerprint()==native_source:
                    native_updates.record(native_source,'active',generation=manifest['generation'])
                if not recovered:
                    with self.activation_lock():self.collect_locked()
                if recovered:self.providers.status('activation',state='active',last_success=time.time(),generation=manifest['generation'],error=None)
                return {'changed': False, 'catalog_reused': True, 'recovered':recovered, **manifest}
            try:result = self.activate(stage, manifest)
            except BaseException:
                self.discard_stage(stage)
                raise
            if native_mode and native_updates.fingerprint()==native_source:
                native_updates.record(native_source,'active',generation=manifest['generation'])
            self.providers.status('activation', state='active', last_success=time.time(), generation=stage.name, error=None)
            return {'changed': True, **result}

    def recover(self):
        journal = self.settings.state / 'signature-activation.json'
        if not journal.exists():
            return False
        with self.locked(), self.activation_lock():
            if journal.is_symlink():
                raise ClamShieldError('Unexpected activation recovery journal')
            record = json.loads(journal.read_text())
            website_active=record.get('website_active',True)
            if type(website_active) is not bool:raise EngineError('Invalid website recovery service state')
            previous = Path(record['previous']) if record['previous'] else None
            candidate = Path(record['candidate'])
            if candidate.parent != self.base or (previous and previous.parent != self.base):
                raise ClamShieldError('Unexpected activation recovery generation')
            config = record['configuration']
            if not isinstance(config, str) or '# Managed by clamshield' not in config:
                raise ClamShieldError('Invalid activation recovery configuration')
            self.stop_owned(record.get('mail_active', False))
            if previous:
                self.pointer('current', previous)
            else:
                (self.base / 'current').unlink(missing_ok=True)
            write(self.website_config, config, 0o644)
            mail_config = record.get('mail_configuration')
            if mail_config is not None:
                self.daemon_config(mail_config)
                write(self.mail_config, mail_config, 0o644)
            if website_active:
                subprocess.run(['/usr/bin/systemctl', 'restart', 'clamshield-clamd.service'],
                               capture_output=True, check=True, timeout=120)
            if record.get('mail_active'):
                self.restart_mail()
            if website_active:
                if previous:self.daemon_ready(self.manifest())
                else:self.daemon_version_ready()
            if record.get('mail_active'):
                if previous:
                    self.mail_ready(self.manifest())
                else:
                    self.mail_version_ready()
            journal.unlink(); sync_directory(journal.parent)
            return True

    def status(self):
        manifest = self.manifest()
        missing=self.missing_data(manifest) if manifest else True
        from .native_integration import NativeIntegration,enabled
        native=NativeIntegration(self.settings).read() if enabled(self.settings) else None
        return {**(manifest or {}),'configured': bool(manifest) and not missing,'data_missing':missing,
                'activation_required':bool(native and native.get('data_ready',True) is False)}
