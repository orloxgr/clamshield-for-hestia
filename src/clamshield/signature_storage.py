"""Remove obsolete owned generations after the caller excludes all readers.

The current generation is never a deletion candidate. A small durable deletion
receipt lives outside the data tree so an interrupted cleanup can finish even
after its manifest has been removed. No signature backup is retained.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import time

from .atomic import write_json, sync_directory
from .errors import EngineError
from .paths import directory, parent
from .signature_catalog import FILENAME
from .signature_profiles import identity, shared, validate_selection

GENERATION = re.compile(r'generation-[A-Za-z0-9_-]{1,100}')
FILENAME_PATTERN = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}')
MAX_ENTRIES = 4096
MAX_METADATA = 2 * 1024**2


def fingerprint(info):
    return [info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
            info.st_ctime_ns, info.st_uid, info.st_gid, info.st_mode, info.st_nlink]


def trusted(info, *, folder=False):
    if (not (stat.S_ISDIR(info.st_mode) if folder else stat.S_ISREG(info.st_mode)) or
            info.st_uid != os.geteuid() or info.st_mode & 0o022 or
            (not folder and info.st_nlink != 1)):
        raise EngineError('Signature cleanup found an untrusted entry; left unchanged')


def read_json(path):
    with parent(path.parent, path.name) as (fd, name):
        handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            before = os.fstat(handle); trusted(before)
            if before.st_size > MAX_METADATA:
                raise EngineError('Signature cleanup metadata exceeds its allowance')
            value = json.loads(os.pread(handle, MAX_METADATA + 1, 0))
            if fingerprint(os.fstat(handle)) != fingerprint(before):
                raise EngineError('Signature cleanup metadata changed during observation')
            return value
        finally:
            os.close(handle)


class SignatureStorage:
    def __init__(self, settings):
        self.settings = settings
        self.base = settings.signatures
        self.journal = settings.state/'signature-cleanup.json'
        self.status = settings.state/'signature-storage.json'

    def active(self, *, allow_missing=False):
        # Exactly one direct owned link, rather than Path.resolve following a
        # chain outside this tree. The directory itself is checked separately.
        with directory(self.base) as fd:
            trusted(os.fstat(fd), folder=True)
            try: link = os.stat('current', dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                if allow_missing:return None
                raise
            if not stat.S_ISLNK(link.st_mode) or link.st_uid != os.geteuid():
                raise EngineError('Signature cleanup needs a trusted active generation')
            name = os.readlink('current', dir_fd=fd)
            # Existing installations used both absolute and relative pointers.
            if Path(name).is_absolute():
                if Path(name).parent != self.base:
                    raise EngineError('Signature cleanup active pointer leaves its owned tree')
                name = Path(name).name
            if not GENERATION.fullmatch(name):
                raise EngineError('Signature cleanup active pointer is invalid')
            try: child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            except FileNotFoundError:
                if allow_missing:return name  # Also protect a dangling active pointer.
                raise
            try: trusted(os.fstat(child), folder=True)
            finally: os.close(child)
            return name

    def snapshot(self, name):
        result = {}; folders = {}
        with directory(self.base/name) as fd:
            root = os.fstat(fd); trusted(root, folder=True)

            def walk(handle, prefix=''):
                for item in os.listdir(handle):
                    relative = prefix + item
                    info = os.stat(item, dir_fd=handle, follow_symlinks=False)
                    if stat.S_ISDIR(info.st_mode):
                        trusted(info, folder=True)
                        if prefix or item not in ('website', 'mail'):
                            raise EngineError('Unexpected signature cleanup directory; left unchanged')
                        folders[relative] = [info.st_dev, info.st_ino]
                        child = os.open(item, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=handle)
                        try:
                            if [os.fstat(child).st_dev, os.fstat(child).st_ino] != folders[relative]:
                                raise EngineError('Signature cleanup directory changed')
                            walk(child, relative + '/')
                        finally: os.close(child)
                    else:
                        trusted(info)
                        result[relative] = fingerprint(info)
                    if len(result) + len(folders) > MAX_ENTRIES:
                        raise EngineError('Signature cleanup tree exceeds its allowance')

            walk(fd)
            return dict(directory=[root.st_dev, root.st_ino], files=result, folders=folders)

    def plan(self, name):
        from .signature_staging import SignatureStaging
        staging = SignatureStaging(self.settings);ownership = staging.read(self.base/name)
        if ownership is not None and not ownership['committed']:
            # A native connect can build under its own transition lock while
            # another updater reaches collection. Never infer a dead writer
            # merely because its manifest already exists.
            staging.plan(self.base/name,self.snapshot(name))
        try:return self.legacy_plan(name)
        except FileNotFoundError:
            return staging.plan(self.base/name,self.snapshot(name))

    def legacy_plan(self, name):
        stage = self.base/name
        before = self.snapshot(name)
        manifest = read_json(stage/'manifest.json')
        if not isinstance(manifest,dict) or manifest.get('generation') != name or not isinstance(manifest.get('files'), list):
            raise EngineError('Signature cleanup manifest does not own this directory')
        validate_selection(manifest)
        files = manifest['files']
        if len(files) > MAX_ENTRIES or any(not isinstance(row,dict) or not isinstance(row.get('name'),str) or
                                          not FILENAME_PATTERN.fullmatch(row['name']) for row in files):
            raise EngineError('Signature cleanup manifest contains invalid filenames')
        policy = manifest.get('catalog', {}).get('policy', 1)
        if type(policy) is not int or policy not in (1, 2) or identity(manifest, policy) != manifest.get('content_sha256'):
            raise EngineError('Signature cleanup manifest identity is invalid')
        payload = 'ClamShield generation validation ' + name
        expected_canary = dict(payload=payload, signature='ClamShield.Generation.' + name.removeprefix('generation-'))
        if manifest.get('canary') != expected_canary:
            raise EngineError('Signature cleanup generation ownership cannot be verified')
        expected = {row['name'] for row in files} | {'manifest.json', 'clamshield-generation.hdb'}
        expected |= {row['name']+'.sig' for row in files if row['provider']=='sanesecurity'}
        if manifest.get('catalog'): expected.add(FILENAME)
        expected_folders = set()
        if 'profiles' in manifest and not shared(manifest):
            expected_folders = {'website', 'mail'}
            for purpose, names in manifest['profiles'].items():
                expected |= {purpose+'/'+item for item in names + ['clamshield-generation.hdb']}
                expected |= {purpose+'/'+row['name']+'.sig' for row in files
                             if row['provider']=='sanesecurity' and row['name'] in names}
        if not set(before['files']) <= expected or not set(before['folders']) <= expected_folders:
            raise EngineError('Unexpected generation entries; signature cleanup left unchanged')
        # The own canary binds a complete legacy generation to its manifest;
        # scanning hundreds of GB of obsolete payloads is not necessary to
        # delete their protected, inode-bound files after excluding readers.
        with parent(stage, 'clamshield-generation.hdb') as (fd, leaf):
            handle = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            try:
                info = os.fstat(handle); trusted(info)
                expected = (hashlib.md5(payload.encode()).hexdigest()+':'+str(len(payload))+':'+expected_canary['signature']+'\n').encode()
                if info.st_size > 4096 or os.pread(handle, 4097, 0) != expected:
                    raise EngineError('Signature cleanup ownership canary changed')
            finally: os.close(handle)
        if self.snapshot(name) != before:
            raise EngineError('Signature generation changed while cleanup was planned')
        return dict(owner='clamshield', schema=1, generation=name, **before)

    def validate_receipt(self, record):
        if (not isinstance(record, dict) or set(record) != {'owner','schema','generation','directory','files','folders'} or
                record['owner'] != 'clamshield' or record['schema'] != 1 or
                not isinstance(record['generation'], str) or not GENERATION.fullmatch(record['generation']) or
                not isinstance(record['files'], dict) or not isinstance(record['folders'], dict) or
                len(record['files']) + len(record['folders']) > MAX_ENTRIES or
                any(name not in ('website','mail') for name in record['folders'])):
            raise EngineError('Signature cleanup receipt is invalid')
        for name, value in record['files'].items():
            parts = name.split('/')
            if (len(parts)>2 or (len(parts)==2 and parts[0] not in record['folders']) or
                    not self.cleanup_filename(parts[-1]) or
                    not isinstance(value, list) or len(value)!=9 or any(type(x) is not int for x in value)):
                raise EngineError('Signature cleanup receipt has invalid file identities')
        for value in [record['directory'], *record['folders'].values()]:
            if not isinstance(value, list) or len(value)!=2 or any(type(x) is not int or x<0 for x in value):
                raise EngineError('Signature cleanup receipt has invalid directory identities')

    @staticmethod
    def cleanup_filename(name):
        from .signature_staging import valid_name
        return valid_name(name) and '/' not in name

    def remove(self, record, *, allow_missing=False):
        self.validate_receipt(record)
        name = record['generation']
        if name == self.active(allow_missing=allow_missing):
            raise EngineError('Signature cleanup refused to remove the active generation')
        try: observed = self.snapshot(name)
        except FileNotFoundError:
            # All entries and the directory may have been removed immediately
            # before a crash, while the outside receipt is still durable.
            self.journal.unlink(); sync_directory(self.settings.state)
            from .signature_staging import SignatureStaging
            SignatureStaging(self.settings).forget(self.base/name)
            return 0
        if (observed['directory'] != record['directory'] or
                not set(observed['files']) <= set(record['files']) or
                not set(observed['folders']) <= set(record['folders']) or
                any(value != record['files'][key] for key,value in observed['files'].items()) or
                any(value != record['folders'][key] for key,value in observed['folders'].items())):
            raise EngineError('Signature cleanup target changed; remaining data retained')
        stage = self.base/name
        removed_bytes = 0
        with directory(self.base) as base_fd:
            def check_root():
                info = os.stat(name, dir_fd=base_fd, follow_symlinks=False); trusted(info, folder=True)
                if [info.st_dev, info.st_ino] != record['directory'] or name == self.active(allow_missing=allow_missing):
                    raise EngineError('Signature cleanup directory identity changed')
            check_root()
            # Keep the manifest and own canary until last for ordinary readers
            # of diagnostics. Recovery relies on the outside receipt throughout.
            ordered = sorted(observed['files'], key=lambda x:(x in ('manifest.json','clamshield-generation.hdb'), x))
            for relative in ordered:
                check_root()
                with parent(stage, relative) as (fd, leaf):
                    info = os.stat(leaf, dir_fd=fd, follow_symlinks=False)
                    if fingerprint(info) != record['files'][relative]:
                        raise EngineError('Signature cleanup file changed before deletion')
                    os.unlink(leaf, dir_fd=fd); os.fsync(fd); removed_bytes += info.st_blocks*512
            with directory(stage) as fd:
                for folder in observed['folders']:
                    info = os.stat(folder, dir_fd=fd, follow_symlinks=False)
                    if [info.st_dev, info.st_ino] != record['folders'][folder]:
                        raise EngineError('Signature cleanup profile changed before deletion')
                    os.rmdir(folder, dir_fd=fd)
                os.fsync(fd)
            check_root(); os.rmdir(name, dir_fd=base_fd); os.fsync(base_fd)
        self.journal.unlink(); sync_directory(self.settings.state)
        from .signature_staging import SignatureStaging
        SignatureStaging(self.settings).forget(stage)
        return removed_bytes

    def discard(self, stage):
        """Dispose only an uncommitted owned candidate, never an active reader."""
        from .signature_staging import SignatureStaging
        if stage.parent != self.base or not GENERATION.fullmatch(stage.name):
            raise EngineError('Signature disposal leaves its owned tree')
        if any((self.settings.state/name).exists() or (self.settings.state/name).is_symlink()
               for name in ('signature-activation.json','native-clamav-transition.json')):
            return False
        if stage.name == self.active(allow_missing=True):return False
        staging = SignatureStaging(self.settings);value = staging.read(stage)
        if value is None or value['committed']:return False
        try:observed = self.snapshot(stage.name)
        except FileNotFoundError:
            staging.forget(stage);return True
        record = staging.plan(stage,observed,allow_live=True)
        if self.journal.exists() or self.journal.is_symlink():
            raise EngineError('Finish interrupted signature cleanup before discarding a build')
        write_json(self.journal,record)
        self.remove(record,allow_missing=True)
        return True

    def collect_builds(self):
        """Update lock held; uncommitted, dead builders were never made readable."""
        from .signature_staging import SignatureStaging
        staging = SignatureStaging(self.settings)
        if any((self.settings.state/name).exists() or (self.settings.state/name).is_symlink()
               for name in ('signature-activation.json','native-clamav-transition.json')):return
        staging.private_orphans()
        if not staging.records.exists():return
        active = self.active(allow_missing=True)
        if self.journal.exists() or self.journal.is_symlink():
            record = read_json(self.journal)
            self.validate_receipt(record)
            value = staging.read(self.base/record['generation'])
            if value is not None and not value['committed']:
                self.remove(record,allow_missing=True)
            else:return  # Completed generation cleanup also needs reader exclusion.
        for path in sorted(staging.records.glob('generation-*.json')):
            stage = self.base/path.stem
            if stage.name == active:continue
            value = staging.read(stage)
            if value is None:continue
            try:observed = self.snapshot(stage.name)
            except FileNotFoundError:
                # A live or unverifiable pre-publication builder may still
                # own this receipt. Forgetting it would make its directory
                # appear unowned to the next private-pool cleanup.
                private = staging.pool/stage.name
                if private.exists() or private.is_symlink():continue
                staging.forget(stage);continue
            if value['committed']:continue
            try:staging.plan(stage,observed)
            except EngineError:continue  # Live builders and foreign entries stay intact.
            self.discard(stage)

    def collect(self):
        """Caller holds update, worker and exclusive engine locks after commit."""
        for name in ('signature-activation.json', 'native-clamav-transition.json'):
            path = self.settings.state/name
            if path.exists() or path.is_symlink():
                raise EngineError('Finish the signature transition before removing old data')
        active = self.active(); result = dict(removed_generations=0, removed_bytes=0, retained=[])
        if self.journal.exists() or self.journal.is_symlink():
            record = read_json(self.journal)
            result['removed_bytes'] += self.remove(record); result['removed_generations'] += 1
        # A legacy previous link is an obsolete feature, not a retained reader.
        previous = self.base/'previous'
        if previous.exists() or previous.is_symlink():
            info = previous.lstat()
            if not stat.S_ISLNK(info.st_mode) or info.st_uid != os.geteuid():
                raise EngineError('Unexpected previous signature entry; left unchanged')
            target = os.readlink(previous)
            if Path(target).is_absolute():
                if Path(target).parent != self.base: raise EngineError('Previous signature pointer leaves its owned tree')
                target = Path(target).name
            if not GENERATION.fullmatch(target): raise EngineError('Previous signature pointer is invalid')
            previous.unlink(); sync_directory(self.base)
        for path in sorted(self.base.iterdir()):
            if path.name == active or not GENERATION.fullmatch(path.name): continue
            try:
                record = self.plan(path.name)
            except (OSError, ValueError, KeyError, TypeError, EngineError) as exc:
                result['retained'].append(dict(generation=path.name, reason=str(exc) if isinstance(exc,EngineError) else type(exc).__name__))
                continue
            write_json(self.journal, record)
            result['removed_bytes'] += self.remove(record); result['removed_generations'] += 1
        result['checked'] = time.time()
        write_json(self.status, result)
        return result
