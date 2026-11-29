"""Durable ownership before writing generation payloads; no signature backups."""
import hashlib
import fcntl
import os
from pathlib import Path
import re
import tempfile

from .atomic import write_json, sync_directory
from .errors import AccessDenied, EngineError
from .mail_bridge import process_start
from .paths import directory
from .quarantine import rename_noreplace
from .signature_storage import GENERATION, MAX_ENTRIES, read_json, trusted

NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,199}')
TEMP = re.compile(r'\.clamshield-[A-Za-z0-9_-]{8}')
OUTPUTS = {'manifest.json', 'clamshield-generation.hdb', 'signature-catalog.sqlite3',
           'signature-catalog.sqlite3-journal', '.validation-clean', '.validation-canary'}


def builder_alive(value):
    try: return process_start(value['pid']) == value['birth']
    except AccessDenied as error:
        # Only a missing process proves death. An unreadable or malformed
        # identity must never authorize deletion of a possible live build.
        if isinstance(error.__cause__, FileNotFoundError): return False
        raise EngineError('Signature builder identity cannot be verified; left unchanged') from error


def valid_name(name):
    parts = name.split('/')
    return (len(parts) in (1, 2) and (len(parts) == 1 or parts[0] in ('website', 'mail')) and
            bool(NAME.fullmatch(parts[-1]) or parts[-1] in OUTPUTS or TEMP.fullmatch(parts[-1])))


class SignatureStaging:
    def __init__(self, settings):
        self.settings = settings
        self.records = settings.state/'signature-builds'
        # Keep publication on the same filesystem, even when state and
        # signatures are placed on different mounts.
        self.pool = settings.signatures/'.staging'

    def prepare(self):
        for path in (self.records, self.pool):
            path.mkdir(mode=0o700, exist_ok=True)
            with directory(path) as fd: trusted(os.fstat(fd), folder=True)

    def record_path(self, stage):
        if not GENERATION.fullmatch(stage.name): raise EngineError('Invalid signature build name')
        return self.records/(stage.name+'.json')

    def read(self, stage):
        try: value = read_json(self.record_path(stage))
        except FileNotFoundError: return None
        if (not isinstance(value, dict) or set(value) != {'owner','schema','generation','directory','files','pid','birth','committed'} or
                value['owner'] != 'clamshield' or value['schema'] != 1 or value['generation'] != stage.name or
                not isinstance(value['directory'], list) or len(value['directory']) != 2 or
                any(type(x) is not int or x < 0 for x in value['directory']) or
                type(value['pid']) is not int or value['pid'] <= 0 or type(value['birth']) is not int or value['birth'] < 0 or
                type(value['committed']) is not bool or
                not isinstance(value['files'], list) or len(value['files']) > MAX_ENTRIES or
                any(not isinstance(name,str) or not valid_name(name) for name in value['files'])):
            raise EngineError('Signature build ownership record is invalid')
        return value

    def save(self, stage, files=()):
        if stage.parent not in (self.pool,self.settings.signatures):raise EngineError('Signature build leaves its owned directory')
        self.prepare()
        with directory(stage) as fd:
            info = os.fstat(fd); trusted(info, folder=True)
        value = self.read(stage)
        if value is None:
            value = dict(owner='clamshield',schema=1,generation=stage.name,directory=[info.st_dev,info.st_ino],
                         files=[],pid=os.getpid(),birth=process_start(os.getpid()),committed=False)
        if value['directory'] != [info.st_dev,info.st_ino]: raise EngineError('Signature build directory was replaced')
        if (value['committed'] or value['pid'] != os.getpid() or value['birth'] != process_start(os.getpid())):
            raise EngineError('Signature build is no longer writable by this builder')
        names = set(value['files']) | set(files)
        if len(names) > MAX_ENTRIES or any(not valid_name(name) for name in names):
            raise EngineError('Signature build contains invalid planned output names')
        value['files'] = sorted(names)
        write_json(self.record_path(stage), value)
        return value

    def create(self):
        self.prepare()
        with directory(self.pool) as source, directory(self.settings.signatures) as target:
            from .signature_locks import acquire
            acquire(source,fcntl.LOCK_EX,timeout=30,message='Signature staging is busy; this build stopped')
            stage = Path(tempfile.mkdtemp(prefix='generation-', dir=self.pool))
            # No payload is written until this record is durable. A crash in
            # the pre-record window leaves only an empty private directory.
            self.save(stage)
            trusted(os.fstat(target), folder=True)
            rename_noreplace(source, stage.name, target, stage.name)
            os.fsync(source); os.fsync(target)
        stage = self.settings.signatures/stage.name
        stage.chmod(0o755)
        return stage

    def copy(self, source, destination, **kwargs):
        from .provider_fetch import regular_copy
        stage = destination.parent
        if stage.parent != self.settings.signatures: raise EngineError('Signature copy leaves its staging directory')
        self.save(stage, [destination.name])
        return regular_copy(source, destination, **kwargs)

    def outputs(self, stage, manifest):
        files = {row['name'] for row in manifest['files']}
        files |= {row['name']+'.sig' for row in manifest['files'] if row['provider']=='sanesecurity'}
        if any(not NAME.fullmatch(name) for name in files):raise EngineError('Invalid signature build input name')
        value = self.read(stage)
        if value is None:
            # Old callers may supply captured source files directly. Claim only
            # the exact protected input set, with its declared content identity.
            from .signature_storage import SignatureStorage, fingerprint
            from .paths import parent
            observed = SignatureStorage(self.settings).snapshot(stage.name)
            if observed['folders'] or set(observed['files']) != files:
                raise EngineError('Unowned signature build contains unexpected inputs')
            for row in manifest['files']:
                with parent(stage,row['name']) as (fd,leaf):
                    handle = os.open(leaf,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
                    try:
                        before = os.fstat(handle);trusted(before)
                        with os.fdopen(os.dup(handle),'rb') as stream:digest = hashlib.file_digest(stream,'sha256').hexdigest()
                        if (before.st_size != row['size'] or digest != row['sha256'] or
                                fingerprint(os.fstat(handle)) != fingerprint(before)):
                            raise EngineError('Unowned signature build input changed')
                    finally:os.close(handle)
            if SignatureStorage(self.settings).snapshot(stage.name) != observed:
                raise EngineError('Unowned signature build changed during capture')
        planned = files | OUTPUTS
        if 'profiles' in manifest and manifest.get('engine_mode') != 'native-shared':
            for purpose, names in manifest['profiles'].items():
                planned |= {purpose+'/'+name for name in set(names) | {'clamshield-generation.hdb','.validation-clean','.validation-canary'}}
                planned |= {purpose+'/'+name+'.sig' for name in names if name+'.sig' in files}
        self.save(stage, planned)

    def plan(self, stage, observed, *, allow_live=False):
        value = self.read(stage)
        if value is None or value['directory'] != observed['directory']:
            raise EngineError('Incomplete signature generation ownership is not verified')
        if not allow_live and not value['committed']:
            if builder_alive(value): raise EngineError('Signature generation is still being built; left unchanged')
        allowed = set(value['files'])
        extras = set(observed['files']) - allowed
        # Interrupted atomic metadata writes are bounded, protected regular
        # files in the same owned inode, never arbitrary cache/user content.
        if any('/' in name or not TEMP.fullmatch(name) or observed['files'][name][2] > 2*1024**2 for name in extras):
            raise EngineError('Unexpected incomplete generation entries; left unchanged')
        if any(not any(name.startswith(folder+'/') for name in allowed) for folder in observed['folders']):
            raise EngineError('Unexpected incomplete generation directory; left unchanged')
        return dict(owner='clamshield',schema=1,generation=stage.name,**observed)

    def commit(self, stage):
        value = self.read(stage)
        if value is not None:
            with directory(stage) as fd:
                info = os.fstat(fd);trusted(info,folder=True)
            if value['directory'] != [info.st_dev,info.st_ino]:raise EngineError('Signature commit directory changed')
            value['committed'] = True
            write_json(self.record_path(stage), value)

    def forget(self, stage):
        self.record_path(stage).unlink(missing_ok=True)
        if self.records.exists(): sync_directory(self.records)

    def private_orphans(self):
        """No payload is ever copied in the private pre-publication pool."""
        if not self.pool.exists(): return
        with directory(self.pool) as fd:
            trusted(os.fstat(fd),folder=True)
            try:fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            except BlockingIOError:return
            for name in os.listdir(fd):
                if not GENERATION.fullmatch(name): continue
                child = os.open(name, os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
                try:
                    info = os.fstat(child); trusted(info,folder=True)
                    if os.listdir(child): continue
                    value = self.read(self.pool/name)
                    if value is not None:
                        if value['directory'] != [info.st_dev,info.st_ino]: continue
                        try:
                            if builder_alive(value): continue
                        except EngineError: continue
                    check = os.stat(name,dir_fd=fd,follow_symlinks=False)
                    if (check.st_dev,check.st_ino) != (info.st_dev,info.st_ino): continue
                    os.rmdir(name,dir_fd=fd); os.fsync(fd)
                    self.forget(self.pool/name)
                finally: os.close(child)
