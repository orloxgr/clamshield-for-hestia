"""Root-private revision-bound RBL drafts and shared provider keys.

No activation, audit/maintenance payload or public API is provided here. Callers
must separately authorize the administrator and verify the native transition.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat

from .errors import AccessDenied, ClamShieldError, Conflict
from .rbl_policy import KEY_PROVIDERS, validate, validate_keys


LIMIT = 65536
PRIVATE_LIMITS={'rbl-installation.json':4096,'rbl-settings.json':LIMIT,'rbl-applied.json':LIMIT,'rbl-transition.json':262144,'rbl-access.json':LIMIT,'rbl-key-review.json':LIMIT,'rbl-initialization.json':4096}


def validate_record(record):
    if (not isinstance(record, dict) or set(record)-{'dns','routes'} != {'schema', 'generation', 'policy', 'keys'} or
            type(record['schema']) is not int or record['schema'] != 1 or
            not isinstance(record['generation'], str) or len(record['generation']) != 64 or
            any(c not in '0123456789abcdef' for c in record['generation'])):
        raise ClamShieldError('Invalid private RBL settings')
    policy = validate(record['policy'])
    validate_keys(record['keys'], policy)
    from .rbl_resolvers import preferences,routes,preference
    if 'dns' in record:preferences(record['dns'])
    if 'routes' in record:
        for identifier,selected in routes(record['routes']).items():
            pref=preference(record,identifier)
            if pref['mode']=='manual' and selected!=pref['address']:raise ClamShieldError('Manual DNS route contradicts its selection')
    return dict(record, policy=policy)


def public(record):
    """No raw/masked key fragment or key-dependent unsalted digest leaves storage."""
    record = validate_record(record)
    material = json.dumps([record['generation'], record['policy']]+([record['dns']] if 'dns' in record else []), sort_keys=True,
                          separators=(',', ':')).encode()
    return dict(policy=record['policy'], revision=hashlib.sha256(material).hexdigest(),
                dns=record.get('dns',{}),routes=record.get('routes',{}),credentials={provider: dict(configured=provider in record['keys'])
                             for provider in sorted(KEY_PROVIDERS)}, activation='draft')


class RblSettings:
    def __init__(self, settings):
        self.path = Path(settings.state)

    @staticmethod
    def _trusted(info, *, directory=False):
        kind = stat.S_ISDIR if directory else stat.S_ISREG
        if (not kind(info.st_mode) or info.st_uid != 0 or
                info.st_mode & (0o077 if directory else 0o177) or
                (not directory and info.st_nlink != 1)):
            raise ClamShieldError('Unsafe private RBL storage')

    @contextmanager
    def locked(self,*,blocking=True):
        if os.geteuid() != 0:
            raise AccessDenied('RBL settings require the root bridge')
        # Traverse without resolving symlinks; all subsequent names are relative
        # to this held directory, including atomic replacement and fsync.
        if not self.path.is_absolute() or '..' in self.path.parts:
            raise ClamShieldError('Invalid private RBL storage path')
        parent = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
        lock = None
        try:
            for part in self.path.parts[1:]:
                info = os.fstat(parent)
                if info.st_uid != 0 or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX):
                    raise ClamShieldError('Unsafe private RBL storage parent')
                next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
                os.close(parent)
                parent = next_fd
            self._trusted(os.fstat(parent), directory=True)
            lock = os.open('rbl-settings.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW,
                           0o600, dir_fd=parent)
            self._trusted(os.fstat(lock))
            fcntl.flock(lock, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            yield parent
        finally:
            if lock is not None:
                os.close(lock)
            os.close(parent)

    def _read(self, directory):
        value=self._read_json(directory,'rbl-settings.json')
        if value is None:return None
        try:return validate_record(value)
        except (ValueError,TypeError,KeyError,RecursionError):
            raise ClamShieldError('Invalid private RBL settings') from None

    def _read_json(self,directory,filename):
        if filename not in PRIVATE_LIMITS:
            raise ClamShieldError('Invalid private RBL record name')
        try:
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
                         dir_fd=directory)
        except FileNotFoundError:
            return None
        try:
            self._trusted(os.fstat(fd))
            with os.fdopen(fd, 'rb', closefd=False) as stream:
                content = stream.read(PRIVATE_LIMITS[filename] + 1)
            if len(content) > PRIVATE_LIMITS[filename]:
                raise ClamShieldError('RBL settings exceed storage limit')
            try:
                def unique(pairs):
                    result={}
                    for key,value in pairs:
                        if key in result:raise ValueError('Duplicate private field')
                        result[key]=value
                    return result
                value=json.loads(content,object_pairs_hook=unique)
                if not isinstance(value,dict):raise ValueError('Invalid private record')
                return value
            except (ValueError, TypeError, KeyError, RecursionError):
                raise ClamShieldError('Invalid private RBL settings') from None
        finally:
            os.close(fd)

    @staticmethod
    def _write(directory, record):
        RblSettings._write_json(directory,'rbl-settings.json',record)

    @staticmethod
    def _write_json(directory,filename,record):
        if filename not in PRIVATE_LIMITS:
            raise ClamShieldError('Invalid private RBL record name')
        content = json.dumps(record, sort_keys=True, separators=(',', ':'),allow_nan=False).encode()
        if len(content) > PRIVATE_LIMITS[filename]:
            raise ClamShieldError('RBL settings exceed storage limit')
        name = '.rbl-' + secrets.token_hex(16)
        fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            with os.fdopen(fd, 'wb', closefd=False) as stream:
                stream.write(content)
                stream.flush()
                os.fsync(fd)
            os.rename(name, filename, src_dir_fd=directory, dst_dir_fd=directory)
            os.fsync(directory)
        finally:
            os.close(fd)
            try:
                os.unlink(name, dir_fd=directory)
            except FileNotFoundError:
                pass

    def initialize(self, policy):
        """Explicit installer initialization; an existing policy is never reset."""
        with self.locked() as directory:
            record = self._read(directory)
            if record is None:
                record = validate_record(dict(schema=1, generation=secrets.token_hex(32),
                                              policy=policy, keys={}))
                self._write(directory, record)
            return public(record)

    def read(self):
        with self.locked() as directory:
            record = self._read(directory)
            return public(record) if record is not None else None

    def snapshot(self, *, expected_revision):
        """Freeze a root-private draft for tests/transition preparation, not Apply.

        The activation controller must separately prove daemon/ACL delegation.
        This method never marks the returned draft snapshot as applied.
        """
        from .rbl_decision import Snapshot
        with self.locked() as directory:
            record = self._read(directory)
            if record is None or expected_revision != public(record)['revision']:
                raise Conflict('RBL settings changed. Reload before preparing the transition.')
            return Snapshot(record['policy'], record['keys'], expected_revision)

    def save(self, policy, *, expected_revision, credentials=None,dns=None):
        """Blank key keeps, null clears, a replacement validates; no key is echoed."""
        with self.locked() as directory:
            record = self._read(directory)
            if record is None:
                raise ClamShieldError('RBL settings require installer initialization')
            if not isinstance(expected_revision, str) or expected_revision != public(record)['revision']:
                raise Conflict('RBL settings changed. Reload before saving.')
            keys = dict(record['keys'])
            incoming = {} if credentials is None else credentials
            if not isinstance(incoming, dict) or set(incoming) - KEY_PROVIDERS:
                raise ClamShieldError('Invalid RBL credentials')
            for provider, key in incoming.items():
                if key == '':
                    continue
                if key is None:
                    keys.pop(provider, None)
                else:
                    keys[provider] = key
            updated = validate_record(dict(schema=1, generation=secrets.token_hex(32),
                                           policy=policy, keys=keys))
            from .rbl_resolvers import preferences,preference
            if dns is not None or 'dns' in record:updated['dns']=preferences(record.get('dns',{}) if dns is None else dns)
            from .rbl_catalog import CATALOG
            selected={identifier:item for identifier,item in record.get('routes',{}).items()
                if preference(record,identifier)==preference(updated,identifier) and
                record['keys'].get(CATALOG[identifier].provider)==keys.get(CATALOG[identifier].provider)}
            if selected:updated['routes']=selected
            updated=validate_record(updated)
            self._write(directory, updated)
            return public(updated)
