"""Root-owned private config readable by the native spamd scan identity.

Native spamd preloads as nobody, then uses its scan identity. Named read ACLs
allow both to read key-free integration bindings without world-readability,
write access or service/group membership changes.
"""
import os
import stat
import struct

from .errors import EngineError


def allow_reader(fd, uid, *, preload_uid=None):
    info=os.fstat(fd)
    readers=sorted(set([uid]+([] if preload_uid is None else [preload_uid]))) if type(uid) is int and (preload_uid is None or type(preload_uid) is int) else []
    if (not readers or any(not 1<=reader<0xffffffff for reader in readers) or info.st_uid!=0 or
            not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o640):
        raise EngineError('Unexpected private RBL configuration permissions')
    undefined=0xffffffff
    entries=[(1,6,undefined)]+[(2,4,reader) for reader in readers]+[(4,4,undefined),(16,4,undefined),(32,0,undefined)]
    encoded=struct.pack('<I',2)+b''.join(struct.pack('<HHI',*entry) for entry in entries)
    os.setxattr(fd,'system.posix_acl_access',encoded)
    if os.getxattr(fd,'system.posix_acl_access')!=encoded or stat.S_IMODE(os.fstat(fd).st_mode)!=0o640:
        raise EngineError('Private RBL scanner read access was not established')
