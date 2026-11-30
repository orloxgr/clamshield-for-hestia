"""Root-owned private config readable by the native spamd scan identity.

Native spamd can temporarily change UID without adopting that account's primary
GID. A named read ACL avoids world-readable legacy keyed DNS restrictions and
does not grant write access or change service/group membership.
"""
import os
import stat
import struct

from .errors import EngineError


def allow_reader(fd, uid):
    info=os.fstat(fd)
    if (type(uid) is not int or not 1<=uid<0xffffffff or info.st_uid!=0 or
            not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or stat.S_IMODE(info.st_mode)!=0o640):
        raise EngineError('Unexpected private RBL configuration permissions')
    undefined=0xffffffff
    entries=((1,6,undefined),(2,4,uid),(4,4,undefined),(16,4,undefined),(32,0,undefined))
    encoded=struct.pack('<I',2)+b''.join(struct.pack('<HHI',*entry) for entry in entries)
    os.setxattr(fd,'system.posix_acl_access',encoded)
    if os.getxattr(fd,'system.posix_acl_access')!=encoded or stat.S_IMODE(os.fstat(fd).st_mode)!=0o640:
        raise EngineError('Private RBL scanner read access was not established')
