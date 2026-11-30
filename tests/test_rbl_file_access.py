import os
from pathlib import Path
import stat
import tempfile
import unittest

from clamshield.errors import EngineError
from clamshield.rbl_file_access import allow_reader


@unittest.skipUnless(os.name=='posix' and os.geteuid()==0,'Actual root-owned Linux ACL and UID transitions')
class PrivateConfigAccess(unittest.TestCase):
    def can_open(self,path,uid,flags):
        read,write=os.pipe();pid=os.fork()
        if pid==0:
            os.close(read)
            try:
                os.setgroups([]);os.setgid(0);os.setuid(uid)
                try:fd=os.open(path,flags);os.close(fd);value=b'1'
                except PermissionError:value=b'0'
                os.write(write,value)
            finally:os._exit(0)
        os.close(write)
        try:result=os.read(read,1)
        finally:os.close(read);_,status=os.waitpid(pid,0)
        self.assertEqual(0,status);return result==b'1'

    def test_uid_without_primary_group_can_read_but_not_write_and_other_uids_cannot_read(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);root.chmod(0o755);path=root/'private.cf';path.write_text('private config')
            os.chown(path,0,65534);path.chmod(0o640)
            self.assertFalse(self.can_open(path,65533,os.O_RDONLY))
            with path.open('rb') as stream:allow_reader(stream.fileno(),65533)
            self.assertTrue(self.can_open(path,65533,os.O_RDONLY))
            self.assertFalse(self.can_open(path,65533,os.O_WRONLY))
            self.assertFalse(self.can_open(path,65532,os.O_RDONLY))
            self.assertEqual(0o640,stat.S_IMODE(path.stat().st_mode))
            self.assertEqual(0,path.stat().st_uid)

    def test_preload_and_scan_uid_receive_only_read_permission(self):
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);root.chmod(0o755);path=root/'key-free.cf';path.write_text('opaque integration bindings')
            os.chown(path,0,65531);path.chmod(0o640)
            with path.open('rb') as stream:allow_reader(stream.fileno(),65533,preload_uid=65532)
            for uid in (65532,65533):
                self.assertTrue(self.can_open(path,uid,os.O_RDONLY));self.assertFalse(self.can_open(path,uid,os.O_WRONLY))
            self.assertFalse(self.can_open(path,65530,os.O_RDONLY))

    def test_unsafe_uid_or_file_permissions_never_receive_an_acl(self):
        with tempfile.TemporaryFile() as stream:
            os.fchmod(stream.fileno(),0o640)
            for uid in (0,-1,True,0xffffffff):
                with self.subTest(uid=uid),self.assertRaises(EngineError):allow_reader(stream.fileno(),uid)
            os.fchmod(stream.fileno(),0o644)
            with self.assertRaises(EngineError):allow_reader(stream.fileno(),65533)
