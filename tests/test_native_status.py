import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import Mock,patch

from clamshield.native_service import handle_request
from clamshield.settings import Settings
from clamshield.signature_catalog import engine_lock


class NativeStatusTests(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory();self.addCleanup(temporary.cleanup)
        self.settings=Settings(state=Path(temporary.name)/'state');self.settings.prepare()
        self.manager=Mock();self.manager.client.return_value.version.return_value='ClamAV verified-fixture'

    def exchange(self,command):
        client,server=socket.socketpair();self.addCleanup(client.close);self.addCleanup(server.close)
        failures=[]
        def request():
            try:handle_request(self.settings,self.manager,server,os.geteuid())
            except BaseException as error:failures.append(error)
        with engine_lock(self.settings,exclusive=True),patch('clamshield.native_service.policy_hook_configured',return_value=False):
            thread=threading.Thread(target=request);thread.start()
            client.settimeout(2);client.sendall(command);reply=client.recv(4096);thread.join(2)
        self.assertFalse(thread.is_alive());self.assertEqual([],failures)
        return reply

    def test_backend_version_remains_queryable_under_real_exclusive_engine_lock(self):
        self.assertEqual(b'ClamAV verified-fixture\0',self.exchange(b'zVERSION\0'))
        self.manager.client.return_value.scan_snapshot.assert_not_called()

    def test_ping_under_exclusion_checks_backend_and_does_not_claim_a_scan(self):
        self.assertEqual(b'PONG\0',self.exchange(b'zPING\0'))
        self.manager.client.return_value.version.assert_called_once()

    def test_scan_cannot_return_ok_or_read_a_file_through_the_control_only_path(self):
        with patch('clamshield.native_gate.capture') as capture:
            reply=self.exchange(b'zSCAN /not/an/authorized/message\0')
        self.assertIn(b'ERROR',reply);self.assertNotIn(b'OK',reply);capture.assert_not_called()
        self.manager.client.assert_not_called()

    def test_unavailable_backend_is_not_reported_healthy_by_control_only_gateway(self):
        self.manager.client.return_value.version.side_effect=OSError('fixture backend unavailable')
        self.assertIn(b'ERROR',self.exchange(b'zVERSION\0'))
