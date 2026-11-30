from copy import deepcopy
import json
import time
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import EngineError
from clamshield.rbl_mail import MessageRbl
from clamshield.rbl_runtime import Applied
from clamshield.rbl_decision import Snapshot
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION
from test_rbl_subjects import evidence


class MessageRblTests(unittest.TestCase):
    def setUp(self):
        self.request=request(native_spam_score=None,native_rbl_subjects='',fd=99)
        self.subjects=evidence(revision=REVISION,domains=[])
        self.runtime=Mock();self.runtime.required.return_value=True
        self.runtime.load.return_value=Applied(Snapshot(policy('psbl','spamcop'),{},REVISION),'b'*64)
        replacement=patch('clamshield.rbl_mail.RblRuntime',return_value=self.runtime)
        replacement.start();self.addCleanup(replacement.stop)
        self.scan=dict(complete=True,spam_score=1.5,detections=[],errors=[],
                       spam_report=dict(rbl_subjects=self.subjects))

    def message(self):return MessageRbl(None,self.request,deadline=time.monotonic()+25)

    def test_one_real_query_and_separate_content_score_with_no_repeat(self):
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            message=self.message();message.finish(self.scan,None)
            self.assertEqual(1.5,self.scan['spam_score']);self.assertEqual(2.7,self.scan['rbl_report']['score'])
            self.assertEqual(1,len(dns.events));self.assertEqual('owned-spamd',self.scan['rbl_subject_source'])
            with self.assertRaises(EngineError):message.finish(self.scan,None)
            self.assertEqual(1,len(dns.events));self.runtime.load.assert_called_once()

    def test_old_early_native_score_is_neither_rescanned_nor_reused(self):
        self.request.native_spam_score=50
        message=self.message();native_scan=Mock()
        native=message.native(native_scan,threshold={},deadline=time.monotonic()+1)
        message.finish(self.scan,native)
        native_scan.assert_not_called()
        self.assertIsNone(self.scan['spam_score']);self.assertFalse(native['complete'])
        self.assertEqual('native-session-unbound',self.scan['rbl_error']['reason'])
        self.runtime.load.assert_not_called()

    def test_unused_early_native_scan_still_requires_its_own_proof(self):
        self.request.native_spam_score=2
        message=self.message()
        with patch('clamshield.rbl_mail.Resolver.system') as resolver:
            message.finish(self.scan,None);resolver.assert_not_called()
        self.assertEqual('native-session-unbound',self.scan['rbl_error']['reason'])

    def test_proven_native_score_is_reused_and_adds_same_report_once(self):
        self.request.native_spam_score=1.5
        self.request.native_rbl_subjects=json.dumps(self.subjects)
        message=self.message();native_scan=Mock()
        native=message.native(native_scan,threshold={'required_score':5},deadline=time.monotonic()+1)
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            message.finish(self.scan,native)
        native_scan.assert_not_called();self.assertEqual(1,len(dns.events))
        self.assertAlmostEqual(4.2,native['score']);self.assertEqual(1.5,native['content_score'])
        self.assertEqual(native['rbl'],self.scan['rbl_report']);self.assertNotIn('_rbl_payload',native)

    def test_proven_early_subjects_remain_available_when_owned_spam_scan_fails(self):
        self.request.native_spam_score=1.5;self.request.native_rbl_subjects=json.dumps(self.subjects)
        self.scan.update(complete=False,spam_score=None,errors=['EngineError']);self.scan.pop('spam_report')
        with (DnsFixture(lambda data,*_:reply(data,['127.0.0.2'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            self.message().finish(self.scan,None)
        self.assertEqual(2.7,self.scan['rbl_report']['score']);self.assertFalse(self.scan['complete'])
        self.assertEqual('native-spamd',self.scan['rbl_subject_source']);self.assertIsNone(self.scan['spam_score'])

    def test_resolver_failure_keeps_verified_content_and_malware(self):
        self.scan['detections']=[dict(engine='yara',signature='Inert',category='malware')]
        with patch('clamshield.rbl_mail.Resolver.system',side_effect=OSError('private keyed query')):
            self.message().finish(self.scan,None)
        self.assertEqual(1.5,self.scan['spam_score']);self.assertFalse(self.scan['complete'])
        self.assertEqual('evaluation-unavailable',self.scan['rbl_error']['reason'])
        self.assertEqual(1,len(self.scan['detections']));self.assertNotIn('private',str(self.scan))

    def test_dns_unknown_reply_adds_zero_and_does_not_mark_clean(self):
        with (DnsFixture(lambda data,*_:reply(data,['127.255.255.252'])) as dns,
                patch('clamshield.rbl_mail.Resolver.system',return_value=dns.resolver())):
            self.message().finish(self.scan,None)
        self.assertEqual(0,self.scan['rbl_report']['score']);self.assertFalse(self.scan['rbl_report']['complete'])
        self.assertEqual(1.5,self.scan['spam_score']);self.assertEqual(2,len(dns.events))

    def test_unverified_runtime_preserves_malware_but_discards_unbound_spam(self):
        self.runtime.load.side_effect=EngineError('private credentials')
        self.scan['detections']=[dict(engine='clamav',signature='Inert',category='malware')]
        with patch('clamshield.rbl_mail.Resolver.system') as resolver:
            self.message().finish(self.scan,None);resolver.assert_not_called()
        self.assertIsNone(self.scan['spam_score']);self.assertFalse(self.scan['complete'])
        self.assertEqual(1,len(self.scan['detections']));self.assertNotIn('private',str(self.scan))

    def test_wrong_metadata_and_exhausted_budget_issue_no_dns_queries(self):
        for expired in (False,True):
            with self.subTest(expired=expired),patch('clamshield.rbl_mail.Resolver.system') as resolver:
                scan=deepcopy(self.scan);scan['spam_report']['rbl_subjects']['revision']='f'*64
                message=self.message()
                if expired:message.deadline=time.monotonic()-1
                message.finish(scan,None);resolver.assert_not_called()
                self.assertFalse(scan['complete']);self.assertIsNone(scan['spam_score'])

    def test_legacy_message_does_not_load_runtime_or_change_scores(self):
        self.runtime.required.return_value=False;self.request.native_rbl_revision=''
        self.scan.pop('spam_report');original=deepcopy(self.scan)
        self.message().finish(self.scan,None)
        self.assertEqual(original,self.scan);self.runtime.load.assert_not_called()


if __name__=='__main__':unittest.main()
