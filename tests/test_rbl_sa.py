import unittest

from clamshield.errors import ClamShieldError, EngineError
from clamshield.rbl_sa import ZONES, checked, render, verify


class DelegationTests(unittest.TestCase):
    def test_replay_request_requires_a_producer_revision_and_only_renders_bounded_rule_names(self):
        replay=[dict(sha256='b'*64,inputs=['HEADER'],rules=['MIXED'])]
        with self.assertRaises(ClamShieldError):render({},replay=replay)
        value=render({},revision='a'*64,plugin='/etc/spamassassin/clamshield-rbl.pm',replay=replay)
        self.assertIn('clamshield_rbl_meta_input HEADER\n',value)
        self.assertIn('clamshield_rbl_meta_plan '+'b'*64+'\n',value)

    def test_subject_producer_binding_is_explicit_and_cannot_inject_configuration(self):
        text=render({},revision='a'*64,plugin='/etc/spamassassin/clamshield-rbl-subjects.pm')
        self.assertIn('clamshield_rbl_revision '+'a'*64,text)
        self.assertEqual(text.count('clamshield_rbl_managed_zone '),len(ZONES))
        self.assertIn('report CLAMSHIELD-RBL/1 _CLAMSHIELDRBLSUBJECTS_',text)
        self.assertNotIn('loadplugin',render({}))
        for revision,plugin in (('a'*64,None),(None,'/tmp/valid.pm'),('bad','/tmp/valid.pm'),
                               ('a'*64,'/tmp/file\nscore BAD 9'),('a'*64,'/tmp/../foreign.pm')):
            with self.assertRaises(ClamShieldError):render({},revision=revision,plugin=plugin)

    def test_tighter_allows_are_explicitly_denied_but_unrelated_choices_remain(self):
        source = {'*': 1, 'psbl.surriel.com': 0, '8.8.8.8.psbl.surriel.com': 0,
                  'fixture-key.zen.dq.spamhaus.net': 0, 'admin-list.example': 0}
        text = render(source)
        self.assertIn('deny 8.8.8.8.psbl.surriel.com\n', text)
        self.assertIn('deny fixture-key.zen.dq.spamhaus.net\n', text)
        self.assertNotIn('admin-list.example', text)
        self.assertNotIn('deny *', text)
        self.assertNotIn('clear_dns_query_restriction', text)
        self.assertNotIn('score ', text)
        effective = source | {line.split()[-1]: 1 for line in text.splitlines() if line.startswith('dns_query_')}
        self.assertTrue(verify(effective))
        self.assertEqual(effective['admin-list.example'], 0)
        self.assertEqual(source['fixture-key.zen.dq.spamhaus.net'], 0)

    def test_missing_base_or_later_more_specific_allow_fails_proof(self):
        denied = dict.fromkeys(ZONES, 1)
        self.assertTrue(verify(denied))
        with self.assertRaises(EngineError): verify(denied | {'newkey.zen.dq.spamhaus.net': 0})
        with self.assertRaises(EngineError): verify(denied | {'sub.psbl.surriel.com': 0})
        del denied['psbl.surriel.com']
        with self.assertRaises(EngineError): verify(denied)

    def test_strict_trusted_parser_input_cannot_inject_directives(self):
        for value in ([], {'zone\nscore RULE 9': 1}, {'*.example': 1},
                      {'test.example': True}, {'test.example': '1'},
                      {'UPPER.example': 0, 'upper.example': 1}):
            with self.subTest(value=value), self.assertRaises(ClamShieldError): render(value)
        self.assertEqual(checked({'PSBL.SURRIEL.COM': 0}), {'psbl.surriel.com': 0})


if __name__ == '__main__':
    unittest.main()
