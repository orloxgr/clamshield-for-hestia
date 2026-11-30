import json
from pathlib import Path
import subprocess
import tempfile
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

    def test_bound_config_contains_only_digests_of_private_specific_dns_labels(self):
        import hashlib
        zone='private-fixture-key.zen.dq.spamhaus.net'
        text=render({zone:0,'admin-list.example':0},revision='a'*64,plugin='/etc/spamassassin/clamshield-rbl.pm')
        self.assertNotIn(zone,text);self.assertNotIn('private-fixture-key',text);self.assertNotIn('admin-list.example',text)
        self.assertIn('clamshield_rbl_restriction_digest '+hashlib.sha256(zone.encode()).hexdigest(),text)

    def test_strict_trusted_parser_input_cannot_inject_directives(self):
        for value in ([], {'zone\nscore RULE 9': 1}, {'*.example': 1},
                      {'test.example': True}, {'test.example': '1'},
                      {'UPPER.example': 0, 'upper.example': 1}):
            with self.subTest(value=value), self.assertRaises(ClamShieldError): render(value)
        self.assertEqual(checked({'PSBL.SURRIEL.COM': 0}), {'psbl.surriel.com': 0})


if __name__ == '__main__':
    unittest.main()


@unittest.skipUnless(Path('/usr/bin/spamassassin').is_file(),'Actual installed SpamAssassin parser')
class OpaqueRestrictions(unittest.TestCase):
    def test_digest_denies_known_label_in_order_and_preserves_unrelated_policy(self):
        zone='private-fixture-key.zen.dq.spamhaus.net'
        plugin=Path(__file__).resolve().parents[1]/'tools/rbl-subjects.pm'
        script=r"""use Mail::SpamAssassin;use JSON::PP;
my($empty,$file,$zone)=@ARGV;open my $f,'<',$file or die;local $/;my $text=<$f>;
my $sa=Mail::SpamAssassin->new({site_rules_filename=>$empty,rules_filename=>$empty,userprefs_filename=>'/dev/null',dont_copy_prefs=>1,post_config_text=>$text});
die if $sa->lint_rules();
print JSON::PP->new->encode({private=>$sa->{conf}->{dns_query_blocked}->{$zone},unrelated=>$sa->{conf}->{dns_query_blocked}->{'admin-list.example'}});
"""
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp);empty=root/'empty';empty.mkdir();config=root/'rules.cf';results=[]
            before='loadplugin Mail::SpamAssassin::Plugin::Check\nheader TEST Subject =~ /inert/\nscore TEST 1\ndns_query_restriction allow '+zone+'\ndns_query_restriction allow admin-list.example\n'
            generated=render({zone:0,'admin-list.example':0},revision='a'*64,plugin=str(plugin))
            self.assertNotIn(zone,generated)
            for after in ('','dns_query_restriction allow '+zone+'\n'):
                config.write_text(before+generated+after)
                result=subprocess.run(['/usr/bin/perl','-e',script,str(empty),str(config),zone],capture_output=True,timeout=10)
                self.assertEqual(0,result.returncode,result.stderr.decode());results.append(json.loads(result.stdout))
            self.assertEqual([{'private':1,'unrelated':0},{'private':0,'unrelated':0}],results)
