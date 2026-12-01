from copy import deepcopy
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_meta_evidence import requests,render,validate
from clamshield.rbl_subjects import PREFIX,parse,validate as validate_subjects
import json
from pathlib import Path
import subprocess
import tempfile
from test_rbl_subjects import evidence as subjects


def evidence(**changes):
    return dict(schema=1,plans=['a'*64],score_set=1,complete=True,reason=None,engine_score=1.25,
        counts={'HEADER':1,'OTHER':0},weights={'MIXED':1.5,'__INNER':0},
        hits={'MIXED':1,'__INNER':1},charges={'MIXED':1.5,'__INNER':0})|changes


class EvidenceTests(unittest.TestCase):
    def test_native_transport_metric_is_versioned_and_does_not_replace_exact_score(self):
        from clamshield.rbl_runtime import prove_score
        from clamshield.rbl_meta_evidence import corrected_native_score
        for score,required,metric in ((1.96,5,2),(-2.36,5,-2.3),(4.99,5,4.9),(5.01,5.04,4.9)):
            value=validate(evidence(schema=2,engine_score=score,required_score=required,native_score_int=round(metric*10)))
            prove_score('native',value,metric);prove_score('owned',value,score)
            with self.assertRaises(ClamShieldError):prove_score('native',value,metric+1)
            self.assertEqual(metric,corrected_native_score(dict(evidence=value,adjustment=0,corrected_score=score)))
        value=validate(evidence(schema=2,engine_score=1.96,required_score=5,native_score_int=20))
        self.assertEqual(4.9,corrected_native_score(dict(evidence=value,adjustment=3.03,corrected_score=4.99)))
        for changes in (dict(schema=2),dict(required_score=5,native_score_int=20),
                dict(schema=2,required_score=5,native_score_int=True),
                dict(schema=2,required_score=float('nan'),native_score_int=20),
                dict(schema=2,required_score=5,native_score_int=10**1000)):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):validate(evidence(**changes))

    def test_replay_configuration_contains_only_bounded_names_and_frozen_plan_digests(self):
        first=dict(sha256='a'*64,inputs=['HEADER','OTHER'],rules=['MIXED'])
        second=dict(sha256='b'*64,inputs=['HEADER'],rules=['SECOND'])
        text=render([second,first])
        self.assertEqual(1,text.count('clamshield_rbl_meta_input HEADER\n'))
        self.assertIn('clamshield_rbl_meta_plan '+'a'*64+'\n',text)
        self.assertIn('clamshield_rbl_meta_rule SECOND\n',text)
        first['inputs'].append('LATER');self.assertNotIn('LATER',text)
        for value in (None,[],[second]*2,[second|{'private_key':'secret'}],
                [second|{'inputs':['HEADER\nscore BAD 9']}],[second|{'inputs':['https://example.org/private']}],
                [second|{'rules':['HEADER']}],[second|{'rules':['R'+str(i) for i in range(33)]}],
                [second|{'sha256':'private-key.zen.dq.spamhaus.net'}]):
            with self.subTest(value=value),self.assertRaises(ClamShieldError):requests(value)

    def test_charges_and_known_hit_counts_are_immutable_and_explain_one_meta_contribution(self):
        source=evidence();result=validate(source);source['charges']['MIXED']=90
        self.assertEqual(1.5,result['charges']['MIXED'])
        for changes in ({'charges':{'MIXED':3,'__INNER':0}},{'hits':{'MIXED':2,'__INNER':1}},
                {'weights':{'MIXED':True,'__INNER':0}},{'charges':{'MIXED':float('nan'),'__INNER':0}},
                {'counts':{'HEADER':1001}},{'counts':{1:0,'OTHER':0}},{'score_set':True},
                {'engine_score':float('inf')},{'engine_score':10**1000},{'plans':['b'*64,'a'*64]},{'private_key':'secret'}):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):validate(evidence(**changes))

    def test_unready_inputs_and_failed_metadata_are_explicit_not_invented_negatives(self):
        result=validate(evidence(counts={'HEADER':None},complete=False,reason='unready-input'))
        self.assertIsNone(result['counts']['HEADER'])
        self.assertFalse(validate(evidence(complete=False,reason='engine-incomplete'))['complete'])
        missing=evidence(complete=False,reason='unavailable-rule',weights={'MIXED':None,'__INNER':0},
            hits={'MIXED':0,'__INNER':1},charges={'MIXED':0,'__INNER':0})
        self.assertIsNone(validate(missing)['weights']['MIXED'])
        with self.assertRaises(ClamShieldError):validate(missing|{'hits':{'MIXED':1,'__INNER':1}})
        for reason in ('invalid-runtime','evidence-limit'):
            value=evidence(complete=False,reason=reason,counts={},weights={},hits={},charges={})
            self.assertEqual(reason,validate(value)['reason'])
            with self.assertRaises(ClamShieldError):validate(evidence(complete=False,reason=reason))
        for changes in ({'counts':{'HEADER':None}},{'complete':False,'reason':None},
                {'complete':False,'reason':'unready-input'},{'complete':False,'reason':'unavailable-rule'},{'complete':False,'reason':'private key'}):
            with self.subTest(changes=changes),self.assertRaises(ClamShieldError):validate(evidence(**changes))

    def test_schema_two_envelope_retains_old_uri_compatibility_but_never_drops_meta(self):
        old=subjects();self.assertEqual(old,validate_subjects(old))
        current=subjects(schema=2,meta=evidence());self.assertEqual(current,validate_subjects(current))
        self.assertEqual(current,parse('Native report\n'+PREFIX+json.dumps(current),revision='a'*64,producer_sha256='b'*64))
        for item in (subjects(meta=evidence()),subjects(schema=2),subjects(schema=2,meta={}),
                subjects(schema=2,meta=evidence(complete=False,reason='engine-incomplete'))):
            with self.assertRaises(ClamShieldError):validate_subjects(item)
        partial=subjects(schema=2,complete=False,reason='parser-incomplete',meta=evidence(complete=False,reason='engine-incomplete'))
        self.assertFalse(validate_subjects(partial)['complete'])


@unittest.skipUnless(Path('/usr/share/perl5/Mail/SpamAssassin.pm').is_file(),'Ubuntu SpamAssassin library required')
class ActualEngineEvidenceTests(unittest.TestCase):
    def test_real_spamd_formatter_and_producer_agree_at_rounding_and_threshold_boundaries(self):
        from clamshield.rbl_meta_replay import Replay
        from clamshield.rbl_runtime import prove_score
        from clamshield.native_spam_client import NativeSpamAssassin
        from test_rbl_inventory import catalog
        plan=Replay(catalog());plugin=Path(__file__).resolve().parents[1]/'tools/rbl-subjects.pm'
        perl=r'''use strict;use warnings;use Mail::SpamAssassin;use JSON::PP;
my($empty,$plugin,$digest)=@ARGV;
my $sa=Mail::SpamAssassin->new({rules_filename=>$empty,site_rules_filename=>$empty,
 userprefs_filename=>'/dev/null',dont_copy_prefs=>1,local_tests_only=>1,post_config_text=>
 'loadplugin Mail::SpamAssassin::Plugin::Check'."\n".
 'loadplugin ClamShield::RblSubjects '.$plugin."\nclamshield_rbl_meta_plan ".$digest."\n".
 'header CS_INERT Subject =~ /Inert/'."\nscore CS_INERT 1\nuse_bayes 0\nrequired_score 5\n"});
die 'lint failed' if $sa->lint_rules();my @rows;
for my $case ([1.96,5],[-2.36,5],[4.99,5],[5.01,5.04],[1.94,5]) {
 $sa->{conf}->{scores}->{CS_INERT}=$case->[0];$sa->{conf}->{required_score}=$case->[1];
 my $mail=$sa->parse("From: inert\@example.invalid\r\nTo: inert\@fixture.invalid\r\nSubject: Inert\r\n\r\nHarmless.\r\n");
 my $status=$sa->check($mail);
 my $wire=Mail::SpamAssassin::Util::get_tag_value_for_score($status->get_score,$status->get_required_score,$status->is_spam);
 push @rows,{wire=>0+$wire,meta=>ClamShield::RblSubjects::replay($status)};
 $status->finish();$mail->finish();
}
print JSON::PP->new->canonical->encode(\@rows);'''
        with tempfile.TemporaryDirectory() as folder:
            result=subprocess.run(['/usr/bin/perl','-e',perl,folder,str(plugin),plan.digest],
                capture_output=True,text=True,timeout=15,check=True)
        rows=json.loads(result.stdout)
        self.assertEqual([2,-2.4,4.9,4.9,1.9],[row['wire'] for row in rows])
        for row in rows:
            with self.subTest(wire=row['wire'],engine=row['meta']['engine_score']):
                meta=plan.bind(row['meta']);self.assertEqual(2,meta['schema'])
                # Exercise the actual REPORT response parser, not an assumed
                # truncation of the exact JSON engine score.
                response=('SPAMD/1.1 0 EX_OK\r\nSpam: False ; '+str(row['wire'])+' / 5.0\r\n\r\nInert report\n').encode()
                native=NativeSpamAssassin.parse(response)
                prove_score('native',meta,native['score']);prove_score('owned',meta,meta['engine_score'])
                with self.assertRaises(ClamShieldError):prove_score('native',meta,native['score']+1)


if __name__=='__main__':unittest.main()
