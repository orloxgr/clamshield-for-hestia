from copy import deepcopy
import unittest

from clamshield.errors import ClamShieldError
from clamshield.rbl_meta_evidence import requests,render,validate
from clamshield.rbl_subjects import PREFIX,parse,validate as validate_subjects
import json
from test_rbl_subjects import evidence as subjects


def evidence(**changes):
    return dict(schema=1,plans=['a'*64],score_set=1,complete=True,reason=None,engine_score=1.25,
        counts={'HEADER':1,'OTHER':0},weights={'MIXED':1.5,'__INNER':0},
        hits={'MIXED':1,'__INNER':1},charges={'MIXED':1.5,'__INNER':0})|changes


class EvidenceTests(unittest.TestCase):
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


if __name__=='__main__':unittest.main()
