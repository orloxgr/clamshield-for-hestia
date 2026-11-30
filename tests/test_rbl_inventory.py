from copy import deepcopy
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from clamshield.errors import ClamShieldError
from clamshield.rbl_inventory import exim_lists,identify,inspect,proposal,summarize


def rule(name,scores=None,*,rbl=None,uri=None,flags='',dependencies=None,meta=None):
    return dict(name=name,scores=scores or [0,0,0,0],rbl=rbl,uri=uri,flags=flags,dependencies=dependencies or [],meta=meta)


def catalog(*rules,**changes):
    return dict(schema=1,version='4.0.2',skip_rbl_checks=0,skip_uribl_checks=0,
                dns_query_blocked={},rules=list(rules))|changes


class InventoryTests(unittest.TestCase):
    @unittest.skipUnless(os.name=='posix' and getattr(os,'geteuid',lambda:1)()==0 and
        shutil.which('setpriv') and shutil.which('perl'),'Guarded root privilege boundary')
    def test_parser_can_run_unprivileged_from_a_private_root_checkout(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder);root.chmod(0o700)
            (root/'tools').mkdir();(root/'src/clamshield').mkdir(parents=True)
            helper=root/'tools/rbl-inventory.pl'
            helper.write_text('use strict; die "wrong identity" unless getpwuid($<) eq "debian-spamd";\n'+
                'print <<\'RESULT\';\n'+json.dumps(catalog())+'\nRESULT\n')
            helper.chmod(0o600)
            denied=subprocess.run(['/usr/bin/setpriv','--reuid=debian-spamd','--regid=debian-spamd',
                '--init-groups','--no-new-privs','/usr/bin/perl',str(helper),'native'],capture_output=True,timeout=5)
            self.assertNotEqual(0,denied.returncode)
            with patch('clamshield.rbl_inventory.__file__',str(root/'src/clamshield/rbl_inventory.py')):
                self.assertEqual(catalog(),inspect('native'))
            self.assertEqual(0o700,root.stat().st_mode&0o777)
            self.assertEqual(0o600,helper.stat().st_mode&0o777)

    def test_standard_spamcop_txt_has_an_explicit_a_migration_with_all_installed_scores(self):
        value=catalog(rule('SPAMCOP',[0,1.246,0,1.347],rbl=['check_rbl_txt',['spamcop','bl.spamcop.net.','(?i:spamcop)']]))
        result=summarize(value)['lists']['spamcop'];row=result['rules'][0]
        self.assertTrue(row['mapped']);self.assertEqual('spamcop-txt-to-a',row['migration'])
        self.assertEqual([0,1.246,0,1.347],result['category_scores']['spam'])
        self.assertEqual('relay-ip',row['subject']);self.assertFalse(result['review_required'])
        for function,zone,condition in (('check_rbl_txt','bl.spamcop.net.','custom-pattern'),
                ('check_rbl_txt','psbl.surriel.com','(?i:spamcop)'),('check_rbl','bl.spamcop.net','(?i:spamcop)')):
            row=summarize(catalog(rule('CUSTOM',rbl=[function,['set',zone,condition]])))['lists']['spamcop' if 'spamcop' in zone else 'psbl']['rules'][0]
            self.assertFalse(row['mapped']);self.assertIsNone(row['migration'])

    def test_uri_ip_checks_stay_separate_from_peer_and_domain_mappings(self):
        value=catalog(*(rule('URI'+str(index),uri=dict(zone='private-key.zen.dq.spamhaus.net',type='A',is_rhsbl=0,subtest='2130706434-2130706434'),flags=flags)
            for index,flags in enumerate(('net','net a','net ns a'))))
        rows=summarize(value)['lists']['spamhaus-zen']['rules']
        self.assertEqual(['uri-nameserver-ip','uri-host-ip','uri-host-and-nameserver-ip'],[row['subject'] for row in rows])
        self.assertTrue(all(not row['mapped'] and row['migration'] is None for row in rows))
        self.assertNotIn('private-key',json.dumps(rows))

    def test_pure_list_metas_supply_missing_category_without_adding_wrapper_points(self):
        value=catalog(rule('__Z',rbl=['check_rbl',['z','bl.mailspike.net','127.0.0.2']]),
            rule('L5',[0,3.5,0,3.5],rbl=['check_rbl_sub',['z','127.0.0.10']]),
            rule('__LOW',[0,1,0,1],meta='L5',dependencies=['L5']),
            rule('ZERO',[0,2.7,0,2.7],meta='__Z && !__LOW',dependencies=['__Z','__LOW']),
            rule('WRAPPER',[0,.01,0,.01],meta='__Z || L5',dependencies=['__Z','L5']))
        result=summarize(value);scores=result['lists']['mailspike-bl']['category_scores']
        self.assertEqual([0,2.7,0,2.7],scores['zero-hour']);self.assertEqual([0,3.5,0,3.5],scores['l5'])
        self.assertEqual('category-signal',result['meta_rules']['ZERO']['kind'])
        self.assertEqual('category-signal',result['meta_rules']['WRAPPER']['kind'])
        self.assertNotIn('__Z',scores)

    def test_absence_and_content_metas_are_not_folded_into_listing_weights(self):
        result=summarize(catalog(rule('PSBL',[0,2.7,0,2.7],rbl=['check_rbl',['p','psbl.surriel.com']]),
            rule('ABSENT',[0,1,0,1],meta='!PSBL',dependencies=['PSBL']),
            rule('CONTENT',[0,1,0,1],meta='HEADER && !PSBL',dependencies=['HEADER','PSBL']),
            rule('HEADER',[0,1,0,1])))
        self.assertEqual('mixed',result['meta_rules']['ABSENT']['kind'])
        self.assertEqual('mixed',result['meta_rules']['CONTENT']['kind'])
        self.assertEqual([0,2.7,0,2.7],result['lists']['psbl']['category_scores']['spam'])

    def test_network_category_scores_are_copied_with_other_score_sets_retained_in_preview(self):
        original=catalog(rule('PSBL',[0,2.7,0,3.1],rbl=['check_rbl',['psbl-lastexternal','psbl.surriel.com.','127.0.0.2']]))
        result=summarize(original);value=proposal(result,fresh=True)
        self.assertEqual([0,2.7,0,3.1],result['lists']['psbl']['category_scores']['spam'])
        self.assertEqual({'spam':2.7},value['lists']['psbl']['scores'])
        self.assertEqual(['psbl'],[name for name,row in value['lists'].items() if row['enabled']])
        self.assertEqual(original['rules'][0]['scores'],[0,2.7,0,3.1])
        self.assertFalse(any(row['enabled'] for row in proposal(result,fresh=False)['lists'].values()))

    def test_keyed_set_and_subrule_inventory_never_exports_endpoint_or_key(self):
        value=catalog(rule('__ZEN',rbl=['check_rbl',['zen-lastexternal','private-key.zen.dq.spamhaus.net.']]),
            rule('SBL',[0,2.596,0,2.596],rbl=['check_rbl_sub',['zen-lastexternal','127.0.0.2']]),
            rule('CSS',[0,3,0,3],rbl=['check_rbl_sub',['zen-lastexternal','127.0.0.3']]))
        result=summarize(value)
        self.assertEqual([0,2.596,0,2.596],result['lists']['spamhaus-zen']['category_scores']['sbl'])
        self.assertEqual([0,3,0,3],result['lists']['spamhaus-zen']['category_scores']['css'])
        self.assertIn('xbl',result['lists']['spamhaus-zen']['missing'])
        self.assertNotIn('private-key',json.dumps(result))
        self.assertNotIn('dq.spamhaus.net',json.dumps(result))

    def test_dbl_numeric_canonical_predicates_are_scoped_to_domain_checks(self):
        # URIDNSBL canonicalizes 127.0.1.2 into its unsigned integer value.
        value=catalog(rule('DBL',[0,2.5,0,2.5],uri=dict(zone='private-key.dbl.dq.spamhaus.net',
            type='A',is_rhsbl=1,subtest='2130706690-2130706690'),flags='domains_only'))
        result=summarize(value)
        self.assertEqual([0,2.5,0,2.5],result['lists']['spamhaus-dbl']['category_scores']['spam'])
        changed=deepcopy(value);changed['rules'][0]['uri']['is_rhsbl']=0
        self.assertTrue(summarize(changed)['lists']['spamhaus-dbl']['rules'][0]['reason'])

    def test_ambiguous_partial_and_unsupported_conditions_are_never_guessed(self):
        for value in (catalog(rule('ONE',[0,2,0,2],rbl=['check_rbl',['psbl','psbl.surriel.com','127.0.0.2']]),
                              rule('TWO',[0,3,0,3],rbl=['check_rbl',['psbl','psbl.surriel.com','127.0.0.2']])),
                      catalog(rule('COMPLEX',[0,2,0,2],rbl=['check_rbl',['psbl','psbl.surriel.com','(?{system})']])),
                      catalog(rule('NON_IP',[0,2,0,2],rbl=['check_rbl_envfrom',['psbl','psbl.surriel.com','127.0.0.2']]))):
            with self.subTest(value=value):
                result=summarize(value)['lists']['psbl']
                self.assertTrue(result['review_required'])
                self.assertEqual({},result['category_scores'])

    def test_dnswl_level_requires_uniform_complete_provider_category_coverage(self):
        value=catalog(rule('DNSWL_LOW',[0,-.7,0,-.7],rbl=['check_rbl',['dnswl-lastexternal','list.dnswl.org',r'^127\.0\.\d+\.1$']]))
        result=summarize(value)['lists']['dnswl']
        self.assertEqual([0,-.7,0,-.7],result['category_scores']['low'])
        value['rules'][0]['rbl'][1][2]='127.0.10.1'
        self.assertIn('low',summarize(value)['lists']['dnswl']['ambiguous'])

    def test_effective_denies_and_global_toggles_are_separate_from_stored_scores(self):
        row=rule('PSBL',[0,2.7,0,2.7],rbl=['check_rbl',['psbl','psbl.surriel.com.','127.0.0.2']])
        for restrictions,skip,enabled in (({'*':1},0,False),({'*':1,'psbl.surriel.com':0},0,True),({},1,False)):
            result=summarize(catalog(row,dns_query_blocked=restrictions,skip_rbl_checks=skip))['lists']['psbl']
            self.assertEqual(enabled,result['rules'][0]['dns_allowed'])
            self.assertEqual(2.7,result['category_scores']['spam'][1])

    def test_transitive_and_negated_meta_dependencies_remain_visible_for_review(self):
        result=summarize(catalog(rule('PSBL',[0,2.7,0,2.7],rbl=['check_rbl',['psbl','psbl.surriel.com']]),
            rule('COMPOUND',[0,1,0,1],dependencies=['PSBL']),rule('SECOND',[0,1,0,1],dependencies=['COMPOUND']),
            rule('OTHER',[0,1,0,1],rbl=['check_rbl',['other','unmanaged.example']]),
            rule('GTUBE',[0,1000,0,1000])))
        self.assertEqual(['COMPOUND','SECOND'],result['dependent_rules'])
        self.assertEqual(['OTHER'],result['unmanaged_dns_rules'])

    def test_exact_native_exim_entries_are_reviewed_without_publishing_keys(self):
        public,zones=exim_lists('private-key.zen.dq.spamhaus.net!=127.255.255.252\nbl.spamcop.net=127.0.0.2\ncustom.private.example\n+include_unknown')
        self.assertEqual(('bl.spamcop.net','private-key.zen.dq.spamhaus.net'),zones)
        self.assertEqual(['spamhaus-zen','spamcop',None,None],[row['id'] for row in public['entries']])
        self.assertEqual({'operator':'!=','codes':['127.255.255.252']},public['entries'][0]['condition'])
        self.assertNotIn('private-key',json.dumps(public));self.assertNotIn('custom.private',json.dumps(public))
        self.assertTrue(exim_lists('zen.spamhaus.org=127.0.0.2/24')[0]['review_required'])
        self.assertEqual(('zen.spamhaus.org',),exim_lists('ZEN.SPAMHAUS.ORG.')[1])
        for zone in ('sbl-xbl.spamhaus.org','private-key.xbl.dq.spamhaus.net'):
            self.assertEqual('spamhaus-zen',identify(zone))
        self.assertIsNone(identify('nested.private-key.zen.dq.spamhaus.net'))
        self.assertIsNone(identify('-key.zen.dq.spamhaus.net'))
        self.assertTrue(exim_lists('${lookup{private-key}lsearch{/private/file}}')[0]['review_required'])

    def test_native_operational_reply_filter_is_bounded_but_preserves_full_octet(self):
        codes=','.join('127.255.255.'+str(value) for value in range(256))
        public,zones=exim_lists('zen.spamhaus.org!='+codes)
        self.assertEqual(256,len(public['entries'][0]['condition']['codes']))
        self.assertFalse(public['review_required']);self.assertEqual(('zen.spamhaus.org',),zones)
        self.assertTrue(exim_lists('zen.spamhaus.org!='+','.join(['127.255.255.252']*513))[0]['review_required'])

    def test_component_list_weights_do_not_spread_to_other_zen_datasets(self):
        for zone in ('sbl.spamhaus.org','fixture-key.sbl.dq.spamhaus.net'):
            result=summarize(catalog(rule('SBL',[0,2.5,0,2.5],rbl=['check_rbl',['s',zone]])))['lists']['spamhaus-zen']
            self.assertEqual([0,2.5,0,2.5],result['category_scores']['sbl'])
            self.assertIn('xbl',result['missing']);self.assertNotIn('xbl',result['category_scores'])

    def test_malformed_parser_data_fails_before_constructing_any_policy(self):
        for value in (catalog(rule('ONE'),rule('ONE')),catalog(rule('BAD',[0,float('nan'),0,0])),
                      catalog(rule('BAD',rbl=['check_rbl','not-arguments'])),catalog(private_key='secret')):
            with self.assertRaises(ClamShieldError):summarize(value)

    def test_internal_meta_inputs_do_not_add_points_and_explicit_zero_is_preserved(self):
        internal=rule('__PSBL',[.001,.001,.001,.001],rbl=['check_rbl',['psbl','psbl.surriel.com']])
        public=rule('PSBL',[0,2.7,0,2.7],rbl=['check_rbl_sub',['psbl','127.0.0.2']])
        self.assertEqual([0,2.7,0,2.7],summarize(catalog(internal,public))['lists']['psbl']['category_scores']['spam'])
        public['scores']=[0,0,0,0]
        self.assertEqual([0,0,0,0],summarize(catalog(internal,public))['lists']['psbl']['category_scores']['spam'])

    def test_pbl_octet_pattern_preserves_one_weight_for_its_two_categories(self):
        result=summarize(catalog(rule('PBL',[0,3.335,0,3.558],rbl=['check_rbl',
            ['zen-lastexternal','zen.spamhaus.org',r'^127\.0\.0\.1[01]$']])))['lists']['spamhaus-zen']
        self.assertEqual([0,3.335,0,3.558],result['category_scores']['pbl-isp'])
        self.assertEqual([0,3.335,0,3.558],result['category_scores']['pbl-spamhaus'])

    def test_ambiguous_lookup_set_cannot_attribute_a_subrule_to_a_provider(self):
        result=summarize(catalog(rule('__ONE',rbl=['check_rbl',['shared','psbl.surriel.com']]),
            rule('__TWO',rbl=['check_rbl',['shared','other.example']]),
            rule('SUB',[0,2.7,0,2.7],rbl=['check_rbl_sub',['shared','127.0.0.2']])))
        self.assertTrue(result['lists']['psbl']['review_required'])
        self.assertEqual({},result['lists']['psbl']['category_scores'])


if __name__=='__main__':unittest.main()
