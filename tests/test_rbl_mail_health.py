import json
import time
import unittest
from unittest.mock import patch

import test_mail_policy as fixtures
from clamshield.errors import AccessDenied
from clamshield.rbl_decision import Snapshot,validate_report
from clamshield.rbl_mail_health import RblMailHealth
from test_rbl import DnsFixture,reply
from test_rbl_decision import policy,request,REVISION


class MailHealthTests(unittest.TestCase):
    setUp=fixtures.MailPolicyTests.setUp
    call=fixtures.MailPolicyTests.call

    def report(self,enabled=('psbl','spamcop'),handler=None,**changes):
        with DnsFixture(handler or (lambda data,*_:reply(data,['127.0.0.2']))) as dns:
            return Snapshot(policy(*enabled),{'spamhaus':'fixture-key'},REVISION).check(request(),
                domains=changes.get('domains',[]),domains_complete=changes.get('domains_complete',True),
                resolver=dns.resolver(),deadline=time.monotonic()+2)

    def record(self,report=None,native=None):
        detail=dict(action='deliver',classification='incomplete',scan_complete=False)
        if report is not None:detail.update(rbl=report,rbl_subject_source='owned-spamd')
        if native is not None:detail['native_spamassassin']=dict(rbl=native)
        target=self.mail.targets(self.context)
        from clamshield.mail_inventory import resolve
        from types import SimpleNamespace
        event=self.mail.record(self.context,resolve(target,'first@alice.test'),
            SimpleNamespace(message_id='private-exim-id',sender='private-sender@private.invalid',recipients=('first@alice.test',)),
            'a'*64,detail)
        return event

    def status(self,revision=REVISION):
        return RblMailHealth(self.store,self.native).status(self.native.authorize('admin'),revision)

    def test_no_evidence_is_unknown_and_status_performs_no_dns(self):
        with patch('clamshield.rbl_dns.Resolver.system') as resolver:result=self.status()
        resolver.assert_not_called();self.assertEqual(0,result['sample']['rows'])
        self.assertTrue(all(not row for row in result['lists'].values()))

    def test_skipped_latest_assessment_does_not_replace_last_provider_evaluation(self):
        earlier=self.report(handler=lambda data,name,*_:reply(data,rcode=3) if name.endswith('.surriel.com') else reply(data,['127.0.0.2']))
        self.record(earlier);self.record(self.report())
        with self.store.connection(True) as db:db.execute('UPDATE mail_decisions SET created=?',(1796020000,))
        result=self.status();view=result['lists']['spamcop']['owned']
        self.assertEqual('skipped-after-match',view['latest']['state']);self.assertFalse(view['latest']['queried'])
        self.assertEqual('listed',view['evaluation']['state']);self.assertTrue(view['evaluation']['complete'])
        self.assertEqual(view['latest']['observed'],view['evaluation']['observed'])
        self.assertEqual(1.246,view['evaluation']['score']);self.assertTrue(view['evaluation']['current'])
        serialized=json.dumps(result)
        for private in ('fixture-key','alice.test','private-sender','private-exim-id','8.8.8.8'):
            self.assertNotIn(private,serialized)

    def test_provider_failure_does_not_invalidate_later_providers_verified_negative(self):
        self.record(self.report(handler=lambda data,name,*_:reply(data,rcode=2 if name.endswith('.surriel.com') else 3)))
        rows=self.status()['lists'];failed=rows['psbl']['owned']['latest'];negative=rows['spamcop']['owned']['latest']
        self.assertEqual('incomplete',failed['state']);self.assertEqual(0,failed['score']);self.assertIn('servfail',failed['reasons'])
        self.assertEqual('not-listed',negative['state']);self.assertTrue(negative['complete'])

    def test_domain_positive_with_missing_discovery_is_not_complete_or_multiplied(self):
        report=self.report(('spamhaus-dbl',),lambda data,*_:reply(data,['127.0.1.2','127.0.1.4']),
            domains=['one.example.org','two.example.org'],domains_complete=False)
        self.record(report);value=self.status()['lists']['spamhaus-dbl']['owned']['latest']
        self.assertEqual('listed-incomplete',value['state']);self.assertFalse(value['complete'])
        self.assertEqual(2.5,value['score']);self.assertEqual({'listed':2},value['states'])
        self.assertEqual(['phishing','spam'],value['categories'])

    def test_native_and_owned_observations_keep_distinct_views_and_inactive_revisions(self):
        self.record(self.report(),self.report(('spamcop',),lambda data,*_:reply(data,rcode=3)))
        rows=self.status('d'*64)['lists']['spamcop']
        self.assertEqual('skipped-after-match',rows['owned']['latest']['state'])
        self.assertEqual('not-listed',rows['native']['latest']['state']);self.assertFalse(rows['native']['latest']['current'])

    def test_malformed_snapshot_is_rejected_without_erasing_other_engine_evidence(self):
        bad=self.report();bad['checks'][0]['score']=99
        self.record(bad,self.report(('spamcop',)))
        result=self.status();self.assertEqual(1,result['sample']['rejected'])
        self.assertFalse(result['lists']['psbl']);self.assertEqual('listed',result['lists']['spamcop']['native']['latest']['state'])

    def test_cleared_decisions_are_not_passive_observations(self):
        event=self.record(self.report())
        with self.store.connection(True) as db:db.execute('INSERT INTO review_deleted VALUES(?,?,?,?)',('email-decisions',event,*self.store.scope(self.context)))
        self.assertFalse(self.status()['lists']['psbl'])

    def test_native_fallback_and_unrecorded_engine_sources_are_not_invented_as_owned(self):
        event=self.record(self.report())
        with self.store.connection(True) as db:
            detail=json.loads(db.execute('SELECT detail FROM mail_decisions WHERE id=?',(event,)).fetchone()[0])
            detail['rbl_subject_source']='native-spamd'
            db.execute('UPDATE mail_decisions SET detail=? WHERE id=?',(json.dumps(detail),event))
        row=self.status()['lists']['psbl'];self.assertIn('native',row);self.assertNotIn('owned',row)
        with self.store.connection(True) as db:
            detail.pop('rbl_subject_source');db.execute('UPDATE mail_decisions SET detail=? WHERE id=?',(json.dumps(detail),event))
        row=self.status()['lists']['psbl'];self.assertIn('shared',row);self.assertNotIn('owned',row)

    def test_record_byte_time_and_row_limits_remain_visible_unknowns(self):
        self.record(self.report());self.record(self.report())
        for name,value in (('DETAIL_LIMIT',16),('BYTE_BUDGET',1),('TIME_BUDGET',0)):
            with self.subTest(limit=name),patch('clamshield.rbl_mail_health.'+name,value):
                result=self.status();self.assertTrue(result['sample']['limited']);self.assertFalse(result['lists']['psbl'])
        with patch('clamshield.rbl_mail_health.MAX_ROWS',1):
            result=self.status();self.assertEqual(1,result['sample']['rows']);self.assertTrue(result['sample']['limited'])

    def test_out_of_range_timestamps_cannot_break_the_browser_date_formatter(self):
        event=self.record(self.report())
        with self.store.connection(True) as db:db.execute('UPDATE mail_decisions SET created=? WHERE id=?',(1e300,event))
        result=self.status();self.assertEqual(1,result['sample']['rejected']);self.assertFalse(result['lists']['psbl'])

    def test_forged_tenant_or_replaced_administrator_is_denied_before_the_query(self):
        health=RblMailHealth(self.store,self.native)
        with patch.object(self.store,'connection') as connection:
            for context in (self.context|dict(admin=True),self.native.authorize('admin')|dict(identity='old-generation')):
                with self.assertRaises(AccessDenied):health.status(context)
            connection.assert_not_called()

    def test_administrator_recreation_while_reading_refuses_the_result(self):
        self.record(self.report())
        def replaced(value):
            result=validate_report(value);self.ids['admin']='replacement';return result
        with patch('clamshield.rbl_mail_health.validate_report',side_effect=replaced):
            with self.assertRaises(AccessDenied):self.status()


if __name__=='__main__':unittest.main()
