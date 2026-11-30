import json
import time
import unittest
from unittest.mock import patch

from clamshield.errors import AccessDenied,ClamShieldError,Conflict
from clamshield.rbl_credentials import discover,extract,FILENAME
from clamshield.rbl_settings import RblSettings
import test_rbl_controls as fixtures
from test_rbl_inventory import catalog,rule


def sources(*,owned='fixture-key',native='fixture-key',exim='fixture-key',version=1):
    def rows(key):return catalog(rule('ZEN',rbl=['check_rbl',['z',key+'.zen.dq.spamhaus.net.']])) if key else catalog()
    return dict(native=rows(native),owned=rows(owned),exim=exim+'.dbl.dq.spamhaus.net=127.0.1.2' if exim else '',stamp={'version':version})


class KeyTests(unittest.TestCase):
    setUp=fixtures.ControlTests.setUp
    call=fixtures.ControlTests.call
    app=fixtures.ControlTests.app
    request=fixtures.ControlTests.request
    initialize=fixtures.ControlTests.initialize

    def test_only_documented_one_label_keys_are_recognized(self):
        self.assertEqual(('spamhaus','abc-123','spamhaus-zen'),extract('ABC-123.sbl.dq.spamhaus.net.'))
        self.assertEqual(('spamrats','abc-123','spamrats-spam'),extract('abc-123.spam.spamrats.com'))
        for zone in ('zen.dq.spamhaus.net','key.zen.spamhaus.org','nested.key.zen.dq.spamhaus.net',
                'key.auth.spamrats.com','key.all.spamrats.com','key.zen.dq.spamhaus.net.evil.invalid','${key}.zen.dq.spamhaus.net',None):
            self.assertIsNone(extract(zone),zone)
        raw=sources();raw['native']['dns_query_blocked']={'other-key.zen.dq.spamhaus.net':1}
        result=discover(raw)
        self.assertEqual({'fixture-key'},set(result['spamhaus']))
        self.assertEqual({'native','owned','exim'},set(result['spamhaus']['fixture-key']))

    def test_review_never_copies_or_returns_keys_and_explicit_adoption_changes_only_credentials(self):
        saved=self.initialize();before=(self.settings.state/'rbl-settings.json').read_bytes()
        with patch('clamshield.rbl_credentials.capture',return_value=sources()) as capture:
            review=self.request('rbl-key-review',revision=saved['revision'])
            self.assertFalse(review['saved']);self.assertEqual(before,(self.settings.state/'rbl-settings.json').read_bytes())
            self.assertNotIn('fixture-key',json.dumps(review));self.assertNotIn('fixture-key',(self.settings.state/FILENAME).read_text())
            row=next(item for item in review['providers'] if item['provider']=='spamhaus')
            result=self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=saved['revision'],acknowledged=False)
        self.assertTrue(result['saved']);self.assertFalse(result['applied']);self.assertEqual(2,capture.call_count)
        self.assertEqual(saved['policy'],result['draft']['policy']);self.assertNotEqual(saved['revision'],result['draft']['revision'])
        self.assertTrue(result['draft']['credentials']['spamhaus']['configured']);self.assertNotIn('fixture-key',json.dumps(result))
        with RblSettings(self.settings).locked() as directory:
            record=RblSettings(self.settings)._read(directory)
        self.assertEqual({'spamhaus':'fixture-key'},record['keys'])
        with self.store.connection() as db:audits=[tuple(row) for row in db.execute("SELECT action,detail FROM audit WHERE action='rbl.key_adopted'")]
        self.assertEqual(1,len(audits));self.assertNotIn('fixture-key',str(audits))

    def test_ambiguous_keys_are_visible_without_tokens_or_automatic_choice(self):
        saved=self.initialize();raw=sources(native='other-key')
        with patch('clamshield.rbl_credentials.capture',return_value=raw):
            review=self.request('rbl-key-review',revision=saved['revision'])
            row=next(item for item in review['providers'] if item['provider']=='spamhaus')
            self.assertEqual('conflict',row['state']);self.assertEqual(2,row['count']);self.assertIsNone(row['token'])
            with self.assertRaises(Conflict):self.request('rbl-key-adopt',provider='spamhaus',review_token='a'*32,revision=saved['revision'],acknowledged=True)
        self.assertFalse(RblSettings(self.settings).read()['credentials']['spamhaus']['configured'])
        self.assertNotIn('other-key',json.dumps(review))

    def test_saved_key_replacement_is_explicit_and_same_key_is_idempotent(self):
        saved=self.initialize();store=RblSettings(self.settings)
        saved=store.save(saved['policy'],expected_revision=saved['revision'],credentials={'spamhaus':'old-key','spamrats':'keep-key'})
        with patch('clamshield.rbl_credentials.capture',return_value=sources()):
            review=self.request('rbl-key-review',revision=saved['revision']);row=review['providers'][0]
            self.assertEqual('spamhaus',row['provider']);self.assertTrue(row['replaces'])
            with self.assertRaises(Conflict):self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=saved['revision'],acknowledged=False)
            result=self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=saved['revision'],acknowledged=True)
            newer=result['draft'];review=self.request('rbl-key-review',revision=newer['revision']);row=review['providers'][0]
            self.assertEqual('already-saved',row['state'])
            same=self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=newer['revision'],acknowledged=False)
        self.assertTrue(same['unchanged']);self.assertEqual(newer['revision'],same['draft']['revision'])
        with store.locked() as directory:self.assertEqual('keep-key',store._read(directory)['keys']['spamrats'])

    def test_changed_source_stale_revision_or_replayed_token_cannot_adopt(self):
        saved=self.initialize();store=RblSettings(self.settings)
        with patch('clamshield.rbl_credentials.capture',return_value=sources()):review=self.request('rbl-key-review',revision=saved['revision'])
        row=review['providers'][0]
        def adopt():return self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=saved['revision'],acknowledged=False)
        for changed in (sources(version=2),sources(native='substituted',owned='substituted',exim='substituted')):
            with patch('clamshield.rbl_credentials.capture',return_value=changed):
                with self.assertRaises(Conflict):adopt()
        self.assertEqual(saved['revision'],store.read()['revision'])
        with patch('clamshield.rbl_credentials.capture',return_value=sources()):adopt()
        with patch('clamshield.rbl_credentials.capture') as capture:
            with self.assertRaises(Conflict):adopt()
            capture.assert_not_called()

    def test_review_expires_and_account_recreation_cannot_adopt(self):
        saved=self.initialize();store=RblSettings(self.settings)
        with patch('clamshield.rbl_credentials.capture',return_value=sources()):review=self.request('rbl-key-review',revision=saved['revision'])
        row=review['providers'][0]
        with store.locked() as directory:
            record=store._read_json(directory,FILENAME);record['created']=time.time()-601;store._write_json(directory,FILENAME,record)
        with patch('clamshield.rbl_credentials.capture') as capture:
            with self.assertRaises(Conflict):self.request('rbl-key-adopt',provider='spamhaus',review_token=row['token'],revision=saved['revision'],acknowledged=False)
            capture.assert_not_called()
        def replaced(*args,**kwargs):self.ids['admin']='recreated';return sources()
        with patch('clamshield.rbl_credentials.capture',side_effect=replaced):
            with self.assertRaises(AccessDenied):self.request('rbl-key-review',revision=saved['revision'])
        self.assertEqual(saved['revision'],store.read()['revision'])

    def test_invalid_provider_token_or_replacement_type_is_refused_before_parsing(self):
        saved=self.initialize()
        with patch('clamshield.rbl_credentials.capture') as capture:
            for fields in (dict(provider='invented',review_token='a'*32,acknowledged=False),
                    dict(provider='spamhaus',review_token='bad',acknowledged=False),
                    dict(provider='spamhaus',review_token='a'*32,acknowledged='true')):
                with self.subTest(fields=fields),self.assertRaises(ClamShieldError):self.request('rbl-key-adopt',revision=saved['revision'],**fields)
            capture.assert_not_called()


if __name__=='__main__':unittest.main()
