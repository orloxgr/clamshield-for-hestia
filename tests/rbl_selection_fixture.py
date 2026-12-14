from copy import deepcopy
import json
import unittest
from unittest.mock import Mock,patch

from clamshield.errors import AccessDenied,ClamShieldError,Conflict,EngineError
from clamshield.mail_integration import MailIntegration
from clamshield.rbl_meta_replay import Replay
from clamshield.rbl_native import NativePolicy
from clamshield.rbl_sa import ZONES
from clamshield.rbl_uri_rules import UriRules
from clamshield.spamassassin import SpamAssassinControls
from test_rbl_decision import policy
from test_rbl_inventory import catalog,exim_lists,rule
from test_rbl_runtime import FixtureRuntime
import test_rbl_transition as transition_fixtures


class SelectionFixture(unittest.TestCase):
    setUp_base=transition_fixtures.TransitionTests.setUp
    prepare=transition_fixtures.TransitionTests.prepare
    apply=transition_fixtures.TransitionTests.apply

    def setUp(self):
        self.setUp_base()
        # Keep the real nonblocking lock, but bind preparation to private
        # configuration rather than /etc/clamshield/spamassassin.
        self.spam_controls=SpamAssassinControls(self.settings,base=self.root/'spamassassin')
        private_base=self.spam_controls.base
        class FixtureControls(SpamAssassinControls):
            def __init__(self,settings):super().__init__(settings,base=private_base)
        replacement=patch('clamshield.spamassassin.SpamAssassinControls',FixtureControls)
        replacement.start();self.addCleanup(replacement.stop)
        self.saved=self.store.save(self.saved['policy'],expected_revision=self.saved['revision'],credentials={'spamrats':'original-fixture-key'})
        self.apply(self.prepare());runtime=FixtureRuntime(self.settings)
        raw=catalog();raw['dns_query_blocked']=dict.fromkeys(ZONES,1);self.raw=raw
        preview,zones=exim_lists('psbl.surriel.com')
        runtime.observed['files'][str(runtime.native_list)]='e'*64
        for replacement in (patch.object(runtime,'native_lists',return_value=(preview,list(zones),'e'*64)),):
            replacement.start();self.addCleanup(replacement.stop)
        plans={scope:Replay(raw).plan for scope in ('native','owned')}
        uri={scope:UriRules.from_catalog(raw).plan for scope in ('native','owned')}
        runtime.activate(expected_revision=self.saved['revision'],zones=list(zones),replay=plans,uri=uri,native_policy=NativePolicy.from_inventory(preview).plan)
        self.controller.runtime=runtime;self.runtime=runtime
        self.applied=self.read_applied();self.initial_probes=runtime.probes
        self.draft=self.store.save(policy('spamcop'),expected_revision=self.saved['revision'],credentials={'spamrats':'new-draft-key'})
        self.draft_bytes=(self.state/'rbl-settings.json').read_bytes()

    def read_applied(self):
        with self.store.locked() as directory:return self.runtime._read(directory)

