"""Frozen mixed-rule replay from one root decision and trusted engine evidence.

Internal migration component only: this does not collect hit evidence, activate
services or authorize an SMTP reject. Callers must bind evidence to the same
message, engine configuration and plan before using an adjustment.
"""
from copy import deepcopy
import hashlib
import json
import math
import re

from .errors import ClamShieldError
from .rbl_catalog import CATALOG
from .rbl_decision import validate_report
from .rbl_inventory import CODES,identify,meta_inventory,origins,summarize
from .rbl_meta import Expression,NAME


def kinds(leaves,expressions,ordered):
    signals={name:('uri',binding['sha256']) if 'uri' in binding else ('list',binding['id']) for name,binding in leaves.items()}
    result={}
    for name in ordered:
        expression=expressions[name];result[name]='mixed'
        if expression.names and all(item in signals for item in expression.names):
            groups={signals[item] for item in expression.names}
            if len(groups)==1 and expression.truth(dict.fromkeys(expression.names,0)) is False:
                signals[name]=groups.pop();result[name]='uri-signal' if signals[name][0]=='uri' else 'category-signal'
    return result


class Replay:
    def __init__(self,catalog,*,uri=None):
        inventory=summarize(catalog)
        leaves,expressions,_pure=meta_inventory(catalog)
        from .rbl_uri_rules import UriRules
        uri=uri if uri is not None else UriRules.from_catalog(catalog)
        managed={row['name'] for row,zone,*_ in origins(catalog) if identify(zone)}
        affected=set(inventory['dependent_rules'])
        if affected-set(expressions):raise ClamShieldError('Unsupported dependent RBL expressions need review')
        needed=set().union(*(expressions[name].names for name in affected))&managed
        uri_names=needed&set(uri.plan['rules'])
        if needed-set(leaves)-uri_names:raise ClamShieldError('Unmapped RBL meta inputs need migration review')
        leaves={name:binding for name,binding in leaves.items() if name in needed}
        # Dependencies first; cyclic installed expressions are not guessed.
        ordered=[];pending=set(affected)
        while pending:
            ready=sorted(name for name in pending if not expressions[name].names&pending)
            if not ready:raise ClamShieldError('Cyclic RBL dependencies need review')
            ordered.extend(ready);pending.difference_update(ready)
        rows={row['name']:row for row in catalog['rules']}
        inputs=set().union(*(expressions[name].names for name in ordered))-managed-affected
        if len(ordered)>32 or len(inputs|affected)>128 or len(leaves)>128:
            raise ClamShieldError('RBL replay evidence exceeds its limit')
        rules={}
        for name in ordered:
            weights=[0]*4 if name.startswith('__') else rows[name]['scores']
            if any(type(value) not in (int,float) or abs(value)>100 or not math.isfinite(value) for value in weights):
                raise ClamShieldError('RBL replay weights need migration review')
            rules[name]=dict(expression=expressions[name].text,scores=weights,
                kind='mixed')
        bindings={}
        for name,(identifier,predicate) in leaves.items():
            categories={category:[bool(predicate(code)) for code in codes] for category,codes in CODES[identifier].items()}
            if all(all(values) or not any(values) for values in categories.values()):
                bindings[name]=dict(id=identifier,categories=sorted(category for category,values in categories.items() if all(values)))
            else:
                bindings[name]=dict(id=identifier,codes=sorted({code for codes in CODES[identifier].values() for code in codes if predicate(code)}))
        bindings.update({name:dict(uri=name,sha256=uri.digest) for name in uri_names})
        for name,kind in kinds(bindings,expressions,ordered).items():rules[name]['kind']=kind
        plan=dict(schema=1,leaves=bindings,rules=rules,order=ordered,inputs=sorted(inputs))
        self._load(plan)

    def _load(self,plan):
        if (not isinstance(plan,dict) or set(plan)!={'schema','leaves','rules','order','inputs'} or
                type(plan['schema']) is not int or plan['schema']!=1 or
                not isinstance(plan['leaves'],dict) or len(plan['leaves'])>128 or
                not isinstance(plan['rules'],dict) or len(plan['rules'])>32 or
                not isinstance(plan['order'],list) or not isinstance(plan['inputs'],list) or len(plan['inputs'])>128):
            raise ClamShieldError('Invalid frozen RBL replay plan')
        leaves,rules=plan['leaves'],plan['rules'];expressions={}
        if any(not isinstance(name,str) or not NAME.fullmatch(name) for name in (*leaves,*rules,*plan['inputs'])):
            raise ClamShieldError('Invalid frozen RBL rule name')
        for name,binding in leaves.items():
            if isinstance(binding,dict) and set(binding)=={'uri','sha256'}:
                if binding['uri']!=name or not isinstance(binding['sha256'],str) or not re.fullmatch('[a-f0-9]{64}',binding['sha256']):
                    raise ClamShieldError('Invalid frozen URI meta input binding')
                continue
            if (not isinstance(binding,dict) or set(binding) not in ({'id','codes'},{'id','categories'}) or
                    not isinstance(binding['id'],str) or binding['id'] not in CATALOG):
                raise ClamShieldError('Invalid frozen RBL input binding')
            key='categories' if 'categories' in binding else 'codes';values=binding[key]
            allowed=set(CODES[binding['id']]) if key=='categories' else set().union(*CODES[binding['id']].values())
            if (not isinstance(values,list) or len(values)>1024 or any(not isinstance(value,str) or value not in allowed for value in values) or
                    values!=sorted(set(values))):raise ClamShieldError('Invalid frozen RBL input predicate')
        for name,rule in rules.items():
            if (not isinstance(rule,dict) or set(rule)!={'expression','scores','kind'} or not isinstance(rule['scores'],list) or
                    len(rule['scores'])!=4 or any(type(score) not in (int,float) or abs(score)>100 or not math.isfinite(score) for score in rule['scores']) or
                    name.startswith('__') and rule['scores']!=[0]*4):
                raise ClamShieldError('Invalid frozen RBL meta weight')
            expressions[name]=Expression(rule['expression'])
            if expressions[name].text!=rule['expression']:raise ClamShieldError('Noncanonical frozen RBL expression')
        names=set().union(*(expression.names for expression in expressions.values()))
        if (set(leaves)&set(rules) or len(set(plan['inputs'])|set(rules))>128 or
                plan['inputs']!=sorted(names-set(leaves)-set(rules)) or set(leaves)-names):
            raise ClamShieldError('Invalid frozen RBL dependency inputs')
        if len({binding['sha256'] for binding in leaves.values() if 'uri' in binding})>1:
            raise ClamShieldError('URI meta inputs belong to different engine plans')
        ordered=[];pending=set(rules)
        while pending:
            ready=sorted(name for name in pending if not expressions[name].names&pending)
            if not ready:raise ClamShieldError('Cyclic frozen RBL dependencies')
            ordered.extend(ready);pending.difference_update(ready)
        if plan['order']!=ordered:raise ClamShieldError('Invalid frozen RBL evaluation order')
        for name,kind in kinds(leaves,expressions,ordered).items():
            if rules[name]['kind']!=kind or kind=='uri-signal' and any(score<0 for score in rules[name]['scores']):
                raise ClamShieldError('Frozen RBL rule kind or weight contradicts its dependencies')
        encoded=json.dumps(plan,sort_keys=True,separators=(',',':'),allow_nan=False)
        if len(encoded)>262144:raise ClamShieldError('RBL replay plan exceeds its limit')
        self._plan=encoded;self._expressions=expressions
        self.digest=hashlib.sha256(encoded.encode()).hexdigest()

    @classmethod
    def from_plan(cls,plan):
        value=cls.__new__(cls);value._load(plan);return value

    @property
    def plan(self):return json.loads(self._plan)

    @property
    def request(self):
        plan=self.plan
        return dict(sha256=self.digest,inputs=plan['inputs'],rules=sorted(plan['rules']))

    @property
    def uri_inputs(self):return sorted(name for name,binding in self.plan['leaves'].items() if 'uri' in binding)

    def bind_uri(self,uri):
        required=self.uri_inputs
        if not required:return
        if uri is None or any(binding['sha256']!=uri.digest or name not in uri.plan['rules']
                for name,binding in self.plan['leaves'].items() if 'uri' in binding):
            raise ClamShieldError('URI meta inputs do not match the frozen URI plan')

    def bind(self,evidence):
        """The caller authenticates the service/producer/message envelope."""
        from .rbl_meta_evidence import validate,VerificationError
        try:evidence=validate(evidence)
        except ClamShieldError:raise VerificationError('invalid-engine-evidence') from None
        plan=self.plan
        if (self.digest not in evidence['plans'] or evidence['reason'] in ('invalid-runtime','evidence-limit') or
                not set(plan['inputs'])<=set(evidence['counts']) or not set(plan['rules'])<=set(evidence['weights'])):
            raise VerificationError('plan-mismatch')
        for name,rule in plan['rules'].items():
            if evidence['weights'][name]!=rule['scores'][evidence['score_set']]:
                values=dict(rule=name,expected=rule['scores'][evidence['score_set']])
                if evidence['weights'][name] is not None:values['observed']=evidence['weights'][name]
                raise VerificationError('rule-weight-mismatch',**values)
        return evidence

    def correct(self,report,evidence,*,uri=None,schema=3):
        """Separate immutable correction, with its actual decision-time inputs."""
        evidence=self.bind(evidence);plan=self.plan
        result=self.evaluate(report,counts={name:evidence['counts'][name] for name in plan['inputs']},
            original_hits={name:evidence['hits'][name] for name in plan['rules']},score_set=evidence['score_set'],
            engine_complete=evidence['reason']!='engine-incomplete',uri=uri,schema=schema)
        return result|dict(engine_score=evidence['engine_score'],corrected_score=evidence['engine_score']+result['adjustment'],
            plan=plan,evidence=evidence)

    @staticmethod
    def _leaf(binding,report,*,schema):
        identifier=binding['id'];group=CATALOG[identifier].group
        # An explicitly disabled test has no hit, just like an inactive engine
        # rule. This is selection semantics, not an invented DNS negative.
        # Selected-but-failed/ineligible/skipped tests below remain unknown.
        # Old correction schemas retain their original decision-time result.
        if identifier not in report['selected'][group]:return 0 if schema>=3 else None
        outcomes=[]
        for check in report['checks']:
            if check['group']!=group:continue
            if check['reason'] is not None:
                outcomes.append(0 if check['reason']=='no-domains' and report['context']['domains_complete'] else None)
                continue
            item=next(row for row in check['observations'] if row['id']==identifier)
            if item['state']=='listed':
                key='categories' if 'categories' in binding else 'codes'
                outcomes.append(int(bool(set(item[key])&set(binding[key]))))
            elif item['state']=='not-listed':outcomes.append(0)
            else:outcomes.append(None)
        if 1 in outcomes:return 1
        if not outcomes or None in outcomes or group=='domain-blocklist' and not report['context']['domains_complete']:return None
        return 0

    def evaluate(self,report,*,counts,original_hits,score_set,engine_complete,uri=None,schema=3):
        """Return a separate correction; do not rewrite original engine evidence.

        counts are trusted non-RBL hit counts, original_hits the actually charged
        dependent metas. Partial engines cannot turn absent input into a miss.
        Pure provider wrappers are removed, since root already counts the group.
        """
        report=validate_report(report);plan=self.plan
        if (type(schema) is not int or schema not in (1,2,3) or
                type(score_set) is not int or not 0<=score_set<=3 or type(engine_complete) is not bool or
                not isinstance(counts,dict) or set(counts)!=set(plan['inputs']) or
                any(value is not None and (type(value) is not int or not 0<=value<=1000) for value in counts.values()) or
                not isinstance(original_hits,dict) or set(original_hits)!=set(plan['rules']) or
                any(type(value) is not int or value not in (0,1) for value in original_hits.values())):
            raise ClamShieldError('Invalid trusted RBL meta hit evidence')
        values={name:count if engine_complete else None for name,count in counts.items()}
        if self.uri_inputs:
            from .rbl_uri_rules import UriRules,validate_result
            uri=validate_result(uri);self.bind_uri(UriRules(uri['plan']))
            if (uri['revision']!=report['revision'] or uri['score_set']!=score_set or uri.get('required')!=self.uri_inputs or
                    uri['enabled']!=('spamhaus-zen' in report['selected']['ip-blocklist'])):
                raise ClamShieldError('URI meta evidence does not match the decision context')
            rows={row['name']:row for row in uri['rules']}
            values.update({name:0 if schema>=3 and (not uri['enabled'] or rows[name]['reason']=='disabled') else
                None if rows[name]['reason'] is not None or not uri['enabled'] or rows[name]['truth'] is None else
                int(rows[name]['truth']) for name in self.uri_inputs})
        values.update({name:self._leaf(binding,report,schema=schema) for name,binding in plan['leaves'].items() if 'uri' not in binding})
        results=[]
        for name in plan['order']:
            rule=plan['rules'][name];truth=self._expressions[name].truth(values)
            values[name]=None if truth is None else int(truth)
            before=original_hits[name]*rule['scores'][score_set]
            after=rule['scores'][score_set] if truth is True and rule['kind']=='mixed' else 0
            results.append(dict(name=name,kind=rule['kind'],truth=truth,before=before,after=after))
        wrapper=None
        if self.uri_inputs:
            candidates=[row for row in results if row['kind']=='uri-signal' and row['truth'] is True]
            winner=max(candidates,key=lambda row:plan['rules'][row['name']]['scores'][score_set],default=None)
            maximum=plan['rules'][winner['name']]['scores'][score_set] if winner else 0
            if winner:winner['after']=max(0,maximum-uri['score'])
            wrapper=dict(plan_sha256=uri['plan_sha256'],base_score=uri['score'],wrapper_score=maximum,score=max(uri['score'],maximum))
        # Pure category wrappers always contribute zero here: root already
        # scored that group once. Their unqueried truth remains unknown
        # in evidence, but does not make an otherwise complete correction fail.
        # Mixed dependents still receive None and cannot manufacture absence
        # points. URI wrappers still need truth for their max-once calculation.
        # Schema1/2 retain the old decision-time semantics for saved records.
        required=[row for row in results if schema==1 or row['kind']!='category-signal']
        result=dict(schema=schema,plan_sha256=self.digest,score_set=score_set,
            complete=engine_complete and report['complete'] and (not self.uri_inputs or uri['complete']) and all(row['truth'] is not None for row in required),
            adjustment=math.fsum(row['after']-row['before'] for row in results),rules=deepcopy(results))
        if wrapper is not None:result['uri']=wrapper
        return result


def validate_correction(value,report,*,uri=None):
    """Validate stored decision-time math without consulting today's settings."""
    if not isinstance(value,dict) or 'plan' not in value or 'evidence' not in value:
        raise ClamShieldError('Invalid frozen RBL correction')
    plan=Replay.from_plan(value['plan']);expected=plan.correct(report,value['evidence'],uri=uri,schema=value.get('schema'))
    try:
        actual=json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)
        correct=json.dumps(expected,sort_keys=True,separators=(',',':'),allow_nan=False)
    except (ValueError,TypeError,RecursionError):raise ClamShieldError('Invalid frozen RBL correction data') from None
    if len(actual)>524288 or actual!=correct:raise ClamShieldError('RBL correction contradicts its frozen inputs')
    return deepcopy(expected)
