"""Frozen mixed-rule replay from one root decision and trusted engine evidence.

Internal migration component only: this does not collect hit evidence, activate
services or authorize an SMTP reject. Callers must bind evidence to the same
message, engine configuration and plan before using an adjustment.
"""
from copy import deepcopy
import hashlib
import json
import math

from .errors import ClamShieldError
from .rbl_catalog import CATALOG
from .rbl_decision import validate_report
from .rbl_inventory import CODES,identify,meta_inventory,origins,summarize
from .rbl_meta import Expression,NAME


class Replay:
    def __init__(self,catalog):
        inventory=summarize(catalog)
        leaves,expressions,pure=meta_inventory(catalog)
        managed={row['name'] for row,zone,*_ in origins(catalog) if identify(zone)}
        affected=set(inventory['dependent_rules'])
        if affected-set(expressions):raise ClamShieldError('Unsupported dependent RBL expressions need review')
        needed=set().union(*(expressions[name].names for name in affected))&managed
        if needed-set(leaves):raise ClamShieldError('Unmapped RBL meta inputs need migration review')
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
                kind='category-signal' if name in pure else 'mixed')
        bindings={}
        for name,(identifier,predicate) in leaves.items():
            categories={category:[bool(predicate(code)) for code in codes] for category,codes in CODES[identifier].items()}
            if all(all(values) or not any(values) for values in categories.values()):
                bindings[name]=dict(id=identifier,categories=sorted(category for category,values in categories.items() if all(values)))
            else:
                bindings[name]=dict(id=identifier,codes=sorted({code for codes in CODES[identifier].values() for code in codes if predicate(code)}))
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
        for binding in leaves.values():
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
        ordered=[];pending=set(rules);pure={}
        while pending:
            ready=sorted(name for name in pending if not expressions[name].names&pending)
            if not ready:raise ClamShieldError('Cyclic frozen RBL dependencies')
            for name in ready:
                expression=expressions[name]
                if expression.names and all(item in leaves or item in pure for item in expression.names):
                    identifiers={leaves[item]['id'] if item in leaves else pure[item] for item in expression.names}
                    if len(identifiers)==1 and expression.truth(dict.fromkeys(expression.names,0)) is False:pure[name]=identifiers.pop()
                if rules[name]['kind']!=('category-signal' if name in pure else 'mixed'):
                    raise ClamShieldError('Frozen RBL rule kind contradicts its dependencies')
            ordered.extend(ready);pending.difference_update(ready)
        if plan['order']!=ordered:raise ClamShieldError('Invalid frozen RBL evaluation order')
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

    def bind(self,evidence):
        """The caller authenticates the service/producer/message envelope."""
        from .rbl_meta_evidence import validate
        evidence=validate(evidence);plan=self.plan
        if (self.digest not in evidence['plans'] or evidence['reason'] in ('invalid-runtime','evidence-limit') or
                not set(plan['inputs'])<=set(evidence['counts']) or not set(plan['rules'])<=set(evidence['weights'])):
            raise ClamShieldError('RBL replay evidence does not match the frozen plan')
        for name,rule in plan['rules'].items():
            if evidence['weights'][name]!=rule['scores'][evidence['score_set']]:
                raise ClamShieldError('RBL replay engine weight changed')
        return evidence

    def correct(self,report,evidence):
        """Separate immutable correction, with its actual decision-time inputs."""
        evidence=self.bind(evidence);plan=self.plan
        result=self.evaluate(report,counts={name:evidence['counts'][name] for name in plan['inputs']},
            original_hits={name:evidence['hits'][name] for name in plan['rules']},score_set=evidence['score_set'],
            engine_complete=evidence['reason']!='engine-incomplete')
        return result|dict(engine_score=evidence['engine_score'],corrected_score=evidence['engine_score']+result['adjustment'],
            plan=plan,evidence=evidence)

    @staticmethod
    def _leaf(binding,report):
        identifier=binding['id'];group=CATALOG[identifier].group
        if identifier not in report['selected'][group]:return None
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

    def evaluate(self,report,*,counts,original_hits,score_set,engine_complete):
        """Return a separate correction; do not rewrite original engine evidence.

        counts are trusted non-RBL hit counts, original_hits the actually charged
        dependent metas. Partial engines cannot turn absent input into a miss.
        Pure provider wrappers are removed, since root already counts the group.
        """
        report=validate_report(report);plan=self.plan
        if (type(score_set) is not int or not 0<=score_set<=3 or type(engine_complete) is not bool or
                not isinstance(counts,dict) or set(counts)!=set(plan['inputs']) or
                any(value is not None and (type(value) is not int or not 0<=value<=1000) for value in counts.values()) or
                not isinstance(original_hits,dict) or set(original_hits)!=set(plan['rules']) or
                any(type(value) is not int or value not in (0,1) for value in original_hits.values())):
            raise ClamShieldError('Invalid trusted RBL meta hit evidence')
        values={name:count if engine_complete else None for name,count in counts.items()}
        values.update({name:self._leaf(binding,report) for name,binding in plan['leaves'].items()})
        results=[]
        for name in plan['order']:
            rule=plan['rules'][name];truth=self._expressions[name].truth(values)
            values[name]=None if truth is None else int(truth)
            before=original_hits[name]*rule['scores'][score_set]
            after=rule['scores'][score_set] if truth is True and rule['kind']=='mixed' else 0
            results.append(dict(name=name,kind=rule['kind'],truth=truth,before=before,after=after))
        return dict(schema=1,plan_sha256=self.digest,score_set=score_set,
            complete=engine_complete and report['complete'] and all(row['truth'] is not None for row in results),
            adjustment=math.fsum(row['after']-row['before'] for row in results),rules=deepcopy(results))


def validate_correction(value,report):
    """Validate stored decision-time math without consulting today's settings."""
    if not isinstance(value,dict) or 'plan' not in value or 'evidence' not in value:
        raise ClamShieldError('Invalid frozen RBL correction')
    plan=Replay.from_plan(value['plan']);expected=plan.correct(report,value['evidence'])
    try:
        actual=json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False)
        correct=json.dumps(expected,sort_keys=True,separators=(',',':'),allow_nan=False)
    except (ValueError,TypeError,RecursionError):raise ClamShieldError('Invalid frozen RBL correction data') from None
    if len(actual)>524288 or actual!=correct:raise ClamShieldError('RBL correction contradicts its frozen inputs')
    return deepcopy(expected)
