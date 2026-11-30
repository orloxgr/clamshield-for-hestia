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
            if any(type(value) not in (int,float) or not math.isfinite(value) or abs(value)>100 for value in weights):
                raise ClamShieldError('RBL replay weights need migration review')
            rules[name]=dict(expression=expressions[name].text,scores=weights,
                kind='category-signal' if name in pure else 'mixed')
        bindings={name:dict(id=identifier,codes=sorted({code for codes in CODES[identifier].values()
            for code in codes if predicate(code)})) for name,(identifier,predicate) in leaves.items()}
        plan=dict(schema=1,leaves=bindings,rules=rules,order=ordered,inputs=sorted(inputs))
        encoded=json.dumps(plan,sort_keys=True,separators=(',',':'),allow_nan=False)
        if len(encoded)>262144:raise ClamShieldError('RBL replay plan exceeds its limit')
        self._plan=encoded;self._expressions={name:expressions[name] for name in ordered}
        self.digest=hashlib.sha256(encoded.encode()).hexdigest()

    @property
    def plan(self):return json.loads(self._plan)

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
            if item['state']=='listed':outcomes.append(int(bool(set(item['codes'])&set(binding['codes']))))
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
