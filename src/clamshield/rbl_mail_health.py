"""Bounded, key-free server observations from retained decision-time evidence.

No DNS, settings writes or synthesized access verdicts. The sample is deliberately
limited to recently recorded decisions, with private message data never returned.
"""
import json
import math
import time

from .errors import AccessDenied,ClamShieldError
from .rbl_catalog import CATALOG
from .rbl_decision import validate_report
from .review import visible

MAX_ROWS=200
DETAIL_LIMIT=262144
BYTE_BUDGET=2*1024**2
TIME_BUDGET=.25


def summarize(report,identifier,observed,current_revision):
    group=CATALOG[identifier].group
    checks=[row for row in report['checks'] if row['group']==group]
    observations=[item for row in checks for item in row['observations'] if item['id']==identifier]
    counts={state:sum(row['state']==state for row in observations) for state in sorted({row['state'] for row in observations})}
    listed=any(row['state']=='listed' for row in observations)
    complete=bool(observations) and all(row['state'] in ('listed','not-listed') for row in observations)
    if group=='domain-blocklist':complete=complete and report['context']['domains_complete']
    if not observations:state='inapplicable'
    elif all(row['state']=='skipped-after-match' for row in observations):state='skipped-after-match'
    elif not complete:state='listed-incomplete' if listed else 'incomplete'
    else:state='listed' if listed else 'not-listed'
    scores=[item['score'] for item in observations]
    score=(min if group=='ip-reputation' else max)([0]+scores)
    return dict(state=state,observed=observed,revision=report['revision'],current=report['revision']==current_revision,
        complete=complete,queried=any(item['queried'] for item in observations),states=counts,score=score,
        categories=sorted({category for item in observations for category in item['categories']}),
        reasons=sorted({item['reason'] for item in observations if item['reason']}|
            {row['reason'] for row in checks if row['reason']}),
        evaluated=any(item['state']!='skipped-after-match' for item in observations))


class RblMailHealth:
    def __init__(self,store,hestia):self.store,self.hestia=store,hestia

    def authorize(self,context):
        live=self.hestia.authorize(context['actor'],context['owner'])
        if not live['admin'] or live['identity']!=context['identity']:raise AccessDenied('Administrator access required')

    def status(self,context,current_revision=None):
        self.authorize(context)
        lists={identifier:{} for identifier in CATALOG};used=scanned=rejected=oversized=0;limited=False
        deadline=time.monotonic()+TIME_BUDGET
        # Bound candidate rowids before the visibility predicate; clearing a very
        # large history must not cause an unbounded walk to older visible rows.
        sql=("SELECT r.created,length(CAST(r.detail AS BLOB)) AS bytes,CASE WHEN length(CAST(r.detail AS BLOB))<=? THEN r.detail END AS detail "
            "FROM mail_decisions r WHERE r.rowid IN (SELECT rowid FROM mail_decisions ORDER BY rowid DESC LIMIT ?) AND "+
            visible('email-decisions')+" ORDER BY r.rowid DESC")
        with self.store.connection() as db:
            for row in db.execute(sql,(DETAIL_LIMIT,MAX_ROWS+1)):
                if scanned>=MAX_ROWS or time.monotonic()>=deadline:limited=True;break
                scanned+=1
                if row['detail'] is None:oversized+=1;limited=True;continue
                if used+row['bytes']>BYTE_BUDGET:limited=True;break
                used+=row['bytes']
                try:
                    observed=row['created']
                    if type(observed) not in (int,float) or not math.isfinite(observed) or not 0<observed<=253402300799:raise ValueError()
                    detail=json.loads(row['detail'])
                    if not isinstance(detail,dict):raise ValueError()
                except (ValueError,TypeError,RecursionError):rejected+=1;continue
                native=detail.get('native_spamassassin')
                primary={'owned-spamd':'owned','native-spamd':'native'}.get(detail.get('rbl_subject_source'),'shared')
                reports=[(primary,detail.get('rbl')),('native',native.get('rbl') if isinstance(native,dict) else None)]
                for scope,value in reports:
                    if value is None:continue
                    try:report=validate_report(value)
                    except (ClamShieldError,ValueError,TypeError,KeyError,RecursionError):rejected+=1;continue
                    for identifiers in report['selected'].values():
                        for identifier in identifiers:
                            item=summarize(report,identifier,observed,current_revision)
                            entry=lists[identifier].setdefault(scope,{})
                            entry.setdefault('latest',item)
                            if item['evaluated']:entry.setdefault('evaluation',item)
        self.authorize(context)
        return dict(lists=lists,sample=dict(scope='recently-recorded-visible-decisions',rows=scanned,maximum_rows=MAX_ROWS,
            bytes=used,limited=limited,rejected=rejected,oversized=oversized))
