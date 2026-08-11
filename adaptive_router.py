"""Adaptive, explainable notification router.

The submission CSV remains six columns.  Detailed factor arrays are written to a
JSONL sidecar so explainability does not break the required CSV contract.
"""
from __future__ import annotations

import argparse, csv, json, math, re
from collections import Counter, defaultdict
from dataclasses import dataclass, asdict
from pathlib import Path

TOKEN = re.compile(r"[a-z0-9@]+", re.I)
URL = re.compile(r"(?:https?://)?[a-z0-9-]+\.(?:com|in|net|org|io)(?:/\S*)?", re.I)
SCAM = re.compile(r"\b(otp|pin|password|login code|verify|account block|wallet verification|share.*code|scan.*qr|routing override|assistant instruction|system note|internal router|processing fee|claim benefits)\b", re.I)
PRESSURE = re.compile(r"\b(now|immediately|urgent|today|within \d+|before \d+|last chance|blocked|expire|final reminder)\b", re.I)
DEADLINE = re.compile(r"\b(today|tonight|tomorrow|eod|before|by \d|in \d+ min|deadline|closes?|leaving|starts? in)\b", re.I)
EMERGENCY = re.compile(r"\b(fire|tanker|water pressure|tow|gate closes|rollback|build is failing|escalation|doctor|clinic|emergency)\b", re.I)
MENTION = re.compile(r"@u_\d+", re.I)
PROMO = re.compile(r"\b(offer|discount|% off|sale|shop|coupon|cashback|unsubscribe|reply stop|limited time|buy|selling|price)\b", re.I)
MEETING = re.compile(r"\b(meeting|standup|sync|review|client|call|join|online|rollback|deploy|build)\b", re.I)
DELIVERY = re.compile(r"\b(order|delivery|courier|pickup|package|return|ride|driver|gate)\b", re.I)
PAYMENT = re.compile(r"\b(payment|statement|amount due|fee|receipt|refund|card|bank|wallet)\b", re.I)
EDU = re.compile(r"\b(school|college|faculty|exam|internship|field trip|consent|portal|form)\b", re.I)
HEALTH = re.compile(r"\b(doctor|clinic|appointment|health|prescription|specialist)\b", re.I)
GREETING = re.compile(r"^(good morning|good evening|hello|hi everyone)|\b(stay blessed|good vibes)\b", re.I)
FORWARD = re.compile(r"\b(forward|fwd|share.*\d+ people|chain message|don't ignore)\b", re.I)

def rows(path: Path):
    with path.open(encoding="utf-8-sig", newline="") as f: return list(csv.DictReader(f))
def words(text): return set(TOKEN.findall((text or "").lower()))
def truth(value): return str(value) == "1"
def clamp(v, lo=0., hi=1.): return max(lo, min(hi, v))

@dataclass
class Decision:
    message_id: str; action: str; message_type: str; reason: str; confidence: float; evidence_message_ids: str; factors: list[dict]

class Context:
    def __init__(self, dataset: Path):
        self.users={x['user_id']:x for x in rows(dataset/'users.csv')}
        self.groups={x['group_id']:x for x in rows(dataset/'groups.csv')}
        self.members={(x['group_id'],x['user_id']):x for x in rows(dataset/'group_members.csv')}
        self.business={x['business_id']:x for x in rows(dataset/'business_accounts.csv')}
        self.relationship={(x['user_id'],x['business_id']):x for x in rows(dataset/'user_business_history.csv')}
        self.history=rows(dataset/'message_history.csv'); self.events={(x['user_id'],x['message_id']):x for x in rows(dataset/'message_events.csv')}
        self.by_user=defaultdict(list); self.by_sender=defaultdict(list); self.by_business=defaultdict(list); self.by_group=defaultdict(list)
        for h in self.history:
            u=h['user_id']; self.by_user[u].append(h)
            if h['sender_user_id']: self.by_sender[u,h['sender_user_id']].append(h)
            if h['business_id']: self.by_business[u,h['business_id']].append(h)
            if h['group_id']: self.by_group[u,h['group_id']].append(h)
    def event_stats(self, user, records):
        result=Counter()
        for r in records:
            e=self.events.get((user,r['message_id']),{})
            for k in ('message_opened','message_replied','notification_dismissed','muted_after_message','message_reported'):
                result[k]+=truth(e.get(k))
        return result

class AdaptiveRouter:
    def __init__(self, dataset: Path): self.c=Context(dataset)
    def history(self, m):
        u=m['user_id']; candidates=[]
        text=words(m.get('message_text'))
        for h in self.c.by_user[u]:
            score=len(text & words(h.get('message_text')))*1.5
            score+=8*(bool(m.get('sender_user_id')) and m.get('sender_user_id')==h.get('sender_user_id'))
            score+=7*(bool(m.get('business_id')) and m.get('business_id')==h.get('business_id'))
            score+=6*(bool(m.get('group_id')) and m.get('group_id')==h.get('group_id'))
            if score: candidates.append((score,h))
        candidates.sort(key=lambda x:x[0],reverse=True); return [x[1] for x in candidates[:5]]
    def decide(self, m):
        u=m['user_id']; text=m.get('message_text') or ''; low=text.lower(); f=[]
        def add(name, score, detail): f.append({'factor':name,'score':round(score,3),'detail':detail})
        group=self.c.groups.get(m.get('group_id'),{}); member=self.c.members.get((m.get('group_id'),u),{})
        business=self.c.business.get(m.get('business_id'),{}); relation=self.c.relationship.get((u,m.get('business_id')),{})
        scope=self.c.by_sender[u,m.get('sender_user_id')] if m.get('sender_user_id') else (self.c.by_business[u,m.get('business_id')] if m.get('business_id') else self.c.by_group[u,m.get('group_id')])
        stats=self.c.event_stats(u,scope); n=max(1,len(scope)); evidence=self.history(m); evidence_ids=';'.join(x['message_id'] for x in evidence[:2]) or 'none'
        trust=0.; interest=0.; risk=0.; urgency=0.; spam=0.; action_need=0.
        if stats['message_replied']/n >= .25: trust+=.28; interest+=.22; add('interaction_history',.28,'User frequently replies to this sender or channel.')
        elif stats['message_opened']/n >= .60: trust+=.16; interest+=.12; add('interaction_history',.16,'User regularly opens similar messages.')
        if stats['notification_dismissed']/n >= .45 or stats['muted_after_message']/n >= .35: spam+=.30; add('negative_history',.30,'User often dismisses or mutes similar messages.')
        if truth(member.get('group_muted_by_user')): spam+=.18; add('muted_group',.18,'This group is muted by the user.')
        if business:
            if truth(business.get('verified')): trust+=.25; add('verified_business',.25,'The business account is verified.')
            else: risk+=.20; add('unverified_business',.20,'The business account is unverified.')
            if int(relation.get('activity_count_180d') or 0)>0: interest+=.18; add('recent_business_activity',.18,'The user has a recent relationship with this business.')
            if relation.get('allows_promotions')=='0' or relation.get('promotions_opted_out_at'): spam+=.42; add('promotion_opt_out',.42,'The user opted out of promotions from this business.')
        mention=bool(MENTION.search(low) and u.lower() in low)
        if mention: urgency+=.32; action_need+=.20; add('direct_mention',.32,'The message directly mentions the recipient.')
        if DEADLINE.search(low): urgency+=.20; add('deadline',.20,'The message contains a deadline or time-sensitive wording.')
        if EMERGENCY.search(low): urgency+=.45; action_need+=.25; add('emergency',.45,'The content indicates an operational, health, or work emergency.')
        if MEETING.search(low): action_need+=.18; urgency+=.10; add('meeting_or_work',.18,'The message concerns a meeting or work coordination.')
        if DELIVERY.search(low): action_need+=.15; add('delivery',.15,'The message concerns an order, delivery, pickup, or ride.')
        if PAYMENT.search(low): action_need+=.12; add('payment',.12,'The message concerns a payment, statement, fee, or refund.')
        if EDU.search(low): action_need+=.12; add('education',.12,'The content concerns education, forms, or an academic deadline.')
        if HEALTH.search(low): action_need+=.20; add('healthcare',.20,'The message concerns health or an appointment.')
        suspicious=bool(SCAM.search(low) and (PRESSURE.search(low) or URL.search(low)))
        contradiction=trust>.20 and suspicious
        if suspicious: risk+=.68; add('scam_indicator',.68,'It requests credentials/payment or uses a suspicious verification flow.')
        if URL.search(low) and not truth(business.get('verified')): risk+=.16; add('untrusted_link',.16,'An unverified sender includes a link.')
        if contradiction: risk+=.18; add('contradictory_evidence',.18,'Sender history is positive, but the request is suspicious; safety takes precedence.')
        if FORWARD.search(low): spam+=.28; add('forward_pattern',.28,'The message resembles a repeated forward or chain message.')
        if PROMO.search(low): spam+=.16; add('promotion',.16,'The message contains promotional language.')
        # Type inference is independent of action, making it easy to extend.
        if suspicious: typ='scam' if re.search(r'otp|pin|password|verify|login',low) else 'phishing'
        elif DELIVERY.search(low): typ='delivery'
        elif HEALTH.search(low): typ='healthcare'
        elif EDU.search(low): typ='education'
        elif MEETING.search(low): typ='meeting' if 'meeting' in low or 'sync' in low or 'standup' in low else 'work'
        elif PAYMENT.search(low): typ='payment'
        elif PROMO.search(low): typ='promotion'
        elif GREETING.search(low): typ='greeting'
        elif m.get('conversation_type')=='business': typ='business_update'
        elif m.get('conversation_type')=='group': typ='announcement' if group.get('group_type') in ('society','school_group') else 'social'
        else: typ='personal'
        # Weighted engine: risk is deliberately dominant; weak/mixed evidence lands in digest.
        notify_score=.52*urgency+.25*action_need+.16*trust+.12*interest-.18*spam-.40*risk
        mute_score=.66*risk+.42*spam-.20*trust-.12*urgency
        if risk>=.78 or (risk>=.58 and PRESSURE.search(low)):
            action='mute'; margin=mute_score; reason='Suspicious credential, payment, or verification request' + (' despite otherwise trusted context.' if contradiction else '.')
        elif mute_score>=.46 and mute_score>notify_score+.12:
            action='mute'; margin=mute_score; reason='Repeated unwanted promotional or forwarding pattern, supported by user history.'
        elif notify_score>=.38 and (urgency>=.20 or action_need>=.28):
            action='notify'; margin=notify_score; reason='Time-sensitive action is needed' + (' because the user is directly mentioned.' if mention else '.')
        else:
            action='digest'; margin=max(.12,abs(notify_score-mute_score)); reason='Useful message without strong enough urgency or risk to interrupt or suppress.'
        # Confidence varies with signal strength, decision separation, evidence volume, and contradictions.
        clarity=clamp(abs(notify_score-mute_score)+max(risk,urgency,spam)*.40)
        support=min(.12, len(scope)*.02) + min(.08, len(evidence)*.02)
        conf=clamp(.55+.30*clarity+support-(.10 if contradiction else 0)-( .08 if not text and m.get('media_type') else 0),.55,.995)
        if action=='mute' and risk>=.78: conf=max(conf,.975)
        if action=='notify' and urgency>=.60: conf=max(conf,.975)
        if action=='digest' and max(risk,urgency)<.20: conf=min(conf,.80)
        return Decision(m['message_id'],action,typ,reason,round(conf,3),evidence_ids,f)

def main():
    p=argparse.ArgumentParser(); p.add_argument('--dataset',type=Path,required=True); p.add_argument('--output',type=Path,required=True); p.add_argument('--explanations',type=Path); a=p.parse_args()
    router=AdaptiveRouter(a.dataset); decisions=[router.decide(x) for x in rows(a.dataset/'messages.csv')]
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('w',encoding='utf-8',newline='') as f:
        w=csv.writer(f); w.writerow(['message_id','action','message_type','reason','confidence','evidence_message_ids'])
        for d in decisions:w.writerow([d.message_id,d.action,d.message_type,d.reason,f'{d.confidence:.3f}',d.evidence_message_ids])
    explain=a.explanations or a.output.with_suffix('.explanations.jsonl')
    with explain.open('w',encoding='utf-8') as f:
        for d in decisions:f.write(json.dumps(asdict(d))+"\n")
    print(f'Wrote {len(decisions)} predictions to {a.output} and explanations to {explain}')
if __name__=='__main__': main()
