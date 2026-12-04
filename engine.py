"""Offline authentication log detection. All timestamps are UTC."""
import csv, io, ipaddress, hashlib
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

def parse(raw):
    reader = csv.DictReader(io.StringIO(raw.lstrip('\ufeff')))
    if not {'timestamp','username','ip','status'}.issubset(reader.fieldnames or []):
        raise ValueError('Required columns: timestamp,username,ip,status')
    rows=[]
    for n,r in enumerate(reader,2):
        try:
            t=datetime.fromisoformat(r['timestamp'].replace('Z','+00:00'))
            t=t.replace(tzinfo=timezone.utc) if t.tzinfo is None else t.astimezone(timezone.utc)
            u=r['username'].strip(); ip=str(ipaddress.ip_address(r['ip'].strip())); s=r['status'].strip().lower()
            if not u or s not in ('success','failed'): raise ValueError()
            rows.append(dict(timestamp=t,username=u,ip=ip,status=s))
        except (ValueError,AttributeError,TypeError): raise ValueError(f'Invalid data on CSV row {n}') from None
    return sorted(rows,key=lambda r:r['timestamp'])

def detect(rows, threshold=5, minutes=10):
    failures=defaultdict(deque); alerts=[]; active=set(); window=timedelta(minutes=minutes)
    for r in rows:
        key=(r['username'],r['ip']); q=failures[key]; t=r['timestamp']
        while q and t-q[0]>window: q.popleft()
        if len(q)<threshold: active.discard(key)
        def emit(rule,severity,count):
            ident=hashlib.sha256(repr((rule,key,t.isoformat(),threshold,minutes)).encode()).hexdigest()[:20]
            alerts.append(dict(id=ident,timestamp=t.isoformat(),username=key[0],ip=key[1],rule=rule,severity=severity,failures=count))
        if r['status']=='failed':
            q.append(t)
            if len(q)>=threshold and key not in active:
                emit('Repeated failed logins','Medium',len(q)); active.add(key)
        else:
            if len(q)>=threshold: emit('Success after repeated failures','High',len(q))
            q.clear(); active.discard(key)
    return alerts

def spray(rows, minutes=10, accounts=4):
    """Detect failures against distinct accounts from one source in a rolling window."""
    queues=defaultdict(deque); active=set(); alerts=[]
    for r in rows:
        if r['status']!='failed': continue
        ip=r['ip']; t=r['timestamp']; q=queues[ip]
        while q and t-q[0][0]>timedelta(minutes=minutes): q.popleft()
        if len({u for _,u in q})<accounts: active.discard(ip)
        q.append((t,r['username'])); names=sorted({u for _,u in q})
        if len(names)>=accounts and ip not in active:
            active.add(ip)
            ident=hashlib.sha256(repr(('spray',ip,t.isoformat(),minutes,accounts)).encode()).hexdigest()[:20]
            alerts.append(dict(id=ident,timestamp=t.isoformat(),username=', '.join(names),ip=ip,rule='Possible password spraying',severity='High',failures=len(q)))
    return alerts
