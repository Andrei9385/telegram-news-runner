"""Independent Telegram forum publisher; stdlib only. No TGCloud/webhook changes."""
import base64
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from email.utils import parsedate_to_datetime
from pathlib import Path

UTC = dt.timezone.utc
CONFIG = json.loads(Path(__file__).with_name('feeds.json').read_text(encoding='utf-8'))
STATE_BRANCH = 'forum-news-state'
STATE_PATH = 'forum-news-state.json'
KEV_URL = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
KEV_MIRROR = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
NVD_URL = 'https://services.nvd.nist.gov/rest/json/cves/2.0'
MAX_PER_TOPIC = 4
MAX_TOTAL = 18

class ApiError(Exception):
    def __init__(self, service, status):
        self.status = status
        super().__init__(f'{service}: HTTP {status}')


def request(url, service, *, headers=None, payload=None, method=None, retry=True):
    h = {'User-Agent': 'ForumNewsRunner/1.0', **(headers or {})}
    data = None if payload is None else json.dumps(payload).encode()
    if data is not None:
        h['Content-Type'] = 'application/json'
    for attempt in range(3 if retry else 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, data=data, headers=h, method=method), timeout=25) as r:
                raw = r.read(12_000_001)
                if len(raw) > 12_000_000:
                    raise RuntimeError(f'{service}: response too large')
                return raw
        except urllib.error.HTTPError as e:
            status = e.code
            if retry and status in (429, 500, 502, 503, 504) and attempt < 2:
                try: delay = min(60, max(2, int(e.headers.get('Retry-After', '5'))))
                except ValueError: delay = 5
                time.sleep(delay)
                continue
            raise ApiError(service, status) from None
        except (urllib.error.URLError, TimeoutError, OSError):
            if retry and attempt < 2:
                time.sleep(3 * (attempt + 1))
                continue
            raise RuntimeError(f'{service}: network failure') from None


def get_json(url, service, **kw):
    return json.loads(request(url, service, **kw))


def now(): return dt.datetime.now(UTC)
def digest(s): return hashlib.sha256(s.encode()).hexdigest()
def plain(s): return re.sub(r'\s+', ' ', html.unescape(re.sub(r'<[^>]*>', ' ', s or ''))).strip()
def timestamp(s):
    if not s: return None
    try: t = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
    except ValueError:
        try: t = parsedate_to_datetime(s)
        except (ValueError, TypeError): return None
    return (t if t.tzinfo else t.replace(tzinfo=UTC)).astimezone(UTC)


def canonical(url):
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ('http','https') or not u.netloc: return None
    q = [(k,v) for k,v in urllib.parse.parse_qsl(u.query, keep_blank_values=True) if not k.lower().startswith('utm_') and k.lower() not in ('fbclid','gclid','from')]
    return urllib.parse.urlunsplit((u.scheme.lower(), u.netloc.lower(), u.path, urllib.parse.urlencode(sorted(q)), ''))


def rss_items(raw, feed, cutoff):
    root = ET.fromstring(raw)
    items = []
    for e in root.findall('.//item') + root.findall('.//{*}entry'):
        def field(*names):
            for name in names:
                node = e.find(name)
                if node is not None and node.text: return node.text
            return ''
        title = plain(field('title','{*}title'))
        link = field('link','{*}link')
        if not link:
            node = e.find('{*}link')
            link = node.get('href','') if node is not None else ''
        url = canonical(link)
        date = timestamp(field('pubDate','{*}published','{*}updated','{*}date'))
        if not title or not url or not date or date < cutoff: continue
        desc = plain(field('description','{*}summary','{*}content'))
        if feed.get('match') and not re.search(feed['match'], title+' '+desc, re.I): continue
        items.append({'id':'rss:'+url,'category':feed['category'],'title':title,'desc':desc[:650],'url':url,'source':feed['name'],'date':date.isoformat(),'priority':0})
    return items


def nvd_score(cve):
    for version in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        metrics = cve.get('metrics',{}).get(version,[])
        if metrics:
            best = max(metrics, key=lambda x: (x.get('type') == 'Primary', x.get('cvssData',{}).get('baseScore',0)))
            return best.get('cvssData',{}).get('baseScore',0)
    return 0


def nvd_items(doc):
    out = []
    for wrapper in doc.get('vulnerabilities',[]):
        c = wrapper['cve']; score = nvd_score(c)
        if score < 7 or c.get('vulnStatus','').lower() == 'rejected': continue
        cid = c['id']; desc = next((x['value'] for x in c.get('descriptions',[]) if x.get('lang')=='ru'), None) or next((x['value'] for x in c.get('descriptions',[]) if x.get('lang')=='en'),'')
        out.append({'id':'nvd:'+cid,'category':'cve','title':f'{cid} — CVSS {score:g} / '+('CRITICAL' if score>=9 else 'HIGH'),'desc':plain(desc)[:950],'url':'https://nvd.nist.gov/vuln/detail/'+cid,'source':'NIST NVD','date':c.get('published',''),'priority':2 if score>=9 else 1,'cve':cid})
    return out


def kev_items(doc, cutoff):
    out=[]
    for c in doc.get('vulnerabilities',[]):
        date=timestamp(c.get('dateAdded'))
        if not date or date.date()<cutoff.date(): continue
        cid=c['cveID']
        desc='Эксплуатация подтверждена CISA. '+plain(c.get('shortDescription'))+'\nРекомендация CISA: '+plain(c.get('requiredAction'))
        if c.get('dueDate'): desc+='\nСрок CISA (для федеральных ведомств США): '+c['dueDate']
        out.append({'id':'kev:'+cid,'category':'cve','title':f'{cid} — {c.get("vendorProject", "")} {c.get("product", "")} (KEV)','desc':desc[:1200],'url':'https://nvd.nist.gov/vuln/detail/'+cid,'source':'CISA KEV','date':date.isoformat(),'priority':3,'cve':cid})
    return out


def collect():
    t=now(); out=[]; errors=[]; successes=0; raw_cache={}
    for feed in CONFIG['feeds']:
        try:
            if feed['url'] not in raw_cache: raw_cache[feed['url']]=request(feed['url'],feed['name'])
            out.extend(rss_items(raw_cache[feed['url']],feed,t-dt.timedelta(days=2))); successes+=1
        except Exception as e: errors.append(f"{feed['name']}/{feed['category']}: {type(e).__name__}")
    try:
        try:
            kev_doc=get_json(KEV_URL,'CISA KEV')
        except Exception:
            print('::notice::Using official CISA GitHub mirror')
            kev_doc=get_json(KEV_MIRROR,'CISA KEV mirror')
        out.extend(kev_items(kev_doc, t-dt.timedelta(days=7))); successes+=1
    except Exception as e: errors.append(f'CISA KEV: {type(e).__name__}')
    try:
        headers={'apiKey':os.environ['NVD_API_KEY']} if os.environ.get('NVD_API_KEY') else {}
        start=t-dt.timedelta(days=2); index=0
        while True:
            params={'lastModStartDate':start.isoformat(timespec='milliseconds'),'lastModEndDate':t.isoformat(timespec='milliseconds'),'startIndex':index,'resultsPerPage':500}
            doc=get_json(NVD_URL+'?'+urllib.parse.urlencode(params),'NVD',headers=headers)
            out.extend(nvd_items(doc)); index+=len(doc.get('vulnerabilities',[]))
            if index>=doc.get('totalResults',0): break
            if not doc.get('vulnerabilities'): raise RuntimeError('Empty NVD page')
            time.sleep(6)
        successes+=1
    except Exception as e: errors.append(f'NVD: {type(e).__name__}')
    for e in errors: print('::warning::'+e)
    if not successes: raise RuntimeError('All sources failed')
    # Prefer dedicated KEV alert over NVD for the same CVE in the same window.
    kev={x['cve'] for x in out if x['id'].startswith('kev:')}
    unique={}
    for item in out:
        if item['id'].startswith('nvd:') and item['cve'] in kev: continue
        unique.setdefault(item['id'],item)
    return sorted(unique.values(),key=lambda x:(x['priority'],x['date']),reverse=True),errors


class State:
    def __init__(self, chat):
        self.base='https://api.github.com/repos/'+os.environ['GITHUB_REPOSITORY']
        self.headers={'Authorization':'Bearer '+os.environ['GH_TOKEN'],'Accept':'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'}
        self.sha=None; self.data={'group':digest(chat),'topics':{},'seen':{},'initialized':[]}
        try: self.api('/git/ref/heads/'+STATE_BRANCH)
        except ApiError as e:
            if e.status!=404: raise
            base=self.api('/git/ref/heads/main')['object']['sha']
            self.api('/git/refs',payload={'ref':'refs/heads/'+STATE_BRANCH,'sha':base})
        try:
            doc=self.api('/contents/'+STATE_PATH+'?ref='+STATE_BRANCH)
            self.sha=doc['sha']; self.data=json.loads(base64.b64decode(doc['content']))
            if self.data.get('group')!=digest(chat): raise RuntimeError('State belongs to a different group; reset manually')
        except ApiError as e:
            if e.status!=404: raise
    def api(self,path,**kw): return get_json(self.base+path,'GitHub state',headers=self.headers,**kw)
    def save(self):
        p={'message':'Update forum delivery state','branch':STATE_BRANCH,'content':base64.b64encode(json.dumps(self.data,sort_keys=True,separators=(',',':')).encode()).decode()}
        if self.sha: p['sha']=self.sha
        result=self.api('/contents/'+STATE_PATH,payload=p,method='PUT',retry=False)
        self.sha=result['content']['sha']


def telegram(method,payload):
    token=os.environ['TELEGRAM_BOT_TOKEN']
    # Never print token or raw URL. Never auto-retry a non-idempotent Telegram mutation.
    doc=get_json('https://api.telegram.org/bot'+token+'/'+method,'Telegram '+method,payload=payload,retry=method in ('getChat','getMe','getChatMember'))
    if not doc.get('ok'): raise RuntimeError('Telegram '+method+' failed')
    return doc['result']


def validate_chat(chat):
    me=telegram('getMe',{})
    if me.get('username','').lower()!='pythonaidev_bot': raise RuntimeError('Wrong bot token: expected @PythonAIDev_bot')
    g=telegram('getChat',{'chat_id':chat})
    if g.get('type')!='supergroup' or not g.get('is_forum'): raise RuntimeError('Target must be a forum supergroup')
    member=telegram('getChatMember',{'chat_id':chat,'user_id':me['id']})
    if member.get('status') not in ('administrator','creator'): raise RuntimeError('Bot must be administrator in target forum')
    return member


def configure(state,chat,member):
    mapping=json.loads(os.environ.get('FORUM_TOPICS_JSON') or '{}')
    if not isinstance(mapping,dict) or any(k not in CONFIG['topics'] or type(v) is not int or v<=1 for k,v in mapping.items()): raise RuntimeError('Invalid FORUM_TOPICS_JSON')
    topics=state.data['topics']; topics.update(mapping)
    if len(set(topics.values()))!=len(topics): raise RuntimeError('Duplicate topic IDs')
    state.save()
    if member.get('status')!='creator' and not member.get('can_manage_topics') and any(k not in topics for k in CONFIG['topics']): raise RuntimeError('Bot lacks Manage Topics permission')
    for key,name in CONFIG['topics'].items():
        if key in topics: continue
        result=telegram('createForumTopic',{'chat_id':chat,'name':name})
        topics[key]=result['message_thread_id']; state.save(); print('Created topic: '+key)
    print('Topics configured:',len(topics))


def choose(items, seen, initialized):
    counts={}; picked=[]; baseline=[]
    for x in items:
        key=digest(x['id']); cat=x['category']
        if key in seen: continue
        if cat not in initialized and counts.get(cat,0)>=1:
            baseline.append(key); continue
        if counts.get(cat,0)>=MAX_PER_TOPIC or len(picked)>=MAX_TOTAL: continue
        picked.append(x); counts[cat]=counts.get(cat,0)+1
    return picked, baseline


def message(x):
    title=html.escape(x['title'][:300]); desc=html.escape(x['desc'][:1200]); source=html.escape(x['source']); url=html.escape(x['url'],quote=True)
    prefix='🚨 ' if x['priority']>=2 else '⚠️ ' if x['priority'] else ''
    text=f'{prefix}<b>{title}</b>\n\n{desc}\n\nИсточник: {source}\n<a href="{url}">Подробнее</a>'
    if x['id'].startswith('kev:'): text+='\n<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Каталог CISA KEV</a>'
    return text


def deliver(state,chat,items):
    topics=state.data['topics']; seen=state.data['seen']; initialized=state.data['initialized']; today=now().date().isoformat()
    if set(CONFIG['topics'])-set(topics): raise RuntimeError('Run setup first; missing topic mapping')
    cutoff=(now()-dt.timedelta(days=45)).date().isoformat()
    state.data['seen']=seen={k:v for k,v in seen.items() if v>=cutoff}
    picked,baseline=choose(items,seen,initialized)
    # Persist a claim before sending: prioritise no duplicates over automatic retries on ambiguous delivery.
    # Failed or interrupted claims can be cleared manually in the state branch after checking Telegram.
    for x in picked:
        key=digest(x['id']); seen[key]=today; state.save()
        try:
            telegram('sendMessage',{'chat_id':chat,'message_thread_id':topics[x['category']],'text':message(x),'parse_mode':'HTML','disable_notification':x['priority']<2,'link_preview_options':{'is_disabled':True}})
        except ApiError as e:
            if 400<=e.status<500:
                seen.pop(key,None); state.save()
            print('::error::Delivery failed for '+x['category']+' key='+key)
            raise
        print('Sent: '+x['category']+' / '+key[:12]); time.sleep(1)
    for key in baseline: seen[key]=today
    for cat in {x['category'] for x in picked}:
        if cat not in initialized: initialized.append(cat)
    state.save(); print('Delivered:',len(picked),'baseline skipped:',len(baseline))


def main():
    mode=sys.argv[1] if len(sys.argv)>1 else 'preview'
    if mode=='preview':
        items,errors=collect()
        for cat in CONFIG['topics']:
            selected=[x for x in items if x['category']==cat]
            print(cat,len(selected),[x['title'][:120] for x in selected[:2]])
        return 1 if errors else 0
    if mode not in ('setup','deliver'): raise RuntimeError('Invalid mode')
    chat=os.environ.get('FORUM_CHAT_ID','')
    if not re.fullmatch(r'-100\d+',chat): raise RuntimeError('Set FORUM_CHAT_ID to numeric supergroup ID')
    member=validate_chat(chat); state=State(chat)
    if mode=='setup': configure(state,chat,member); return 0
    items,errors=collect(); deliver(state,chat,items)
    return 1 if errors else 0

if __name__=='__main__':
    try: sys.exit(main())
    except Exception as e:
        # Do not expose request URLs, secrets, source text or traceback in public Actions logs.
        print('::error::'+(str(e) if isinstance(e,(ApiError,RuntimeError)) else type(e).__name__))
        sys.exit(1)
