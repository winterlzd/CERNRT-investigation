"""Extract host-scoped data from disposable NetLogs. Keep only selected fields."""
import hashlib,json,ssl,re,sys,collections,urllib.parse as u
from pathlib import Path

base=Path(__file__).resolve().parent
work=Path(sys.argv[1]);sites=json.loads((base/'list.json').read_text())
sha=lambda b:hashlib.sha256(b).hexdigest()
def trim(s):
    z=u.urlsplit(s);return z.hostname or ''
def dump(path,rows):
    with (base/path).open('w') as f:
        for r in rows:print(json.dumps(r,ensure_ascii=False),file=f)

def run(name):
    obs=list(map(json.loads,(work/(name+'-obs.jsonl')).open()));hosts={trim(v) for v in sites.values()}|{'doh.scholar.work','www.so.com','s.360.cn','dd.browser.360.cn'}
    for r in obs:
        hosts.update(trim(d['url']) for d in r['docs'])
    raw=(work/(name+'.json')).read_bytes();data=json.loads(raw);c=data['constants'];types={v:k for k,v in c['logEventTypes'].items()};offset=int(c['timeTickOffset']);origins=collections.Counter();out=[];jobs=[];last={};related=[];ids=set();t0=min(x['start'] for x in obs)
    owners={};errmap={v:k for k,v in c['netError'].items()}
    for ev in data['events']:
        k=types[ev['type']];i=ev['source']['id'];a=ev.get('params',{});ms=int(ev['time'])+offset-t0
        rec=dict(ms=ms,id=i,event=k)
        if k=='URL_REQUEST_START_JOB' and a.get('url'):
            s=a.get('url','');z=u.urlsplit(s);last.pop(i,None)
            owners[i]=z.hostname
            if z.hostname not in hosts:continue
            path=z.path if z.path in [u.urlsplit(v).path for v in sites.values()] or z.path in ['/brw','/so/srp.gif','/sorry/index','/static/a/861.9455.gif','/dns-query'] else '[other]'
            if path=='[other]' and z.hostname!='scholar.edu.cn':continue
            row=dict(id=i,ms=ms,host=z.hostname,path=path,method=a.get('method'));last[i]=row;jobs.append(row)
        if k.startswith('HTTP_TRANSACTION_') and 'SEND_REQUEST_HEADERS' in k:
            if i in last:
                row=last[i];row['sent']=ms
                for h in a.get('headers',[]):
                    if h.lower().startswith('referer: '):row['referer_host']=trim(h.split(' ',1)[1])
                if row['path'].endswith('861.9455.gif'):origins[row.get('referer_host','?')]+=1
            fields=[a.get('line','')]+a.get('headers',[])
            for h in fields:
                decoded=u.unquote(u.unquote(h));
                if any(w in decoded for w in ['六四事件','图论']):
                    related.append(dict(id=i,ms=ms,field=h.split(' ',1)[0],match='六四事件' if '六四事件' in decoded else '图论',host=owners.get(i)))
        if k=='HTTP_TRANSACTION_READ_RESPONSE_HEADERS' and i in last:last[i].update(status=a['headers'][0][:45],response_ms=ms)
        if i in last and a.get('net_error'):last[i]['error']=errmap.get(a['net_error'],a['net_error'])
        if k=='HOST_RESOLVER_DNS_TASK_EXTRACTION_RESULTS':
            for item in a.get('results',[]):
                host=item.get('domain_name');
                if host in hosts:out.append(dict(**rec,host=host,q=item.get('query_type'),ips=[t['address'] for t in item.get('endpoints',[])],error=item.get('error')))
        if k=='DNS_TRANSACTION' and a.get('hostname') in hosts:out.append(dict(**rec,host=a['hostname'],q=a.get('query_type')))
        if k in ['TCP_CONNECT','TCP_CONNECT_ATTEMPT','SSL_CONNECT','PROXY_RESOLUTION_SERVICE_RESOLVED_PROXY_LIST'] and a:
            fields={v:a[v] for v in ['address','remote_address','net_error','version','proxy_info','proxy_chain'] if v in a}
            if fields:out.append(dict(**rec,**fields))
        if k=='CERT_VERIFIER_JOB':
            if a.get('host') in hosts:ids.add(i);out.append(dict(**rec,host=a['host']))
            if i in ids and 'cert_status' in a:out.append(dict(**rec,status=a['cert_status'],additional=a.get('is_issued_by_additional_trust_anchor'),known=a.get('is_issued_by_known_root'),chain=[sha(ssl.PEM_cert_to_DER_cert(v)) for v in a.get('verified_cert',{}).get('certificates',[])]))
    dump(name+'-network.jsonl',out);dump(name+'-requests.jsonl',jobs)
    (base/(name+'-summary.json')).write_text(json.dumps(dict(raw_sha256=sha(raw),events=len(data['events']),first_action_ms=t0,origins=origins,matched_headers=related,mode=c.get('logCaptureMode')),ensure_ascii=False,indent=2))
    print(name,len(obs),len(out),len(jobs),len(related))
    for r in obs:
        r['start']-=t0
        text=r.pop('text',None) or '';r['body_sample_sha256']=sha(text.encode());r['excerpt']=' '.join(text.split())[:200];
        if r['key']=='portal':r['excerpt']=re.sub(r'\d{4}-\d\d-\d\d \d\d:\d\d:\d\d','[clock]', ' '.join(text.split()))[:1250]
        if r['key'].startswith('wiki-'):r['excerpt']=' '.join(text.split())[:400]
        if (r.get('title') or '').startswith('https://'):r['title']=r['title'].split('?')[0]
        for x in ['actual','title','excerpt']:
            if r.get(x):r[x]=re.sub(r'[a-zA-Z0-9_-]{55,}','[redacted]',r[x])
    dump(name+'-documents.jsonl',obs)

for name in sys.argv[2:]:run(name)
