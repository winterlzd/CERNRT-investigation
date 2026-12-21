"""Rebuild per-navigation comparison and check the reported evidence locally."""
import csv,json,re,sys,urllib.parse as u
from pathlib import Path
from collections import Counter
base=Path(__file__).resolve().parent
def read(n):return json.loads((base/n).read_text())
def lines(n):return [json.loads(line) for line in (base/n).read_text().splitlines()]
urls=read('list.json');san=set(re.findall(r'DNS:([^,\s]+)',(base.parent/'leaf-details.txt').read_text()))
controls={x['key']:x for x in lines('control.jsonl')}
assert len(san)==849 and len(controls)==40
def oname(url):return u.urlsplit(url).hostname
def outcome(r,fail):
    docs=[x for x in r['docs'] if x['url'].startswith('https://')]
    if not docs:return fail or r.get('failure') or r.get('error') or '未取得响应'
    if 'app-unavailable-in-region' in docs[-1]['url']:return '地区限制'
    if docs[-1]['status']!=200:
        text=r.get('excerpt','')
        if '页面走丢了' in text:return '403 页面走丢了'
        if 'robot policy' in text:return '403 Wikimedia robot policy'
        if 'unusual traffic' in text:return '429 Google unusual traffic'
        return str(docs[-1]['status'])+' '+(r.get('title','') or '')[:42]
    if not r.get('excerpt'):return '200 未确认渲染'
    return '200 '+(r.get('title') or 'JSON')[:45]
best={};allrows=[];beacons=Counter()
for name in ['sites','retest','wiki','wiki2','portal','follow']:
    net=lines(name+'-network.jsonl');req=lines(name+'-requests.jsonl');docs=lines(name+'-documents.jsonl')
    beacons[name]=sum(1 for r in req if r['path'].endswith('/861.9455.gif') and 'sent' in r and ' 200' in r.get('status',''))
    for r in docs:
        key=r['key'];url=urls[key];assert url==r['url'];host=oname(url)
        ips=sorted({ip for n in net if n.get('host')==host for ip in n.get('ips',[])})
        matching=[v for v in req if v['host']==host and v['path']==u.urlsplit(url).path and v.get('method')=='GET'];error=next((v['error'] for v in matching if v.get('error')),None)
        result=outcome(r,error);real=[d for d in r['docs'] if d['url'].startswith('https://')];ctrl=controls.get(key,{})
        chain=' → '.join(str(x['status'])+' '+str(oname(x['url']))+' '+('Scholar' if x.get('issuer')=='Scholar Root CA v1' else x.get('issuer','?')) for x in real)
        record=[key,url,name,result,chain,' | '.join(ips),' | '.join(x.get('peer','') for x in real),host in san or '*.'+host.partition('.')[2] in san,ctrl.get('status',''),ctrl.get('exit',''),ctrl.get('title','')];allrows.append(record);best[key]=record
assert set(best)==set(urls) and len(urls)==43 and len({oname(x) for x in urls.values()})==40
assert sum(beacons.values())==42
assert len(read('association.json'))==2 and all(r['matchedSchool'] and r['nameEqualsSchool'] and r['returnedSameVisitor'] and r['success'] and r['sameVisitorAsFirst'] and r['ipMatchesIdentification'] and r['event']=='page_view' for r in read('association.json'))
wiki={r['id']:r for r in read('wiki-headers.json')};assert wiki[212]['sample']['content-length']=='5222' and 'server' not in wiki[212]['header_names'] and 'robot policy' in wiki[247]['status'] and wiki[247]['sample']['server']=='Varnish'
assert any(r[1]=='news.google.com' and 'Content-Length: 5222' in r[-1] for r in read('retest-headers.json'))
assert all('页面走丢了' in next(x for x in lines(run+'-documents.jsonl') if x['key']==key)['excerpt'] for run,key in [('wiki2','wiki-article'),('retest','news')])
assert all(best[k][6]=='205.164.50.208' for k in ('news','wiki-article','wiki-control'))
assert 'scholar.edu.cn' in best['youtube'][4] and '429' in best['scholar-query'][4]
assert len(lines('sites-documents.jsonl'))==41 and len(lines('retest-documents.jsonl'))==27
displayed={row[0] for row in allrows if row[3].startswith('200 ') and row[3]!='200 未确认渲染'}
assert len(displayed-{'youtube'})==26 and 'youtube' in displayed and len(set(urls)-displayed)==16
print('OK 26 target pages or product entries, 1 substituted portal, 16 without requested content')
print('OK 40 hostnames, 43 URLs,',len(allrows),'observations. 40 curl controls. Navigation counts',dict(beacons))
print('OK two portal views with matching school, IP and visitor fields. Wiki and News controls matched.')
if '--write' in sys.argv:
    with (base/'matrix.csv').open('w',newline='',encoding='utf-8-sig') as out:
        writer=csv.writer(out);writer.writerow(['项目','公开网址','轮次','页面或错误','状态、主机和签发者','本轮同名解析结果','文档对端','证书覆盖初始域名','直连curl状态','curl退出码','curl标题']);writer.writerows(sorted(allrows,key=lambda x:list(urls).index(x[0])))
else:
    with (base/'matrix.csv').open(encoding='utf-8-sig') as f:assert list(csv.reader(f))[1:]==[[str(a) for a in row] for row in sorted(allrows,key=lambda x:list(urls).index(x[0]))]
    print('OK comparison table matches saved observations')
