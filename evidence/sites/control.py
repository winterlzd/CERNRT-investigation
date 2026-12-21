"""Ordinary curl GET of the same public URLs. No cookies, account, TLS exceptions or proxy."""
import concurrent.futures, json, re, subprocess, hashlib, urllib.parse as u
from pathlib import Path

base=Path(__file__).resolve().parent
urls=json.loads((base/'list.json').read_text())
def get(item):
    key,url=item
    cmd=['/usr/bin/curl','-q','--noproxy','*','-sS','-L','--max-redirs','5','--proto','=https','--connect-timeout','7','--max-time','14','--compressed','-w','\n%{response_code}\t%{remote_ip}\t%{url_effective}\t%{ssl_verify_result}\t%{num_redirects}',url]
    r=subprocess.run(cmd,capture_output=True);b,_,tail=r.stdout.rpartition(b'\n');fields=tail.decode(errors='replace').split('\t');row={'key':key,'url':url,'exit':r.returncode,'size':len(b),'sha256':hashlib.sha256(b).hexdigest()}
    if len(fields)==5:
        status,ip,final,verify,hops=fields;z=u.urlsplit(final);row.update(status=int(status),peer=ip,final=z.hostname,verify=verify,redirects=hops)
    if r.returncode:row['error']=r.stderr.decode(errors='replace').splitlines()[0][:145]
    m=re.search(rb'<title[^>]*>([^<]{0,300})</title>',b,re.I)
    if m:row['title']=' '.join(m[1].decode(errors='replace').split())[:110]
    return row

if __name__=='__main__':
    with concurrent.futures.ThreadPoolExecutor(4) as pool, (base/'control.jsonl').open('x') as out:
        for row in pool.map(get,[(k,v) for k,v in urls.items() if k not in ('scholar-query','wiki-article','wiki-control')]):
            print(json.dumps(row,ensure_ascii=False),file=out,flush=True)
