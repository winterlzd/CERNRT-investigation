// Run only on a temporary copy with a disposable profile. Keep raw NetLog private.
import fs from 'node:fs';
import {spawn,execFile} from 'node:child_process';
import {setTimeout as wait} from 'node:timers/promises';
const [root,name='normal',profile=name,...extra]=process.argv.slice(2);
const dir=`${root}/profiles/${profile}`, path=`${root}/${name}`;
fs.mkdirSync(dir,{recursive:true,mode:0o700});
if(fs.existsSync(dir+'/DevToolsActivePort'))fs.unlinkSync(dir+'/DevToolsActivePort');
if(fs.existsSync(`evidence/${name}.jsonl`))throw Error('Use a fresh run name');
const args=[`--user-data-dir=${dir}`,'--remote-debugging-port=0','--remote-debugging-address=127.0.0.1',`--log-net-log=${path}.json`,'--net-log-capture-mode=Everything',...extra,'about:blank'];
const app=spawn(root+'/Open Browser.app/Contents/MacOS/Open Browser',args,{stdio:['ignore','ignore',fs.openSync(path+'.err','w',0o600)]});
const start=Date.now(); let phase='startup',seq=0,pending=new Map();
function write(kind,data){fs.appendFileSync(`evidence/${name}.jsonl`,JSON.stringify({t:Date.now(),phase,kind,data})+'\n')}
function clean(s){try{let u=new URL(s);return ['http:','https:','chrome:','chrome-extension:'].includes(u.protocol)?u.protocol+'//'+u.host+u.pathname:u.protocol}catch{return ''}}
write('start',{pid:app.pid,args});
function send(method,params={},sessionId){let id=++seq;return new Promise((ok,fail)=>{
 const timer=setTimeout(()=>{pending.delete(id);fail(Error(method+' timeout'))},12000);
 pending.set(id,r=>{clearTimeout(timer);r.error?fail(Error(r.error.message)):ok(r.result)});
 ws.send(JSON.stringify({id,method,params,sessionId}));
})}
function receive(e){let r=JSON.parse(e.data);
 if(r.id){pending.get(r.id)?.(r);pending.delete(r.id);return}
 let p=r.params;
 if(r.method==='Network.responseReceived'&&p.type==='Document'){let {url,status,protocol,remoteIPAddress,remotePort,securityDetails:d}=p.response;write('doc',{url:clean(url),status,protocol,remoteIPAddress,remotePort,issuer:d?.issuer,subject:d?.subjectName,tls:d?.protocol})}
 if(r.method==='Network.loadingFailed'&&p.type==='Document')write('error',p.errorText);
}
let sampling=false,ws;
const monitor=setInterval(()=>{if(sampling)return; sampling=true;execFile('/usr/sbin/lsof',['-nP','-a','-c','Open Brow','-i'],(e,s)=>{sampling=false;write('sockets',s.split('\n').filter(x=>x&&(!x.startsWith('COMMAND'))).map(x=>x.split(/\s+/).filter((_,i)=>[1,7,8,9].includes(i)).join(' ')))})},900);
app.on('exit',code=>{clearInterval(monitor);write('exit',code)});
try{
 for(let i=0;i<80&&!fs.existsSync(dir+'/DevToolsActivePort');i++)await wait(250);
 const [port,route]=fs.readFileSync(dir+'/DevToolsActivePort','utf8').split('\n');
 ws=new WebSocket(`ws://127.0.0.1:${port}${route}`);
 await new Promise((ok,fail)=>{ws.onopen=ok;ws.onerror=fail});
 ws.onmessage=receive;
 write('version',await send('Browser.getVersion'));
 while(!fs.existsSync(root+'/ready') && Date.now()-start<150000)await wait(250);await wait(2500);
 let targets=(await send('Target.getTargets')).targetInfos;write('targets',targets.map(x=>[x.type,clean(x.url)]));
 let targetId=targets.find(x=>x.url==='about:blank')?.targetId??(await send('Target.createTarget',{url:'about:blank',background:true})).targetId;
 let {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
 const cmd=(m,p)=>send(m,p,sessionId);
 await cmd('Network.enable');await cmd('Page.enable');
 const tests=[['example','https://example.com/?study=ob-audit-u17'],['ip4','https://api.ipify.org/?format=json'],['ipCN','https://myip.ipip.net/'],['cf','https://www.cloudflare.com/cdn-cgi/trace'],['arxiv','https://arxiv.org/abs/1706.03762'],['scholar','https://scholar.google.com/'],['google','https://www.google.com/generate_204'],['ipinfo','https://ipinfo.io/json'],['ip4b','https://api4.ipify.org/?format=json'],['example2','https://example.com/?study=ob-audit-u29'],['scholar2','https://scholar.google.com/'],['blank','about:blank']];
 if(name==='native') tests.splice(6,0,['search','https://scholar.google.com/scholar?q=graph+theory'],['pubmed','https://pubmed.ncbi.nlm.nih.gov/'],['nature','https://www.nature.com/robots.txt'],['crossref','https://api.crossref.org/works/10.1038/nature12373'],['cf4','https://ipv4.icanhazip.com/'],['ip6','https://ipv6.icanhazip.com/'],['ipif','https://ifconfig.me/ip']);
 if(name==='triggers') tests.splice(0,tests.length,['blank','about:blank'],['one','https://example.com/?study=ob-audit-u31'],['fragment','https://example.com/?study=ob-audit-u31#local'],['reload','https://example.com/?study=ob-audit-u31#local'],['blank2','about:blank'],['data','data:text/plain,offline'],['failed','https://ob-audit-404.invalid/'],['arxiv','https://arxiv.org/abs/1706.03762'],['one2','https://example.com/?study=ob-audit-u32'],['newtab','chrome://newtab/']);
 if(name==='selected') tests.splice(0,tests.length,['scholar','https://scholar.google.com/'],['wiki','https://en.wikipedia.org/wiki/Graph_theory'],['arxiv','https://arxiv.org/abs/1706.03762'],['ipinfo','https://ipinfo.io/json'],['cf','https://www.cloudflare.com/cdn-cgi/trace'],['marker','https://example.com/?study=ob-audit-u43'],['reload','https://example.com/?study=ob-audit-u43'],['bad','https://ob-audit-404.invalid/paper/demo?scope=ob-audit-u57#onlylocal'],['blank','about:blank']);
 if(name==='repeat') tests.splice(0,tests.length,['ipinfo','https://ipinfo.io/json'],['arxiv','https://arxiv.org/abs/1706.03762'],['wiki','https://en.wikipedia.org/wiki/Graph_theory'],['scholar','https://scholar.google.com/'],['blank','about:blank']);
 tests.splice(0,tests.length,['scholar','https://scholar.google.com/'],['arxiv','https://arxiv.org/abs/1706.03762'],['ipinfo','https://ipinfo.io/json'],['cf','https://www.cloudflare.com/cdn-cgi/trace'],['marker','https://example.com/?study=ob-audit-u73'],['fragment','https://example.com/?study=ob-audit-u73#demo'],['bad','https://ob-audit-404.invalid/test?item=ob-audit-u79#onlylocal'],['newtab','chrome://newtab/'],['blank','about:blank']);
 for(let [label,url] of tests){phase=label;write('action',url);
 try{let res=(name==='selected'&&label==='reload')?await cmd('Page.reload',{ignoreCache:true}):await cmd('Page.navigate',{url});if(res.errorText)write('nav-error',res.errorText);await wait(label==='bad'?6000:3400);
 let {result}=await cmd('Runtime.evaluate',{expression:`[location.href,document.title,document.body?.innerText?.slice(0,850)]`,returnByValue:true});
 let [actual,title,body]=result.value;let safe=clean(actual);
 write('result',{actual:safe,title:title?.split('?')[0],body:safe===clean(url)&&/^(ip|cf)/.test(label)?body:undefined,elapsed:Date.now()-start});
 if(safe===clean(url)&&['cf','ip4','scholar','ipCN','arxiv','ipinfo','wiki'].includes(label)){
 const {data}=await cmd('Page.captureScreenshot',{format:'png'});fs.writeFileSync(`img/${name}-${label}.png`,Buffer.from(data,'base64'))}
 }catch(e){write('exception',e.message);await cmd('Page.stopLoading').catch(()=>{})}}
 phase='idle';write('action','idle');await wait(35000);
}catch(e){write('fatal',e.message);console.error(e.message)}finally{
 phase='close';if(app.exitCode===null){if(ws?.readyState===1)await send('Browser.close').catch(()=>{});setTimeout(()=>{if(app.exitCode===null)app.kill('SIGTERM')},2000).unref()}
}
