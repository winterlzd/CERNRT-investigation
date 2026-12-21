// Only a disposable application and profile. Store page observations in the private work folder first.
import fs from 'node:fs';
import {spawn} from 'node:child_process';
import {setTimeout as wait} from 'node:timers/promises';
const [root,name='sites',...keys]=process.argv.slice(2), list=JSON.parse(fs.readFileSync(new URL('./list.json',import.meta.url)));
const portal=new Map(),fields=[];
const sentData=new Map(),replyData=new Map();
function association(){
 const ids=[...replyData].filter(([key])=>key.path.endsWith('/identifyIP')).map(([,v])=>v.data).filter(Boolean);
 const tracking=[...sentData].filter(([key])=>key.path.endsWith('/trackingRecord'));
 return tracking.map(([key,t])=>({status:key.status,success:replyData.get(key)?.success===true,
  event:/^[a-zA-Z_]{1,30}$/.test(t.eventType)?t.eventType:'other',urlHost:clean(t.url).split('/')[2],
  matchedSchool:ids.some(j=>!!j.id&&j.id===t.schoolId),nameEqualsSchool:ids.some(j=>!!j.schoolName&&j.schoolName===t.name),
  orgLooksAcademic:/大学|学院|学校|高校|研究所/.test(t.name),ipMatchesIdentification:ids.some(j=>j.ipaddr===t.ipAddress||j.ipLocation?.ip===t.ipAddress),
  visitorPresent:!!t.visitorId,sameVisitorAsFirst:!!t.visitorId&&t.visitorId===tracking[0][1].visitorId,
  returnedSameVisitor:!!t.visitorId&&replyData.get(key)?.data?.visitorId===t.visitorId,returnedId:!!replyData.get(key)?.data?.id}));
}
function describe(v,prefix='',out={}){
 if(Array.isArray(v)){out[prefix]='array('+v.length+')';if(v.length)describe(v[0],prefix+'[]',out)}
 else if(v && typeof v==='object'){for(const [k,item] of Object.entries(v))if(/^[a-zA-Z_][\w-]{0,48}$/.test(k))describe(item,prefix?prefix+'.'+k:k,out)}
 else out[prefix]=v==null?'null':v===''?'empty':typeof v;
 return out;
}
function describeBody(raw){if(!raw)return {};try{return describe(JSON.parse(raw))}catch{return {'non-JSON':raw.length}}}
const dir=root+'/profiles/'+name,log=root+'/'+name+'.json',out=root+'/'+name+'-obs.jsonl';
if(!root.includes('ob-sites.')||fs.existsSync(log)||fs.existsSync(out)||fs.existsSync(dir+'/DevToolsActivePort'))throw Error('Use a fresh disposable folder');
fs.mkdirSync(dir,{recursive:true,mode:0o700});process.umask(0o077);
const app=spawn(root+'/Open Browser.app/Contents/MacOS/Open Browser',['--user-data-dir='+dir,'--remote-debugging-port=0','--remote-debugging-address=127.0.0.1','--log-net-log='+log,'--no-first-run','--no-default-browser-check','about:blank'],{stdio:['ignore','ignore',fs.openSync(root+'/'+name+'.err','w') ]});
let seq=0,ws;const sessions=new Map(),pending=new Map();
function save(row){fs.appendFileSync(out,JSON.stringify(row)+'\n')}
function clean(raw){try{let u=new URL(raw);return u.protocol+'//'+u.host+u.pathname.replace(/[\w%.-]{55,}/g,'~')}catch{return ''}}
function send(method,params={},sessionId,ms=13500){return new Promise((resolve,reject)=>{
 const id=++seq, timer=setTimeout(()=>{pending.delete(id);reject(Error(method+' timeout'))},ms);
 pending.set(id,r=>{clearTimeout(timer);r.error?reject(Error(r.error.message)):resolve(r.result)});
 ws.send(JSON.stringify({id,method,params,sessionId}));
})}
function response(r){return {url:clean(r.url),status:r.status,peer:r.remoteIPAddress,port:r.remotePort,issuer:r.securityDetails?.issuer,subject:r.securityDetails?.subjectName,tls:r.securityDetails?.protocol,proto:r.protocol,mime:r.mimeType,server:Object.entries(r.headers||{}).find(([k])=>k.toLowerCase()==='server')?.[1]?.slice(0,60)}}
function receive(e){const msg=JSON.parse(e.data);if(msg.id){pending.get(msg.id)?.(msg);pending.delete(msg.id);return}
 const r=sessions.get(msg.sessionId);if(!r)return;const p=msg.params;
 if(name==='portal'||name==='follow'){
  if(msg.method==='Network.requestWillBeSent'&&p.request.url.startsWith('https://scholar.edu.cn/api/')){
   let z=new URL(p.request.url);let rec={path:z.pathname,method:p.request.method,query:[...z.searchParams.keys()],header_names:Object.keys(p.request.headers),sent:describeBody(p.request.postData)};
   fields.push(rec);portal.set(p.requestId,rec);if(name==='follow'&&z.pathname.endsWith('/trackingRecord')){try{sentData.set(rec,JSON.parse(p.request.postData))}catch{}}
  }
  const v=portal.get(p.requestId);
  if(v&&msg.method==='Network.responseReceived')v.status=p.response.status;
  if(v&&msg.method==='Network.loadingFinished')send('Network.getResponseBody',{requestId:p.requestId},msg.sessionId).then(({body,base64Encoded})=>{let text=base64Encoded?Buffer.from(body,'base64').toString():body;v.returned=describeBody(text);if(name==='follow'&&/\/(identifyIP|trackingRecord)$/.test(v.path))replyData.set(v,JSON.parse(text))}).catch(()=>v.unavailable=true);
 }
 if(msg.method==='Network.requestWillBeSent'&&p.type==='Document'&&p.frameId===r.frame){r.request=p.requestId;if(p.redirectResponse)r.docs.push(response(p.redirectResponse))}
 if(msg.method==='Network.responseReceived'&&p.type==='Document'&&p.frameId===r.frame){r.docs.push(response(p.response));r.elapsed=Date.now()-r.start}
 if(msg.method==='Network.loadingFailed'&&p.requestId===r.request)r.error=p.errorText;
}
async function visit([key,url]){
 const {targetId}=await send('Target.createTarget',{url:'about:blank',background:true});
 const {sessionId}=await send('Target.attachToTarget',{targetId,flatten:true});
 const cmd=(m,p={},t)=>send(m,p,sessionId,t),r={key,url,docs:[]};sessions.set(sessionId,r);
 try{
  await cmd('Network.enable');await cmd('Page.enable');await cmd('Network.setCacheDisabled',{cacheDisabled:true});
  r.frame=(await cmd('Page.getFrameTree')).frameTree.frame.id;r.start=Date.now();
  const res=await cmd('Page.navigate',{url});if(res.errorText)r.error=res.errorText;
  await wait(r.error?200:key==='portal'?4700:name==='follow'?9000:2100);
  if(name==='follow'&&key==='portal'){await cmd('Page.reload',{ignoreCache:true});await wait(5500)}
  const info=async()=> (await cmd('Runtime.evaluate',{expression:`[location.href,document.title,document.body?.innerText?.slice(0,${key==='portal'?15000:750})]`,returnByValue:true},3000)).result.value;
  let a=await info();if(!a?.[2]&&!r.error){await wait(1600);a=await info()}
  r.actual=clean(a?.[0]);r.title=a?.[1];r.text=a?.[2];
  if(name.startsWith('wiki')||(!r.error&&(['portal','scholar-query','wiki-en','chatgpt','youtube','github','news','gemini','claude','wiki-zh'].includes(key)||/禁止|暂不|无权|blocked|受限|不支持|拒绝访问|未开通|暂未|不在.*范围/i.test(r.text||'')))){
   const snap=await cmd('Page.captureScreenshot',{format:'png'},4200);fs.writeFileSync(`${root}/${name}-${key}.png`,Buffer.from(snap.data,'base64'))}
 }catch(e){r.failure=e.message}finally{
  sessions.delete(sessionId);delete r.frame;delete r.request;save(r);await send('Target.closeTarget',{targetId}).catch(()=>{});
 }
}
try{
 for(let i=0;i<120&&!fs.existsSync(dir+'/DevToolsActivePort');i++)await wait(250);
 const [port,route]=fs.readFileSync(dir+'/DevToolsActivePort','utf8').split('\n');ws=new WebSocket(`ws://127.0.0.1:${port}${route}`);await new Promise((ok,fail)=>{ws.onopen=ok;ws.onerror=fail});ws.onmessage=receive;
 await wait(11000);const queue=Object.entries(list).filter(([key])=>keys.length?keys.includes(key):!['wiki-article','wiki-control'].includes(key));
 if(queue[0]?.[0]==='portal')await visit(queue.shift());
 async function worker(delay){await wait(delay);while(queue.length){await visit(queue.shift());await wait(950)}}
 if(name.startsWith('wiki'))await worker(0);else await Promise.all([worker(0),worker(1050),worker(2050)]);
}finally{if(name==='follow')fs.writeFileSync(root+'/association.json',JSON.stringify(association(),null,2));if(name==='portal')fs.writeFileSync(root+'/portal-fields.json',JSON.stringify(fields,null,2));if(ws?.readyState===1)await send('Browser.close').catch(()=>{});setTimeout(()=>{if(app.exitCode===null)app.kill('SIGTERM')},5000).unref()}
console.log('Finished',name,fs.readFileSync(out,'utf8').trim().split('\n').length);
