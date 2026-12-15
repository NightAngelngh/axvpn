// Run with node tests/web_test.cjs. No browser dependencies or private data.
'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert'),path=require('path');
class N{
 constructor(tag){this.tagName=tag;this.children=[];this.attrs={};this.hidden=false;this.isConnected=true;this.value='';this.parentNode=null;this.className='';this.textContent=''}
 append(...nodes){for(const n of nodes){n.remove();n.parentNode=this;this.children.push(n)}}
 replaceChildren(...nodes){for(const n of this.children)n.parentNode=null;this.children=[];this.append(...nodes)}
 setAttribute(k,v){this.attrs[k]=v}
 remove(){if(this.parentNode){const siblings=this.parentNode.children;siblings.splice(siblings.indexOf(this),1);this.parentNode=null}}
 after(n){const p=this.parentNode;n.remove();n.parentNode=p;p.children.splice(p.children.indexOf(this)+1,0,n)}
 replaceWith(n){const p=this.parentNode;const i=p.children.indexOf(this);n.remove();n.parentNode=p;p.children[i]=n;this.parentNode=null}
 get nextElementSibling(){if(!this.parentNode)return null;return this.parentNode.children[this.parentNode.children.indexOf(this)+1]||null}
 matches(selector){return selector.startsWith('.')?this.className.split(' ').includes(selector.slice(1)):this.tagName===selector}
 querySelectorAll(selector){return this.children.flatMap(n=>[...(n.matches(selector)?[n]:[]),...n.querySelectorAll(selector)])}
 querySelector(selector){return this.querySelectorAll(selector)[0]||null}
 focus(){document.activeElement=this}
}
const nodes=new Map(),intervals=[],listeners={},requests=[],store={},timers=new Map();let timerID=0;
const document={createElement:t=>new N(t),querySelector:s=>{if(!nodes.has(s))nodes.set(s,new N('div'));return nodes.get(s)},documentElement:{dataset:{}},activeElement:null,hidden:false,addEventListener:(k,v)=>listeners[k]=v};
const p=(id)=>({id,name:'Сервер '+id,protocol:'vless',host:'example.org',port:443,supported:true});
let response={sources:[{id:'source',name:'Демо',updated:'2026-12-09',profiles:[p('one'),p('two'),{...p('auto'),members:[p('child')]}]}],active:null,running:true,busy:false,checking:false,actualExit:'direct',failureMode:'block',channel:{state:'healthy'},csrf:'csrf',healthTarget:'https://example.org/'};
let inventorySignature='',healthSignature='';
function fixture(url){const omitHealth=(k,v)=>k==='health'?undefined:v;const next=JSON.stringify(response.sources,omitHealth);if(next!==inventorySignature){inventorySignature=next;response.revision=(response.revision||0)+1};const health={};function visit(ps){for(const p of ps){if(p.health)health[p.id]=p.health;if(p.members)visit(p.members)}};visit(response.sources.flatMap(s=>s.profiles));const hs=JSON.stringify(health);if(hs!==healthSignature){healthSignature=hs;response.healthRevision=(response.healthRevision||0)+1};if(url==='/api/state')return JSON.parse(JSON.stringify(response));if(url.startsWith('/api/status')){const out={...response,health};delete out.sources;return JSON.parse(JSON.stringify(out))}return {ok:true}}
const context={AbortController,document,localStorage:{getItem:k=>store[k]??null,setItem:(k,v)=>store[k]=v},setInterval:f=>intervals.push(f),setTimeout:(f,ms)=>{const id=++timerID;timers.set(id,{f,ms});return id},clearTimeout:id=>timers.delete(id),confirm:()=>true,fetch:async(url,options)=>{requests.push({url,options});return {ok:true,status:200,json:async()=>fixture(url)}}};
vm.createContext(context);vm.runInContext(fs.readFileSync(path.join(__dirname,'../web/app.js'),'utf8'),context);
async function flush(){await new Promise(setImmediate)}
(async()=>{
 await flush();assert.equal(document.documentElement.dataset.theme,'light');const originalFull=requests.filter(r=>r.url==='/api/state').length;await vm.runInContext('refresh()',context);assert.equal(requests.filter(r=>r.url==='/api/state').length,originalFull,'unchanged status downloaded full inventory');
 const root=nodes.get('#groups'),group=root.children[0],first=group.children[1],second=group.children[2],auto=group.children[3];
 assert.equal(auto.tagName,'details');assert(!auto.open);auto.open=true;auto.ontoggle();
 await vm.runInContext('refresh()',context);assert.strictEqual(root.children[0],group);assert.strictEqual(group.children[1],first);assert.strictEqual(group.children[2],second);assert.strictEqual(group.children[3],auto);assert(auto.open);
 response.sources[0].profiles[0].health={ok:true,httpsMs:50,tcpOk:true,tcpMs:12};await vm.runInContext('refresh()',context);assert.notStrictEqual(group.children[1],first);assert.strictEqual(group.children[2],second);assert.strictEqual(group.children[3],auto);
 response.active=p('one');response.failureMode='direct';response.channel={state:'direct'};await vm.runInContext('refresh()',context);assert.equal(nodes.get('#active-name').textContent,'Напрямую · без VPN');assert(nodes.get('#active-description').textContent.includes('Сервер one'));assert.equal(nodes.get('#failure-mode').value,'direct');
 response.checking=true;await vm.runInContext('refresh()',context);assert.equal(nodes.get('#check-all').textContent,'Отменить');assert.equal(nodes.get('#direct').disabled,false);await nodes.get('#check-all').onclick();assert(requests.some(r=>r.url==='/api/cancel-check'));
 const expanded=group.children[3];expanded.open=true;expanded.ontoggle();const choose=expanded.children[0].children.at(-1).children.at(-1);await choose.onclick({stopPropagation(){},preventDefault(){}});assert.equal(JSON.parse(requests.filter(r=>r.url==='/api/select').at(-1).options.body).id,'auto');
 response.sources[0].profiles[0]={...p('hy2'),protocol:'hysteria2',health:{ok:false,tcpOk:false,error:'TLS/QUIC'}};await vm.runInContext('refresh()',context);
 const healthText=group.children[1].querySelector('.health').children.map(n=>n.textContent).join(' ');assert(healthText.includes('UDP/QUIC'));assert(!healthText.includes('TCP недоступен'));
 response.sources[0].profiles[0]={...p('ipv6-only'),health:{ok:false,code:'ipv6_unavailable',tcpOk:false,error:'Нет IPv6: отсутствует маршрут'}};await vm.runInContext('refresh()',context);
 assert.equal(group.children[1].querySelector('.health').children[0].textContent,'Нет IPv6');assert(!group.children[1].querySelector('.health').children.some(n=>n.textContent==='TCP недоступен'));
 response.sources[0].profiles[0].health={ok:false,tcpOk:false,error:'Тайм-аут'};await vm.runInContext('refresh()',context);assert.equal(group.children[1].querySelector('.health').children[0].textContent,'HTTPS не прошёл','ordinary timeout mislabeled as missing IPv6');
 const originalFetch=context.fetch;context.fetch=(url,options)=>new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(Error('aborted')),{once:true}));
 const hungRefresh=vm.runInContext('refresh()',context);await flush();const pending=[...timers.values()].find(t=>t.ms===15000);assert(pending,'missing request deadline');pending.f();await hungRefresh;assert(nodes.get('#connection-warning').textContent.includes('вовремя'));
 context.fetch=originalFetch;const beforeRetry=requests.length;await vm.runInContext('refresh()',context);assert.equal(requests.length,beforeRetry+1,'stalled request kept refresh locked');assert(![...timers.values()].some(t=>t.ms===15000),'request deadline was not cleared');
 context.fetch=async()=>({ok:false,status:401,json:async()=>({error:'Войдите в панель'})});await vm.runInContext('refresh()',context);assert(nodes.get('#connection-warning').hidden,'authentication expiry was shown as network loss');assert.equal(document.documentElement.dataset.offline,'false');context.fetch=originalFetch;await vm.runInContext('refresh()',context);
 document.hidden=true;await flush();const count=requests.length;for(const f of intervals)f();await flush();assert.equal(requests.length,count,'hidden page kept polling');
 console.log('PASS: keyed DOM keeps untouched rows and disclosure; explicit direct fallback; cancel keeps selection available; auto selection ID; two themes; hidden polling paused; stalled refresh times out and recovers');
})().catch(e=>{console.error(e);process.exitCode=1});

