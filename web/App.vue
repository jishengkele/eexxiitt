<script setup lang="ts">
import {ref,computed} from 'vue'
import {watch} from 'vue'
import Pager from './Pager.vue'
const size=ref(20),exitSize=ref(20),exitPage=ref(1)
import Failover from './Failover.vue'
import Capabilities from './Capabilities.vue'
import Access from './Access.vue'
import Import from './Import.vue'
import {methods,validName,nameHelp,describeTrial} from './links'
const focus=ref(''),advanced=ref(false),page=ref(1),filter=ref('全部'),exitQuery=ref(''),kindFilter=ref('全部用途'),stateFilter=ref('全部状态'),detail=ref<any>(),trial=ref(''),hideGuide=ref(false)
const sections:any={'日常管理':['运行总览','落地出口','同步与授权','实例管理','分流管理'],'运行监控':['健康中心','出口负载','网络异常','流量统计'],'高级管理':['资源池','维护管理'],'系统':['操作记录','使用帮助']}
const help:Record<string,string>={
 '出口负载':'按实际转发的出口统计。默认仅监测，配置共享预算后才能启用公平调度。每条出口可以单独设置。',
 '运行总览':'先添加落地，再选择同步范围。用户在实例中输入 out 即可选择线路。退出管理面板不会停用后台服务。',
 '落地出口':'普通出口可给用户选择。分流专用只用于应用策略。管理员专用仅由管理员分配。替换沿用名称和策略引用，验证失败会保留旧线路。',
 '同步与授权':'一次设置即可让后续新实例继承。同步只开放选择权，不强制更换现有用户的出口。只读表示客户端已安装但尚未开放。',
 '实例管理':'勾选实例后可批量操作。继承使用全局设置，单独指定会覆盖继承，禁止切换仍保留原路由。先用同步与授权批量启用管理。',
 '分流管理':'例如让交易所走专线、社交应用走入口机。选择应用、范围和处理方式，加入草稿后预览再提交。仅对受管实例生效。',
 '健康中心':'检测会从各线路访问外部服务。HTTPS 反映实际出网，UDP DNS 和 IPv6 是独立能力。异常时先检查地址与节点凭据。',
 '网络异常':'额外网卡默认仅隔离落地，主网卡身份异常则阻断主动出网。重装后先核对 IDC 地址，再按需恢复入口直连或复核解除。',
 '流量统计':'按时间范围核对实例或出口用量。应用、实例和出口是不同统计维度，不能叠加作为计费依据。',
 '资源池':'把多条同类出口分组，按余量或权重分配。容量 20 表示最多 20 台，预留名额仅用于应急。0 表示不限。',
 '维护管理':'暂停新增会保留已有连接。迁移会影响正在使用的实例，先预览，核对备用线路可用性后再确认。',
 '操作记录':'查看管理员与用户的历史操作。失败记录请结合宿主机 shliiexit → 12 查看日志。',
 '使用帮助':'从下方选择任务。日常管理足够完成基础部署，需要独立 DNS、严格策略、备用线路等时再切换到高级管理。'}
const activity=ref<any>({recent:[],pending:[]})
const activityRows=computed(()=>[...activity.value.pending.map((r:any)=>({id:r.id,at:r.at,data:r,kind:'当前汇总'})),...activity.value.recent])
const guestName=(id:string)=>status.value?.instances?.find((x:any)=>x.id===id)?.name||id
async function readActivity(){try{activity.value=await api('activity')}catch(e:any){msg.value=e.message}}
function budgetLabel(e:any){
 const l=status.value.load?.lines?.[e.name]
 const p=status.value.protection?.exits?.[e.name]||status.value.protection?.default
 if(e.mbps||e.down_mbps)return '原上限 ↑'+(e.mbps||'不限')+' ↓'+(e.down_mbps||'不限')
 if(l?.error)return '整形未确认，查看详情'
 if(!l||l.mode!==(p?.mode||'monitor')||((p?.up||p?.down)&&(!l.budget||(!l.level&&(p.up!==l.budget[0]||p.down!==l.budget[1])))))return '等待核验'
 return l.budget?'实际 ↑'+(l.budget[0]||'不限')+' ↓'+(l.budget[1]||'不限')+(l.level>1?' · 保护中':''):l.mode==='off'?'关闭':'不限速 · 仅监测'
}
function go(t:string,n=''){if(t==='操作记录')readActivity();focus.value=n;if(t==='资源池'||t==='维护管理')advanced.value=true;tab.value=t;msg.value='';detail.value=null;window.scrollTo(0,0)}
function add(){go('落地出口');replacing.value=false;name.value='';form.value={kind:'ss',method:'aes-256-gcm',path:'/',mbps:0,monitor:true}}
function fill(r:any){
 if(!replacing.value)name.value=r.name
 const prev=form.value||{}
 form.value={...r.exit,...(replacing.value?{admin:prev.admin,dedicated:prev.dedicated,protected:prev.protected,mbps:prev.mbps,down_mbps:prev.down_mbps,monitor:prev.monitor,ddns:prev.ddns,aaaa:prev.aaaa,check6:prev.check6,doh:r.exit.kind==='socks5'&&(prev.kind!=='socks5'||prev.doh===true),check_udp:!['http','https'].includes(r.exit.kind)&&prev.check_udp}: {})}
}
const usage=(e:any)=>e.dedicated?'分流专用':e.admin?'管理员专用':'普通出口'
function routeState(e:any){
 const p=e.network_path
 return p?.error || p?.forwarding==='转发选路异常' ? '转发异常' : p?.drop_streak>=2 ? '防泄漏拦截' : e.state
}
const filteredExits=computed(()=>status.value.exits.filter((e:any)=>[e.name,e.server,e.kind].join(' ').toLowerCase().includes(exitQuery.value.toLowerCase())&&(kindFilter.value==='全部用途'||usage(e)===kindFilter.value)&&(stateFilter.value==='全部状态'||routeState(e)===stateFilter.value)))
function origin(id:string){const s=status.value;const f=s.pairs?.[s.bindings[id]?.target]
 if(f&&!s.holds?.[id]&&!s.bindings[id]?.redirect){
   if(f.state==='backup')return f.backup+'（备用接管）'
   if(f.state==='block')return '双线保护阻断'
 }
 if(s.vm_wait?.[id])return s.vm_wait[id].stopped?'已停止 · 保留原出口':'启动核验中 · 暂停出网'
 return s.holds?.[id]?(!s.bindings[id]?'未接管 · 禁止落地':s.bindings[id].direct_only?'落地隔离':'完全隔离'):s.excluded?.[id]?'禁止切换':s.bindings[id]?.inherit?'全局继承':s.allowed?.[id]?'单独授权':'只读'}
function visible(r:any){const s=status.value;return filter.value==='全部'||(filter.value==='已开放'?s.allowed?.[r.id]:filter.value==='只读'?s.clients?.[r.id]==='只读':filter.value==='异常'?(s.holds?.[r.id]||r.issues?.length||s.operations?.stops?.some((o:any)=>o.name===r.name&&o.project===r.project)):!['已安装','只读'].includes(s.clients?.[r.id]))}


async function tryNode(){
 if(name.value&&!validName(name.value)){msg.value=nameHelp;return}
 busy.value=true;trial.value='正在创建临时线路并验证实际 HTTPS 出网…'
 try{const r=await api('trial',{name:name.value||'trial',exit:form.value});trial.value=describeTrial(form.value,r)}
 catch(e:any){trial.value=e.message}finally{busy.value=false}
}
async function inherit(){
 try{const data={ids:selected.value},report=await api('access',{...data,preview:true})
 if(report.conflicts)throw Error('当前出口未开放，请先迁移实例。')
 if(confirm('恢复 '+report.ready+' 台实例的全局权限？这会取消其手动例外。'))await submit('access',{...data,confirm:report})
 }catch(e:any){msg.value=e.message}
}
async function probes(){
 busy.value=true
 try{for(const e of status.value.exits){msg.value='测试中 · '+e.name;await api('probe',{name:e.name})}
 status.value=await api('status');msg.value='测试完成，请查看线路状态'}
 catch(e:any){msg.value=e.message}finally{busy.value=false}
}
async function change(lock=false){
 const note=lock?'切换并禁止用户自行更改。单独授权和资源池订阅将撤销，恢复自选需要重新授权。':'立即切换，保留用户原有切换权限。'
 if(!confirm('将 '+selected.value.length+' 台实例切换到 '+label(target.value)+'？'+note+'已有连接可能中断，原主备设置将被替换。'))return
 await submit('default',{lock,ids:selected.value,target:target.value,backup:['direct','block'].includes(target.value)?'':backup.value})
}

function windowTop(){window.scrollTo(0,0)}
import Protection from './Protection.vue'
import Ops from './Ops.vue'
import Policy from './Policy.vue'
const subscriptions=ref<string[]>([])
const dual=ref(false),strict=ref(false)
const allowed=ref<string[]>([]),project=ref('default'),keep=ref(false),native=ref(false)
function isolate(id:string,mode:'direct'|'full'){
 const row=status.value.instances.find((i:any)=>i.id===id)
 if(!row)return
 const message=mode==='full'?'阻断主动出网，重装后仍需人工复核。':'仅允许入口 IPv4 直连，继续禁止落地和自助切换。'
 if(confirm(row.name+' · '+message+' 将撤销切换授权并移除 out，确认继续？')){
   submit('isolation',{ids:[id],mode,confirm:{ip:row.ip,ip6:row.ip6??null,bridge:row.bridge,mac:row.mac}})
 }
}
function routeLabel(id:string){
 const s=status.value
 if(s.vm_wait?.[id])return s.vm_wait[id].stopped?'已停止 · 保留原出口':'启动核验中 · 暂停出网'
 return s.holds?.[id]?(s.bindings[id]?.direct_only?'仅入口 IPv4 直连':s.bindings[id]?'完全隔离':'未接管'):label(s.bindings[id]?.target||'direct')
}
function reidentify(id:string){
 const row=status.value.instances.find((i:any)=>i.id===id),b=status.value.bindings[id]
 if(!row||!b)return
 const fmt=(r:any)=>[r.bridge,r.mac,r.ip,r.ip6].filter(Boolean).join(' / ')
 if(confirm('请确认新的地址来自管理员操作。重新登记后仍保持隔离，需单独复核解除。\n原身份 '+fmt(b)+'\n新身份 '+fmt(row))){
   submit('reidentify',{ids:[id],confirm:{[id]:{ip:row.ip,ip6:row.ip6??null,bridge:row.bridge,mac:row.mac}}})
 }
}
function release(id:string){if(confirm('确认已复核网络？恢复入口机直连并重新安装只读 out。自助切换需重新授权。'))submit('release_hold',{ids:[id]})}
function clients(clear=false){
 if(confirm((clear?'撤销权限并保留只读菜单':'保存单独权限并更新 out，未管理的实例将纳入管理，应用策略也会生效')+' · '+selected.value.length+' 台？'))submit('clients',{ids:selected.value,allowed:clear?[]:allowed.value,subscriptions:clear?[]:subscriptions.value})
}
function enroll(enabled:boolean){
 if(confirm(enabled?'将自动接管该 Project 中所有未接管且符合条件的实例，开启 out 并限制主动 IPv6。确认？':'停用自动接管，保留已经授权的实例？'))submit('enroll',{enabled,project:project.value,allowed:allowed.value,target:target.value})
}
const status=ref<any>(), token=ref(''), msg=ref(''), query=ref(''), busy=ref(false), left=ref(0), tab=ref('运行总览')
const replacing=ref(false)
const original=ref(''),originalDevice=ref('')
async function renameExit(){
 const next=name.value.trim()
 if(!validName(next)){msg.value=nameHelp;return}
 if(status.value.exits.some((e:any)=>e.name===next)){msg.value='该名称已被使用';return}
 if(!confirm('仅将「'+original.value+'」改为「'+next+'」并更新引用？线路和凭据保持不变，其他未保存的参数将放弃。'))return
 await submit('rename',{name:original.value,new_name:next,device:originalDevice.value})
}
const backup=ref(''),dns=ref('')
const selected=ref<string[]>([]),target=ref('direct'),rules=ref<any[]>([]),form=ref<any>(), name=ref(''),ready=ref(false)
watch([query,filter],()=>page.value=1)
watch(form,()=>trial.value='',{deep:true})
watch(()=>form.value?.kind,kind=>{
 if(['http','https'].includes(kind))form.value.check_udp=false
 if(form.value&&kind!=='socks5')delete form.value.doh
})
const protocols:any={http:'HTTP',https:'HTTPS',ss:'Shadowsocks',socks5:'SOCKS5',wg:'WireGuard',vless:'VLESS · TCP','vless-ws':'VLESS · WS + TLS'}
const rows=computed(()=>status.value?.instances.filter((i:any)=>visible(i)&&[i.name,i.ip,i.kind,i.os,i.project,status.value.bindings[i.id]?.target].join(' ').toLowerCase().includes(query.value.toLowerCase()))||[])
const destinations=computed(()=>['direct','block',...status.value.exits.filter((e:any)=>!e.dedicated&&!Object.values(status.value.pairs||{}).some((p:any)=>p.backup===e.name&&p.hide)).map((e:any)=>e.name)])
const label=(s:string)=>s==='direct'?'入口机直连':s==='block'?'禁止出网':s
const ttl=computed(()=>Math.floor(left.value/60)+':'+String(left.value%60).padStart(2,'0'))
function clear(){status.value=null;form.value=null;token.value='';selected.value=[];detail.value=null;deleting.value=null}
setInterval(()=>{if(left.value>0 && --left.value===0){clear();msg.value='授权已结束'}},1000)
async function api(op:string,data:any={}){
 const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Shlii':'1'},body:JSON.stringify({op,...data})})
 if(!res.ok){
  const code=res.status===403?(await res.json().catch(()=>({}))).code:''
  if(code==='panel_host')throw Error('当前域名、IP 或端口未获授权。请在 SSH 面板状态中核对访问地址。')
  if(code==='panel_origin')throw Error('来源校验失败。请直接使用 SSH 中显示的完整 HTTPS 地址，检查代理是否改写请求头。')
  throw Error(op==='login'&&res.status===403?'令牌无效、已使用或来源暂时受限。输错令牌会限制 10 分钟。':'授权已失效或服务不可用')
 }
 const result=await res.json()
 if(result.error && op!=='probe')throw Error(result.error)
 const {left:seconds,...payload}=result
 left.value=seconds
 return payload
}
async function submit(op:string,data:any={}){
 if(busy.value)return
 busy.value=true;msg.value=''
 try{
 if(op!=='status')await api(op,data)
 if(op==='bind'){selected.value=[];rules.value=[];target.value='direct';backup.value='';dns.value=''}
 if(op==='create'||op==='replace'||op==='rename'){form.value=null;name.value='';replacing.value=false}
 status.value=await api('status')
 if(tab.value==='操作记录')await readActivity()
 if(!['status','login','probe'].includes(op))msg.value=op==='create'?'出口已添加。首次使用请前往「同步与授权」开放用户权限。':'配置已提交，列表已更新'
 }catch(e:any){msg.value=e.message}finally{token.value='';busy.value=false;ready.value=true}
}
function bind(){
 if(confirm('对 '+selected.value.length+' 台实例应用 '+label(target.value)+' 并替换其 DNS 设置与 IPv4 分流规则？新配置会覆盖双栈及严格模式设置。严格模式未命中许可的连接将被阻断。'))submit('bind',{dual:dual.value,strict:strict.value,managed:keep.value,native:keep.value&&native.value,ids:selected.value,target:target.value,dns:['direct','block'].includes(target.value)?'':dns.value.trim(),backup:['direct','block'].includes(target.value)?'':backup.value,rules:rules.value})
}
function replaceExit(e:any){
 windowTop()
 original.value=e.name;originalDevice.value=e.device
 name.value=e.name
 replacing.value=true
 form.value={kind:e.kind,admin:e.admin,insecure:e.insecure,sni:e.sni,host:e.host,dedicated:e.dedicated,protected:e.protected,doh:e.kind==='socks5'&&e.doh,udp_peer:e.udp_peer,listen_port:e.listen_port,port:e.port,server:e.server,method:e.method||'aes-256-gcm',path:e.path||'/',mbps:e.mbps||0,down_mbps:e.down_mbps||0,monitor:e.monitor,ddns:e.ddns,aaaa:e.aaaa,check6:e.check6,check_udp:e.check_udp}
}
function save(){
 if(!validName(name.value)){msg.value=nameHelp;return}
 if(replacing.value&&name.value!==original.value)return renameExit()
 if(form.value.insecure&&!confirm('跳过 TLS 校验后无法验证代理身份，仍要继续？'))return
 if(replacing.value&&!confirm('新设备创建并应用规则后会停用旧设备。配置校验无法保证远端可用，确定替换？'))return
 submit(replacing.value?'replace':'create',{name:name.value,exit:{...form.value,listen_port:form.value.listen_port===''?undefined:form.value.listen_port}})
}
const deleting=ref<any>(),move=ref('direct')
async function remove(n:string){
 try{
 const g=(await api('library')).govern||{}
 const s=status.value
 const refs=(g.rules||[]).filter((r:any)=>r.target===n||r.backup===n||(r.scope==='exits'&&r.members?.includes(n)))
 const ids=Object.keys(s.bindings).filter(id=>s.bindings[id].target===n)
 const deps=Object.values<any>(s.bindings).filter(b=>b.backup===n||b.rules?.some((r:any)=>r.target===n)).length
 deleting.value={n,ids,refs,deps,users:Object.values<string[]>(s.allowed||{}).filter(a=>a.includes(n)).length}
 move.value='direct';windowTop()
 }catch(e:any){msg.value=e.message}
}
async function migrate(){
 const {ids,n}=deleting.value
 if(!confirm('将 '+ids.length+' 台的默认出口改为 '+label(move.value)+'？将清空这些实例的主备设置，已有连接可能中断。'))return
 await submit('default',{ids,target:move.value,backup:''});await remove(n)
}
async function confirmDelete(){
 if(!confirm('永久删除 '+deleting.value.n+' 的节点及凭据？'))return
 await submit('delete',{name:deleting.value.n});deleting.value=null
}
async function closePanel(){if(!confirm('关闭本次面板并注销？'))return;try{await api('close')}catch{}clear();msg.value='已发送关闭请求，请关闭页面'}
watch([exitQuery,kindFilter,stateFilter],()=>exitPage.value=1)
const shown=computed(()=>rows.value.slice((page.value-1)*size.value,page.value*size.value))
function selectPage(){
 selected.value=[...new Set([...selected.value,...shown.value.map((i:any)=>i.id).filter(Boolean)])]
}
api('status').then(r=>status.value=r).catch(()=>{}).finally(()=>ready.value=true)
</script>
<template>
<main v-if="ready&&!status" class="login"><small>SHLII / EXIT</small><h1>宿主机管理</h1><p>输入 SSH 终端生成的一次性令牌</p><form @submit.prevent="submit('login',{token:token.trim()})"><input v-model="token" type="password" placeholder="临时 Token" autocomplete="off" required><button :disabled="busy||!token.trim()">验证并进入</button></form><p role="alert">{{msg}}</p></main>
<main v-if="status" class="console"><header><strong>Shlii <i>Exit</i></strong><span :class="{warn:left<300}">授权剩余 {{ttl}}</span><button class="soft" @click="closePanel">关闭面板</button></header>
<nav aria-label="主要功能"><strong>Shlii <i>Exit</i></strong><small>宿主机控制台 · v{{status.version||'0.7.0'}}</small>
<template v-for="(items,title) in sections"><template v-if="title!=='高级管理'||advanced"><small class="group">{{title}}</small><button v-for="x in items" :class="{soft:tab!==x}" @click="go(x)">{{x}}</button></template></template>
<button class="mode" @click="advanced=!advanced;if(!advanced&&sections['高级管理'].includes(tab))go('运行总览')">{{advanced?'返回日常管理':'展开高级管理'}}</button></nav>
<h1>{{tab}}</h1><p role="alert" v-if="msg">{{msg}}</p><p class="hint">{{help[tab]}}</p>
<section><b>{{status.instances.length}} 台实例</b><span>{{Object.keys(status.bindings).length}} 台已管理</span><span>{{status.exits.length}} 个出口</span><button class="soft" @click="submit('status')" :disabled="busy">刷新状态</button></section>
<template v-if="tab==='运行总览'">
<article class="welcome" v-if="!hideGuide&&!status.access&&!status.enroll">
<small>快速配置　/　{{status.exits.length?'第 2 步':'第 1 步'}}</small>
<h2>{{status.exits.length?'选择用户可以切换的线路':'让客户在实例中自由选择出口'}}</h2>
<p>① 添加落地出口　→　② 设置开放范围　→　③ 预览并同步实例</p>
<button @click="status.exits.length?go('同步与授权'):add()">{{status.exits.length?'设置开放权限':'添加第一个出口'}}</button> <button class="soft" @click="hideGuide=true">跳过引导</button>
</article>
<section><button @click="add">新增线路</button><button @click="go('同步与授权')">同步给实例</button><button @click="probes" :disabled="busy||!status.exits.length">测试全部出口</button><button @click="go('分流管理')">添加分流</button></section>
<article v-if="status.performance" class="perf">
<template v-if="status.performance.resources">
<b>OUT 资源监控</b>
<div v-if="status.performance.resources.available">
<span>代理 {{status.performance.resources.proxies}} 个</span>
<span>服务内存 {{status.performance.resources.memory}} MiB</span>
<template v-if="status.performance.resources.window">
<span>控制器 {{status.performance.resources.window.controller}}%</span>
<span>代理 {{status.performance.resources.window.proxy}}%</span>
<span>总 CPU {{status.performance.resources.window.total}}% / {{status.performance.resources.cores * 100}}%</span>
</template>
</div>
<p v-else>当前系统未提供服务 cgroup 统计。</p>
<div v-if="status.performance.resources.window">
<span>最近 {{status.performance.resources.window.seconds}} 秒</span>
<span>TUN 收 / 发 {{status.performance.resources.window.rx}} / {{status.performance.resources.window.tx}} Mbps</span>
<span>丢弃 {{status.performance.resources.window.drops}} 包（{{status.performance.resources.window.loss}}%）</span>
</div>
<p v-else>等待下一次采样</p>
<div v-if="status.performance.rates">
<span>近 {{status.performance.rates.seconds}} 秒折算每分钟</span>
<span>Incus API {{status.performance.rates.api}} 次</span>
<span>CLI {{status.performance.rates.cli}} 次</span>
<span>本地核验 {{status.performance.rates.local}} 次</span>
<span>实例命令 {{status.performance.rates.exec}} 次</span>
</div>
<div><span>平均同步 {{status.performance.avg_ms}} ms</span><span>监听 {{status.performance.listeners}} 个网络命名空间</span>
<span>地址事件 {{status.performance.signals}} 次</span>
<span>本地核验 {{status.performance.local}} 次</span>
<span>实例命令 {{status.performance.exec}} 次</span>
<span>内置探测 {{status.performance.probes}} 次</span></div>
</template>
<b>巡检性能</b> · {{status.performance.high?'负载较高，延后例行检查':'正常调度'}}
<section>
<span v-if="!status.performance.resources?.available">控制器 CPU {{status.performance.cpu}}%</span>
<span>正在检查 {{status.performance.active}} / 3</span>
<span>等待检查 {{status.performance.queued}}</span>
<span>上次同步 {{status.performance.last_ms}} ms</span>
<span>最慢同步 {{status.performance.peak_ms}} ms</span>
</section>
<details><summary>查看调用和异常统计</summary>
<section>
<span>同步 {{status.performance.runs}} 次</span>
<span>同步失败 {{status.performance.failures}} 次</span>
<span>生命周期事件 {{status.performance.events}} 次</span>
<span>Incus API {{status.performance.api}} 次</span>
<span>Incus CLI {{status.performance.cli}} 次</span>
<span>清单回退 {{status.performance.fallback}} 次</span>
<span>面板缓存命中 {{status.performance.cached}} 次</span>
<span>超时 {{status.performance.timeouts}} 次</span>
<span>延后 {{status.performance.deferred}} 次</span>
</section>
<p>点击刷新状态更新。累计值从控制器启动开始统计。CPU 按两次采样之间的控制器及已退出子进程计算，100% 代表一个核心。高负载仅延后例行完整性检查。</p>
</details>
</article>
<article><b>需要关注</b>
<section><button class="soft" @click="go('健康中心')">故障或转发告警 {{status.exits.filter(e=>e.state==='故障'||routeState(e)!==e.state).length}}</button>
<button class="soft" @click="go('健康中心')">TCP 可用 · 能力受限 {{status.exits.filter(e=>['仅 TCP','TCP 可用'].includes(e.state)).length}}</button>
<button class="soft" @click="go('网络异常')">隔离实例 {{Object.keys(status.holds||{}).length}}</button>
<button class="soft" @click="filter='未就绪';go('实例管理')">客户端未就绪 {{status.instances.filter(i=>!['已安装','只读'].includes(status.clients?.[i.id])).length}}</button></section>
<section v-for="e in status.exits"><b>{{e.name}}</b><meter :value="e.used" :max="status.limits?.[e.name]?.max||status.instances.length||1"></meter>{{e.used||0}} / {{status.limits?.[e.name]?.max||'不限'}} · {{e.state}}</section></article>
</template>
<Access v-if="tab==='同步与授权'" :api="api" :submit="submit" :status="status" @go="go"/>
<template v-else-if="tab==='使用帮助'">
<div class="docs"><article v-for="(desc,t) in help"><b>{{t}}</b><p>{{desc}}</p><button class="soft" @click="go(t)">前往 {{t}}</button></article></div>
<article><h3>常见问题</h3><p>看见只读？先配置同步与授权。原有单独授权默认保留，需要纳入全局范围时勾选接管已有设置。若曾手动禁用，请选择实例并恢复继承。</p>
<p>出口不通？检查端口、节点凭据和 DNS。动态 IP 家宽可启用 DDNS，在新地址通过验证后更新。HTTP 代理只转发 TCP，不支持 UDP。HTTPS 默认核验证书，跳过验证可能泄露代理凭据。</p>
<p>需要恢复？关闭自动继承只停止新增。选择暂不开放会撤回继承的自助权限，现有路由仍在。要停止落地请先把实例迁回入口。已有分流策略可在分流管理预览回退。</p>
<p>宿主机输入 shliiexit，选 8 修复客户端、11 备份、12 排查日志。客户使用 out test 检查当前出口，out list 查看开放线路。</p></article></template>


<Protection :initial="focus" v-else-if="tab==='出口负载'" :status="status" :api="api" :submit="submit" :busy="busy"/>
<Ops v-else-if="['运行总览','健康中心','网络异常','资源池','维护管理','流量统计'].includes(tab)" :key="tab+focus" :focus="focus" :tab="tab" :api="api" :submit="submit" :status="status" :selected="selected" :isolate="isolate" :release="release" :reidentify="reidentify"/>
<Policy v-else-if="tab==='分流管理'" :api="api" :status="status" :selected="selected"/>
<template v-else-if="tab==='实例管理'"><p>仅下发可选线路请去「同步与授权」。以下操作直接更改已接管实例的出口。「立即切换」保留原权限，「切换并锁定」禁止用户改回，恢复全局继承即可重新开放。</p><section><button v-for="t in ['全部','已开放','只读','异常','未就绪']" :class="{soft:filter!==t}" @click="filter=t">{{t}}</button><button class="soft" @click="selected=rows.map(i=>i.id).filter(Boolean)">选择全部筛选结果（{{rows.length}}）</button><button class="soft" @click="submit('sync')" :disabled="busy">同步并修复 out</button></section>
<section><input v-model="query" placeholder="搜索实例、IP、系统或出口"><span>已选 {{selected.length}} 台</span><button class="soft" @click="selected=[]">清空选择</button>
<select v-model="target"><option v-for="n in destinations" :value="n">{{label(n)}}</option></select><button @click="change()" :disabled="busy||!selected.length">立即切换</button>
<button v-if="target!=='block'" class="soft" @click="change(true)" :disabled="busy||!selected.length">切换并锁定</button>
<button v-if="status.access?.mode&&status.access.mode!=='off'" @click="inherit" :disabled="busy||!selected.length">恢复全局继承</button><button class="soft" :disabled="!selected.length||busy" @click="clients(true)">禁止用户切换</button></section>
<details v-if="advanced"><summary>高级网络策略 · 备用线路、DNS、双栈和严格白名单</summary><p>落地自动接管 IPv4 / IPv6 普通 DNS，应用域名跟随对应规则。直连无策略时保留原生 DNS。加密 DNS 线路建议留空。启用加密 DNS 时，指定 1.1.1.1 或 8.8.8.8 固定使用对应的 DoH，其他自定义地址走该出口的 TCP 53。自定义 DNS 会改变内网解析；严格白名单可能阻断系统更新。修改前建议先备份。</p><section>
<select v-if="!['direct','block'].includes(target)" v-model="backup"><option value="">故障时阻断</option><option v-for="e in status.exits.filter(x=>!x.dedicated&&x.name!==target)" :value="e.name">备用 · {{e.name}}</option></select>
<label v-if="!['direct','block'].includes(target)">出口 DNS（可选）<input v-model="dns" placeholder="留空跟随落地，或指定 IPv4"></label>
<small v-if="dns&&!['direct','block'].includes(target)">指定解析器经实际出口访问，覆盖普通 53 端口目标。内网地址须从该出口可达。</small>
<small v-if="backup">主出口将定期访问 Cloudflare 测试，连续两次失败后尝试备用，连续两次恢复后回切。</small>
<label><input type="checkbox" v-model="dual">双栈分流（要求实例和出口支持 IPv6）</label><label><input type="checkbox" v-model="strict">严格白名单</label><p v-if="strict">仅允许已匹配的应用虚拟地址。禁止未知域名、原始地址、853 和 UDP 443。先配置应用许可，避免实例断网。不能鉴别同地址隧道内的加密内容。</p><button :disabled="!selected.length||busy" @click="bind">应用出口与规则</button></section>
<section>
<label v-if="target==='direct'"><input type="checkbox" v-model="keep">直连仍受管</label><label v-if="keep&&target==='direct'"><input type="checkbox" v-model="native">无 DNS 和分流规则时保留原生双栈</label>
<button class="soft" :disabled="busy||!selected.length" @click="change()">仅改默认与备用</button>
<button class="soft" :disabled="busy||!selected.length" @click="submit('dns',{ids:selected,dns:dns.trim()})">仅改 DNS（空则清除）</button>
<button class="soft" :disabled="busy" @click="submit('status')">刷新状态</button></section></details>
<article v-if="Object.keys(status.holds||{}).length"><b>网络异常隔离</b><p>落地隔离保留入口 IPv4 直连，完全隔离阻断主动出网。两者都撤销自助权限。请在「网络异常」复核身份和调整隔离级别。</p><p v-for="(h,k) in status.holds">{{status.instances.find(i=>i.id===k)?.name||k}} · {{h.reason}} · {{routeLabel(String(k))}} · {{status.clients?.[k]}} <button class="soft" :disabled="busy" @click="release(String(k))">复核并解除</button> <button v-if="status.bindings[k]" :disabled="busy" class="soft" @click="reidentify(String(k))">重新登记身份</button></p></article>
<details><summary>单独指定用户可选线路 · 覆盖全局设置</summary>
<section><b>自动继承资源池新增成员</b><label v-for="pool in new Set(status.exits.map(e=>status.limits?.[e.name]?.pool).filter(Boolean))"><input type="checkbox" v-model="subscriptions" :value="pool">{{pool}}</label></section><section><button class="soft" v-for="pool in new Set(status.exits.map(e=>status.limits?.[e.name]?.pool).filter(Boolean))" @click="allowed=Array.from(new Set([...allowed,...status.exits.filter(e=>!e.dedicated&&status.limits?.[e.name]?.pool===pool).map(e=>e.name)]))">加入当前池成员 · {{pool}}</button></section><p>勾选线路并保存。首次授权需保留入口直连，已管理实例需包含当前出口。使用「恢复全局继承」可取消例外。</p>
<section><label v-for="n in ['direct',...status.exits.filter(e=>!e.dedicated&&!e.admin).map(e=>e.name)]"><input type="checkbox" :value="n" v-model="allowed">{{label(n)}}</label></section>
<section><button :disabled="busy||!selected.length||!allowed.length" @click="clients()">保存单独授权</button><button class="soft" :disabled="busy||!selected.length" @click="clients(true)">撤销自助切换</button></section>

</details>
<details v-if="advanced"><summary>IPv4 分流 · 按顺序优先匹配（{{rules.length}}）</summary>
<section v-for="(r,i) in rules"><input v-model="r.cidr" placeholder="192.0.2.0/24"><select v-model="r.target"><option v-for="n in destinations" :value="n">{{label(n)}}</option></select><button class="soft" @click="rules.splice(i,1)">移除</button></section>
<button class="soft" @click="rules.push({cidr:'',target:'direct'})">＋ 添加规则</button><button class="soft" :disabled="busy||!selected.length" @click="submit('policy',{ids:selected,rules})">仅更新已接管实例的规则</button><p>直连、未启用 out、未勾选仍受管且无规则时解除接管。批量应用会覆盖所选实例原有规则。</p></details>
<Pager v-model:page="page" v-model:size="size" :total="rows.length"><button class="soft" :disabled="!shown.length" @click="selectPage">选择本页</button><small>跨页保留选择 · 已选 {{selected.length}} 台</small></Pager>
<article class="drawer" v-if="detail"><button class="soft" @click="detail=null">关闭详情</button><h3>{{detail.name}} · {{origin(detail.id)}}</h3><p>{{detail.kind}}　{{detail.ip}}　{{detail.status}}　{{detail.mac}}</p><p>当前出口 {{routeLabel(detail.id)}}　客户端 {{status.clients?.[detail.id]||'等待'}}　{{status.holds?.[detail.id]?.reason}}</p><p>允许切换 {{status.allowed?.[detail.id]?.map(label).join('、')||'无'}}</p><button v-if="status.bindings[detail.id]&&!status.holds?.[detail.id]" class="soft" @click="isolate(detail.id,'full')">完全隔离</button><button @click="selected=[detail.id];allowed=[...(status.allowed?.[detail.id]||['direct'])];target=status.bindings[detail.id]?.target||'direct';detail=null;windowTop()">选中并调整</button></article><article><table class="adaptive guests"><thead><tr><th>选择</th><th>实例 / 项目</th><th>平台</th><th>系统</th><th>网桥</th><th>内网 IPv4</th><th>出口</th><th>状态</th></tr></thead>
<tbody><tr v-for="i in shown" :key="i.id"><td data-label="选择"><input type="checkbox" v-model="selected" :value="i.id" :disabled="!i.id"></td><td data-label="实例"><button class="soft" @click="detail=i">{{i.name}}</button><small>{{origin(i.id)}}</small><small class="warn" v-if="i.issues?.length">{{i.issues.join(' · ')}}</small><small>{{i.project}}</small></td><td data-label="平台">{{i.kind==='container'?'LXC':'KVM'}}</td><td data-label="系统">{{i.os}}</td><td data-label="网桥">{{i.bridge}}</td><td data-label="内网IPv4">{{i.ip}}</td><td data-label="出口">{{routeLabel(i.id)}}<small v-if="status.pairs?.[status.bindings[i.id]?.target]">全局备用 · {{status.pairs[status.bindings[i.id].target].backup}}</small><small v-if="status.dns_proxy?.[i.id]">DNS · {{label(status.dns_proxy[i.id].target)}} · {{status.dns_proxy[i.id].v6?'IPv4 + IPv6 接管':'IPv4 接管'}}</small><small v-if="status.bindings[i.id]?.dual">双栈 · {{i.ip6}}</small><small v-if="status.bindings[i.id]?.strict">严格白名单</small><small v-if="status.bindings[i.id]?.native && !status.dns_proxy?.[i.id]">纯直连保留双栈</small><small v-if="status.bindings[i.id]?.backup">{{status.bindings[i.id].failed_over?'使用中':'备用'}} · {{status.bindings[i.id].backup}}</small><small v-if="status.bindings[i.id]?.dns">DNS · {{status.bindings[i.id].dns}}</small><small v-for="r in status.bindings[i.id]?.rules">{{r.cidr}} → {{label(r.target)}}</small></td><td data-label="状态">{{i.status}}<small v-if="!status.allowed?.[i.id]">out · {{status.clients?.[i.id]||"等待同步"}} {{status.holds?.[i.id]?.reason}}</small><small v-if="status.allowed?.[i.id]">out · {{status.clients?.[i.id]||'等待同步'}}<br><details><summary>授权线路（{{status.allowed[i.id].length}}）</summary>{{status.allowed[i.id].map(label).join('、')}}</details></small></td></tr></tbody></table></article>
</template>
<template v-else-if="tab==='操作记录'">
<article><b>用户出口请求</b><p>最近 24 小时内的 500 条事件和未归档统计。重复选择与限频约每分钟汇总，失败首条和原因变化单独记录。汇总失败次数包含对应的失败明细。</p>
<details><summary>查看请求明细（{{activityRows.length}}）</summary>
<table><thead><tr><th>时间</th><th>实例</th><th>请求结果</th><th>目标 / 最近重复</th><th>原因</th></tr></thead>
<tbody><tr v-for="r in activityRows"><td>{{new Date(r.at*1000).toLocaleString()}}</td><td>{{guestName(r.id)}}</td><td>{{r.kind==='guest'?(r.data.ok?'成功':'失败'):r.kind+' · 重复 '+r.data.duplicates+' / 限频 '+r.data.limited+' / 失败 '+r.data.failed}}</td><td>{{r.data.target?label(r.data.target):'—'}}</td><td>{{r.data.reason||'—'}}</td></tr></tbody></table></details></article>
<article><table><thead><tr><th>时间</th><th>操作</th><th>对象</th><th scope="col">结果</th></tr></thead>
<tbody><tr v-if="!status.audit.length"><td colspan="4">暂无操作记录</td></tr><tr v-for="row in status.audit"><td>{{new Date(row.at*1000).toLocaleString()}}</td><td>{{({rename:'出口改名',access:'下发自助权限',guest:'用户出口切换',isolate:'网络隔离',reidentify:'重新登记',isolation:'调整隔离级别',release_hold:'解除隔离',govern:'应用策略',clients:'客户端权限',enroll:'自动接管',dns:'更新 DNS',default:'默认出口',bind:'出口绑定',create:'新增出口',policy:'更新分流',replace:'替换出口',sync:'同步',delete:'删除出口'})[row.op]||row.op}}</td><td>{{row.subject}}</td><td>{{row.success?'成功':'失败'}}</td></tr></tbody></table></article>
</template>
<template v-else>
<article v-if="deleting"><h3>删除前检查 · {{deleting.n}}</h3>
<p>当前默认出口 {{deleting.ids.length}} 台　备用或网段引用 {{deleting.deps}} 台　可选择此线路 {{deleting.users}} 台　应用策略 {{deleting.refs.length}} 条</p>
<p>先迁移默认出口，再处理主备、应用、指定列表和资源池引用。迁移不会直接删除节点。管理员只能改到用户已有权限的出口，也可先撤销权限。</p>
<section v-if="deleting.ids.length"><select v-model="move"><option v-for="n in destinations.filter(n=>n!==deleting.n)" :value="n">{{label(n)}}</option></select><button :disabled="busy" @click="migrate">迁移默认出口</button></section>
<section><button v-if="deleting.refs.length" @click="go('分流管理')">检查应用策略</button><button @click="go('同步与授权')">检查开放范围</button><button class="warn soft" :disabled="busy||deleting.ids.length||deleting.deps||deleting.refs.length" @click="confirmDelete">确认删除</button><button class="soft" @click="deleting=null">取消</button></section></article>
<Import :api="api" :submit="submit" :status="status" :replacing="replacing" @fill="fill" @sync="go('同步与授权')"/>
<section v-if="!form"><button @click="go('同步与授权')">同步给实例</button><button :disabled="busy" class="soft" @click="probes">测试全部出口</button></section>
<button v-if="!form" @click="add">＋ 添加落地（手动填写）</button>
<form v-else @submit.prevent="save" autocomplete="off"><p v-if="replacing" class="wide">只改名称时点击「仅保存名称」，无需重填凭据。替换线路请保留原名并重新填写凭据。</p>
<label>名称<input v-model.trim="name" placeholder="例如 🇭🇰 香港家宽" :title="nameHelp" required><button v-if="replacing&&name!==original" type="button" :disabled="busy||!name" @click="renameExit">仅保存名称</button></label>
<label>协议<select v-model="form.kind" @change="form={kind:form.kind,doh:form.kind==='socks5',method:'aes-256-gcm',path:'/',mbps:form.mbps||0,down_mbps:form.down_mbps,admin:form.admin,dedicated:form.dedicated,protected:form.protected,monitor:true}"><option v-for="(x,k) in protocols" :value="k">{{x}}</option></select></label>
<label>出口用途<select :value="usage(form)" @change="form.dedicated=$event.target.value==='分流专用';form.admin=$event.target.value==='管理员专用'"><option>普通出口</option><option>分流专用</option><option>管理员专用</option></select></label><label><input type="checkbox" v-model="form.protected"> 受保护家宽（匹配同类分流策略）</label>
<label>服务器<input v-model.trim="form.server" required></label><label>端口<input type="number" min="1" max="65535" v-model.number="form.port" required></label>
<p v-if="form.kind==='ss'&&form.method==='none'" class="warn">none 不加密，请确认线路用途。</p><label v-if="form.kind==='ss'">SS 加密方式<select v-model="form.method"><option v-for="m in methods">{{m}}</option></select></label>
<template v-if="form.kind==='https'"><label>TLS 域名（可选）<input v-model.trim="form.sni" placeholder="默认使用服务器地址"></label><label class="warn"><input type="checkbox" v-model="form.insecure"> 跳过证书校验（存在冒充风险）</label></template>
<p v-if="['http','https'].includes(form.kind)">HTTP CONNECT 仅支持 TCP。HTTP 到代理端的凭据为明文，建议使用 HTTPS。</p>
<label v-if="form.kind==='socks5'"><input type="checkbox" v-model="form.doh">通过 SOCKS5 使用加密 DNS（新增默认开启，可关闭）</label>
<p class="warn" v-if="form.kind==='socks5'&&!form.doh">已关闭加密 DNS。默认先经 SOCKS5 使用 TCP 53，失败时通过同一出口重试 UDP 53。</p>
<p v-if="['http','https'].includes(form.kind)||form.kind==='socks5'&&form.doh">普通 DNS 请求通过当前落地加密解析。默认使用 Cloudflare，失败时尝试 Google。不会回退到入口直连。<span v-if="form.kind!=='socks5'">仅支持 TCP，不支持游戏等普通 UDP 流量。</span></p>
<label v-if="form.kind==='socks5'"><input type="checkbox" v-model="form.udp_peer">UDP 使用 SOCKS5 服务器地址（仅用于中继与服务器同 IP 的节点）</label>
<label v-if="['socks5','http','https'].includes(form.kind)">用户名（可选）<input v-model="form.username"></label>
<label v-if="['ss','socks5','http','https'].includes(form.kind)">密码<input type="password" v-model="form.password" :required="form.kind==='ss'||!!form.username"></label>
<label v-if="form.kind.startsWith('vless')">UUID<input type="password" v-model="form.uuid" required></label>
<template v-if="form.kind==='vless-ws'"><label>TLS 域名<input v-model="form.sni" required></label><label>WS Host<input v-model="form.host"></label><label>WS 路径<input v-model="form.path" required></label>
<label>自签证书或 CA 公共证书（可选）<textarea v-model.trim="form.certificate" rows="4" maxlength="16384" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
<small>仅信任从落地机核对过的 PEM 公共证书，切勿粘贴私钥。留空使用系统信任库。替换时需重新填写。</small></template>
<template v-if="form.kind==='wg'"><label>宿主机 UDP 监听端口（选填）<input type="number" min="1" max="65535" step="1" v-model.number="form.listen_port" placeholder="留空自动分配"></label><small>使用宿主机防火墙白名单时，请填写已获准的本地端口。替换时新旧出口不能共用端口。</small><label>本机隧道 IPv4 / CIDR<input v-model="form.address" required></label><label>隧道 IPv6 / CIDR（选填）<input v-model="form.address6"></label><label>本机私钥<input type="password" v-model="form.private" required></label><label>对端公钥<input v-model="form.public" required></label><label>预共享密钥（可选）<input type="password" v-model="form.psk"></label></template>
<label><input type="checkbox" v-model="form.monitor"> 定期探测出网</label>
<label><input type="checkbox" v-model="form.ddns"> DDNS 跟踪（含出网探测）</label>
<label v-if="form.ddns"><input type="checkbox" v-model="form.aaaa">跟踪 AAAA（默认 A）</label>
<label><input type="checkbox" v-model="form.check6">必须通过 IPv6 出网检测（可选，纯 IPv4 主机请勿勾选）</label>
<label v-if="!['http','https'].includes(form.kind)"><input type="checkbox" v-model="form.check_udp">必须通过 UDP DNS 检测</label>
<p v-if="form.monitor||form.ddns">启用后会经该出口访问 Cloudflare Trace，候选出口探测失败时保留旧配置。</p>
<label v-if="!replacing">共享接收上限 Mbps · 0 不限<input type="number" min="0" max="100000" v-model.number="form.down_mbps"></label>
<label v-if="!replacing">共享发送上限 Mbps · 0 不限<input type="number" min="0" max="100000" v-model.number="form.mbps"></label>
<section class="wide"><button class="soft" type="button" @click="tryNode" :disabled="busy">测试连接</button><span>{{trial}}</span><button v-if="!replacing||name===original" :disabled="busy">{{replacing?'替换并切换':'保存并按开放设置同步'}}</button><button type="button" class="soft" @click="form=null;replacing=false;name=''">取消</button></section>
</form>
<section><input v-model="exitQuery" placeholder="搜索出口、服务器或协议"><select v-model="kindFilter"><option v-for="x in ['全部用途','普通出口','分流专用','管理员专用']">{{x}}</option></select><select v-model="stateFilter"><option v-for="x in new Set(['全部状态',...status.exits.map(routeState)])">{{x}}</option></select><button class="soft" @click="exitQuery='';kindFilter='全部用途';stateFilter='全部状态'">清除筛选</button></section>
<Pager v-model:page="exitPage" v-model:size="exitSize" :total="filteredExits.length"/>
<article><table class="adaptive routes"><thead><tr><th>名称</th><th>协议</th><th>服务器</th><th>使用 / 容量</th><th>发送 / 接收 Mbps</th><th>设备状态</th><th>接入延迟 / 出网耗时</th><th>操作</th></tr></thead>
<tbody><tr v-for="e in filteredExits.slice((exitPage-1)*exitSize,exitPage*exitSize)" :key="e.name"><td data-label="名称">{{e.name}}<small v-if="Object.values(status.pairs||{}).some((p:any)=>p.backup===e.name&&p.hide)">全局备用 · out 隐藏</small><small v-if="e.admin">管理员专用</small><small v-if="e.insecure" class="warn">不校验证书</small><small v-if="e.dedicated">分流专用</small><small v-if="e.protected">受保护家宽</small></td><td data-label="协议">{{protocols[e.kind]}}<small v-if="e.udp_peer">UDP 同址</small></td><td data-label="服务器">{{e.server}}:{{e.port}}<small v-if="e.ddns">当前 {{e.resolved}} · DNS {{e.health?.dns||'待查'}}</small></td><td data-label="使用/容量">{{e.used}} / {{status.limits?.[e.name]?.max||"不限"}}<small>{{e.device}}</small><small v-if="e.kind==='wg'">本机 UDP · {{e.listen_port||'自动'}}</small></td><td data-label="限速"><button class="soft" @click="go('出口负载',e.name)">带宽管理</button><small>{{budgetLabel(e)}}</small><small v-if="status.load?.lines?.[e.name]?.traffic">实时 ↑{{status.load.lines[e.name].traffic.up}} ↓{{status.load.lines[e.name].traffic.down}} Mbps</small></td><td data-label="状态"><template v-if="routeState(e)!==e.state"><strong class="warn">{{routeState(e)}}</strong><small>落地探测 {{e.state}} · 在线绑定 {{e.network_path.bindings ?? '待查'}} 台</small><small>{{e.network_path.error||e.network_path.forwarding}}</small><button class="soft" @click="go('健康中心')">查看转发详情</button></template><template v-else>{{e.state}}</template><small v-if="e.ddns">{{e.aaaa?'AAAA':'A'}}</small></td><td data-label="出网"><strong title="入口到节点接入点，含中转时仅测第一段。最近至多三次有效样本的中位数，不参与健康判定。">接入延迟 {{e.access_latency ? e.access_latency.ms+' ms':'--'}}</strong><small v-if="e.access_latency">{{e.access_latency.method}} · IPv{{e.access_latency.family}} · {{new Date(e.access_latency.at*1000).toLocaleTimeString()}}</small><small>HTTPS 出网耗时 {{e.health?.result ? e.health.result.ms+' ms':'--'}}</small>{{e.health?.result?.ip||e.health?.error||'未检测'}}<small v-if="e.health">{{new Date(e.health.checked*1000).toLocaleString()}} {{e.health.warning}}</small><details><summary>探测详情</summary><Capabilities :exit="e"/></details></td><td data-label="操作"><div class="route-actions"><button class="soft" :disabled="busy" @click="submit('probe',{name:e.name})">检测</button> <Failover v-if="!e.dedicated" :key="e.name" :exit="e" :status="status" :api="api" :busy="busy" @refresh="submit('status')" /> <button class="soft" @click="replaceExit(e)" :disabled="busy">编辑 / 替换</button> <button class="soft" @click="query=e.name;filter='全部';go('实例管理')">查看实例</button> <button class="soft" @click="go('资源池',e.name)">容量</button> <button class="soft" @click="go('维护管理',e.name)">暂停 / 迁移</button> <button class="soft" @click="remove(e.name)" :disabled="busy">删除</button></div></td></tr></tbody></table><p v-if="status.exits.length&&!filteredExits.length">没有匹配的出口，请调整筛选条件。</p><p v-if="!status.exits.length">还没有落地出口。添加后可在实例管理中分配。</p></article>
<p>仅创建网卡无法确认出网。点击检测验证 HTTPS。新增普通出口按现有开放范围自动同步，指定列表请在同步与授权中勾选。</p>
</template></main>
</template>
