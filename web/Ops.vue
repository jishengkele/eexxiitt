<script setup lang="ts">
import Capabilities from './Capabilities.vue'
import {computed,ref,watch,onUnmounted} from 'vue'
const p=defineProps<{focus?:string,tab:string,status:any,api:any,submit:any,selected:string[],release:any,reidentify:any,isolate:any}>()
const history=ref<any>({bytes:[],events:[],hits:[]}),name=ref(''),hours=ref(24),search=ref(p.focus||''),error=ref(''),working=ref(false)
const edit=ref<any>(),pool=ref(''),weighted=ref(false),rate=ref({seconds:60,hour:10,day:0,...p.status.rate})
const exits=computed(()=>p.status.exits.filter((e:any)=>[e.name,e.kind,e.state,p.status.limits?.[e.name]?.pool].join(' ').toLowerCase().includes(search.value.toLowerCase())))
const pools=computed(()=>[...new Set<string>(p.status.exits.map((e:any)=>p.status.limits?.[e.name]?.pool).filter(Boolean))])
const strategy=ref('load'),fixed=ref(''),note=ref(''),caseId=ref('')
const availability=(id:string)=>{const a=history.value.availability?.[id];return a?.total?(100*a.ok/a.total).toFixed(2)+'% · '+a.ok+'/'+a.total:'暂无样本'}
async function annotate(){
 try{await p.api('case_note',{id:caseId.value,note:note.value});note.value='';name.value=caseId.value;await load()}catch(e:any){error.value=e.message}
}
const tags:any={normal:'正常',pause:'暂停新增',maintenance:'维护中'}
const abnormal=computed(()=>p.status.instances.filter((i:any)=>i.issues?.length))
const stopMinutes=(t:string)=>Math.max(0,Math.floor((Date.now()-Date.parse(t))/60000))
const guest=(id:any)=>p.status.instances.find((i:any)=>i.id===id)?.name||id
const when=(t:number)=>new Date(t*1000).toLocaleString()
const fmt=(n:number)=>n>1048576?(n/1048576).toFixed(2)+' MiB':(n/1024).toFixed(1)+' KiB'
const summary=computed(()=>[["运行实例",p.status.instances.filter((i:any)=>i.status==='Running').length],["只读 out",Object.values(p.status.clients||{}).filter(x=>x==='只读').length],["出口故障",p.status.exits.filter((e:any)=>e.state==='故障').length],["当前隔离",Object.keys(p.status.holds||{}).length],["维护中",Object.values(p.status.limits||{}).filter((l:any)=>l.mode==='maintenance').length]])
const totals=computed(()=>{const m=new Map();for(const r of history.value.bytes)if(r.pool){let x=m.get(r.pool)||{kind:'资源池',id:r.pool,up:0,down:0};x.up+=r.up;x.down+=r.down;m.set(r.pool,x)}return [...m.values(),...history.value.bytes]})
const eventType=ref('探测')
async function load(){
 try{history.value=await p.api('history',{hours:hours.value,name:name.value,kind:p.tab==='健康中心'?eventType.value:p.tab==='网络异常'&&!name.value?'隔离':''});error.value=''}catch(e:any){error.value=e.message}
}
watch([()=>p.tab,hours,name],load,{immediate:true})
const timer=setInterval(()=>{if(!document.hidden&&!working.value&&!edit.value){p.submit('status');load()}},30000)
onUnmounted(()=>clearInterval(timer))
function open(e:any){edit.value={name:e.name,mode:'normal',max:0,reserve:0,weight:1,fail:2,recover:2,manual:true,auto:true,pool:'',to:'block',...p.status.limits?.[e.name]}}
if(p.focus){const e=p.status.exits.find((x:any)=>x.name===p.focus);if(e)open(e)}
async function plan(op:string,data:any){
 working.value=true
 try{const r=await p.api(op,{...data,preview:true})
 const rows=Object.entries(r.changes)
 if(confirm('默认出口变更 '+rows.length+' 台，主备或网段引用 '+r.dependencies+' 台，涉及应用策略 '+r.refs+' 条。'+(r.destination&&data.mode==='maintenance'?'维护去向 '+r.destination+'。':'')+'确认提交？\n'+rows.slice(0,20).map(([id,n])=>guest(id)+' → '+n).join('\n'))){
 await p.api(op,{...data,confirm:r.changes});edit.value=null;await p.submit('status');await load()
 }}catch(e:any){error.value=e.message}finally{working.value=false}
}
async function check(list:any[]){
 working.value=true
 try{for(const e of list)await p.api('probe',{name:e.name});await p.submit('status');await load()}catch(e:any){error.value=e.message}finally{working.value=false}
}
function exportLog(){
 const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(history.value.events,null,2)],{type:'application/json'}));a.download='events.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)
}
async function repairRoutes(){
 if(working.value)return
 working.value=true
 try{
   error.value=''
   await p.api('repair_routes')
 }catch(e:any){error.value=e.message}
 finally{working.value=false;await p.submit('status')}
}
</script>
<template>
<div class="ops">
<div class="cards"><article v-for="[title,n] in summary"><small>{{title}}</small><strong>{{n}}</strong></article></div>
<section><select v-model="hours"><option v-for="h in tab==='流量统计'?[1,6,24,168,720,2160,8760]:[1,6,24,168,720,2160]" :value="h">{{h<24?h+' 小时':h/24+' 天'}}</option></select><button class="soft" @click="submit('status');load()">刷新</button><button class="soft" @click="exportLog">导出当前事件</button><span role="alert">{{error}}</span></section>
<article v-if="['运行总览','网络异常'].includes(tab)&&(abnormal.length||status.operations?.stops?.length||status.operations?.unavailable)">
<b>Incus 运行异常与停止任务</b><p>只读提示，不代表网络隔离。启动或关机期间可能短暂出现，请刷新复核。</p>
<p v-if="status.operations?.unavailable">停止任务数据暂不可用</p>
<p v-for="o in status.operations?.stops" :class="{warn:stopMinutes(o.since)>=5}">{{o.project}} / {{o.name}} · {{stopMinutes(o.since)>=5?'停止超过 5 分钟，建议检查宿主机进程和存储':'停止中'}} · {{stopMinutes(o.since)}} 分钟</p>
<p class="warn" v-for="i in abnormal">{{i.project}} / {{i.name}} · {{i.issues.join(' · ')}}</p></article>
<template v-if="tab==='网络异常'">
<article><b>异常档案 · 按 UUID 归档</b><table><thead><tr><th>实例</th><th>风险</th><th>7 天 / 90 天</th><th>最近异常</th><th>处置</th></tr></thead><tbody><tr v-for="(r,id) in history.risk"><td>{{guest(id)}}<small>{{id}}</small></td><td>{{r.week>=3?'高 · 重复发生':status.holds?.[id]?'待复核':'已离开隔离列表'}}</td><td>{{r.week}} / {{r.total}}</td><td>{{when(r.last)}}</td><td><button class="soft" @click="caseId=String(id);name=caseId">打开档案</button></td></tr></tbody></table>
<form v-if="caseId" @submit.prevent="annotate"><label>{{guest(caseId)}}<input v-model.trim="note" required maxlength="160" placeholder="复核结论或处置备注"></label><button>追加记录</button><button type="button" class="soft" @click="name='';caseId=''">全部档案</button></form></article>
<article v-if="!Object.keys(status.holds||{}).length">当前没有隔离实例</article>
<article v-for="(h,id) in status.holds"><b>{{guest(id)}} · {{h.reason}}</b><p>{{when(h.at)}} · {{status.bindings[id]?(status.bindings[id].direct_only?'仅入口 IPv4 直连':'完全隔离'):'未接管 · 禁止落地'}} <span v-if="status.bindings[id]">· {{h.phase}}</span> · out {{status.clients[id]||'等待确认'}}</p>
<p v-if="h.lease_pending">新地址 {{h.candidate_ip}} · 核验期间暂停主动出网。超时后保持完全隔离，请核对 Incus 租约再重新登记。</p><p v-if="h.rechecked_at">启动 / 重装后核验 {{when(h.rechecked_at)}} <span v-if="h.lease_verified_at"> · 已核对 Incus 租约 {{when(h.lease_verified_at)}}</span></p><p v-if="h.rebuilt_at">检测到实例代次或镜像变化 {{when(h.rebuilt_at)}}，不自动恢复授权。</p>
<p v-if="h.escalation">风险升级记录 · {{h.escalation}}</p>
<p>登记 {{h.previous?.ip}} / {{h.previous?.mac}} · 原出口 {{h.previous?.target}}</p>
<p>发现 {{h.observed?.actual4}} {{h.observed?.actual6}} / {{h.observed?.mac}}</p>
<p v-if="!status.bindings[id]">仅撤销受管客户端和落地授权，未封禁原生网络。</p><p v-else>仅入口直连可用于软件源和系统初始化，仍禁止落地和应用分流。完全隔离会阻断主动出网。复核解除后需重新授权。</p>
<button v-if="status.bindings[id]" class="soft" @click="isolate(String(id),status.bindings[id].direct_only?'full':'direct')">{{status.bindings[id].direct_only?'完全隔离':'恢复入口直连'}}</button>
<button class="soft" @click="submit('sync')">重新检查</button> <button v-if="status.bindings[id]" class="soft" @click="reidentify(String(id))">重新登记</button> <button @click="release(String(id))">复核解除</button></article>
</template>
<template v-else-if="tab==='流量统计'">
<p>5 分钟明细保留 30 天，按 UTC 日归档至一年。应用按受控 DNS 虚拟地址计量转发字节，不含无法归属的直连及纯网段流量。实例含直连及内网，出口含探测流量。各维度请勿相加。近 29 个完整 UTC 日汇总不一致项 {{history.discrepancies??"—"}}。</p>
<article><select v-model="name"><option value="">全部出口趋势</option><option v-for="r in history.bytes" :value="r.id">{{guest(r.id)}}</option></select><div class="trend"><span v-for="t in history.trend" :style="{background:'#138a78',height:(2+88*(t[1]+t[2])/Math.max(1,...history.trend.map(x=>x[1]+x[2])))+'px'}" :title="when(t[0])+' '+fmt(t[1]+t[2])"></span></div></article>
<article class="ledger"><table><thead><tr><th>维度</th><th>对象</th><th>实时 ↑ / ↓ Mbps</th><th>上传</th><th>下载</th><th>总量</th></tr></thead><tbody><tr v-for="r in totals"><td>{{r.kind}}</td><td>{{guest(r.id)}}</td><td>{{history.live?.[r.id]?.map(x=>x.toFixed(3)).join(" / ")||"—"}}</td><td>{{fmt(r.up)}}</td><td>{{fmt(r.down)}}</td><td><meter :value="r.up+r.down" :max="Math.max(1,...totals.map(x=>x.up+x.down))"/> {{fmt(r.up+r.down)}}</td></tr></tbody></table></article>
<details><summary>应用 DNS 命中 · 本次启动以来</summary><p v-for="r in history.hits">{{guest(r.id)}} · {{r.app}} · {{r.queries}} 次</p></details>
</template>
<template v-else>
<section><input v-model="search" placeholder="搜索出口、协议、资源池"><button :disabled="working" @click="check(exits)">检测筛选结果</button></section>
<article v-if="tab==='资源池'"><b>按资源池批量分配 · 在实例管理中选择受管实例</b><section><select v-model="pool"><option value="">选择池</option><option v-for="n in pools">{{n}}</option></select><select v-model="strategy"><option value="load">按占用率</option><option value="least">最少用户</option><option value="sticky">优先保留现有</option><option value="fixed">指定成员</option></select><select v-if="strategy==='fixed'" v-model="fixed"><option v-for="e in status.exits.filter(e=>status.limits?.[e.name]?.pool===pool)">{{e.name}}</option></select><label v-if="strategy==='load'"><input type="checkbox" v-model="weighted">按权重均衡</label><button :disabled="working||!pool||!selected.length" @click="plan('allocate',{pool,weighted:strategy==='load'&&weighted,strategy,fixed,ids:selected})">预览分配 {{selected.length}} 台</button></section>
<details><summary>用户切换频率 · 0 不限制</summary><form @submit.prevent="submit('rate',rate)"><label v-for="(s,k) in {seconds:'冷却秒数',hour:'每小时次数',day:'每天次数'}">{{s}}<input required type="number" min="0" max="86400" v-model.number="rate[k]"></label><button>保存</button></form></details></article>
<p v-if="edit">普通限制只需设置名额。预留名额用于故障接替，权重越大，均衡分配时越容易选中。暂停新增保留现有用户，维护会按下方设置迁移或阻断流量。锁定 IPv4 后若地址变化，需人工解锁。</p>
<form v-if="edit" @submit.prevent="plan('limits',edit)">
<b>{{edit.name}}</b><label>资源池名称<input v-model.trim="edit.pool"></label>
<label v-for="(s,k) in {max:'名额 · 0 不限',reserve:'预留名额',weight:'权重',fail:'连续失败切换次数',recover:'连续成功回切次数'}">{{s}}<input type="number" required min="0" v-model.number="edit[k]"></label>
<label><input type="checkbox" v-model="edit.manual">允许用户选择</label><label><input type="checkbox" v-model="edit.auto">允许均衡分配</label>
<label>锁定实际出口 IPv4<input v-model.trim="edit.pin" placeholder="留空仅记录变化"></label><label v-if="edit.locked"><input type="checkbox" required v-model="edit.unlock">确认解除锁定并复测</label>
<label v-if="edit.mode==='maintenance'">每轮排空台数<input type="number" min="0" max="500" v-model.number="edit.batch" placeholder="0 为一次完成"></label><label v-if="edit.mode==='normal'&&status.limits?.[edit.name]?.mode==='maintenance'">恢复观察秒数<input type="number" min="0" max="86400" v-model.number="edit.observe" placeholder="0 为验证后立即恢复"></label>
<label>状态<select v-model="edit.mode"><option v-for="(t,m) in tags" :value="m">{{t}}</option></select></label>
<label v-if="edit.mode==='maintenance'">维护期间<select v-model="edit.to"><option value="@pool">同池自动接替</option><option value="block">阻断此出口</option><option v-for="e in status.exits.filter(x=>x.name!==edit.name)" :value="e.name">{{e.name}}</option></select></label>
<button :disabled="working">预览并保存</button><button type="button" class="soft" @click="edit=null">取消</button></form>
<article v-if="tab==='健康中心'">
<section><b>出口网络完整性</b><button :disabled="working || !status.exits.length" @click="repairRoutes">检查并修复出口网络</button></section>
<p>核对代理网卡、策略规则、防泄漏和带标记的内核路由。按地址族独立补齐缺失配置，保留外部规则。每条在用线路抽取一个在线绑定，按实例地址和入站网桥查询内核转发方向，不会主动访问网站。在线绑定数不含单独的应用分流。不会切换用户出口。修复次数从本次控制服务启动算起。</p>
<div v-for="e in status.exits" :key="e.device" style="padding:8px 0;overflow-wrap:anywhere">
<b>{{e.name}} · {{e.device}}</b>
<span v-if="!e.network_path"> 等待检查</span>
<span v-else-if="e.network_path.error" class="warn"> {{e.network_path.error}} {{e.network_path.retry ? '约 '+e.network_path.retry+' 秒后重试':''}}</span>
<span v-else> · 网卡及 IPv4 路径正常 · IPv6 {{e.network_path.ipv6}} · 防护{{Object.keys(status.bindings||{}).length?'已核对':'无绑定'}}</span>
<small v-if="e.network_path?.error">IPv4 {{e.network_path.ipv4 || '待核验'}} · IPv6 {{e.network_path.ipv6 || '待核验'}}</small>
<small v-if="e.network_path?.alternate">已使用备用规则优先级，保留原网卡规则</small>
<small v-if="e.network_path?.bindings!=null" :class="{warn:e.network_path.forwarding==='转发选路异常'}">在线绑定 {{e.network_path.bindings}} 台 · {{e.network_path.forwarding||'暂无转发样本'}}</small>
<small v-if="e.network_path?.sampled" :class="{warn:e.network_path.drop_streak>=2}">防泄漏拦截 · 最近一次采样增加 {{e.network_path.drop_delta}} 包 <b v-if="e.network_path.drop_streak>=2">连续 {{e.network_path.drop_streak}} 次增长，请检查转发路径</b></small>
<small v-if="e.network_path?.checked">{{when(e.network_path.checked)}} · 已修复 {{e.network_path.repairs}} 次 <span v-if="e.network_path.last"> · 最近恢复 {{when(e.network_path.last)}} {{e.network_path.reason}}</span></small>
</div></article>
<article><p>必选项决定故障切换。可选的 IPv6 或 UDP 不通时，IPv4 TCP 仍可使用。开启定期探测后，完整能力约每 5 分钟复测一次，也可手动检测。HTTP/HTTPS 通过加密 DNS 解析域名，不具备普通 UDP 能力。</p><table><thead><tr><th>出口 / 资源池</th><th>健康 · 样本通过率</th><th>维护</th><th>占用 / 名额</th><th>实际地址</th><th>能力</th><th>操作</th></tr></thead>
<tbody><tr v-for="e in exits"><td>{{e.name}}<small>{{status.limits?.[e.name]?.pool||'未分组'}}</small><small class="warn" v-if="status.limits?.[e.name]?.max && e.used>=status.limits[e.name].max*0.8">容量已达 80%</small></td><td><strong class="warn" v-if="e.network_path?.error || e.network_path?.forwarding==='转发选路异常'">转发异常 · </strong><strong v-else-if="e.network_path?.drop_streak>=2" class="warn">防泄漏拦截 · </strong>落地探测 {{e.state}}<small>接入延迟 {{e.access_latency ? e.access_latency.ms+' ms':'--'}}</small><small>HTTPS 出网耗时 {{e.health?.result ? e.health.result.ms+' ms':'--'}}</small><small>{{availability(e.name)}}</small><small class="warn">{{e.health?.cause}}</small>
<small v-if="e.health?.failures">连续 {{e.health.failures}} 次 · 自 {{when(e.health.since)}}</small>
<small v-else-if="e.health?.recovered">恢复于 {{when(e.health.recovered)}}</small>
<small v-if="e.health?.ddns">DDNS · {{e.health.ddns.state}} {{e.health.ddns.reason}} · 生效 {{e.health.ddns.active}}<span v-if="e.health.ddns.candidate"> → 候选 {{e.health.ddns.candidate}}</span><span v-if="e.health.ddns.retry_at"> · 第 {{e.health.ddns.failures}} 次失败，{{when(e.health.ddns.retry_at)}} 后重试</span></small></td><td>{{status.limits?.[e.name]?.locked?'地址锁定':tags[status.limits?.[e.name]?.mode||'normal']}}<small v-if="status.limits?.[e.name]?.waiting?.length">待迁 {{status.limits[e.name].waiting.length}}</small><small v-if="status.limits?.[e.name]?.until">观察至 {{when(status.limits[e.name].until)}}</small></td><td>{{e.used}} / {{status.limits?.[e.name]?.max||'不限'}}</td><td>{{e.health?.result?.ip||'—'}}<small v-if="e.kind==='wg'">握手 {{e.health?.handshake?.[0]?when(e.health.handshake[0]):'未确认'}} · 收发 {{e.health?.transfer?.join(' / ')}}</small></td><td><Capabilities :exit="e"/></td><td><button class="soft" @click="open(e)">配置</button> <button :disabled="working" @click="check([e])">检测</button></td></tr></tbody></table></article>
</template>
<article><section><b>历史记录 · 最近 500 条</b><select v-if="tab==='健康中心'" v-model="eventType" @change="load"><option>探测</option><option>DDNS</option><option>出口恢复</option><option>出口负载</option><option>出口压力</option><option>出口集中</option><option>路由修复</option><option>主备变化</option><option>地址变化</option></select><select v-if="tab==='健康中心'" v-model="name"><option value="">全部出口</option><option v-for="e in status.exits">{{e.name}}</option></select></section>
<div v-if="tab==='健康中心'&&eventType==='探测'" class="trend"><span v-for="r in history.events.slice(0,100).reverse()" :style="{background:r.data.error?'#c65338':'#138a78',height:Math.min(90,8+(r.data.result?.ms||0)/5)+'px'}" :title="when(r.at)+' '+r.id+' HTTPS 出网耗时 '+(r.data.result ? r.data.result.ms+' ms':'失败')"></span></div>
<details v-for="r in history.events"><summary>{{when(r.at)}} · {{r.kind}} · {{guest(r.id)}} · <span v-if="r.kind==='主备变化'&&r.data.primary">{{r.data.primary}} · {{r.data.to==='backup'?'备用接管':r.data.to==='primary'?'主线路恢复':'双线阻断'}}</span>{{r.data.note||r.data.action||r.data.reason||r.data.cause||r.data.state||r.data.error||r.data.result?.ip||''}}</summary><pre>{{JSON.stringify(r.data,null,2)}}</pre></details></article>
</div>
</template>
