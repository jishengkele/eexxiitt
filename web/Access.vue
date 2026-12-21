<script setup lang="ts">
import {computed,ref,watch} from 'vue'
const p=defineProps<{status:any,api:Function,submit:Function}>()
const emit=defineEmits(['go'])
const s=ref<any>({mode:'all',auto:true,project:'default',target:'direct',direct:true,allowed:['direct'],...p.status.access})
s.value.allowed=['direct',...(s.value.allowed||[]).filter((n:string)=>n!=='direct')]
s.value.trusted6=s.value.trusted6||[]
const uplinks=computed(()=>Array.from(new Set<string>([...s.value.trusted6,...p.status.instances.map((i:any)=>i.candidate6).filter((v:string)=>v&&(s.value.project==='*'||v.split(' ')[0]===s.value.project))])))
s.value.target='direct'
s.value.direct=true
const modes=[
 ['all','开放全部普通出口','现有及新增普通线路自动进入用户菜单。'],
 ['selected','仅开放指定出口','只允许下方勾选的线路。新增出口需手动勾选。'],
 ['split','仅应用分流','新实例默认直连，执行管理员策略，不提供用户切换。'],
 ['off','暂不开放','撤销继承的切换权限，保留当前路由、分流和单独授权。']]
const ports=computed(()=>['direct',...p.status.exits.filter((e:any)=>!e.dedicated&&!e.admin).map((e:any)=>e.name)])
const names=computed(()=>s.value.mode==='all'?ports.value.filter(n=>n!=='direct'||s.value.direct):ports.value.filter(n=>s.value.allowed?.includes(n)))
const label=(n:string)=>n==='direct'?'入口机直连':n
const includeReadonly=ref(true),adopt=ref(false),report=ref<any>(),busy=ref(false),error=ref(''),done=ref(false)
watch([s,adopt,includeReadonly],()=>{report.value=null;done.value=false;error.value=''}, {deep:true})
async function sync(save=false){
 busy.value=true;error.value='';done.value=false
 try{
  const args={include_readonly:includeReadonly.value,settings:{...s.value,allowed:s.value.mode==='selected'?s.value.allowed:[]},adopt:adopt.value}
  if(!save){report.value=await p.api('access',{...args,preview:true});return}
  await p.api('access',{...args,confirm:report.value})
  report.value=null;adopt.value=false;await p.submit('status');done.value=true
 }catch(e:any){error.value=e.message;report.value=null}finally{busy.value=false}
}
</script>
<template>
<article class="guide"><h3>下发可选线路 · 新实例默认入口机直连</h3>
<p>下发后，用户输入 out 自行选择。已有实例继续使用当前线路。需要立即改变出口，请<button class="soft" @click="emit('go','实例管理')">前往实例管理</button>。</p>
<p v-if="status.access && ['all','selected'].includes(status.access.mode) && status.access.target!=='direct'" class="warn">原设置中新实例走 {{status.access.target}}，保存后改为入口机直连，并允许用户选回直连。</p><b>1　谁可以使用出口</b>
<p>当前设置 · {{modes.find(m=>m[0]===status.access?.mode)?.[1]||(status.enroll?'旧版项目自动接管':'尚未设置')}}。保存后替代原项目自动接管。单独授权、已禁用和隔离实例默认不动。</p>
<label>实例范围　<select v-model="s.project"><option value="*">全部项目</option><option v-for="project in new Set(status.instances.map((r:any)=>r.project))">{{project}}</option></select></label>
<div class="choices"><label v-for="[id,title,help] in modes"><input type="radio" v-model="s.mode" :value="id"><span><b>{{title}}</b><small>{{help}}</small></span></label></div>
</article>
<article v-if="['all','selected'].includes(s.mode)"><b>2　客户可以选择哪些线路</b>
<section v-if="s.mode==='selected'"><label v-for="n in ports"><input type="checkbox" v-model="s.allowed" :disabled="n==='direct'" :value="n"> {{label(n)}}</label></section>
<section v-else><span class="pill">入口机直连 · 默认</span><span v-for="n in names.filter(n=>n!=='direct')" class="pill">{{n}}</span></section>
<p v-if="ports.length===1">暂无普通出口。<button class="soft" @click="emit('go','落地出口')">添加出口</button></p>
<small v-for="e in status.exits.filter((e:any)=>e.admin||e.dedicated)">🔒 {{e.name}} · {{e.admin?'管理员专用':'分流专用'}}</small>

<p>已接管实例保留当前出口。若不在新列表内，请先迁移或补充勾选。入口直连无 DNS 及分流策略时，新接管实例保留原生双栈；走落地时默认限制主动 IPv6。</p></article>
<article v-if="uplinks.length"><b>信任宿主机分配的公网 IPv6 网卡</b>
<p>仅勾选你管理的 Incus routed 上联。按项目、设备和上联匹配，逐台核对宿主机端口、MAC 和固定 IPv6。新增实例自动沿用选择。</p>
<section><label v-for="v in uplinks" :key="v"><input type="checkbox" :value="v" v-model="s.trusted6">{{v.split(' ').join(' / ')}} · {{status.instances.filter((i:any)=>i.candidate6===v).length}} 台</label></section>
<p>入口直连保留公网 IPv6。选择落地或启用应用策略时，限制第二张网卡主动出网，防止绕过出口。取消信任可能导致双网卡实例隔离。</p></article>
<article><b>3　确认同步范围</b>
<section v-if="s.mode!=='off'"><label><input type="checkbox" v-model="s.auto"> 新建及稍后就绪的实例自动继承</label>
<label v-if="s.mode!=='split'"><input type="checkbox" v-model="includeReadonly" :disabled="adopt"> 同时开放当前线路在列表内的只读实例（禁用和隔离除外）</label>
<label><input type="checkbox" v-model="adopt"> 覆盖原有单独授权、资源池订阅和旧项目授权，统一改为继承（禁用和隔离除外）</label></section>
<p>自动巡检会安装或修复 out。同步不会主动切换现有用户，启用应用规则可能改变 DNS 和 IPv6 路径。新实例名额不足时将等待下次巡检。</p>
<button @click="sync()" :disabled="busy">预览影响</button>
<div v-if="report" class="preview"><h3>预计更新 {{report.changed}} 台 · 新接管 {{report.assigned}} 台</h3>
<p v-if="report.restored6?.length">将解除 {{report.restored6.length}} 台仅因 Incus 网卡数量被拒绝且已通过核验的未接管实例。其他隔离保留。</p>
<p v-if="report.allowed.length">用户可选　{{report.allowed.map(label).join("、")}} · 原只读开放 {{report.adopted}} 台</p>
<p>符合条件 {{report.ready}}　等待就绪或名额 {{report.waiting}}　保留例外 {{report.except}}　隔离或阻断 {{report.blocked}}</p>
<p v-if="report.conflicts" class="warn">有 {{report.conflicts}} 台的当前出口不在可选列表，请先处理。</p>
<button :disabled="busy||!!report.conflicts" @click="sync(true)">保存并立即同步</button></div>
<p v-if="error" class="warn">{{error}}</p>
<p v-if="done">✓ 已应用。客户端后台安装中，用户可在终端输入 out。<button class="soft" @click="emit('go','实例管理')">查看实例进度</button></p>
</article>
</template>
