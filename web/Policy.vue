<script setup lang="ts">
import {computed,ref,onMounted} from 'vue'
const props=defineProps<{api:Function,status:any,selected:string[]}>()
const data=ref<any>(), g=ref<any>(), draft=ref<any>(), ix=ref(-1), search=ref(''), category=ref(''), warning=ref(''), busy=ref(false), report=ref<any>(), mode=ref('edit')
const page=ref('分流策略'), detail=ref(''), custom=ref(''), lines=ref(''), id=ref(''), domain=ref(''), diag=ref<any>(),hits=ref<any[]>([]),group=ref('')
const poolName=ref(''),primary=ref(''),standby=ref('')
function addPool(){
 const n=poolName.value.trim()
 if(!n||n in Object.prototype||!primary.value||primary.value===standby.value)return
 g.value.pools[n]={target:primary.value,backup:standby.value}
 for(const r of g.value.rules)if(r.pool===n)Object.assign(r,g.value.pools[n])
 poolName.value='';primary.value='';standby.value='';report.value=null
}
const scopes:any={all:'全部受管实例',protected:'受保护家宽',ids:'指定实例',exits:'指定默认出口',project:'Incus Project',group:'实例组'}
const apps=computed<any>(()=>({...data.value?.catalog.apps,...g.value?.custom}))
const cats=computed(()=>[...new Set(Object.values<any>(apps.value).map(a=>a.category))])
const visible=computed(()=>Object.keys(apps.value).filter(k=>{const a=apps.value[k];return (!category.value||category.value===a.category)&&[a.name,k,...a.domains,...a.networks].join(' ').toLowerCase().includes(search.value.trim().toLowerCase())}))
const managed=computed<any[]>(()=>props.status.instances.filter((i:any)=>props.status.bindings[i.id]))
const exits=computed(()=>props.status.exits.map((e:any)=>e.name))
const label=(t:string)=>({block:'禁止访问',direct:'宿主机直连'} as any)[t]||t
const members=computed(()=>{switch(draft.value?.scope){
case 'exits':return ['direct',...exits.value].map(k=>[k,label(k)])
case 'ids':return managed.value.map(i=>[i.id,i.project+' / '+i.name])
case 'group':return Object.keys(g.value.groups).map(n=>[n,n])
case 'project':return [...new Set(managed.value.map(i=>i.project))].map(n=>[n,n])
default:return []}})
async function work(fn:Function){if(busy.value)return;busy.value=true;warning.value='';try{await fn()}catch(e:any){warning.value=e.message}finally{busy.value=false}}
function reset(r:any){data.value=r;g.value={custom:{},groups:{},pools:{},rules:[],...r.govern};draft.value=null;report.value=null;diag.value=null;detail.value=''}
onMounted(()=>work(async()=>reset(await props.api('library'))))
function edit(i=-1,copy=false){ix.value=copy?-1:i;report.value=null;category.value='';search.value='';draft.value=i<0?{name:'',apps:[],categories:[],enabled:true,target:'block',backup:'',scope:'all',members:[]}:JSON.parse(JSON.stringify(g.value.rules[i]));if(copy)draft.value.name+=' 副本'}
function save(){if(!draft.value.name.trim()||(!draft.value.apps.length&&!draft.value.categories.length)){warning.value='请填写策略名称并选择应用';return}
 if(ix.value<0)g.value.rules.push(draft.value);else g.value.rules[ix.value]=draft.value
 draft.value=null;warning.value='';report.value=null}
function shift(i:number,d:number){const a=g.value.rules;a.splice(i+d,0,...a.splice(i,1));report.value=null}
function check(all:boolean){const s=new Set(draft.value.apps);for(const k of visible.value)all?s.add(k):s.delete(k);draft.value.apps=[...s]}
function build(m:string){return {govern:g.value,mode:m,version:data.value.version,digest:data.value.pending?.digest}}
async function preview(m='edit'){await work(async()=>{mode.value=m;report.value=await props.api('preview',build(m))})}
async function commit(){await work(async()=>{await props.api('govern',build(mode.value));reset(await props.api('library'));warning.value='配置已应用';page.value='分流策略'})}
function addCustom(){
 const k=detail.value.startsWith('user_')?detail.value:'user_'+Date.now()
 const list=lines.value.toLowerCase().split(/\s+/).filter(Boolean)
 if(!custom.value.trim()||!list.length)return
 g.value.custom[k]={name:custom.value.trim(),category:'自定义',domains:list.filter(l=>!l.includes('/')),networks:list.filter(l=>l.includes('/'))}
 custom.value='';lines.value='';detail.value='';report.value=null
}
function show(k:string){detail.value=k;custom.value='';lines.value='';if(k.startsWith('user_')){custom.value=apps.value[k].name;lines.value=[...apps.value[k].domains,...apps.value[k].networks].join('\n')}}
const changed=computed(()=>Object.keys(data.value?.pending?.apps||{}).filter(k=>JSON.stringify(data.value.pending.apps[k])!==JSON.stringify(data.value.catalog.apps[k])))
const dirty=computed(()=>g.value&&JSON.stringify(g.value)!==JSON.stringify({custom:{},groups:{},pools:{},rules:[],...data.value.govern}))
function removeGroup(n:string){delete g.value.groups[n];report.value=null}
function removeApp(k:string){delete g.value.custom[k];show('');report.value=null}
function addGroup(){if(!group.value.trim()||!props.selected.length||['__proto__','constructor','prototype'].includes(group.value.trim()))return;g.value.groups[group.value.trim()]=[...props.selected];group.value='';report.value=null}
</script>
<template>
<div class="pol">
<nav><button v-for="x in ['分流策略','应用规则库','实例组','出口组','分流诊断']" :disabled="!!draft||busy" :class="{soft:page!==x}" @click="page=x;report=null;category='';search=''">{{x}}</button></nav>
<p role="status">{{warning}}</p>
<template v-if="data">
<section><b>{{g.rules.length}} 条策略</b><b>{{Object.keys(apps).length}} 个应用</b><b>{{managed.length}} 台受管实例</b><small>策略只作用于已接管实例。禁止规则优先，其余同类规则从上至下匹配。</small></section>
<section v-if="!draft"><button :disabled="busy" @click="preview()">预览影响并保存{{dirty?' · 未保存':''}}</button><button class="soft" v-if="data.undo" :disabled="busy||dirty" @click="preview('rollback')">回退上一版</button><button class="soft" v-if="dirty" @click="work(async()=>reset(await props.api('library')))">放弃草稿</button></section>
<article v-if="report"><h3>变更预览 · {{mode==='rollback'?'回退':mode==='update'?'升级规则库':'更新策略'}}</h3>
<p>将匹配 {{report.instances}} 台实例。启用应用规则将接管这些实例的普通 DNS，可能影响内网解析。已运行应用的私有缓存和长连接可能需要重连。</p>
<p v-for="(n,k) in report.counts">{{k}} · {{n}} 台</p><p v-for="s in report.warnings" class="warn">{{s}}</p>
<section><button :disabled="busy" @click="commit">确认应用</button><button class="soft" @click="report=null">取消</button></section></article>
<template v-else>
<template v-if="page==='分流策略'&&!draft">
<button @click="edit()">＋ 新建策略</button>
<section><b>常用模板</b><button class="soft" v-for="[title,dest] in [['禁止访问','block'],['使用入口机','direct'],['指定专线',exits[0]],['主备切换',exits[1]]]" :disabled="!dest" @click="edit();draft.name=title;draft.target=title==='主备切换'?exits[0]:dest;draft.backup=title==='主备切换'?exits[1]:''">{{title}}</button></section>
<small>模板只会填写草稿，专线预选第一条线路，请核对后再提交。主备需要两条出口。共享 CDN 地址优先使用域名规则，避免把同 IP 的其他应用一同分流。</small>
<article><table><thead><tr><th>顺序</th><th>名称</th><th>应用</th><th>范围</th><th>动作 / 备用</th><th>启用</th><th>操作</th></tr></thead>
<tbody><tr v-for="(r,i) in g.rules"><td><button class="soft" :disabled="!i" @click="shift(i,-1)">↑</button> <button class="soft" :disabled="i===g.rules.length-1" @click="shift(i,1)">↓</button></td><td>{{r.name}}</td><td>{{r.apps.length}} 个 · {{r.categories?.length||0}} 类</td><td>{{scopes[r.scope]}}</td><td>{{r.pool?'组 · '+r.pool+' → ':''}}{{label(r.target)}} {{r.backup?' / '+r.backup:''}}</td><td><input type="checkbox" v-model="r.enabled"></td><td><button class="soft" @click="edit(i)">编辑</button> <button class="soft" @click="edit(i,true)">复制</button> <button class="soft" @click="g.rules.splice(i,1)">删除</button></td></tr>
<tr v-if="!g.rules.length"><td colspan="7">尚无强制策略。新建后可按应用、实例或受保护出口指定动作。</td></tr></tbody></table></article>
</template>
<article v-if="draft">
<h3>1　策略名称与生效范围</h3><p>全部受管实例包含后续自动接管的实例。只想应用到部分客户时请改为指定实例或实例组。</p>
<section><input v-model="draft.name" maxlength="72" placeholder="策略名称"><select v-model="draft.scope" @change="draft.members=[]"><option v-for="(s,k) in scopes" :value="k">{{s}}</option></select><button class="soft" v-if="draft.scope==='ids'" @click="draft.members=[...selected]">使用实例页已选项</button></section>
<div class="choices" v-if="members.length"><label v-for="[k,n] in members"><input type="checkbox" v-model="draft.members" :value="k">{{n}}</label></div>
<h3>2　选择应用 · 已选 {{draft.apps.length}} 个</h3>
</article>
<template v-if="draft||page==='应用规则库'">
<section v-if="!draft"><span>V2Fly · {{data.catalog.revision.slice(0,10)}} + Shlii</span><button :disabled="busy||dirty" @click="work(async()=>reset(await props.api('refresh_catalog')))">检查上游更新</button>
<button v-if="data.pending" :disabled="dirty||busy||data.pending.digest===data.catalog.digest" @click="preview('update')">预览规则更新 · {{changed.length}} 个变化</button></section>
<details v-if="!draft&&data.pending"><summary>查看更新差异</summary><p v-for="k in changed">{{k}}　新增 {{data.pending.apps[k].domains.filter(d=>!apps[k]?.domains.includes(d)).join('、')}}　移除 {{apps[k]?.domains.filter(d=>!data.pending.apps[k].domains.includes(d)).join('、')}}</p></details>
<section><input v-model="search" placeholder="搜索名称、域名或应用 ID"><select v-model="category"><option value="">全部分类</option><option v-for="c in cats">{{c}}</option></select><span>{{visible.length}} 项</span>
<template v-if="draft"><button class="soft" @click="check(true)">全选当前结果</button><button class="soft" @click="check(false)">取消当前结果</button><label v-if="category&&category!=='自定义'"><input type="checkbox" v-model="draft.categories" :value="category">整个分类（含未来新增，不能单独排除）</label></template></section>
<div class="choices"><label v-for="k in visible" :key="k"><input v-if="draft" type="checkbox" v-model="draft.apps" :value="k"><span>{{apps[k].name}}<small>{{apps[k].category}} · {{apps[k].domains.length+apps[k].networks.length}} 条</small></span><button v-if="!draft" class="soft" @click="show(k)">详情</button></label></div>
<article v-if="detail&&!draft"><b>{{apps[detail].name}} · {{apps[detail].source||'Shlii / 本地'}}</b><p style="overflow-wrap:anywhere">{{[...apps[detail].domains,...apps[detail].networks].join(' · ')}}</p><button v-if="detail.startsWith('user_')" @click="removeApp(detail)">删除应用</button></article>
<article v-if="!draft"><h3>自定义应用</h3><input v-model="custom" placeholder="自定义应用名称"><p>每行一个域名后缀、=精确域名或 CIDR。IPv6 网段仅对双栈实例生效。严格模式不允许通过网段放行。</p><textarea v-model="lines" rows="5" placeholder="example.com"></textarea><section><button @click="addCustom">{{detail.startsWith('user_')?'修改':'新增'}}至草稿</button></section></article>
</template>
<article v-if="draft"><h3>3　处理方式</h3><section><select v-if="Object.keys(g.pools).length" v-model="draft.pool" @change="draft.pool&&Object.assign(draft,g.pools[draft.pool])"><option value="">单独指定</option><option v-for="(_,n) in g.pools" :value="n">出口组 · {{n}}</option></select><select :disabled="!!draft.pool" v-model="draft.target" @change="draft.backup=''"><option v-for="t in ['block','direct',...exits]" :value="t">{{label(t)}}</option></select><select v-if="exits.includes(draft.target)" :disabled="!!draft.pool" v-model="draft.backup"><option value="">故障时阻断</option><option v-for="n in exits.filter(x=>x!==draft.target)" :value="n">备用 · {{n}}</option></select></section>
<h3>4　核对并提交</h3><p>{{scopes[draft.scope]}} · {{draft.apps.length}} 个应用 → {{label(draft.target)}} {{draft.backup? "备用 "+draft.backup:""}}。加入草稿后点击预览影响并保存。</p><section><button @click="save">加入草稿</button><button class="soft" @click="draft=null">取消编辑</button></section></article>
<article v-if="page==='实例组'"><p>先在实例管理勾选实例，输入组名后保存。使用同名将替换组成员。</p><section><input v-model="group" placeholder="实例组名称"><button :disabled="!selected.length" @click="addGroup">保存 {{selected.length}} 台到草稿</button></section><p v-for="(ids,n) in g.groups">{{n}} · {{ids.length}} 台 <button class="soft" @click="removeGroup(n)">移除</button></p></article>
<article v-if="page==='出口组'"><p>多个策略可共用一对主备出口。同名保存将同步修改引用它的策略。</p><section><input v-model="poolName" placeholder="出口组名称"><select v-model="primary" @change="standby=''"><option value="">选择主出口</option><option v-for="n in exits" :value="n">{{n}}</option></select><select v-model="standby"><option value="">故障时阻断</option><option v-for="n in exits.filter(n=>n!==primary)" :value="n">{{n}}</option></select><button :disabled="!primary||!poolName.trim()" @click="addPool">保存到草稿</button></section><p v-for="(pool,n) in g.pools">{{n}} · {{pool.target}} / {{pool.backup||'阻断'}} <button class="soft" @click="delete g.pools[n]">移除</button></p></article>
<article v-if="page==='分流诊断'"><p>按已保存的域名策略计算。实际流量还受 DNS 缓存、连接复用和设备状态影响。</p><section><select v-model="id"><option value="">选择已接管实例</option><option v-for="i in managed" :value="i.id">{{i.project}} / {{i.name}}</option></select><input v-model="domain" placeholder="输入要分析的域名"><button :disabled="!id||!domain||dirty" @click="work(async()=>diag=await props.api('diagnose',{id,domain}))">分析匹配</button></section>
<p v-if="diag">{{diag.domain}} · {{apps[diag.app]?.name||'未命中应用'}} → {{label(diag.target)}}，默认 {{label(diag.default)}}</p><button class="soft" @click="work(async()=>hits=(await props.api('stats')).hits)">刷新 DNS 命中统计</button>
<p v-for="row in hits">{{status.bindings[row.id]?.name||'历史实例'}} · {{apps[row.app]?.name||row.app}} · {{row.queries}} 次</p></article>
</template>
</template>
</div>
</template>
