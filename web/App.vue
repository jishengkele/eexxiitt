<script setup lang="ts">
import {ref,computed} from 'vue'
import Ops from './Ops.vue'
import Policy from './Policy.vue'
const subscriptions=ref<string[]>([])
const dual=ref(false),strict=ref(false)
const allowed=ref<string[]>([]),project=ref('default'),keep=ref(false),native=ref(false)
function reidentify(id:string){
 const row=status.value.instances.find((i:any)=>i.id===id),b=status.value.bindings[id]
 if(!row||!b)return
 const fmt=(r:any)=>[r.bridge,r.mac,r.ip,r.ip6].filter(Boolean).join(' / ')
 if(confirm('请确认新的地址来自管理员操作。重新登记后仍保持隔离，需单独复核解除。\n原身份 '+fmt(b)+'\n新身份 '+fmt(row))){
   submit('reidentify',{ids:[id],confirm:{[id]:{ip:row.ip,ip6:row.ip6??null,bridge:row.bridge,mac:row.mac}}})
 }
}
function release(id:string){if(confirm('确认已复核网络？恢复原有绑定并重新安装只读 out。'))submit('release_hold',{ids:[id]})}
function clients(clear=false){
 if(confirm((clear?'撤销权限并保留只读菜单':'安装或更新 out，重新签发凭据')+' · '+selected.value.length+' 台？'))submit('clients',{ids:selected.value,allowed:clear?[]:allowed.value,subscriptions:clear?[]:subscriptions.value})
}
function enroll(enabled:boolean){
 if(confirm(enabled?'将自动接管该 Project 中所有未接管且符合条件的实例，开启 out 并限制主动 IPv6。确认？':'停用自动接管，保留已经授权的实例？'))submit('enroll',{enabled,project:project.value,allowed:allowed.value,target:target.value})
}
const status=ref<any>(), token=ref(''), msg=ref(''), query=ref(''), busy=ref(false), left=ref(0), tab=ref('实例管理')
const replacing=ref(false)
const backup=ref(''),dns=ref('')
const selected=ref<string[]>([]),target=ref('direct'),rules=ref<any[]>([]),form=ref<any>(), name=ref(''),ready=ref(false)
const protocols:any={ss:'Shadowsocks',socks5:'SOCKS5',wg:'WireGuard',vless:'VLESS · TCP','vless-ws':'VLESS · WS + TLS'}
const rows=computed(()=>status.value?.instances.filter((i:any)=>[i.name,i.ip,i.kind,i.os,i.project,status.value.bindings[i.id]?.target].join(' ').toLowerCase().includes(query.value.toLowerCase()))||[])
const destinations=computed(()=>['direct','block',...status.value.exits.filter((e:any)=>!e.dedicated).map((e:any)=>e.name)])
const label=(s:string)=>s==='direct'?'宿主机直连':s==='block'?'禁止出网':s
const ttl=computed(()=>Math.floor(left.value/60)+':'+String(left.value%60).padStart(2,'0'))
function clear(){status.value=null;form.value=null;token.value='';selected.value=[]}
setInterval(()=>{if(left.value>0 && --left.value===0){clear();msg.value='授权已结束'}},1000)
async function api(op:string,data:any={}){
 const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Shlii':'1'},body:JSON.stringify({op,...data})})
 if(!res.ok)throw Error(op==='login'?'认证未通过，错误一次限制 10 分钟':'授权已失效或服务不可用')
 const result=await res.json()
 if(result.error && op!=='probe')throw Error(result.error)
 left.value=result.left
 return result
}
async function submit(op:string,data:any={}){
 if(busy.value)return
 busy.value=true;msg.value=''
 try{
 if(op!=='status')await api(op,data)
 if(op==='bind'){selected.value=[];rules.value=[];target.value='direct';backup.value='';dns.value=''}
 if(op==='create'||op==='replace'){form.value=null;name.value='';replacing.value=false}
 status.value=await api('status')
 if(!['status','login','probe'].includes(op))msg.value='配置已提交，列表已更新'
 }catch(e:any){msg.value=e.message}finally{token.value='';busy.value=false;ready.value=true}
}
function bind(){
 if(confirm('对 '+selected.value.length+' 台实例应用 '+label(target.value)+' 并替换其 DNS 设置与 IPv4 分流规则？新配置会覆盖双栈及严格模式设置。严格模式未命中许可的连接将被阻断。'))submit('bind',{dual:dual.value,strict:strict.value,managed:keep.value,native:keep.value&&native.value,ids:selected.value,target:target.value,dns:['direct','block'].includes(target.value)?'':dns.value.trim(),backup:['direct','block'].includes(target.value)?'':backup.value,rules:rules.value})
}
function replaceExit(e:any){
 name.value=e.name
 replacing.value=true
 form.value={kind:e.kind,dedicated:e.dedicated,protected:e.protected,udp_peer:e.udp_peer,listen_port:e.listen_port,port:e.port,server:e.server,method:'aes-256-gcm',path:'/',mbps:e.mbps||0,down_mbps:e.down_mbps||0,monitor:e.monitor,ddns:e.ddns,aaaa:e.aaaa,check6:e.check6,check_udp:e.check_udp}
}
function save(){
 if(replacing.value&&!confirm('新设备创建并应用规则后会停用旧设备。配置校验无法保证远端可用，确定替换？'))return
 submit(replacing.value?'replace':'create',{name:name.value,exit:{...form.value,listen_port:form.value.listen_port===''?undefined:form.value.listen_port}})
}
function remove(n:string){if(confirm('删除出口 '+n+'？'))submit('delete',{name:n})}
async function closePanel(){if(!confirm('关闭本次面板并注销？'))return;try{await api('close')}catch{}clear();msg.value='已发送关闭请求，请关闭页面'}
api('status').then(r=>status.value=r).catch(()=>{}).finally(()=>ready.value=true)
</script>
<template>
<main v-if="ready&&!status" class="login"><small>SHLII / EXIT</small><h1>宿主机管理</h1><p>输入 SSH 终端生成的一次性令牌</p><form @submit.prevent="submit('login',{token:token.trim()})"><input v-model="token" type="password" placeholder="临时 Token" autocomplete="off" required><button :disabled="busy||!token.trim()">验证并进入</button></form><p role="alert">{{msg}}</p></main>
<main v-if="status" class="console"><header><strong>Shlii <i>Exit</i></strong><span :class="{warn:left<300}">授权剩余 {{ttl}}</span><button class="soft" @click="closePanel">关闭面板</button></header>
<nav aria-label="主要功能"><strong>Shlii <i>Exit</i></strong><small>宿主机控制台</small><button v-for="x in ['运行总览','实例管理','落地出口','健康中心','网络异常','资源池','维护管理','流量统计','分流管理','操作记录']" :class="{soft:tab!==x}" @click="tab=x;msg=''">{{x}}</button></nav>
<h1>{{tab}}</h1><p role="alert">{{msg}}</p>
<section><b>{{status.instances.length}} 台实例</b><span>{{Object.keys(status.bindings).length}} 台已接管</span><span>{{status.exits.length}} 个出口</span><button class="soft" @click="submit('sync')" :disabled="busy">同步列表</button></section>
<Ops v-if="['运行总览','健康中心','网络异常','资源池','维护管理','流量统计'].includes(tab)" :key="tab" :tab="tab" :api="api" :submit="submit" :status="status" :selected="selected" :release="release" :reidentify="reidentify"/>
<Policy v-else-if="tab==='分流管理'" :api="api" :status="status" :selected="selected"/>
<template v-else-if="tab==='实例管理'">
<section><input v-model="query" placeholder="搜索实例、IP、系统或出口"><span>已选 {{selected.length}} 台</span><button class="soft" @click="selected=[]">清空选择</button>
<select v-model="target"><option v-for="n in destinations" :value="n">{{label(n)}}</option></select>
<select v-if="!['direct','block'].includes(target)" v-model="backup"><option value="">故障时阻断</option><option v-for="e in status.exits.filter(x=>!x.dedicated&&x.name!==target)" :value="e.name">备用 · {{e.name}}</option></select>
<label v-if="!['direct','block'].includes(target)">出口 DNS（可选）<input v-model="dns" placeholder="IPv4 地址，留空保持系统解析"></label>
<small v-if="dns&&!['direct','block'].includes(target)">TCP/UDP 53 优先走当前主备出口，会覆盖内网 DNS 和 CIDR 规则。请确保出口支持 UDP。</small>
<small v-if="backup">主出口将定期访问 Cloudflare 测试，连续两次失败后尝试备用，连续两次恢复后回切。</small>
<label><input type="checkbox" v-model="dual">双栈分流（要求实例和出口支持 IPv6）</label><label><input type="checkbox" v-model="strict">严格白名单</label><p v-if="strict">仅允许已匹配的应用虚拟地址。禁止未知域名、原始地址、853 和 UDP 443。先配置应用许可，避免实例断网。不能鉴别同地址隧道内的加密内容。</p><button :disabled="!selected.length||busy" @click="bind">应用出口与规则</button></section>
<section>
<label v-if="target==='direct'"><input type="checkbox" v-model="keep">直连仍受管</label><label v-if="keep&&target==='direct'"><input type="checkbox" v-model="native">无 DNS 和分流规则时保留原生双栈</label>
<button class="soft" :disabled="busy||!selected.length" @click="submit('default',{ids:selected,target,backup:['direct','block'].includes(target)?'':backup})">仅改默认与备用</button>
<button class="soft" :disabled="busy||!selected.length" @click="submit('dns',{ids:selected,dns:dns.trim()})">仅改 DNS（空则清除）</button>
<button class="soft" :disabled="busy" @click="submit('status')">刷新状态</button></section>
<article v-if="Object.keys(status.holds||{}).length"><b>网络异常隔离</b><p>已接管实例暂停主动出网。撤销切换凭据并尝试卸载 out。修复后人工复核，解除时恢复原绑定，自助权限需重新授权。</p><p v-for="(h,k) in status.holds">{{status.instances.find(i=>i.id===k)?.name||k}} · {{h.reason}} · {{status.clients?.[k]}} <button class="soft" :disabled="busy" @click="release(String(k))">复核并解除</button> <button v-if="status.bindings[k]" :disabled="busy" class="soft" @click="reidentify(String(k))">重新登记身份</button></p></article>
<details><summary>用户自助出口 · out 权限与安装</summary>
<section><b>动态授权 · 后续新增成员自动生效</b><label v-for="pool in new Set(status.exits.map(e=>status.limits?.[e.name]?.pool).filter(Boolean))"><input type="checkbox" v-model="subscriptions" :value="pool">{{pool}}</label></section><section><button class="soft" v-for="pool in new Set(status.exits.map(e=>status.limits?.[e.name]?.pool).filter(Boolean))" @click="allowed=Array.from(new Set([...allowed,...status.exits.filter(e=>!e.dedicated&&status.limits?.[e.name]?.pool===pool).map(e=>e.name)]))">加入当前池成员 · {{pool}}</button></section><p>正常实例自动预装只读 out。指定已接管的实例，授权列表须包含当前出口。用户只能切换默认出口。应用专用出口不可授权。</p>
<section><label v-for="n in ['direct',...status.exits.filter(e=>!e.dedicated).map(e=>e.name)]"><input type="checkbox" :value="n" v-model="allowed">{{label(n)}}</label></section>
<section><button :disabled="busy||!selected.length||!allowed.length" @click="clients()">安装 / 重签 out</button><button class="soft" :disabled="busy||!selected.length" @click="clients(true)">撤销自助切换</button></section>
<details><summary>按项目自动接管（默认关闭）</summary><p>适用于现有和未来的未接管实例，使用上方勾选的允许列表及当前选择的默认出口。已手动撤销的实例跳过。</p>
<section><input v-model="project" placeholder="Incus Project"><button :disabled="busy||!allowed.includes(target)" @click="enroll(true)">启用自动接管</button><button v-if="status.enroll" class="soft" @click="enroll(false)">停用 {{status.enroll.project}}</button></section></details></details>
<details><summary>IPv4 分流 · 按顺序优先匹配（{{rules.length}}）</summary>
<section v-for="(r,i) in rules"><input v-model="r.cidr" placeholder="192.0.2.0/24"><select v-model="r.target"><option v-for="n in destinations" :value="n">{{label(n)}}</option></select><button class="soft" @click="rules.splice(i,1)">移除</button></section>
<button class="soft" @click="rules.push({cidr:'',target:'direct'})">＋ 添加规则</button><button class="soft" :disabled="busy||!selected.length" @click="submit('policy',{ids:selected,rules})">仅更新已接管实例的规则</button><p>直连、未启用 out、未勾选仍受管且无规则时解除接管。批量应用会覆盖所选实例原有规则。</p></details>
<article><table><thead><tr><th>选择</th><th>实例 / 项目</th><th>平台</th><th>系统</th><th>网桥</th><th>内网 IPv4</th><th>出口</th><th>状态</th></tr></thead>
<tbody><tr v-for="i in rows" :key="i.id"><td><input type="checkbox" v-model="selected" :value="i.id" :disabled="!i.id"></td><td>{{i.name}}<small>{{i.project}}</small></td><td>{{i.kind==='container'?'LXC':'KVM'}}</td><td>{{i.os}}</td><td>{{i.bridge}}</td><td>{{i.ip}}</td><td>{{label(status.bindings[i.id]?.target||'direct')}}<small v-if="status.bindings[i.id]?.dual">双栈 · {{i.ip6}}</small><small v-if="status.bindings[i.id]?.strict">严格白名单</small><small v-if="status.bindings[i.id]?.native">纯直连保留双栈</small><small v-if="status.bindings[i.id]?.backup">{{status.bindings[i.id].failed_over?'使用中':'备用'}} · {{status.bindings[i.id].backup}}</small><small v-if="status.bindings[i.id]?.dns">DNS · {{status.bindings[i.id].dns}}</small><small v-for="r in status.bindings[i.id]?.rules">{{r.cidr}} → {{label(r.target)}}</small></td><td>{{i.status}}<small v-if="!status.allowed?.[i.id]">out · {{status.clients?.[i.id]||"等待同步"}} {{status.holds?.[i.id]?.reason}}</small><small v-if="status.allowed?.[i.id]">out · {{status.clients?.[i.id]||'等待同步'}}<br>{{status.allowed[i.id].map(label).join('、')}}</small></td></tr></tbody></table></article>
</template>
<template v-else-if="tab==='操作记录'">
<article><table><thead><tr><th>时间</th><th>操作</th><th>对象</th><th scope="col">结果</th></tr></thead>
<tbody><tr v-if="!status.audit.length"><td colspan="4">暂无操作记录</td></tr><tr v-for="row in status.audit"><td>{{new Date(row.at*1000).toLocaleString()}}</td><td>{{({guest:'用户出口切换',isolate:'网络隔离',reidentify:'重新登记',release_hold:'解除隔离',govern:'应用策略',clients:'客户端权限',enroll:'自动接管',dns:'更新 DNS',default:'默认出口',bind:'出口绑定',create:'新增出口',policy:'更新分流',replace:'替换出口',sync:'同步',delete:'删除出口'})[row.op]||row.op}}</td><td>{{row.subject}}</td><td>{{row.success?'成功':'失败'}}</td></tr></tbody></table></article>
</template>
<template v-else>
<button v-if="!form" @click="form={kind:'ss',method:'aes-256-gcm',path:'/',mbps:0}">＋ 添加落地</button>
<form v-else @submit.prevent="save" autocomplete="off">
<label>名称<input v-model.trim="name" :disabled="replacing" pattern="[a-zA-Z0-9_.\-]{1,48}" required></label>
<label>协议<select v-model="form.kind" @change="form={kind:form.kind,method:'aes-256-gcm',path:'/',mbps:0}"><option v-for="(x,k) in protocols" :value="k">{{x}}</option></select></label>
<label><input type="checkbox" v-model="form.dedicated">应用专用出口</label><label><input type="checkbox" v-model="form.protected">受保护家宽</label>
<label>服务器<input v-model.trim="form.server" required></label><label>端口<input type="number" min="1" max="65535" v-model.number="form.port" required></label>
<label v-if="form.kind==='ss'">加密算法<input v-model="form.method" required></label>
<label v-if="form.kind==='socks5'"><input type="checkbox" v-model="form.udp_peer">UDP 使用 SOCKS5 服务器地址（仅用于中继与服务器同 IP 的节点）</label>
<label v-if="form.kind==='socks5'">用户名（可选）<input v-model="form.username"></label>
<label v-if="['ss','socks5'].includes(form.kind)">密码<input type="password" v-model="form.password" :required="form.kind==='ss'||!!form.username"></label>
<label v-if="form.kind.startsWith('vless')">UUID<input type="password" v-model="form.uuid" required></label>
<template v-if="form.kind==='vless-ws'"><label>TLS 域名<input v-model="form.sni" required></label><label>WS Host<input v-model="form.host"></label><label>WS 路径<input v-model="form.path" required></label>
<label>自签证书或 CA 公共证书（可选）<textarea v-model.trim="form.certificate" rows="4" maxlength="16384" placeholder="-----BEGIN CERTIFICATE-----"></textarea></label>
<small>仅信任从落地机核对过的 PEM 公共证书，切勿粘贴私钥。留空使用系统信任库。替换时需重新填写。</small></template>
<template v-if="form.kind==='wg'"><label>宿主机 UDP 监听端口（选填）<input type="number" min="1" max="65535" step="1" v-model.number="form.listen_port" placeholder="留空自动分配"></label><small>使用宿主机防火墙白名单时，请填写已获准的本地端口。替换时新旧出口不能共用端口。</small><label>本机隧道 IPv4 / CIDR<input v-model="form.address" required></label><label>隧道 IPv6 / CIDR（选填）<input v-model="form.address6"></label><label>本机私钥<input type="password" v-model="form.private" required></label><label>对端公钥<input v-model="form.public" required></label><label>预共享密钥（可选）<input type="password" v-model="form.psk"></label></template>
<label><input type="checkbox" v-model="form.monitor"> 定期探测出网</label>
<label><input type="checkbox" v-model="form.ddns"> DDNS 跟踪（含出网探测）</label>
<label v-if="form.ddns"><input type="checkbox" v-model="form.aaaa">跟踪 AAAA（默认 A）</label>
<label><input type="checkbox" v-model="form.check6">必须通过 IPv6 出网检测</label>
<label><input type="checkbox" v-model="form.check_udp">必须通过 UDP DNS 检测</label>
<p v-if="form.monitor||form.ddns">启用后会经该出口访问 Cloudflare Trace，候选出口探测失败时保留旧配置。</p>
<label>共享接收上限 Mbps · 0 不限<input type="number" min="0" max="100000" v-model.number="form.down_mbps"></label>
<label>共享发送上限 Mbps · 0 不限<input type="number" min="0" max="100000" v-model.number="form.mbps"></label>
<section><button :disabled="busy">{{replacing?'替换并切换':'保存并启动'}}</button><button type="button" class="soft" @click="form=null;replacing=false;name=''">取消</button></section>
</form>
<article><table><thead><tr><th>名称</th><th>协议</th><th>服务器</th><th>接口</th><th>发送 / 接收 Mbps</th><th>设备状态</th><th>最近出网测试</th><th>操作</th></tr></thead>
<tbody><tr v-for="e in status.exits"><td>{{e.name}}<small v-if="e.dedicated">应用专用</small><small v-if="e.protected">受保护家宽</small></td><td>{{protocols[e.kind]}}<small v-if="e.udp_peer">UDP 同址</small></td><td>{{e.server}}:{{e.port}}<small v-if="e.ddns">当前 {{e.resolved}} · DNS {{e.health?.dns||'待查'}}</small></td><td>{{e.device}}<small v-if="e.kind==='wg'">本机 UDP · {{e.listen_port||'自动'}}</small></td><td>{{e.mbps||'不限'}} / {{e.down_mbps||'不限'}}</td><td>{{e.state}}<small v-if="e.ddns">{{e.aaaa?'AAAA':'A'}}</small></td><td>{{e.health?.result?.ip||e.health?.error||'未检测'}} <span v-if="e.health?.result">{{e.health.result.ms}} ms</span><small v-if="e.health">{{new Date(e.health.checked*1000).toLocaleString()}} {{e.health.warning}}</small><small v-for="(v,k) in e.health?.checks">{{k}} · {{v===false?'失败':(v.ip||'DNS 正常')+' · '+v.ms+' ms'}}</small></td><td><button class="soft" :disabled="busy" @click="submit('probe',{name:e.name})">检测</button> <button class="soft" @click="replaceExit(e)" :disabled="busy">替换</button> <button class="soft" @click="remove(e.name)" :disabled="busy">删除</button></td></tr></tbody></table><p v-if="!status.exits.length">还没有落地出口。添加后可在实例管理中分配。</p></article>
<p>设备已创建仅表示本机网卡存在。实际出网需单独验证。</p>
</template></main>
</template>
