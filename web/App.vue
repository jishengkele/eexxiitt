<script setup lang="ts">
import {ref,computed} from 'vue'
const status=ref<any>(), token=ref(''), msg=ref(''), query=ref(''), busy=ref(false), left=ref(0), tab=ref('实例管理')
const rows=computed(()=>status.value?.instances.filter((i:any)=>[i.name,i.ip,i.kind,i.os,i.project].join(' ').toLowerCase().includes(query.value.toLowerCase()))||[])
const ttl=computed(()=>Math.floor(left.value/60)+':'+String(left.value%60).padStart(2,'0'))
setInterval(()=>{if(left.value>0 && --left.value===0){status.value=null;msg.value='授权已结束'}},1000)
async function api(op:string,data:any={}){
 const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Shlii':'1'},body:JSON.stringify({op,...data})})
 if(!res.ok)throw Error(op==='login'?'认证未通过，错误一次限制 10 分钟':'授权已失效或服务不可用')
 const result=await res.json()
 if(result.error)throw Error(result.error)
 left.value=result.left
 return result
}
async function submit(op:string,data:any={}){
 if(busy.value)return
 busy.value=true;msg.value=''
 try{
 if(op!=='status')await api(op,data)
 status.value=await api('status')
 }catch(e:any){msg.value=e.message}finally{token.value='';busy.value=false}
}
async function closePanel(){try{await api('close')}catch{}finally{location.reload()}}
</script>
<template>
<main v-if="!status" class="login"><small>SHLII / EXIT</small><h1>宿主机管理</h1><p>输入 SSH 终端生成的一次性令牌</p><form @submit.prevent="submit('login',{token:token.trim()})"><input v-model="token" type="password" placeholder="临时 Token" autocomplete="off" required><button :disabled="busy||!token.trim()">验证并进入</button></form><p role="alert">{{msg}}</p></main>
<main v-else><header><strong>Shlii <i>Exit</i></strong><span>授权剩余 {{ttl}}</span><button @click="closePanel">关闭面板</button></header>
<h1>{{tab}}</h1><p role="alert">{{msg}}</p>
<section><input v-model="query" placeholder="搜索名称、IP 或系统"><button @click="submit('status')" :disabled="busy">刷新</button> {{rows.length}} 台</section>
<article><table><thead><tr><th>实例名称</th><th>平台</th><th>系统</th><th>网桥</th><th>内网 IPv4</th><th>状态</th></tr></thead>
<tbody><tr v-for="i in rows" :key="i.id"><td>{{i.name}}</td><td>{{i.kind==='container'?'LXC':'KVM'}}</td><td>{{i.os}}</td><td>{{i.bridge}}</td><td>{{i.ip}}</td><td>{{i.status}}</td></tr></tbody></table></article>
</main>
</template>
