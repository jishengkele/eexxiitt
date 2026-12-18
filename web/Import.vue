<script setup lang="ts">
import {ref} from 'vue'
import {parseLink,validName,nameHelp,describeTrial} from './links'
const p=defineProps<{api:Function,submit:Function,status:any,replacing:boolean}>()
const emit=defineEmits(['fill','sync'])
const raw=ref(''),rows=ref<any[]>([]),busy=ref(false),usage=ref('normal'),error=ref('')
function parse(){
 const lines=raw.value.split(/\r?\n/).map(x=>x.trim()).filter(Boolean)
 if(!lines.length||lines.length>50){error.value='每批支持 1–50 条链接';return}
 error.value=''
 const taken=new Set<string>(p.status.exits.map((e:any)=>e.name))
 rows.value=lines.map((line,i)=>{try{return parseLink(line,i+1,taken)} catch(e:any){return {error:e.message}}})
 if(rows.value.length===1&&!rows.value[0].error){fill(rows.value[0]);return}
 raw.value=''
}
function payload(r:any){return {name:r.name,exit:{...r.exit,admin:usage.value==='admin',dedicated:usage.value==='app'}}}
function fill(r:any){emit('fill',payload(r));rows.value=[];raw.value=''}
async function batch(test:boolean){
 const todo=rows.value.filter(r=>!r.error&&!r.saved)
 if(!todo.length)return
 const names=todo.map(r=>r.name)
 if(names.some(n=>!validName(n)||p.status.exits.some((e:any)=>e.name===n))||new Set(names).size!==names.length){error.value='有重名或名称不合规，请逐项修改。'+nameHelp;return}
 if(!confirm((test?'测试':'保存并启动')+' '+todo.length+' 条线路？'+(todo.some(r=>r.exit.insecure)?' 包含跳过 TLS 证书校验的代理。':'')+(!test?' 成功的线路会单独保留，按已有同步策略开放。':'')))return
 busy.value=true;error.value=''
 try{
 for(const r of todo){
   r.state='处理中…'
   try{
    const result=await p.api(test?'trial':'create',payload(r))
    r.saved=!test;r.state=test?describeTrial(r.exit,result):'已保存'
    if(!test)delete r.exit
   }catch(e:any){r.state=e.message}
 }
 if(!test)await p.submit('status')
 }finally{busy.value=false}
}
</script>
<template>
<article><b>{{replacing?'从新链接填写替换参数':'粘贴节点链接'}}</b>
<p>SS / SS2022、SOCKS5、VLESS、WireGuard、HTTP、HTTPS。每行一条，链接仅在当前浏览器解析。单条解析后请核对下方表单，保留中文和地区旗帜，重名自动加序号；超长备注截短，不支持的字符会过滤。</p>
<textarea v-model="raw" rows="3" autocomplete="off" spellcheck="false" placeholder="https://192.0.2.1:443?insecure=1#HK-01"></textarea>
<section><button @click="parse" :disabled="busy||!raw.trim()">解析链接</button><button class="soft" @click="raw='';rows=[];error=''" :disabled="busy">清空</button>
<select v-if="!replacing" v-model="usage" :disabled="busy"><option value="normal">普通出口</option><option value="app">分流专用</option><option value="admin">管理员专用</option></select></section>
<p class="warn">{{error}}</p>
<table v-if="rows.length"><tbody><tr v-for="(r,i) in rows"><td>{{i+1}}</td><td v-if="r.error">{{r.error}}</td><template v-else><td><input v-model.trim="r.name" :disabled="busy||r.saved"></td><td>{{r.exit?.kind}} {{r.exit?.server}}<label v-if="r.exit?.kind==='socks5'"><input type="checkbox" v-model="r.exit.doh" :disabled="busy" @change="r.state=''">加密 DNS</label> <b class="warn" v-if="r.exit?.insecure">不校验证书</b></td><td>{{r.state}}</td></template><td><button class="soft" :disabled="busy" @click="rows.splice(i,1)">移除</button></td></tr></tbody></table>
<section v-if="rows.length&&!replacing"><button class="soft" :disabled="busy" @click="batch(true)">批量测试</button><button :disabled="busy||rows.some(r=>r.error)" @click="batch(false)">批量保存</button><button v-if="rows.some(r=>r.saved)" @click="emit('sync')">同步给实例</button></section>
<p v-if="rows.length&&replacing">替换时请仅粘贴一条链接。</p>
</article>
</template>
