<script setup lang="ts">
import {ref, computed, watch, onMounted, onUnmounted} from 'vue'
const props=defineProps<{status:any,api:Function,submit:Function,busy:boolean}>()
const entry=ref<HTMLSelectElement>()
const modes:Record<string,string>={monitor:'仅监测',fair:'公平共享',smart:'智能保护',custom:'自定义保护',off:'关闭'}
const levels=['正常','观察','一级降速','二级降速','保护下限']
const sample=ref<any>(props.status.load),scope=ref(''),form=ref<any>({}),warning=ref('')
const totals=ref<any>(props.status.performance?.resources)
const list=computed(()=>Object.entries<any>(sample.value?.lines||{}))
const enabled=computed(()=>['fair','smart','custom'].includes(form.value.mode))
function reset(defaults=false){
 const p=props.status.protection
 const item=defaults?null:scope.value?p?.exits?.[scope.value]:p?.default
 form.value={mode:scope.value?'inherit':'monitor',floor:55,threshold:85,...item,up:item?.up||'',down:item?.down||''}
}
watch(scope,()=>reset(),{immediate:true})
async function save(){
 const settings={...form.value}
 if(!confirm('确认更新'+(scope.value||'所有继承全局配置的出口')+'的保护设置？约 5 秒后请核对实际预算。'))return
 await props.submit('protection',{name:scope.value,settings})
}
let timer:number,pending=false
async function refresh(){
 if(document.hidden||pending||props.busy)return
 pending=true
 try{const v=await props.api('load');sample.value=v.sample;totals.value=v.resources;warning.value=''}
 catch{warning.value='采样刷新失败，以下为上次结果。'}
 finally{pending=false}
}
onMounted(()=>{refresh();timer=window.setInterval(refresh,5000)})
onUnmounted(()=>window.clearInterval(timer))
</script>
<template>
<section class="load-card">
 <div class="load-head"><strong>出口资源保护</strong><span>全局默认 · {{modes[status.protection?.default?.mode||'monitor']}}</span></div>
 <p>上传、下载均按实例方向填写，单位 Mbps。请按可稳定使用的容量设置每条线路的共享总量。未测定容量时建议仅监测。</p>
 <form class="load-tools" @submit.prevent="save">
  <label>应用范围<select ref="entry" v-model="scope"><option value="">全局默认</option><option v-for="e in status.exits" :key="e.name" :value="e.name">{{e.name}}</option></select></label>
  <label>保护模式<select v-model="form.mode"><option v-if="scope" value="inherit">继承全局</option><option v-for="(name,key) in modes" :value="key">{{name}}</option></select></label>
  <template v-if="enabled">
   <label>上传预算<input type="number" required min="1" max="100000" v-model.number="form.up"></label>
   <label>下载预算<input type="number" required min="1" max="100000" v-model.number="form.down"></label>
  </template>
  <template v-if="form.mode==='custom'">
   <label>CPU 触发阈值 %<input required type="number" min="70" max="95" v-model.number="form.threshold"></label>
   <label>保留预算 %<input required type="number" min="25" max="95" v-model.number="form.floor"></label>
  </template>
  <button :disabled="busy">保存并应用</button><button type="button" class="secondary" @click="reset(true)">填入默认值</button>
 </form>
 <small>公平共享允许空闲时借用余量。智能保护在整机繁忙且出口持续拥堵时分级降低共享预算，缓解后逐级恢复。已有共享限速的线路保留原设置。历史记录可在健康中心按出口查看。不会封停实例或更改授权。</small>
</section>
<p class="warn" role="alert" v-if="warning||sample?.error">{{warning||sample.error}}</p>
<p v-if="sample?.ready">整机 CPU {{sample.cpu}}%　软中断 {{sample.soft}}%　上游抢占 {{sample.steal}}%　CPU 等待压力 {{sample.psi}}%　采样间隔 {{sample.window}} 秒</p>
<p v-else>等待第二次采样…</p>
<small v-if="totals?.available && totals.window">控制器 {{totals.window.controller}}%　出口代理合计 {{totals.window.proxy}}%（单核）　服务内存 {{totals.memory}} MiB</small>
<p v-if="!list.length && sample?.ready">暂无出口</p>
<div class="load-grid">
 <article v-for="[name,l] in list" :key="name" class="load-card">
  <div class="load-head"><strong>{{name}}</strong><button type="button" class="secondary" @click="scope=name; entry?.focus()">设置此出口</button></div>
  <p>{{modes[l.mode]}} · {{status.protection?.exits?.[name]?'单独设置':'继承全局'}} <b v-if="l.mode!=='off' && !l.error" :class="{warn:l.level>0}"> · {{levels[l.level]}}</b></p>
  <p class="warn" v-if="l.error||l.note">{{l.error||l.note}}</p>
  <template v-if="l.traffic && l.mode!=='off'">
   <dl>
    <div><dt>上传 / 下载 Mbps</dt><dd>{{l.traffic.up}} / {{l.traffic.down}}</dd></div>
    <div><dt>实际预算 ↑ / ↓ Mbps</dt><dd>{{l.budget?.join(' / ')||'未整形'}}</dd></div>
    <div><dt>活跃来源</dt><dd>{{l.traffic.active}}</dd></div>
    <div><dt>代理 CPU · 单核</dt><dd>{{l.proxy==null?'—':l.proxy+'%'}}</dd></div>
    <div><dt>设备收发 PPS</dt><dd>{{Math.round(l.pps)}}</dd></div>
    <div><dt>近分钟丢包 TX / RX</dt><dd>{{l.loss[1].txPct}}% / {{l.loss[1].rxPct}}%</dd></div>
   </dl>
   <p class="warn" v-if="l.concentrated>=30">{{l.dominant}} 流量或包量集中已持续 {{l.concentrated}} 秒 · 仅供排查</p>
   <details>
    <summary>实例排行与队列详情</summary>
    <div class="load-user" v-for="(u,i) in l.traffic.top" :key="i">
     <b>{{u.name}}</b>　↑ {{u.up}}　↓ {{u.down}} Mbps
     <small>流量占比 {{u.share}}%　{{u.pps}} PPS · 包量占比 {{u.packetShare}}%</small>
    </div>
    <small>按出口转发的双栈流量取前 8 名，额外列出包量第一名。设备 PPS 包含内部回程。</small>
    <p v-for="(loss,i) in l.loss">近 {{[10,60,300][Number(i)]}} 秒新增丢包　发送 {{loss.tx}} ({{loss.txPct}}%)　接收 {{loss.rx}} ({{loss.rxPct}}%)</p>
    <small v-if="l.budget">整形队列累计丢包 {{l.tcDrops}} · 积压 {{l.backlog}} 字节 · 约 30 秒更新</small>
   </details>
  </template>
 </article>
</div>
</template>
