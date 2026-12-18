<script setup lang="ts">
import {computed} from 'vue'
const p=defineProps<{exit:any}>()
const tcpOnly=computed(()=>['http','https'].includes(p.exit.kind))
const labels:Record<string,string>={tcp4:'IPv4 HTTPS',tcp6:'IPv6 HTTPS',doh:'加密 DNS',udp4:'IPv4 UDP DNS',udp6:'IPv6 UDP DNS'}
const fields=computed(()=>['tcp4','tcp6',...(p.exit.doh?['doh']:[]),...(tcpOnly.value?[]:['udp4','udp6'])])
const check=(key:string)=>p.exit.health?.checks?.[key]
const required=(key:string)=>key==='tcp4'||key==='doh'||(key==='tcp6'?p.exit.check6:p.exit.check_udp&&(key==='udp4'||p.exit.check6))
</script>
<template>
<small v-if="exit.kind==='socks5'&&!exit.doh">加密 DNS · 已关闭</small>
<small class="warn" v-if="exit.kind==='socks5'&&!exit.doh&&check('tcp4')&&check('udp4')===false">TCP 可用，UDP DNS 未通过，建议开启加密 DNS。</small>
<small v-if="tcpOnly">仅 TCP · 不支持普通 UDP</small>
<small v-for="key in fields" :key="key" :class="{warn:required(key)&&check(key)===false}">
{{labels[key]}} · {{check(key)===false?(required(key)?'失败':'未通过（可选）'):check(key)?check(key).ms+' ms':'未检测'}}{{required(key)?' · 必选':''}}
<span v-if="check(key)?.fallback"> · 备用探测</span>
</small>
<small v-if="exit.health?.sampled">完整检测 {{new Date(exit.health.sampled*1000).toLocaleTimeString()}}</small>
</template>
