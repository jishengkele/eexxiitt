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
<small>接入延迟仅测入口至首个接入点，取最近至多三次有效样本的中位数。-- 表示暂无数据，不影响健康判定。</small>
<small>DNS 跟随落地 · 不回退入口解析</small>
<small>默认解析 · {{exit.doh?'DoH':exit.kind==='socks5'?'TCP 53，失败重试 UDP':'TCP 53，失败重试 DoH'}}</small>
<small v-if="check('dns_source')" :class="{warn:check('dns_source').ip&&check('dns_source').ip!==check('dns_source').https}">
默认 DNS 来源 {{check('dns_source').ip||'未能确认'}} · {{!check('dns_source').ip?'不影响健康判定':check('dns_source').ip===check('dns_source').https?'与 HTTPS 一致':'与 HTTPS 不同，请复核多出口或代理策略'}} · {{new Date(check('dns_source').at*1000).toLocaleTimeString()}}
</small>
<small v-if="exit.kind==='socks5'&&!exit.doh">加密 DNS · 已关闭</small>
<small class="warn" v-if="exit.kind==='socks5'&&!exit.doh&&check('tcp4')&&check('udp4')===false">UDP 未通过，默认仍可用 TCP 解析。</small>
<small v-if="tcpOnly">仅 TCP · 不支持普通 UDP</small>
<small v-for="key in fields" :key="key" :class="{warn:required(key)&&check(key)===false}">
{{labels[key]}} · {{check(key)===false?(required(key)?'失败':'未通过（可选）'):check(key)?check(key).ms+' ms':'未检测'}}{{required(key)?' · 必选':''}}
<span v-if="check(key)?.fallback"> · 备用探测 ipify（Cloudflare 主探测{{check(key).primary_error || '未通过'}}，仅计备用请求）</span>
</small>
<small v-if="exit.health?.sampled">完整检测 {{new Date(exit.health.sampled*1000).toLocaleTimeString()}}</small>
</template>
