<script setup lang="ts">
import {ref,computed} from 'vue'
const p=defineProps<{status:any,exit:any,busy:boolean,api:Function}>()
const emit=defineEmits(['refresh'])
const pair=computed(()=>p.status.pairs?.[p.exit.name])
const config=ref<any>(null),pending=ref(false),error=ref('')
const backup=computed(()=>p.status.exits.find((e:any)=>e.name===config.value?.backup))
const count=computed(()=>Object.values(p.status.bindings).filter((b:any)=>b.target===p.exit.name&&!b.held).length)
const caption=(s:string)=>s==='backup'?'备用接管中':s==='primary'?'主线路工作中':'双线保护阻断'
function open(){
 const f=pair.value
 config.value={expected_ip:'',allow_block:false,name:p.exit.name,revision:p.status.pair_revision||0,backup:f?.backup||'',fail:f?.fail||2,recover:f?.recover||2,auto:f?.auto!==false,hide:f?.hide!==false,same_ip:!f||!!f.ip}
 error.value=''
}
async function save(action:string){
 const verb=action==='disable'?'解除全局设置，恢复原实例配置':action==='restore'?'校验并回切主线路':'实时校验主备，主线不可用时由合格备用接管'
 if(!confirm(verb+(action==='save'&&config.value.allow_block?'，无可用线路时阻断已选用户':'')+'？影响 '+count.value+' 台已选主出口的实例。已有连接可能中断。'))return
 pending.value=true;error.value=''
 try{await p.api('failover',{...config.value,action});config.value=null;emit('refresh')}
 catch(e:any){error.value=e.message}
 finally{pending.value=false}
}
</script>
<template>
<button class="soft" :disabled="busy" @click="open">自动故障转移</button>
<small v-if="pair">{{caption(pair.state)}} · 备用 {{pair.backup}}</small>
<dialog v-if="config" ref="dialog" @vue:mounted="el=>el.el.showModal()" @cancel.prevent="!pending&&(config=null)" class="pair-dialog" @keydown.esc="!pending&&(config=null)">
<form @submit.prevent="save('save')">
<h3 class="wide">{{exit.name}} · 出口级故障转移</h3>
<p class="wide">覆盖已选择该出口的 {{count}} 台实例及今后选择它的用户。保留原有权限，不强制直连用户改用落地。应用分流的出口组独立设置。</p>
<p class="wide" v-if="pair">{{caption(pair.state)}} · {{pair.ip?'校验 IPv4 '+pair.ip:'未锁定公网 IP'}}</p>
<label class="wide">备用线路<select required v-model="config.backup"><option value="">请选择</option><option v-for="e in status.exits.filter(x=>x.name!==exit.name&&!x.dedicated&&!!x.protected===!!exit.protected)" :value="e.name">{{e.name}} · {{e.state}}</option></select></label>
<label>连续失败次数<input type="number" min="1" max="20" required v-model.number="config.fail"></label>
<label>连续恢复次数<input type="number" min="1" max="20" required v-model.number="config.recover"></label>
<label class="wide"><input type="checkbox" v-model="config.auto">主线路恢复后自动回切</label>
<label class="wide"><input type="checkbox" v-model="config.hide">在用户 out 中隐藏备用并禁止直接选择</label>
<label class="wide"><input type="checkbox" v-model="config.same_ip">校验主备 HTTPS 公网 IPv4 和默认 DNS 来源一致</label>
<div class="wide" v-for="line in [exit,backup].filter(Boolean)" :key="line.name">
<strong>{{line.name}} · {{line.state}}</strong>
<small>HTTPS {{line.health?.checks?.tcp4?.ip||'未通过'}} · DNS {{line.health?.checks?.dns_source?.ip||'待验证'}} {{line.health?.cause}}</small>
</div>
<label class="wide" v-if="config.same_ip">预期公网 IPv4（可选）<input placeholder="主线故障且无可信记录时填写" v-model.trim="config.expected_ip"></label>
<p class="wide">保存时重新检测。主线故障时优先沿用已锁定地址或同一配置近 7 天的可信记录。无记录时请手动确认，不能用中转地址代替。主线恢复需满足连续成功次数和校验条件。</p>
<label class="wide"><input type="checkbox" v-model="config.allow_block">无可用线路时仍保存并阻断，等待恢复（不回退入口机）</label>
<p class="warn wide" v-if="error">{{error}}</p>
<section class="wide"><button :disabled="pending">{{pending?'正在校验…':'保存并启用'}}</button>
<button v-if="pair&&pair.state!=='primary'" type="button" :disabled="pending" @click="save('restore')">手动回切</button>
<button v-if="pair" class="soft" type="button" :disabled="pending" @click="save('disable')">解除全局设置</button>
<button class="soft" type="button" :disabled="pending" @click="config=null">取消</button></section>
</form></dialog>
</template>
