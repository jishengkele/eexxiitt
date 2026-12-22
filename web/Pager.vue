<script setup lang="ts">
import {computed,watch} from 'vue'
const props=defineProps<{total:number}>()
const page=defineModel<number>('page',{required:true})
const size=defineModel<number>('size',{required:true})
const pages=computed(()=>Math.max(1,Math.ceil(props.total/size.value)))
watch(pages,n=>page.value=Math.min(page.value,n))
watch(size,()=>page.value=1)
</script>
<template>
<section class="pager" aria-label="列表分页">
<label>每页 <select v-model.number="size"><option v-for="n in [20,50,100]" :value="n">{{n}} 条</option></select></label>
<span>共 {{total}} 条</span>
<button class="soft" :disabled="page<=1" @click="page--">上一页</button>
<span aria-live="polite">{{page}} / {{pages}}</span>
<button class="soft" :disabled="page>=pages" @click="page++">下一页</button>
<slot/>
</section>
</template>
