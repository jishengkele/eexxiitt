import {createApp,ref} from 'vue/dist/vue.esm-bundler.js'
const state = ref<any>(), token=ref(''), error=ref('')
async function request(op:string){
 const res=await fetch('/api',{method:'POST',headers:{'Content-Type':'application/json','X-Shlii':'1'},body:JSON.stringify({op,token:token.value})})
 token.value=''
 if(!res.ok){error.value='授权无效或已到期';return}
 if(op==='login')return request('status')
 state.value=await res.json()
}
createApp({setup:()=>({request,state,token,error}),template:'<main><form v-if="!state" @submit.prevent="request(\'login\')"><input type="password" v-model="token" required><button>登录</button>{{error}}</form><div v-else>Incus · {{state.instances.length}} 台</div></main>'}).mount('#app')
