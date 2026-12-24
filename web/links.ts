// Pure, local parsing. Never include credentials or the input URL in errors.
export const methods=['2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305','aes-128-gcm','aes-192-gcm','aes-256-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305','aes-128-ctr','aes-192-ctr','aes-256-ctr','aes-128-cfb','aes-192-cfb','aes-256-cfb','rc4-md5','chacha20-ietf','xchacha20','none']
function requireValue(ok:any,message:string){if(!ok)throw new Error(message)}
function decode(x:string){
 try{return decodeURIComponent(x)}catch{throw new Error('百分号编码不完整')}
}
function base(x:string){
 try{return new TextDecoder('utf-8',{fatal:true}).decode(Uint8Array.from(atob(x.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0)))}
 catch{throw new Error('Base64 凭据无效')}
}
function split(x:string,sep:string){
 const i=x.indexOf(sep)
 return i<0?[x,'']:[x.slice(0,i),x.slice(i+sep.length)]
}
export const nameHelp='名称限 1–48 个字符，可用中文、英文、数字、空格、点、下划线、短横线、括号、方括号和地区旗帜，不能使用保留名称'
const reserved=new Set(['direct','block','入口机直连','禁止出网','维护中'])
const allowed=/^[a-zA-Z0-9 ._()（）\[\]【】〇\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\u{20000}-\u{2ee5f}\u{30000}-\u{323af}-]$/u
const parts=(s:string)=>s.match(/[🇦-🇿]{2}|[\s\S]/gu)||[]
const legal=(s:string)=>allowed.test(s)||/^[🇦-🇿]{2}$/u.test(s)
export function validName(s:string){
 return !!s&&s.trim()===s&&Array.from(s).length<=48&&!reserved.has(s)&&parts(s).every(legal)
}
function shorten(s:string,limit:number){
 let text=''
 for(const part of parts(s)){
  limit-=Array.from(part).length
  if(limit<0)break
  text+=part
 }
 return text.trimEnd()
}
export function uniqueName(base:string,taken:Set<string>){
 let name=shorten(base,48)
 for(let i=2;taken.has(name)||reserved.has(name);i++){
  const suffix='-'+i
  name=shorten(base,48-suffix.length)+suffix
 }
 taken.add(name)
 return name
}
export function describeTrial(exit:any,result:any){
 const c=result.checks||{}
 const line=!result.ok&&!c.tcp4&&result.diagnosis?.summary?result.diagnosis.summary:result.ok?'✓ 测试通过 · '+c.tcp4.ip+' · HTTPS 出网耗时 '+c.tcp4.ms+' ms':c.doh===false?'加密 DNS 失败，请检查该节点能否连接解析服务':'未通过出网检测，请检查节点及必选能力'
 if(exit.kind!=='socks5')return line
 const state=(v:any)=>v?v.ms+' ms':v===false?'未通过':'未检测'
 const tip=c.tcp4&&c.udp4===false&&!exit.doh?' · 建议开启加密 DNS':''
 return line+' · TCP '+state(c.tcp4)+' · UDP DNS '+state(c.udp4)+' · 加密 DNS '+(exit.doh?state(c.doh):'已关闭')+tip
}
export function parseLink(input:string,index=1,taken=new Set<string>()){
 const [raw,fragment]=split(input.trim(),'#')
 const [scheme,data]=split(raw,'://')
 const kind=scheme.toLowerCase().replace(/^(socks|sk5)$/,'socks5').replace(/^wireguard$/,'wg')
 requireValue(['ss','socks5','vless','http','https','wg'].includes(kind)&&data,'不支持的协议或缺少 ://')
 const [body,query]=split(data,'?')
 const params=new URLSearchParams(query)
 const get=(k:string)=>params.get(k)||''
 const supported:Record<string,string[]>={vless:['type','security','encryption','sni','host','path','headerType'],https:['insecure','sni'],wg:['publickey','publicKey','address','presharedkey','preSharedKey','listen_port']}
 for(const k of params.keys()){
  requireValue(supported[kind]?.includes(k),'包含暂不支持的链接参数，请检查后手动填写')
  requireValue(params.getAll(k).length===1,'链接参数重复')
 }
 const payload=kind==='ss'&&!body.includes('@')?base(decode(body)):body
 const at=payload.lastIndexOf('@')
 const user=at<0?'':payload.slice(0,at)
 const address=payload.slice(at+1).match(/^(\[[0-9a-f:.\d]+\]|[a-z0-9.-]+)(?::(\d+))?\/?$/i)
 requireValue(address,'地址格式错误，IPv6 请加方括号')
 const server=address![1].replace(/^\[|\]$/g,'')
 const port=Number(address![2]||(kind==='https'?443:kind==='http'?80:0))
 requireValue(port>0&&port<=65535,'请提供有效端口')
 const e:any={server,port,kind,monitor:true,mbps:0}
 if(kind==='socks5')e.doh=true
 if(kind==='ss'||kind==='socks5'||kind==='http'||kind==='https'){
  if(user){
   const plain=user.includes(':')?user:decode(user)
   const [left,right]=split(plain,':')
   const [a,b]=plain.includes(':')?(user.includes(':')?[decode(left),decode(right)]:[left,right]):split(base(plain),':')
   requireValue(a&&b,'请检查用户名及密码')
   if(kind==='ss'){
    e.method=a.toLowerCase()
    requireValue(methods.includes(e.method),'不支持此 SS 加密方式')
    if(e.method.startsWith('2022-')){
     const size=e.method.includes('128')?16:32
     for(const key of b.split(':')){
      try{requireValue(atob(key).length===size,'密钥长度错误')}catch{throw new Error('请检查 SS2022 密钥长度及编码')}
     }
    }
   }else e.username=a
   e.password=b
  }else requireValue(kind!=='ss','缺少 SS 凭据')
  if(kind==='https'){
   requireValue(!params.has('insecure')||['0','1'].includes(get('insecure')),'insecure 仅支持 0 或 1')
   e.insecure=get('insecure')==='1';e.sni=get('sni')
  }
 }else if(kind==='vless'){
  e.uuid=decode(user)
  requireValue(/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(e.uuid),'请检查 VLESS UUID')
  requireValue(['','none'].includes(get('encryption'))&&['','none'].includes(get('headerType')),'不支持此加密方式或伪装')
  if(get('type')==='ws'&&get('security')==='tls'){
   e.kind='vless-ws';e.sni=get('sni')||get('host')||server;e.host=get('host')||e.sni;e.path=get('path')||'/'
  }else requireValue(['','tcp'].includes(get('type'))&&['','none'].includes(get('security'))&&!get('host')&&!get('path')&&!get('sni'),'仅支持 TCP 无 TLS 或 WS + TLS')
 }else{
  e.private=decode(user);e.public=(get('publickey')||get('publicKey')).replaceAll(' ','+')
  e.psk=(get('presharedkey')||get('preSharedKey')).replaceAll(' ','+')
  const addresses=get('address').split(',')
  e.address=addresses.find(x=>x.includes('.'));e.address6=addresses.find(x=>x.includes(':'))
  if(get('listen_port'))e.listen_port=Number(get('listen_port'))
  requireValue(e.private&&e.public&&e.address,'WG 需私钥、publickey 和 address')
 }
 requireValue(!Object.values(e).some(x=>typeof x==='string'&&/[\x00-\x1f\x7f]/.test(x)),'字段包含控制字符')
 const alias=decode(fragment)
 const cleaned=parts(alias.trim()).map(p=>legal(p)?p:'').join('').trim()
 requireValue(!alias.trim()||!!cleaned,'备注没有可用名称，请修改链接备注')
 const name=uniqueName(cleaned||kind+'-'+index,taken)
 return {name,exit:e}
}
