import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {chromium} from 'playwright-core'

// Use the real bundle with a synthetic inventory. No live API requests.
const b=await chromium.launch({executablePath:process.env.CHROME,headless:true})
try{
const p=await b.newPage();p.setDefaultTimeout(3000);
const d={version:'0.7.18',left:600,bindings:{},allowed:{},clients:{},holds:{},limits:{},audit:[],access:{},instances:[],exits:[]};
for(let i=0;i<103;i++){let name='测试出口ABC'+i;d.exits.push({name,server:'a'.repeat(58)+'.example.net',kind:'ss',state:'正常',port:443,used:1});d.instances.push({name:'customer-'+i,id:''+i,ip:'10.10.1.'+i,status:'Running',kind:'container',project:'default'});d.bindings[i]={target:name};d.allowed[i]=['direct',name]}
d.exits[0].access_latency={ms:21,method:'TCP',family:4,at:1700000000}
d.exits[0].health={checked:1700000000,result:{ms:928,ip:'192.0.2.1'},checks:{tcp4:{ms:928,fallback:true,primary_error:'请求超时'}}}
let saved
d.pairs={[d.exits[0].name]:{backup:d.exits[1].name,hide:true}}
d.exits.forEach((e,i)=>{e.device='sle'+(i+1);e.mbps=0;e.down_mbps=0})
let repairs=0
d.exits[0].network_path={error:'策略规则冲突',bindings:53,sampled:true,drop_delta:1583,drop_streak:2,forwarding:'转发选路异常',checked:1700000000,repairs:0}
const errors=[];p.on('pageerror',e=>errors.push(e.message))
await p.route('**/*',r=>{const path=new URL(r.request().url()).pathname;if(path==='/api'){
 const op=r.request().postDataJSON().op
 if(op==='protection')saved=r.request().postDataJSON()
 if(op==='history')return r.fulfill({json:{events:[],bytes:[],hits:[]}})
 if(op==='repair_routes'){
  repairs++
  d.exits[0].network_path={error:'',bindings:53,alternate:true,forwarding:'抽检通过',ipv6:'已验证',checked:1700000001,last:1700000001,repairs:1}
 }
}
return r.fulfill(path=='/api'?{json:d}:{contentType:path=='/'?'text/html; charset=utf-8':'application/javascript',body:readFileSync(path=='/'?'web/index.html':'web/dist/app.js')})})
await p.goto('http://localhost/');for(let n of ['落地出口','实例管理']){
await p.getByRole('button',{name:n,exact:true}).first().click()
await p.locator('.adaptive').waitFor()
if(n==='落地出口'){
 const first=p.locator('.adaptive tbody tr').first()
 await first.getByText('接入延迟 21 ms',{exact:true}).waitFor()
 await first.getByText('HTTPS 出网耗时 928 ms',{exact:true}).waitFor()
 await first.getByText('探测详情').click()
 await first.getByText(/Cloudflare 主探测请求超时/).waitFor()
}
for(let w of [2560,1440,1400,1280,1024,390]){
await p.setViewportSize({width:w,height:810})
assert.deepEqual(await p.evaluate(()=>[document.documentElement.scrollWidth-innerWidth,...[...document.querySelectorAll('article:has(.adaptive), .adaptive, .adaptive tr:first-child td')].map(x=>x.scrollWidth-x.clientWidth).filter(x=>x>2)]),[0],n+' width '+w)}
for(let size of [20,50,100]){await p.locator('.pager select').selectOption(''+size);assert.equal(await p.locator('.adaptive tbody tr').count(),size)}
await p.getByText('下一页',{exact:true}).first().click();assert.equal(await p.locator('.adaptive tbody tr').count(),3)
if(n=='落地出口'){await p.getByText('自动故障转移',{exact:true}).first().click();await p.getByPlaceholder('主线故障且无可信记录时填写').waitFor();await p.keyboard.press('Escape')}
else {await p.getByText('选择本页',{exact:true}).click();assert.equal(await p.locator('.adaptive input:checked').count(),3)}}

await p.setViewportSize({width:1280,height:900})
await p.getByRole('button',{name:'健康中心',exact:true}).first().click()
await p.getByText(/策略规则冲突/).first().waitFor()
await p.getByText(/在线绑定 53 台/).first().waitFor()
await p.getByText(/连续 2 次增长/).first().waitFor()
assert.equal(repairs,0)
await p.getByRole('button',{name:'检查并修复出口网络'}).click()
await p.getByText(/已修复 1 次/).first().waitFor()
await p.getByText(/备用规则优先级/).first().waitFor()
await p.getByText(/抽检通过/).first().waitFor()
assert.equal(repairs,1)
await p.getByRole('button',{name:'落地出口',exact:true}).first().click()
await p.locator('.pager button').filter({hasText:'上一页'}).first().evaluate(b=>{if(!b.disabled)b.click()})
await p.getByRole('button',{name:'带宽管理',exact:true}).first().click()
assert.equal(await p.getByLabel('应用范围').inputValue(),d.exits[0].name)
await p.getByLabel('保护模式').selectOption('fixed')
await p.getByLabel('上传预算').fill('0')
await p.getByLabel('下载预算').fill('38')
await p.getByLabel('同时应用到当前配对的备用线路').check()
p.once('dialog',dialog=>dialog.accept())
await p.getByRole('button',{name:'保存并应用',exact:true}).click()
await p.getByText('配置已提交，列表已更新').waitFor()
assert.deepEqual(saved.targets.map(e=>e.device),['sle1','sle2'])
assert.equal(saved.settings.down,38)
assert.equal(saved.settings.up,0)
assert.deepEqual(errors,[])
console.log('Responsive lists, paging and selection passed')
}finally{await b.close()}
