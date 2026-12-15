import {chromium} from 'playwright-core'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
const browser=await chromium.launch({executablePath:process.env.CHROME,headless:true})
try{
 const page=await browser.newPage({ignoreHTTPSErrors:true})
 const errors=[]
 page.on('response',r=>console.log('Response',r.status(),new URL(r.url()).pathname))
 page.on('console',m=>{if(m.type()==='error')console.log('browser error',m.text().slice(0,100))})
 page.on('pageerror',err=>errors.push(err.name))
 const token=readFileSync('/run/shlii-panel/ready','utf8').trim().split(' ').at(-1)
 await page.goto('https://127.0.0.1:39863')
 await page.getByPlaceholder('临时 Token').fill(token)
 await page.getByText('验证并进入').click()
 await page.getByText('2 台实例').waitFor()
 await page.getByText('fixture-01').waitFor()
 assert.equal(await page.getByPlaceholder('IPv4 地址，留空保持系统解析').count(),0)
 await page.reload()
 await page.getByText('2 台实例').waitFor()
 await page.getByRole('button',{name:'落地出口'}).click()
 await page.getByText('＋ 添加落地').click()
 await page.locator('select').selectOption('socks5')
 await page.getByText('UDP 使用 SOCKS5 服务器地址',{exact:false}).waitFor()
 await page.locator('select').selectOption('wg')
 assert.equal(await page.getByText('对端公钥').count(),1)
 assert.equal(await page.getByText('定期探测 IPv4 出网').count(),1)
 assert.equal(await page.getByText('共享接收上限',{exact:false}).count(),1)
 await page.locator('select').selectOption('vless-ws')
 assert.equal(await page.getByPlaceholder('-----BEGIN CERTIFICATE-----').count(),1)
 await page.getByRole('button',{name:'操作记录'}).click()
 await page.locator('thead').getByText('结果',{exact:true}).waitFor()
 assert.deepEqual(errors,[])
 console.log('Chromium HTTPS login, reload, inventory, exit form passed')
}finally{await browser.close()}
