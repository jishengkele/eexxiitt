import {parseLink,methods,validName,describeTrial} from '../web/links.ts'
import assert from 'node:assert/strict'
const parse=x=>parseLink(x).exit
const b=x=>Buffer.from(x).toString('base64url')
const ss='aes-256-gcm:secret:abc'
assert.equal(parse('ss://'+b(ss)+'@host:99#abc').password,'secret:abc')
assert.equal(parse('ss://'+b(ss+'@host:99')).server,'host')
const k=Buffer.alloc(16).toString('base64')
assert.equal(parse('ss://'+b('2022-blake3-aes-128-gcm:'+k+':'+k)+'@a:99?#abc').password,k+':'+k)
assert.equal(parse('socks://'+b('a:b')+'@host:9').password,'b')
assert.equal(parse('sk5://u:p%3A%40@host:1234').password,'p:@')
assert.equal(parse('socks5://[2001:db8::1]:899').server,'2001:db8::1')
assert.equal(parse('https://192.0.2.1:443?insecure=1').insecure,true)
assert.equal(parse('https://192.0.2.1:443').insecure,false)
assert.equal(parse('http://u:p@host').port,80)
const id='00112233-4455-6677-8899-aabbccddeeff'
assert.equal(parse('vless://'+id+'@host:80?type=tcp').kind,'vless')
assert.equal(parse('vless://'+id+'@host:443?security=tls&type=ws&host=a&path=%2Fabc').path,'/abc')
assert.equal(parse('wg://key@host:99?address=10.0.0.2%2F32&publickey=peer').address,'10.0.0.2/32')
for(const raw of ['http://host:0','https://host:99999','https://host?insecure=2','http://host?insecure=1','https://host?insecure=1&insecure=0','ss://bad','ss://unknown:p@a:99','ss://2022-blake3-aes-128-gcm:abc@a:99','socks://user:%0a@host:1','vless://'+id+'@host:80?security=reality']){
 assert.throws(()=>parse(raw))
}
const label='🇭🇰 香港家寬（獨享）[01]'
const used=new Set([label])
for(const link of ['http://host','https://host','socks5://host:1080','ss://'+b(ss)+'@host:99','vless://'+id+'@host:80','wg://key@host:99?address=10.0.0.2%2F32&publickey=peer']){
 assert.equal(parseLink(link+'#'+encodeURIComponent(label)).name,label)
}
assert.equal(parseLink('http://host#  越南动态家宽  ').name,'越南动态家宽')
assert.equal(parseLink('http://host#'+label,1,used).name,label+'-2')
assert.equal(parseLink('http://host#'+label,2,used).name,label+'-3')
assert.equal(parseLink('http://host#direct').name,'direct-2')
assert.equal(parseLink('http://host#'+'港'.repeat(47)+'🇭🇰').name,'港'.repeat(47))
assert.equal(parseLink('http://host#'+'日'.repeat(48),1,new Set(['日'.repeat(48)])).name,'日'.repeat(46)+'-2')
for(const n of ['🇭','香港/1','禁止出网','a\u202eb','a\nb','日'.repeat(49)])assert(!validName(n))
assert(validName('𠮷'.repeat(48)))
for(const scheme of ['socks','socks5','sk5'])assert.equal(parse(scheme+'://host:99').doh,true)
assert.equal(parse('http://host').doh,undefined)
const checks={tcp4:{ms:10,ip:'192.0.2.1'},udp4:false}
assert.match(describeTrial({kind:'socks5',doh:false},{ok:true,checks}),/建议开启加密 DNS/)
assert.doesNotMatch(describeTrial({kind:'socks5',doh:true},{ok:true,checks:{...checks,doh:{ms:9}}}),/建议开启/)
assert.equal(methods.length,18)
console.log('PASS link import and invalid parameters')
