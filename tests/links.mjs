import {parseLink,methods} from '../web/links.ts'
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
assert.equal(methods.length,18)
console.log('PASS link import and invalid parameters')
