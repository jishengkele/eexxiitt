"""Build a reviewable Shlii catalog from pinned, plain data. Never execute a remote script."""
import argparse,hashlib,json,pathlib,re,tarfile,io,urllib.request,os,tempfile,sys
HERE=pathlib.Path(__file__).resolve().parent
MAP=dict(momo='',openai_chatgpt='openai',anthropic_claude='anthropic',google_gemini='google-gemini',
 x_twitter='twitter',facebook_messenger='facebook messenger',htx_huobi='huobi',gate_io='gateio',
 trust_wallet='trustwallet',wise_transferwise='wise',xai_grok='xai')
COMMON={'cloudflare.com','cloudflare.net','workers.dev','pages.dev','github.io','googleapis.com','google.com','amazonaws.com','cloudfront.net','azureedge.net','akamai.net','fastly.net','cdn.cloudflare.net','co.uk','com.cn','co.jp'}
def read(url,limit):
 with urllib.request.urlopen(urllib.request.Request(url,headers={'User-Agent':'shlii-catalog'}),timeout=12) as r:
  if not r.url.startswith('https://'):raise ValueError('require https')
  data=r.read(limit+1)
  if len(data)>limit:raise ValueError('oversized response')
  return data
def build(seed,revision,adguard=False):
 apps=json.loads(seed)
 if not re.fullmatch('[0-9a-f]{40}',revision):raise ValueError('invalid revision')
 names={n:i for i in apps for n in MAP.get(i,i).split()}
 src=read('https://codeload.github.com/v2fly/domain-list-community/tar.gz/'+revision,8000000)
 with tarfile.open(fileobj=io.BytesIO(src),mode='r:gz') as tar:
  for entry in tar:
   if not entry.isfile() or entry.size>256000:continue
   path=entry.name.split('/',1)[-1]
   if not path.startswith('data/') or path[5:] not in names:continue
   row=apps[names[path[5:]]]
   for raw in tar.extractfile(entry).read().decode().splitlines():
    rule=raw.split('#')[0].strip().lower().split()
    if not rule:continue
    domain=rule[0].removeprefix('domain:').replace('full:','=')
    if re.fullmatch('=?[a-z0-9-]+(?:[.][a-z0-9-]+)+',domain) and domain.strip('=') not in COMMON:
     row['domains'].append(domain)
   row['source']='V2Fly + Shlii'
 if adguard:
  for i in ('tinder','grindr','whatsapp','telegram','discord','instagram','signal','tiktok','snapchat','viber','kakaotalk','line'):
   y=read('https://raw.githubusercontent.com/AdguardTeam/HostlistsRegistry/main/services/'+i+'.yml',512000).decode()
   apps[i]['domains']+=re.findall(r"(?m)^\s*-\s*'\|\|([a-z0-9.-]+)\^'\s*$",y)
   apps[i]['source']=apps[i].get('source','Shlii')+' + AdGuard'
 for a in apps.values():a['domains']=sorted(set(a['domains']))
 if len(apps.get('okx',{}).get('domains',[]))<3:raise ValueError('upstream missing')
 body=json.dumps(apps,sort_keys=True,ensure_ascii=False,separators=(',',':'))
 return dict(revision=revision,digest=hashlib.sha256(body.encode()).hexdigest(),apps=apps)
def main():
 p=argparse.ArgumentParser()
 p.add_argument('--pin')
 p.add_argument('--adguard',action='store_true')
 p.add_argument('--output',default='/var/lib/shlii-exit/pending.json')
 args=p.parse_args()
 sha=args.pin or json.loads(read('https://api.github.com/repos/v2fly/domain-list-community/commits/master',512000))['sha']
 result=build((HERE/'apps.json').read_text(encoding='utf8'),sha,args.adguard)
 dest=pathlib.Path(args.output)
 with tempfile.NamedTemporaryFile('w',encoding='utf8',dir=dest.parent,delete=False) as f:
  json.dump(result,f,ensure_ascii=False,separators=(',',':'))
 os.replace(f.name,dest)
 print(sha,len(result['apps']),sum(len(r['domains']) for r in result['apps'].values()))
if __name__=='__main__':main()
