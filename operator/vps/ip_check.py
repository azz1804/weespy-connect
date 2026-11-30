import asyncio,json,logging,sys
from urllib.parse import quote
logging.disable(logging.CRITICAL)

async def check_exit(proxy_url, expected_ip):
    try:
        import impit
        async with impit.AsyncClient(proxy=proxy_url,http3=False,verify=True,timeout=15,follow_redirects=False) as client:
            r=await client.get('https://api.ipify.org?format=json')
            if r.status_code!=200 or len(r.content)>4096:return {'failure':'verification_unavailable'}
            actual_ip = r.json().get('ip')
            if not isinstance(actual_ip, str): return {'failure':'verification_unavailable'}
            return {'ok':True} if actual_ip==expected_ip else {'failure':'ip_mismatch'}
    except Exception:return {'failure':'verification_unavailable'}


async def check(data):
    p=data['proxy']
    url='http://'+quote(p['username'],safe='')+':'+quote(p['password'],safe='')+'@'+p['ip']+':'+str(p['port'])
    return await check_exit(url, data['expected_ip'])


if __name__=='__main__':
    try:result=asyncio.run(check(json.load(sys.stdin)))
    except Exception:result={'failure':'verification_unavailable'}
    print(json.dumps(result))
