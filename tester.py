#!/usr/bin/env python3
import base64, collections, concurrent.futures, json, os, pathlib, re, select, socket, subprocess, sys, threading, time
import urllib.parse, urllib.request

BASE = pathlib.Path(__file__).resolve().parent
XRAY = pathlib.Path(os.environ.get('XRAY','./xray')).resolve()

def b64d(s):
    s = urllib.parse.unquote(s).strip()
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s).decode('utf-8', 'ignore')

def q1(q, k, default=''):
    return q.get(k, [default])[0]

def stream(q, net=None, security=None, host='', path='', sni=''):
    net = (net or q1(q, 'type', 'tcp') or 'tcp').lower()
    if net == 'raw':
        net = 'tcp'
    if net == 'h2':
        net = 'http'
    security = (security if security is not None else q1(q, 'security', 'none')).lower() or 'none'
    if security == 'xtls':
        security = 'tls'
    st = {'network': net, 'security': security}
    host = host or q1(q, 'host')
    path = path or q1(q, 'path', '/')
    sni = sni or q1(q, 'sni') or q1(q, 'peer')
    if security == 'reality':
        st['realitySettings'] = {
            'serverName': sni,
            'fingerprint': q1(q, 'fp', 'chrome') or 'chrome',
            'publicKey': q1(q, 'pbk'), 'password': q1(q, 'pbk'),
            'shortId': q1(q, 'sid'),
            'spiderX': q1(q, 'spx'),
        }
    elif security == 'tls':
        tls = {'serverName': sni or host, 'fingerprint': q1(q, 'fp', 'chrome') or 'chrome'}
        alpn = q1(q, 'alpn')
        if alpn:
            tls['alpn'] = [x for x in alpn.split(',') if x]
        st['tlsSettings'] = tls
    if net == 'ws':
        st['wsSettings'] = {'path': path or '/', 'headers': {'Host': host} if host else {}}
    elif net == 'grpc':
        st['grpcSettings'] = {'serviceName': q1(q, 'serviceName') or path.strip('/'),
                              'multiMode': q1(q, 'mode') == 'multi'}
    elif net == 'xhttp':
        st['xhttpSettings'] = {'path': path or '/', 'host': host, 'mode': q1(q, 'mode', 'auto') or 'auto'}
    elif net == 'httpupgrade':
        st['httpupgradeSettings'] = {'path': path or '/', 'host': host}
    elif net == 'http':
        st['httpSettings'] = {'path': path or '/', 'host': [host] if host else []}
    elif net == 'tcp':
        if q1(q, 'headerType') == 'http':
            st['tcpSettings'] = {'header': {'type': 'http', 'request': {
                'path': [path or '/'], 'headers': {'Host': [host] if host else []}}}}
    return st

def parse(line, source):
    line = line.strip()
    if '://' not in line:
        return None
    scheme = line.split('://', 1)[0].lower()
    remark = ''
    if '#' in line:
        remark = urllib.parse.unquote(line.rsplit('#', 1)[1])
    try:
        if scheme in ('vless', 'trojan'):
            u = urllib.parse.urlparse(line)
            q = urllib.parse.parse_qs(u.query)
            host, port = u.hostname, u.port
            if not host or not port or not u.username:
                return None
            if q1(q, 'allowInsecure') in ('1', 'true') or q1(q, 'insecure') in ('1', 'true'):
                return None
            ident = urllib.parse.unquote(u.username)
            if scheme == 'vless':
                user = {'id': ident, 'encryption': q1(q, 'encryption', 'none') or 'none'}
                if q1(q, 'flow'):
                    user['flow'] = q1(q, 'flow')
                settings = {'address': host, 'port': port, **user}
            else:
                settings = {'address': host, 'port': port, 'password': ident}
            st = stream(q)
            outbound = {'protocol': scheme, 'settings': settings, 'streamSettings': st}
            kind = f"{scheme}-{st['network']}-{st['security']}"
            blob = (host + ' ' + ' '.join(v[0] for v in q.values())).lower()
            return dict(line=line, source=source, scheme=scheme, host=host, port=port,
                        ident=ident, remark=remark, outbound=outbound, kind=kind, blob=blob)
        if scheme == 'vmess':
            j = json.loads(b64d(line[8:].split('#')[0]))
            host, port = str(j.get('add', '')), int(j.get('port', 0))
            if not host or not port or not j.get('id'):
                return None
            net = str(j.get('net', 'tcp')).lower()
            sec = 'tls' if str(j.get('tls', '')).lower() == 'tls' else 'none'
            st = stream({}, net=net, security=sec, host=str(j.get('host', '')),
                        path=str(j.get('path', '/')), sni=str(j.get('sni', '')))
            if sec == 'tls' and j.get('fp'):
                st['tlsSettings']['fingerprint'] = j['fp']
            if net == 'grpc':
                st['grpcSettings'] = {'serviceName': str(j.get('path', '')).strip('/')}
            user = {'id': j['id'], 'alterId': int(j.get('aid', 0) or 0),
                    'security': j.get('scy') or 'auto'}
            outbound = {'protocol': 'vmess',
                        'settings': {'address': host, 'port': port, **user},
                        'streamSettings': st}
            blob = (host + ' ' + str(j.get('host','')) + ' ' + str(j.get('path','')) + ' ' + str(j.get('sni',''))).lower()
            return dict(line=line, source=source, scheme=scheme, host=host, port=port,
                        ident=j['id'], remark=j.get('ps', remark), outbound=outbound,
                        kind=f"vmess-{net}-{sec}", blob=blob, vmess=j)
        if scheme == 'ss':
            body = line[5:].split('#')[0]
            query = ''
            if '?' in body:
                body, query = body.split('?', 1)
                if 'plugin=' in query:
                    return None
            if '@' in body:
                userinfo, hostport = body.rsplit('@', 1)
                if ':' not in urllib.parse.unquote(userinfo):
                    userinfo = b64d(userinfo)
                else:
                    userinfo = urllib.parse.unquote(userinfo)
                method, password = userinfo.split(':', 1)
                u = urllib.parse.urlparse('//' + hostport)
                host, port = u.hostname, u.port
            else:
                dec = b64d(body)
                m = re.match(r'(.+?):(.+)@(.+):(\d+)$', dec)
                if not m:
                    return None
                method, password, host, port = m.group(1), m.group(2), m.group(3), int(m.group(4))
            if not host or not port:
                return None
            outbound = {'protocol': 'shadowsocks',
                        'settings': {'address': host, 'port': port,
                                     'method': method, 'password': password}}
            return dict(line=line, source=source, scheme=scheme, host=host, port=port,
                        ident=password, remark=remark, outbound=outbound,
                        kind='ss-tcp-none', blob=host.lower())
    except Exception:
        return None
    return None

CDN_SUFFIXES = ('.workers.dev','.pages.dev','.cloudfront.net','.akamaiedge.net','.akamaized.net',
 '.fastly.net','.azureedge.net','.cloudflare.com','.arvancloud.ir','.cdn77.org','.b-cdn.net',
 '.stackpathdns.com','.edgecastcdn.net','.llnwd.net','.gcdn.co','.cachefly.net')
def cdn_score(c):
    """How much this looks like real CDN fronting, which is what survives
    Hamrah Aval filtering. 2026-12-30 feedback: WS/gRPC configs whose
    address was a bare IP or an unrelated domain with mismatched SNI
    passed abroad and did not connect on Hamrah Aval at all."""
    host = c['host'].lower()
    st = c['outbound'].get('streamSettings', {})
    sni = (st.get('tlsSettings', {}) or {}).get('serverName', '').lower()
    ws_host = ((st.get('wsSettings', {}) or {}).get('headers', {}) or {}).get('Host', '').lower()
    sc = 0
    if re.fullmatch(r'[0-9.]+', host):
        sc -= 40  # bare IP address: no CDN in front
    else:
        sc += 15
    if sni:
        sc += 10
        if sni == host:
            sc += 25
        if any(sni.endswith(x) or host.endswith(x) for x in CDN_SUFFIXES):
            sc += 35
    if ws_host and sni and ws_host == sni:
        sc += 15
    if c['port'] == 443:
        sc += 10
    return sc

def score(c):
    s = 0
    kind = c['kind']
    if 'reality' in kind: s += 50
    if kind.endswith('-tls'): s += 35
    if c['scheme'] == 'vless': s += 20
    if c['scheme'] == 'trojan': s += 15
    if c['scheme'] == 'vmess': s += 10
    if c['port'] in (443, 8443, 2053, 2083, 2087, 2096): s += 15
    if c['source'] == 'cnt': s += 25
    if c['source'] == 'morpheus_iran': s += 10
    return s


SOURCES = {
 'cnt': 'https://raw.githubusercontent.com/CNT-Cafe/Public-Configs/main/%E2%9C%A7%20Public%20Configs',
 'morpheus_iran': 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/iran.txt',
 'morpheus_verified': 'https://raw.githubusercontent.com/morpheusadam/v2ray-config/main/subs/bundles/verified-iran.txt',
 'alirewa': 'https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub1.txt',
 'kamaji': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/self/tested/merged.txt',
 'kamaji_tr': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/TR.txt',
 'kamaji_ae': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/AE.txt',
 'kamaji_am': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/AM.txt',
 'kamaji_az': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/AZ.txt',
 'kamaji_ge': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/GE.txt',
 'kamaji_qa': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/QA.txt',
 'kamaji_kz': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/KZ.txt',
 'kamaji_ru': 'https://raw.githubusercontent.com/shabane/kamaji/master/hub/RU.txt',
 'alirewa2': 'https://raw.githubusercontent.com/Alirewa/V2ray-Configs/main/sub2.txt',
 'matin_vless': 'https://raw.githubusercontent.com/MatinGhanbari/v2ray-configs/main/subscriptions/v2ray/subs/vless.txt',
 'barryfar': 'https://raw.githubusercontent.com/barry-far/V2ray-Configs/main/All_Configs_Sub.txt',
 'mahdibland': 'https://raw.githubusercontent.com/mahdibland/V2RayAggregator/master/sub/sub_merge.txt',
 'epodonios': 'https://raw.githubusercontent.com/Epodonios/v2ray-configs/main/All_Configs_Sub.txt',
}
NEAR = ['TR','AM','AZ','GE','IQ','AE','QA','OM','KW','BH','SA','KZ','BG','RO','CY','RU','IT','AT','CZ','DE','PL','FR','NL','GB','FI']
FLAGS = {}
for cc in NEAR + ['US','SE','ES','CA','SG','HK','JP','KR','CH','BE','EE','LV','LT','IR']:
    FLAGS[''.join(chr(0x1F1E6+ord(ch)-65) for ch in cc)] = cc
CHANNEL = os.environ.get('CHANNEL', '')
NAMES = {'TR':'ترکیه','AE':'امارات','AM':'ارمنستان','AZ':'آذربایجان','GE':'گرجستان','IQ':'عراق','QA':'قطر','OM':'عمان','KW':'کویت','BH':'بحرین','SA':'عربستان','KZ':'قزاقستان','BG':'بلغارستان','RO':'رومانی','CY':'قبرس','RU':'روسیه','IT':'ایتالیا','AT':'اتریش','CZ':'چک','DE':'آلمان','PL':'لهستان','FR':'فرانسه','NL':'هلند','GB':'انگلیس','FI':'فنلاند','US':'آمریکا','SE':'سوئد','ES':'اسپانیا','CA':'کانادا','SG':'سنگاپور','HK':'هنگ‌کنگ','JP':'ژاپن','KR':'کره جنوبی','CH':'سوئیس','BE':'بلژیک','EE':'استونی','LV':'لتونی','LT':'لیتوانی'}

def fetch(url):
    req = urllib.request.Request(url, headers={'User-Agent':'Mozilla/5.0'})
    text = urllib.request.urlopen(req, timeout=60).read().decode('utf-8','ignore')
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    if len(lines) == 1 and '://' not in lines[0]:
        try:
            dec = base64.b64decode(lines[0] + '==').decode('utf-8','ignore')
            lines = [l.strip() for l in dec.splitlines() if l.strip()]
        except Exception:
            pass
    return lines

def tcp_check(c):
    t = time.time()
    try:
        with socket.create_connection((c['host'], c['port']), timeout=3):
            c['tcp_ms'] = round((time.time()-t)*1000)
            return c
    except Exception:
        return None

def curl_test(item):
    idx, c = item
    port = c['_socks_port']
    t = time.time()
    try:
        r = subprocess.run(['curl','-sS','--max-time','10','--socks5-hostname',
                            f'127.0.0.1:{port}','https://www.cloudflare.com/cdn-cgi/trace'],
                           capture_output=True, text=True, timeout=13)
        ms = round((time.time()-t)*1000)
        if r.returncode != 0 or 'loc=' not in r.stdout:
            return None
        d = dict(x.split('=',1) for x in r.stdout.strip().splitlines() if '=' in x)
        c = dict(c); c['test_ms'] = ms; c['exit_ip'] = d.get('ip',''); c['country'] = d.get('loc','')
        return c
    except Exception:
        return None

_batch = [0]
def xray_batch(cands):
    _batch[0] += 1
    base = 20000 + _batch[0]*200
    inbounds, outbounds, rules = [], [], []
    for i, c in enumerate(cands):
        c['_socks_port'] = base + i
        inbounds.append({'tag':f'in{i}','port':base+i,'listen':'127.0.0.1',
                         'protocol':'socks','settings':{'udp':False}})
        ob = json.loads(json.dumps(c['outbound'])); ob['tag'] = f'out{i}'
        outbounds.append(ob)
        rules.append({'type':'field','inboundTag':[f'in{i}'],'outboundTag':f'out{i}'})
    cfg = {'log':{'loglevel':'error'},'inbounds':inbounds,'outbounds':outbounds,
           'routing':{'rules':rules}}
    p = BASE / 'xray-test.json'; p.write_text(json.dumps(cfg))
    chk = subprocess.run([str(XRAY),'run','-test','-c',str(p)], capture_output=True, text=True)
    if 'Configuration OK' not in (chk.stdout + chk.stderr):
        m = re.search(r'tag out(\d+)', chk.stdout + chk.stderr)
        if m:
            bad = int(m.group(1))
            return xray_batch([c for i,c in enumerate(cands) if i != bad])
        print('xray config invalid:', (chk.stdout+chk.stderr)[-300:]); return []
    proc = subprocess.Popen([str(XRAY),'run','-c',str(p)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as ex:
            return [r for r in ex.map(curl_test, enumerate(cands)) if r]
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()

def speed_round(cands):  # quality round: stability probes + speed
    """Download speed test through each config, one at a time so parallel
    downloads do not distort each other. 3 MB from Cloudflare speed test."""
    _batch[0] += 1
    base = 20000 + _batch[0]*200
    inbounds, outbounds, rules = [], [], []
    for i, c in enumerate(cands):
        c['_socks_port'] = base + i
        inbounds.append({'tag':f'in{i}','port':base+i,'listen':'127.0.0.1',
                         'protocol':'socks','settings':{'udp':False}})
        ob = json.loads(json.dumps(c['outbound'])); ob['tag'] = f'out{i}'
        outbounds.append(ob)
        rules.append({'type':'field','inboundTag':[f'in{i}'],'outboundTag':f'out{i}'})
    cfg = {'log':{'loglevel':'error'},'inbounds':inbounds,'outbounds':outbounds,
           'routing':{'rules':rules}}
    pth = BASE / 'xray-test.json'; pth.write_text(json.dumps(cfg))
    chk = subprocess.run([str(XRAY),'run','-test','-c',str(pth)], capture_output=True, text=True)
    if 'Configuration OK' not in (chk.stdout + chk.stderr):
        m = re.search(r'tag out(\d+)', chk.stdout + chk.stderr)
        if m:
            bad = int(m.group(1))
            return speed_round([c for i,c in enumerate(cands) if i != bad])
        print('speed round config invalid'); return cands
    proc = subprocess.Popen([str(XRAY),'run','-c',str(pth)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(2)
    try:
        # Stability: 6 probes per config, 4s apart, all configs in parallel.
        # Public configs that ping once but drop constantly fail here.
        for c in cands:
            c['_probes'] = []
        for rnd in range(6):
            with concurrent.futures.ThreadPoolExecutor(max_workers=30) as ex:
                results = list(ex.map(lambda c: curl_test((0, c)), cands))
            for c, r in zip(cands, results):
                c['_probes'].append(r['test_ms'] if r else None)
            if rnd < 5:
                time.sleep(4)
        for c in cands:
            ok = [x for x in c['_probes'] if x]
            c['probe_ok'] = len(ok)
            c['probe_total'] = 6
            c['jitter_ms'] = round(max(ok) - min(ok)) if len(ok) > 1 else None
            print('stability', c.get('country',''), f"{len(ok)}/6", 'jitter', c['jitter_ms'], c['kind'])
        for c in cands:
            c['speed_mbps'] = None
            try:
                r = subprocess.run(['curl','-sS','--max-time','15','--socks5-hostname',
                                    f"127.0.0.1:{c['_socks_port']}",
                                    '-o','/dev/null','-w','%{size_download} %{time_total}',
                                    'https://speed.cloudflare.com/__down?bytes=5000000'],
                                   capture_output=True, text=True, timeout=15)
                parts = r.stdout.split()
                if r.returncode == 0 and len(parts) == 2:
                    size, secs = float(parts[0]), float(parts[1])
                    if size > 100000 and secs > 0:
                        c['speed_mbps'] = round(size * 8 / secs / 1_000_000, 2)
            except Exception:
                pass
            print('speed', c.get('country',''), c['speed_mbps'], 'Mbps', c['kind'])
    finally:
        proc.terminate()
        try: proc.wait(timeout=5)
        except Exception: proc.kill()
    return cands


def main():
    allc, seen = [], set()
    bad = ['t.me','telegram','@','oneclickvpn','cnt-cafe','alirewa','matin']
    for src, url in SOURCES.items():
        try:
            lines = fetch(url)
        except Exception as e:
            print(src, 'fetch error', e); continue
        print(src, 'lines', len(lines))
        for line in lines:
            c = parse(line, src)
            if not c or any(w in c['blob'] for w in bad):
                continue
            parts = c['kind'].split('-')
            if len(parts) == 3 and parts[2] == 'reality' and parts[1] not in ('tcp','xhttp','grpc'):
                continue
            st = c['outbound'].get('streamSettings', {})
            if st.get('security') == 'reality':
                rs = st.get('realitySettings', {})
                if not rs.get('password') or not rs.get('serverName'):
                    continue
            key = (c['scheme'], c['host'].lower(), c['port'], c['ident'])
            if key in seen:
                continue
            seen.add(key)
            c['cdn'] = cdn_score(c)
            c['score'] = score(c) + c['cdn']
            c['claimed'] = next((cc for f,cc in FLAGS.items() if f in c['remark']), '')
            allc.append(c)
    print('parsed unique clean:', len(allc))
    # near-country claimed first, then strong protocols; one per host
    # Hamrah Aval feedback (2026-12-27): Reality-direct and plain SS configs
    # that passed abroad did not connect in Iran. Stratify the pool by
    # source+protocol so CDN-style WS/gRPC TLS configs get tested too.
    for c in allc:
        if c['kind'] in ('vless-ws-tls','trojan-ws-tls','vmess-ws-tls','vless-grpc-tls','trojan-grpc-tls'):
            c['score'] += 40
        if c['source'] in ('cnt','alirewa','alirewa2','kamaji'):
            c['score'] += 15
        if ':' in c['host']:
            c['score'] += 300  # IPv6: very stable on Hamrah Aval (2027-01-01)
    allc.sort(key=lambda c: (NEAR.index(c['claimed']) if c['claimed'] in NEAR else 99, -c['score']))
    groups = collections.defaultdict(list)
    hosts = set()
    for c in allc:
        h = c['host'].lower()
        if h in hosts:
            continue
        hosts.add(h)
        groups[(c['source'], c['kind'])].append(c)
    pool = []
    # All IPv6 candidates go into the pool first.
    for key in list(groups):
        keep = []
        for c in groups[key]:
            if ':' in c['host']:
                pool.append(c)
            else:
                keep.append(c)
        groups[key] = keep
    print('ipv6 in pool:', len(pool))
    while len(pool) < 3000 and any(groups.values()):
        for key in sorted(groups, key=lambda k: -groups[k][0]['score'] if groups[k] else 0):
            if groups[key] and len(pool) < 3000:
                pool.append(groups[key].pop(0))
    print('candidate pool:', len(pool), collections.Counter(c['claimed'] for c in pool).most_common(15))
    with concurrent.futures.ThreadPoolExecutor(max_workers=60) as ex:
        alive = [c for c in ex.map(tcp_check, pool) if c]
    def kind_pri(c):
        if c['kind'] in ('vless-ws-tls','trojan-ws-tls','vmess-ws-tls','vless-grpc-tls','trojan-grpc-tls','vless-httpupgrade-tls'):
            return 0
        if 'tls' in c['kind']:
            return 1
        if 'reality' in c['kind']:
            return 2
        return 3
    alive.sort(key=lambda c: (0 if c['source']=='morpheus_verified' else 1, kind_pri(c), -c.get('cdn',0), NEAR.index(c['claimed']) if c['claimed'] in NEAR else 99, c['tcp_ms']))
    print('alive kinds:', collections.Counter(c['kind'] for c in alive).most_common(12))
    print('tcp alive:', len(alive))
    good = []
    for start in range(0, min(len(alive), 2000), 50):
        batch = alive[start:start+50]
        res = xray_batch(batch)
        good.extend(res)
        print(f'batch {start//50+1}: {len(res)}/{len(batch)} OK, total {len(good)}')
        if len(good) >= 160:
            break
    # rank: near exit country first, then test time; diversify by exit ip/host
    good.sort(key=lambda c: (0 if c['source']=='morpheus_verified' else 1, kind_pri(c), -c.get('cdn',0), NEAR.index(c['country']) if c['country'] in NEAR else 99, c['test_ms']))
    final, seen_exit, seen_host = [], set(), set()
    for c in good:
        if c['exit_ip'] in seen_exit or c['host'].lower() in seen_host:
            continue
        seen_exit.add(c['exit_ip']); seen_host.add(c['host'].lower()); final.append(c)
    # Second consecutive pass: retest the winners back-to-back and keep
    # only configs that pass BOTH rounds (stability check).
    # Reserve second-pass slots for Reality too, else CDN kinds fill the
    # first 80 and Reality never reaches probe/speed testing.
    reality_final = sorted([c for c in final if 'reality' in c['kind']], key=lambda c: c['test_ms'])[:40]
    others_final = [c for c in final if c not in reality_final][:60]
    second_set = others_final + reality_final
    print('second pass retest:', len(second_set), 'reality', len(reality_final))
    second = {}
    for start in range(0, len(second_set), 50):
        for r in xray_batch(second_set[start:start+50]):
            second[r['host'].lower()] = r['test_ms']
    confirmed = []
    for c in second_set:
        ms2 = second.get(c['host'].lower())
        if ms2:
            c['test_ms2'] = ms2
            c['avg_ms'] = round((c['test_ms'] + ms2) / 2)
            confirmed.append(c)
    confirmed.sort(key=lambda c: (0 if c['source']=='morpheus_verified' else 1, kind_pri(c), -c.get('cdn',0), c['avg_ms']))
    print('passed both rounds:', len(confirmed))
    # Reserve probe/speed slots per family: 2027-01-01 phone feedback showed
    # domain Reality configs ping well on Hamrah Aval (116-129ms) but were
    # unstable, and they never reached the probe round before.
    reality = sorted([c for c in confirmed if 'reality' in c['kind']], key=lambda c: c['avg_ms'])[:30]
    others = [c for c in confirmed if c not in reality][:30]
    probe_set = others + reality
    print('speed testing', len(probe_set), 'reality slots', len(reality))
    speed_round(probe_set)
    for c in [c for c in confirmed if c not in probe_set]:
        c.setdefault('speed_mbps', None); c.setdefault('probe_ok', None); c.setdefault('probe_total', None); c.setdefault('jitter_ms', None); c.setdefault('quality', None)
        c.setdefault('probe_ok', None); c.setdefault('jitter_ms', None)
    for c in confirmed:
        q = 0
        if c.get('probe_ok') is not None:
            q += c['probe_ok'] * 12
        if c.get('speed_mbps'):
            q += min(c['speed_mbps'], 50)
        q += c.get('cdn', 0) / 2
        if c['source'] == 'morpheus_verified': q += 25
        q -= min((c.get('avg_ms') or 9999) / 50, 30)
        if c.get('jitter_ms'):
            q -= min(c['jitter_ms'] / 100, 20)
        c['quality'] = round(q, 1)
    confirmed.sort(key=lambda c: -c['quality'])
    print('top quality:', [(c['country'], c['quality'], c.get('probe_ok'), c.get('speed_mbps')) for c in confirmed[:10]])
    final = confirmed + [c for c in final if c not in confirmed]
    out = []
    for c in final:
        c.setdefault('cdn', 0); c.setdefault('test_ms2', None); c.setdefault('avg_ms', c['test_ms']); c.setdefault('speed_mbps', None); c.setdefault('probe_ok', None); c.setdefault('probe_total', None); c.setdefault('jitter_ms', None); c.setdefault('quality', None)
        flag = ''.join(chr(0x1F1E6+ord(ch)-65) for ch in c['country']) if len(c['country'])==2 else ''
        proto = c['scheme'].upper() + (' Reality' if 'reality' in c['kind'] else ' TLS' if c['kind'].endswith('tls') else '')
        label = f"{flag} {NAMES.get(c['country'], c['country'])} | {proto}" + (f" | {CHANNEL}" if CHANNEL else "")
        if c['scheme'] == 'vmess':
            # VMess links carry the name inside the base64 JSON (ps field);
            # appending #remark breaks import in v2rayNG.
            body = c['line'][8:].split('#')[0]
            body += '=' * (-len(body) % 4)
            j = json.loads(base64.urlsafe_b64decode(body))
            j['ps'] = label
            renamed = 'vmess://' + base64.b64encode(json.dumps(j, ensure_ascii=False).encode()).decode()
        else:
            renamed = c['line'].split('#')[0] + '#' + urllib.parse.quote(label)
        out.append({k: c[k] for k in ('line','source','scheme','host','port','kind','tcp_ms','test_ms','test_ms2','avg_ms','speed_mbps','probe_ok','probe_total','jitter_ms','quality','exit_ip','country','claimed','cdn')} | {'renamed': renamed})
    (BASE/'results.json').write_text(json.dumps(
        {'generated_utc': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
         'tested_pool': len(pool), 'tcp_alive': len(alive), 'good': out},
        ensure_ascii=False, indent=1))
    (BASE/'subscription.txt').write_text('\n'.join(c['renamed'] for c in out[:20]))
    print('FINAL good:', len(out))
    for c in out[:30]:
        print(c['country'], c['test_ms'], 'ms', c.get('speed_mbps'), 'Mbps', c['kind'], c['source'])

if __name__ == '__main__':
    main()
