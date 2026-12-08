#!/usr/bin/env python3
"""Linux TLS inventory and conservative, opt-in host Certbot / nginx / Apache migration."""
import argparse, base64, collections, datetime, fcntl, hashlib, json, os, pathlib, re, shutil, socket, stat, subprocess, sys, tempfile
P=pathlib.Path
GROUPS='X25519MLKEM768:X25519:secp384r1'
PEM=re.compile(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----',re.S)
DNS=re.compile(r'(?i)^(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,62})\.)+[a-z0-9](?:[a-z0-9-]{0,62})$')
NOW=datetime.datetime.now().strftime('%Y%m%d-%H%M%S')
parser=argparse.ArgumentParser(description=__doc__)
parser.add_argument('--apply',action='store_true',help='Opt in to real changes; default is audit only')
parser.add_argument('--public',action='store_true',help='Also probe public DNS HTTPS endpoints (may be CDN)')
parser.add_argument('--connect',default='127.0.0.1:443',help='Local origin TLS address, e.g. 127.0.0.1:443')
parser.add_argument('--domain',action='append',default=[],help='Extra concrete hostname to probe; repeat for wildcard/dynamic routes')
parser.add_argument('--cert-name',action='append',default=[],help='Restrict Certbot renewal to named lineage(s)')
parser.add_argument('--no-tls-config',action='store_true',help='Do not change web server config in apply mode')
parser.add_argument('--out',default='/var/tmp',help='Parent directory for private report/backup directory')
args=parser.parse_args()
if os.geteuid()!=0: sys.exit('Run as root (sudo).')
os.umask(0o077)
OUT=P(tempfile.mkdtemp(prefix='tls-pqc-'+NOW+'-',dir=args.out)); BACK=OUT/'backup'; BACK.mkdir()
log=[]; actions=[]; services=[]; containers=[]; lineages={}; probes={}; mounts=[]; uncertainty=[]
lock=open('/run/lock/tls-pqc-all-in-one.lock','a');
try: fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
except BlockingIOError: sys.exit('Another migration script is running.')
def say(s):
    s=str(s); print(s,flush=True); log.append(s)
def action(item,status,reason):
    actions.append(dict(item=item,status=status,reason=reason)); say(f'[{status}] {item}: {reason}')
def run(cmd,timeout=25,data=None):
    try:
        p=subprocess.run([str(x) for x in cmd],input=data,text=True,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=timeout,errors='replace',env={**os.environ,'LC_ALL':'C'})
        return p.returncode,p.stdout,p.stderr
    except (OSError,subprocess.TimeoutExpired) as e: return 125,'',str(e)
def ok(cmd,timeout=25): return run(cmd,timeout)[0]==0
def available(x): return shutil.which(x) is not None
def read(p):
    try: return P(p).read_text(errors='replace')
    except OSError: return ''
def safe_read(p):
    try:
        if P(p).is_file() and P(p).stat().st_size<8_000_000: return read(p)
    except OSError: pass
    return ''
def domain(s):
    s=s.strip(' "\'`,;()').lower().rstrip('.')
    return s if DNS.fullmatch(s) else None
def addnames(s,values):
    for x in values:
        if not isinstance(x,str): continue
        # Caddy address / host:port, nginx/Apache names, Traefik Host literals
        x=re.sub(r'^https?://','',x).split('/')[0]; x=re.sub(r':\d+$','',x)
        d=domain(x)
        if d: s['domains'].add(d)
def certinfo(pem):
    rc,t,_=run(['openssl','x509','-noout','-text','-fingerprint','-sha256','-subject','-issuer','-dates'],data=pem)
    if rc: return None
    def val(pat):
        m=re.search(pat,t,re.M|re.I); return m.group(1).strip() if m else ''
    alg=val(r'Public Key Algorithm:\s*([^\n]+)'); curve=val(r'ASN1 OID:\s*([^\n]+)') or val(r'NIST CURVE:\s*([^\n]+)'); bits=val(r'Public-Key:\s*\((\d+) bit\)')
    return dict(algorithm=alg,curve=curve,bits=int(bits or 0),p256=curve.lower() in ('prime256v1','secp256r1','p-256'),fingerprint=val(r'SHA256 Fingerprint=([^\n]+)').replace(':','').upper(),subject=val(r'^subject\s*=\s*([^\n]+)'),issuer=val(r'^issuer\s*=\s*([^\n]+)'),expires=val(r'^notAfter=([^\n]+)'),sans=re.findall(r'DNS:([^,\s]+)',t),ca=bool(re.search(r'CA:TRUE',t)))
def chain(text): return [c for p in PEM.findall(text) if (c:=certinfo(p))]
def newservice(kind,scope,unit='',prefix=None):
    s=dict(kind=kind,scope=scope,unit=unit,prefix=prefix or [],active=False,version='',domains=set(),files=[],certpaths=set(),certs={},notes=[],valid=False,custom=False)
    services.append(s); return s
def command(s,cmd,timeout=30): return run(s['prefix']+cmd,timeout)
def note(s,msg): s['notes'].append(msg)
def getfiles_nginx(text):
    chunks=re.split(r'^# configuration file (.+):\s*$',text,flags=re.M)
    return [(chunks[i],chunks[i+1]) for i in range(1,len(chunks)-1,2)]
def cleanline(line): return re.sub(r'\s+#.*$','',line).strip()
def scan(s,text,kind):
    if kind=='nginx':
        for m in re.finditer(r'(?m)^\s*server_name\s+([^;]+);',text): addnames(s,m.group(1).split())
        for m in re.finditer(r'(?m)^\s*ssl_certificate\s+([^;]+);',text): s['certpaths'].add(m.group(1).strip().strip('"\''))
        if re.search(r'(?m)^\s*ssl_certificate\s+[^;]*\$',text): s['custom']=True
    elif kind=='apache':
        for m in re.finditer(r'(?im)^\s*Server(?:Name|Alias)\s+([^\n#]+)',text): addnames(s,m.group(1).split())
        for m in re.finditer(r'(?im)^\s*SSLCertificateFile\s+([^\n#]+)',text): s['certpaths'].add(m.group(1).strip().strip('"\''))
        if re.search(r'(?im)^\s*SSLCertificateFile\s+.*\$',text): s['custom']=True
    elif kind=='caddy':
        # Prefer adapted JSON; never write raw configuration, which can contain secrets.
        try:
            j=json.loads(text); tls=j.get('apps',{}).get('tls',{}); http=j.get('apps',{}).get('http',{})
            def walk(v):
                if isinstance(v,dict):
                    for k,x in v.items():
                        if k in ('host','subjects','domains') and isinstance(x,list): addnames(s,x)
                        if k=='certificate' and isinstance(x,str) and x.startswith('/'): s['certpaths'].add(x)
                        walk(x)
                elif isinstance(v,list):
                    for x in v: walk(x)
            walk(http); walk(tls); return
        except (ValueError,AttributeError): pass
        for m in re.finditer(r'(?m)^\s*([^\n{}]+)\s*\{',text): addnames(s,re.split(r'[,\s]+',m.group(1)))
        for m in re.finditer(r'(?m)^\s*tls\s+(\S+)\s+\S+',text):
            if m.group(1).startswith('/'): s['certpaths'].add(m.group(1))
    elif kind=='traefik':
        for m in re.finditer(r'Host(?:SNI)?\s*\(([^)]*)\)',text): addnames(s,re.findall(r'[`\"\']([^`\"\']+)[`\"\']',m.group(1)))
        for m in re.finditer(r'(?im)^\s*(?:certFile)\s*[:=]\s*["\']?([^\s"\']+)',text): s['certpaths'].add(m.group(1))
        for m in re.finditer(r'(?im)^\s*(?:main|sans)\s*[:=]\s*["\']?([^\n#]+)',text): addnames(s,re.split(r'[,\s\[\]]+',m.group(1)))
def unit_active(u): return available('systemctl') and ok(['systemctl','is-active','--quiet',u])
def host_service(kind,bins,units):
    b=next((x for x in bins if available(x)),None)
    if not b: return
    u=next((x for x in units if unit_active(x)),units[0]); s=newservice(kind,'host',u); s['active']=unit_active(u)
    if not s['active']: note(s,'Not confirmed active under systemd; never auto-change.')
    inspect_service(s,b)
    if s['active'] and kind in ('nginx','apache'):
        _,o,_=run(['systemctl','show',u,'--property=ExecStart','--value'])
        if re.search(r'(?:^|\s)-(?:c|p|f|d)\s+',o):
            s['valid']=False; note(s,'Nonstandard service startup arguments: configuration ownership uncertain; no automatic changes.')
def inspect_service(s,b):
    k=s['kind']; pref=s['prefix']; rc=1
    if k=='nginx':
        _,o,e=command(s,[b,'-V']); s['version']=(o+e).strip().split('\n')[0]; note(s,next((x for x in (o+e).splitlines() if 'OpenSSL' in x),'TLS library unknown'))
        rc,o,e=command(s,[b,'-T']); s['valid']=rc==0
        for p,t in getfiles_nginx(o): s['files'].append(p); scan(s,t,k)
        if not s['files']: note(s,'nginx -T did not return active files')
        s['test']=[b,'-t']; s['binary']=b
    elif k=='apache':
        _,o,e=command(s,[b,'-v']); s['version']=(o+e).strip().split('\n')[0]
        rc,o,e=command(s,[b,'-t','-D','DUMP_INCLUDES']); s['valid']=rc==0
        for p in re.findall(r'(?m)^\s*\([^)]*\)\s+(/[^\n]+)',o+e):
            p=p.strip(); s['files'].append(p); t=command(s,['cat',p])[1] if pref else safe_read(p); scan(s,t,k)
        _,o,e=command(s,[b,'-S']);
        for m in re.finditer(r'(?im)\b(?:namevhost|default server|alias)\s+([^\s]+)',o+e): addnames(s,[m.group(1)])
        _,o,e=command(s,[b,'-M']); s['ssl_module']='ssl_module' in o+e; s['test']=[b,'-t']; s['binary']=b
        if not s['files']: note(s,'Apache active include list unavailable')
    elif k=='caddy':
        _,o,e=command(s,[b,'version']); s['version']=(o+e).strip().split('\n')[0]
        # Standard path; custom unit/API config is not assumed to match.
        for p in ['/etc/caddy/Caddyfile','/etc/caddy/caddy.json']:
            t=command(s,['cat',p])[1] if pref else safe_read(p)
            if not t: continue
            s['files'].append(p)
            if p.endswith('Caddyfile'):
                rc,o,e=command(s,[b,'adapt','--config',p,'--adapter','caddyfile']); scan(s,o if rc==0 else t,k)
            else: scan(s,t,k)
        note(s,'Caddy ACME/storage/API-managed configuration may differ; manual migration only.')
    elif k=='traefik':
        _,o,e=command(s,[b,'version']); s['version']=(o+e).strip().split('\n')[0]
        for p in ['/etc/traefik/traefik.yml','/etc/traefik/traefik.yaml','/etc/traefik/traefik.toml','/etc/traefik/dynamic.yml','/etc/traefik/dynamic.yaml','/etc/traefik/dynamic.toml']:
            t=command(s,['cat',p])[1] if pref else safe_read(p)
            if t: s['files'].append(p); scan(s,t,k)
        note(s,'Traefik provider/ACME configuration can be dynamic; manual migration only.')
    for p in sorted(s['certpaths']):
        if not p.startswith('/') or '$' in p: note(s,'Unresolved certificate path: '+p); continue
        t=command(s,['cat',p])[1] if pref else safe_read(p)
        s['certs'][p]=chain(t)
        if not s['certs'][p]: note(s,'Unreadable certificate: '+p)
        else: addnames(s,s['certs'][p][0]['sans'])
    if not s['valid'] and k in ('nginx','apache'): note(s,'Configuration test/inventory failed; do not modify.')
def stored_certificates(s,folder,kind):
    folder=P(folder)
    if not folder.exists(): return
    if folder.is_file(): candidates=[folder]
    elif kind=='caddy': candidates=folder.glob('**/*.crt')
    else: candidates=folder.glob('**/acme.json')
    for i,f in enumerate(candidates):
        if i>=300: note(s,'Storage scan capped at 300 certificate files'); break
        if kind=='caddy':
            cs=chain(safe_read(f))
            if cs:
                s.setdefault('stored_certs',{})[str(f)]=cs; addnames(s,cs[0]['sans'])
        else:
            try: obj=json.loads(safe_read(f))
            except (ValueError,TypeError): continue
            if not isinstance(obj,dict): continue
            for resolver,v in obj.items():
                if not isinstance(v,dict): continue
                for ix,c in enumerate(v.get('Certificates') or []):
                    if not isinstance(c,dict): continue
                    try: pem=base64.b64decode(c.get('certificate','')).decode('ascii'); cs=chain(pem)
                    except (ValueError,TypeError): continue
                    if cs:
                        s.setdefault('stored_certs',{})[str(f)+'#'+resolver+':'+str(ix)]=cs; addnames(s,cs[0]['sans'])
def inventory_docker():
    if not available('docker'): return
    rc,o,e=run(['docker','ps','-q']);
    if rc: uncertainty.append('Docker daemon not accessible'); return
    for cid in o.split():
        rc,o,e=run(['docker','inspect',cid]);
        if rc: uncertainty.append('Docker inspect failed: '+cid); continue
        try: j=json.loads(o)[0]
        except (ValueError,IndexError): continue
        cfg=j.get('Config',{}); name=j.get('Name','').lstrip('/'); img=cfg.get('Image',''); labels=cfg.get('Labels') or {}; scope='docker:'+name
        mt=[m.get('Source','') for m in j.get('Mounts',[]) if m.get('Source')]; mounts.extend(mt)
        kinds=[]
        for k,pat in [('nginx','nginx|openresty'),('apache','apache|httpd'),('caddy','caddy'),('traefik','traefik')]:
            if re.search(pat,name+' '+img,re.I): kinds.append(k)
        rules=[v for k,v in labels.items() if re.search(r'^traefik\.(http|tcp)\.routers\..*\.rule$',k,re.I)]
        if rules:
            s=newservice('traefik','docker-label:'+name); s['active']=True
            for r in rules: scan(s,r,'traefik')
            note(s,'Router labels; certificate resolver and TLS termination must be checked on proxy.')
        containers.append(dict(name=name,image=img,web_kinds=kinds,mounts=mt))
        for k in kinds:
            s=newservice(k,scope,prefix=['docker','exec',cid]); s['active']=True
            choices={'nginx':['nginx','openresty'],'apache':['apache2ctl','apachectl','httpd'],'caddy':['caddy'],'traefik':['traefik']}[k]
            b=next((x for x in choices if ok(['docker','exec',cid,x,'-v' if k in ('nginx','apache') else 'version'])),None)
            if b: inspect_service(s,b)
            else: note(s,'Cannot inspect binary; manual review')
            if k in ('traefik','caddy'):
                for m in j.get('Mounts',[]):
                    src=m.get('Source',''); dest=m.get('Destination','')
                    if not src: continue
                    if k=='caddy' and re.search(r'/(data|caddy)(/|$)',dest): stored_certificates(s,src,k)
                    if k=='traefik' and (dest.endswith('acme.json') or re.search(r'/(letsencrypt|traefik|acme)(/|$)',dest)): stored_certificates(s,src,k)
                    if not re.search(r'/(etc/(traefik|caddy)|dynamic|config)(/|$)',dest): continue
                    p=P(src); candidates=[p] if p.is_file() else list(p.glob('**/*'))[:300] if p.is_dir() else []
                    for f in candidates:
                        if f.suffix.lower() in ('.yaml','.yml','.toml','.json') and f.name!='acme.json': scan(s,safe_read(f),k)
    rc,o,_=run(['docker','info','--format','{{.Swarm.LocalNodeState}}'])
    if not rc and o.strip()=='active':
        rc,o,_=run(['docker','service','ls','-q'])
        if rc: uncertainty.append('Swarm active but service listing unavailable (worker or permissions)')
        else:
            for sid in o.split():
                rc,t,_=run(['docker','service','inspect',sid]);
                if rc: continue
                try: j=json.loads(t)[0]['Spec']; name=j['Name']; labels={**(j.get('Labels') or {}),**(j.get('TaskTemplate',{}).get('ContainerSpec',{}).get('Labels') or {})}
                except (ValueError,KeyError,IndexError): continue
                rules=[v for k,v in labels.items() if re.search(r'^traefik\.(http|tcp)\.routers\..*\.rule$',k,re.I)]
                if rules:
                    s=newservice('traefik','swarm-label:'+name); s['active']=True
                    for r in rules: scan(s,r,'traefik')
                    note(s,'Swarm desired state; update via deployment source only.')
def inventory_certbot():
    root=P('/etc/letsencrypt')
    for f in sorted((root/'renewal').glob('*.conf')):
        name=f.stem; t=read(f); vals={}
        for l in t.splitlines():
            m=re.match(r'^\s*([\w-]+)\s*=\s*(.*?)\s*$',l)
            if m: vals[m.group(1)]=m.group(2).strip('"\'')
        p=root/'live'/name/'fullchain.pem'; certs=chain(safe_read(p)); lineages[name]=dict(path=str(p),renewal=str(f),certs=certs,params=vals)
def owner(path):
    for n,l in lineages.items():
        if path in (l['path'],str(P(l['path']).with_name('cert.pem'))): return 'certbot:'+n
    return 'external/custom/other (not proven Certbot)'
def probe(d,addr,group=None,aes=False):
    cmd=['openssl','s_client','-connect',addr,'-servername',d,'-showcerts','-verify_hostname',d,'-verify_return_error']
    if group: cmd+=['-tls1_3','-groups',group]
    if aes: cmd+=['-tls1_3','-ciphersuites','TLS_AES_256_GCM_SHA384']
    rc,o,e=run(cmd,8,data=''); certs=chain(o); t=o+'\n'+e
    return dict(ok=rc==0 and bool(certs),certs=certs,group=next((x.strip() for x in t.splitlines() if re.search(r'(?i)(negotiated.*group|server temp key|peer temp key)',x)),''),cipher=next((x.strip() for x in t.splitlines() if 'Cipher is' in x or 'Ciphersuite:' in x),''))
def fingerprint(probe): return probe['certs'][0]['fingerprint'] if probe.get('certs') else ''
def domains_for(c):
    return [d for d,p in probes.items() if p['local']['ok'] and fingerprint(p['local'])==c['fingerprint']]
def test(s): return ok(s['test'])
def reload(s): return ok(['systemctl','reload',s['unit']],60) and unit_active(s['unit'])
def backup_file(p,folder):
    p=P(p); dest=folder/str(p).lstrip('/'); dest.parent.mkdir(parents=True,exist_ok=True); shutil.copy2(p,dest); return dest
def atomic_write(p,data):
    p=P(p); st=p.stat(); fd,t=tempfile.mkstemp(prefix='.tls-pqc-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f: f.write(data)
        os.chmod(t,stat.S_IMODE(st.st_mode)); os.chown(t,st.st_uid,st.st_gid); shutil.copystat(p,t); os.replace(t,p)
    finally:
        if os.path.exists(t): os.unlink(t)
def overlaps(a,b):
    try:
        a=P(a).resolve(); b=P(b).resolve(); return a==b or a in b.parents or b in a.parents
    except OSError: return True
def cert_rollback(l,links,backup,affected):
    success=True
    for p,target in links.items():
        try:
            tmp=p.with_name('.tls-pqc-rollback-'+p.name); tmp.unlink(missing_ok=True); tmp.symlink_to(target); os.replace(tmp,p)
        except OSError: success=False
    try: atomic_write(l['renewal'],backup.read_bytes())
    except OSError: success=False
    for s in affected:
        if not (test(s) and reload(s)): success=False
    return success
def migrate_cert(n,l):
    item='certbot:'+n; c=l['certs'][0] if l['certs'] else None
    if not c: return action(item,'SKIP','Unreadable lineage certificate')
    if c['algorithm']=='rsaEncryption' and c['bits']>=4096: return action(item,'UNCHANGED','Already RSA >=4096; CA chain is separate')
    if not (c['p256'] or c['algorithm']=='rsaEncryption'): return action(item,'MANUAL','Other key algorithm; not automatically changed')
    if args.cert_name and n not in args.cert_name: return action(item,'SKIP','Not selected')
    affected=[s for s in services if any(owner(p)==item for p in s['certpaths'])]
    if not affected: return action(item,'SKIP','No active direct reference discovered; unused/copy/container may require manual review')
    if any(s['scope']!='host' or s['kind'] not in ('nginx','apache') or not s['active'] or not s['valid'] for s in affected): return action(item,'MANUAL','Non-host, inactive or unvalidated consumer')
    if uncertainty or any(overlaps(m,'/etc/letsencrypt') for m in mounts): return action(item,'MANUAL','Docker/Swarm uncertainty or shared Let’s Encrypt mount; update through deployment owner')
    if any(s['active'] and s['kind'] in ('caddy','traefik') and s['scope']=='host' for s in services): return action(item,'MANUAL','Other active host TLS proxy; shared consumers cannot be excluded')
    params=l['params']; auth=params.get('authenticator',''); installer=params.get('installer','')
    if not (auth=='webroot' or auth.startswith('dns-')) or installer.lower() not in ('','none','null'): return action(item,'MANUAL','Authenticator/installer may alter or stop services; only webroot/DNS plugins without installer are automated')
    if any(params.get(k) for k in ('pre_hook','post_hook','renew_hook','deploy_hook','manual_auth_hook','manual_cleanup_hook')): return action(item,'MANUAL','Custom hooks detected; review manually')
    root=P('/etc/letsencrypt'); cli=read(root/'cli.ini');
    if re.search(r'(?im)^\s*(?:pre[-_]hook|post[-_]hook|deploy[-_]hook|renew[-_]hook|authenticator|installer|config[-_]dir|server)\s*=',cli): return action(item,'MANUAL','Global Certbot config overrides require review')
    if any(any(p.is_file() for p in (root/'renewal-hooks'/d).glob('*')) for d in ('pre','post','deploy')): return action(item,'MANUAL','Global Certbot hooks present; do not bypass them')
    ds=domains_for(c)
    if not ds: return action(item,'MANUAL','No verified local SNI endpoint matches current leaf; use --connect or inspect topology')
    # A reload and live test cannot verify arbitrary off-host consumers.
    if not all(test(s) for s in affected): return action(item,'SKIP','Existing service config test failed')
    if not available('certbot'): return action(item,'SKIP','Certbot command unavailable')
    _,ho,he=run(['certbot','--help','all']); helptext=ho+he
    if '--no-reuse-key' not in helptext or '--no-directory-hooks' not in helptext: return action(item,'MANUAL','Certbot version lacks required safety switches')
    base=['certbot','renew','--cert-name',n,'--key-type','rsa','--rsa-key-size','4096','--no-reuse-key','--no-directory-hooks','--non-interactive']
    folder=BACK/('certbot-'+n); folder.mkdir(exist_ok=True)
    links={p:os.readlink(p) for p in (root/'live'/n).glob('*.pem') if p.is_symlink()}
    if not all(root/'live'/n/x in links for x in ('cert.pem','chain.pem','fullchain.pem','privkey.pem')): return action(item,'MANUAL','Nonstandard live symlinks')
    backup=backup_file(l['renewal'],folder)
    for p in links: backup_file(p.resolve(),folder)
    (folder/'symlinks.json').write_text(json.dumps({str(p):v for p,v in links.items()},indent=2))
    rc,o,e=run(base+['--dry-run'],300)
    if rc: return action(item,'FAILED','Certbot staging dry-run failed; check /var/log/letsencrypt/letsencrypt.log locally')
    rc,o,e=run(base+['--force-renewal'],300); new=chain(safe_read(l['path']))
    passed=rc==0 and bool(new) and new[0]['algorithm']=='rsaEncryption' and new[0]['bits']==4096 and set(new[0]['sans'])==set(c['sans']) and not any(x['p256'] for x in new[1:])
    if passed: passed=all(test(s) for s in affected) and all(reload(s) for s in affected)
    if passed: passed=all((p:=probe(d,args.connect))['ok'] and fingerprint(p)==new[0]['fingerprint'] for d in ds)
    if not passed:
        rb=cert_rollback(l,links,backup,affected); return action(item,'ROLLED_BACK' if rb else 'CRITICAL','Renewal/config/chain/live verification failed; old links/config restored if possible; inspect immediately')
    l['certs']=new
    for s in affected:
        for p in list(s['certs']):
            if owner(p)==item: s['certs'][p]=chain(safe_read(p))
    for d in ds: probes[d]['local']=probe(d,args.connect)
    action(item,'APPLIED','RSA-4096 verified on local SNI; sent CA chain has no P-256 (trust anchor not proven)')
def config_plan(s):
    # Restrict editing to conventional host config. Never rewrite generated/Docker files.
    k=s['kind']; files={}
    for f in s['files']:
        p=P(f).resolve(); base=P('/etc/nginx' if k=='nginx' else '/etc/apache2' if P('/etc/apache2').is_dir() else '/etc/httpd')
        if not p.is_file() or base not in p.parents: raise ValueError('Active include outside standard config tree: '+str(p))
        if p not in files: files[p]=p.read_text()
    if not files: raise ValueError('No active configuration files')
    texts=dict(files)
    if k=='nginx':
        if any(re.search(r'(?m)^\s*stream\s*\{',t) for t in files.values()): raise ValueError('Stream TLS or mixed contexts: manual')
        if any(re.search(r'(?m)^\s*ssl_conf_command\b',t) for t in files.values()): raise ValueError('Custom OpenSSL commands: manual')
        if any(re.search(r'(?m)^\s*ssl_ciphers\b',t) and re.search(r'(?m)^\s*ssl_ciphers[^;]*\$',t) for t in files.values()): raise ValueError('Variable cipher policy: manual')
        pat=r'(?m)^(\s*ssl_ecdh_curve[ \t]+)([^;\n]+)(;[^\n]*)$'; proto=r'(?m)^(\s*ssl_protocols[ \t]+)([^;\n]+)(;[^\n]*)$'
        for p,t in files.items():
            # Refuse unrecognised inline / multiline directives instead of silently missing overrides.
            for keyword,pattern in [('ssl_ecdh_curve',pat),('ssl_protocols',proto)]:
                no_comments=re.sub(r'(?m)#.*$','',t)
                if len(re.findall(r'\b'+keyword+r'\s+',no_comments))!=len(re.findall(pattern,t)): raise ValueError('Complex '+keyword+' directive: '+str(p))
            def groups(m):
                old=m.group(2).strip()
                if old not in ('auto',GROUPS,'X25519:secp384r1','X25519:prime256v1:secp384r1','prime256v1:secp384r1','X25519:secp256r1:secp384r1','X25519:prime256v1','prime256v1','secp256r1','secp384r1'):
                    raise ValueError('Custom group policy: '+str(p))
                return m.group(1)+GROUPS+m.group(3)
            def protocols(m):
                old=m.group(2).strip().split()
                if old==['TLSv1.3']: return m.group(0) # never enable TLS1.2 where explicitly disabled
                if not all(x in ('TLSv1','TLSv1.1','TLSv1.2','TLSv1.3') for x in old): raise ValueError('Unknown protocol policy')
                return m.group(1)+'TLSv1.2 TLSv1.3'+m.group(3)
            texts[p]=re.sub(proto,protocols,re.sub(pat,groups,t))
        main=next(iter(files)); t=texts[main]; match=list(re.finditer(r'(?m)^([ \t]*)http[ \t]*\{[ \t]*(?:#[^\n]*)?$',t))
        if len(match)!=1: raise ValueError('No unique conventional http block in main nginx config')
        # Add global defaults only when no explicit occurrences exist anywhere; otherwise leave inheritance unchanged.
        # All known active TLS certificates must still pass post-reload probes.
        additions=[]
        if not any(re.search(pat,t) for t in files.values()): additions.append('ssl_ecdh_curve '+GROUPS+';')
        if not any(re.search(proto,t) for t in files.values()): additions.append('ssl_protocols TLSv1.2 TLSv1.3;')
        if additions:
            m=match[0]; texts[main]=t[:m.end()]+'\n'+''.join('    '+x+'\n' for x in additions)+t[m.end():]
    else:
        if not s.get('ssl_module'): raise ValueError('mod_ssl not loaded')
        # Add Apache global groups only if no overrides; complex per-vhost policies require review.
        if any(re.search(r'(?im)^\s*SSLOpenSSLConfCmd\b',t) for t in files.values()): raise ValueError('Existing Apache OpenSSL command policy: manual')
        if any(re.search(r'(?im)^\s*SSLProtocol\b',t) for t in files.values()):
            for p,t in files.items():
                for m in re.finditer(r'(?im)^(\s*SSLProtocol[ \t]+)([^\n#]+)',t):
                    old=m.group(2).strip().lower()
                    if old not in ('-all +tlsv1.2 +tlsv1.3','all -sslv3 -tlsv1 -tlsv1.1','all -sslv2 -sslv3 -tlsv1 -tlsv1.1','-all +tlsv1.3','tlsv1.3','tlsv1.2 tlsv1.3'):
                        raise ValueError('Existing Apache protocol policy requires review: '+str(p))
        main=next(iter(files)); extra='\n# TLS PQC migration\nSSLOpenSSLConfCmd Groups '+GROUPS+'\n'
        if not any(re.search(r'(?im)^\s*SSLProtocol\b',t) for t in files.values()): extra+='SSLProtocol -all +TLSv1.2 +TLSv1.3\n'
        texts[main]+=extra
    return {p:(files[p],t) for p,t in texts.items() if files[p]!=t}
def migrate_config(s):
    item=s['scope']+':'+s['kind']+' TLS'
    if s['scope']!='host' or s['kind'] not in ('nginx','apache'): return action(item,'MANUAL','Managed or container config: use deployment source / Caddy or Traefik native TLS settings')
    if not s['active'] or not s['valid'] or s['custom'] or not s['certs']: return action(item,'SKIP','No validated active static TLS configuration')
    if args.cert_name: return action(item,'SKIP','Certificate-only selection: TLS config has service-wide impact')
    if uncertainty: return action(item,'MANUAL','Incomplete container inventory')
    if any(not cs or cs[0]['algorithm']!='rsaEncryption' for cs in s['certs'].values()) or set(s['certs'])!=s['certpaths']: return action(item,'MANUAL','Non-RSA or unresolved TLS certificate; dropping P-256 may break legacy TLS')
    ds=sorted({d for cs in s['certs'].values() for d in domains_for(cs[0])})
    if not ds or any(not domains_for(cs[0]) for cs in s['certs'].values()): return action(item,'MANUAL','Each configured certificate needs a verified local SNI endpoint')
    if not ok(['openssl','list','-tls-groups']): return action(item,'MANUAL','Local OpenSSL CLI cannot list TLS groups; cannot verify PQC')
    _,g,_=run(['openssl','list','-tls-groups'])
    if not re.search(r'\bX25519MLKEM768\b',g,re.I): return action(item,'MANUAL','OpenSSL client lacks X25519MLKEM768; upgrade through supported package/image or test externally')
    # Prove AES-256-GCM support without narrowing existing cipher lists.
    if any(not probe(d,args.connect,aes=True)['ok'] for d in ds): return action(item,'MANUAL','TLS1.3 AES-256-GCM not proven before change; custom cipher policy needs review')
    try: changes=config_plan(s)
    except (ValueError,OSError) as e: return action(item,'MANUAL',str(e))
    if not changes:
        passed=all(probe(d,args.connect,group='X25519MLKEM768',aes=True)['ok'] for d in ds)
        return action(item,'UNCHANGED' if passed else 'MANUAL','No config edits; hybrid + AES256 handshake '+('verified' if passed else 'not proven'))
    folder=BACK/(s['kind']+'-config'); folder.mkdir(exist_ok=True); backups={}; written=[]
    try:
        for p,(old,new) in changes.items(): backups[p]=backup_file(p,folder)
        for p,(old,new) in changes.items():
            if p.read_text()!=old: raise RuntimeError('Configuration changed concurrently')
            atomic_write(p,new.encode()); written.append(p)
        if not test(s): raise RuntimeError('Config validation failed (possibly unsupported TLS library)')
        if not reload(s): raise RuntimeError('Reload failed')
        for d in ds:
            old=probes[d]['local']; normal=probe(d,args.connect); hybrid=probe(d,args.connect,group='X25519MLKEM768',aes=True); fallback=probe(d,args.connect,group='X25519')
            if not all(x['ok'] and fingerprint(x)==fingerprint(old) for x in (normal,hybrid,fallback)): raise RuntimeError('Live normal/hybrid/fallback TLS verification failed: '+d)
            probes[d]['local']=normal; probes[d]['hybrid_aes256']=hybrid; probes[d]['classical_fallback']=fallback
        action(item,'APPLIED','Config validated/reloaded; X25519MLKEM768 + AES-256-GCM and X25519 fallback verified on matched local endpoints')
    except (OSError,RuntimeError) as e:
        restored=True
        for p in written:
            try:
                if p.read_text()!=changes[p][1]: restored=False; continue
                atomic_write(p,backups[p].read_bytes())
            except OSError: restored=False
        if not (test(s) and reload(s)): restored=False
        action(item,'ROLLED_BACK' if restored else 'CRITICAL',str(e)+'; inspect service and backup immediately')
def serial_service(s):
    return {**{k:v for k,v in s.items() if k not in ('prefix','test','binary')},'domains':sorted(s['domains']),'certpaths':sorted(s['certpaths'])}
def report():
    say('\n===== FINAL SUMMARY =====')
    for s in services:
        say(f"{s['kind']} | {s['scope']} | active={s['active']} | {len(s['domains'])} domain(s) | {s['version']}")
        for d in sorted(s['domains']): say('  DOMAIN '+d)
        for p,cs in s['certs'].items():
            managed=owner(p) if s['scope']=='host' else 'container path; ownership not proven'
            say('  CERT '+p+' | '+managed)
            for i,c in enumerate(cs): say(f"    {'leaf' if i==0 else 'CA/chain'} {c['algorithm']} {c['bits']} {c['curve']} | P256={c['p256']} | expires={c['expires']}")
        for p,cs in s.get('stored_certs',{}).items():
            c=cs[0]; say(f"  STORED ACME {p} | {c['algorithm']} {c['bits']} {c['curve']} | sent/stored CA P256={any(y['p256'] for y in cs[1:])} | live use not proven")
        for x in s['notes']: say('  NOTE '+x)
    for n,l in lineages.items():
        c=l['certs'][0] if l['certs'] else {}; say(f"CERTBOT {n}: {c.get('algorithm','unknown')} {c.get('bits','')} {c.get('curve','')} | auth={l['params'].get('authenticator','unknown')} | P256 sent CA={any(x['p256'] for x in l['certs'][1:])}")
    for d,p in probes.items():
        for label,x in p.items():
            if not isinstance(x,dict) or 'ok' not in x: continue
            c=x['certs'][0] if x['certs'] else {}; fp=c.get('fingerprint',''); owners=[n for n,l in lineages.items() if l['certs'] and l['certs'][0]['fingerprint']==fp]
            say(f"PROBE {label} {d} | verified={x['ok']} | {c.get('algorithm','unknown')} {c.get('bits','')} {c.get('curve','')} | Certbot match={','.join(owners) or 'unproven'} | sent CA P256={any(y['p256'] for y in x['certs'][1:])} | {x['group']} | {x['cipher']}")
    for x in uncertainty: say('WARNING '+x)
    say('ACTIONS '+json.dumps(dict(collections.Counter(x['status'] for x in actions))))
    say('LIMITS: public endpoint can be CDN; root CA / alternate trust paths not established; wildcard names not probed without concrete host; dynamic routes/custom paths may be missed; TLS probes do not test applications.')
    say('Report: '+str(OUT/'report.txt')); say('JSON: '+str(OUT/'report.json')); say('Private backup: '+str(BACK))
    (OUT/'report.txt').write_text('\n'.join(log)+'\n')
    (OUT/'report.json').write_text(json.dumps(dict(mode='apply' if args.apply else 'audit',hostname=socket.gethostname(),origin=args.connect,services=[serial_service(s) for s in services],containers=containers,certbot={n:{k:v for k,v in l.items() if k!='params'} for n,l in lineages.items()},probes=probes,actions=actions,warnings=uncertainty),indent=2))
    return 2 if any(x['status'] in ('CRITICAL','FAILED','ROLLED_BACK') for x in actions) else 0
def main():
    if not available('openssl'): sys.exit('openssl is required')
    say(f"===== {socket.gethostname()} | {'APPLY' if args.apply else 'AUDIT'} | {NOW} =====")
    say('OpenSSL CLI: '+run(['openssl','version'])[1].strip()); say('OS: '+next((l for l in read('/etc/os-release').splitlines() if l.startswith('PRETTY_NAME=')),'unknown'))
    say('===== LISTENERS ====='); say(run(['ss','-lntp'])[1].strip() if available('ss') else 'ss unavailable')
    for k,b,u in [('nginx',['nginx'],['nginx.service']),('apache',['apache2ctl','apachectl','httpd'],['apache2.service','httpd.service']),('caddy',['caddy'],['caddy.service']),('traefik',['traefik'],['traefik.service'])]: host_service(k,b,u)
    inventory_docker(); inventory_certbot()
    for s in services:
        if s['scope']=='host' and s['kind']=='caddy': stored_certificates(s,'/var/lib/caddy/.local/share/caddy/certificates','caddy')
        if s['scope']=='host' and s['kind']=='traefik':
            for p in ('/etc/traefik/acme.json','/var/lib/traefik/acme.json'): stored_certificates(s,p,'traefik')
    names=sorted({d for s in services for d in s['domains'] if not d.startswith('*.')} | {d for x in args.domain if (d:=domain(x)) and not d.startswith('*.')})
    say(f'===== PROBES: {len(names)} concrete names =====')
    for d in names:
        say('Checking '+d); p={'local':probe(d,args.connect)}
        if args.public: p['public']=probe(d,d+':443')
        if p['local']['ok']:
            p['hybrid_aes256']=probe(d,args.connect,group='X25519MLKEM768',aes=True)
        probes[d]=p
    if args.apply:
        if not lineages: say('No standard Certbot lineages discovered')
        for n,l in lineages.items():
            try: migrate_cert(n,l)
            except Exception as e: action('certbot:'+n,'CRITICAL','Unexpected error '+type(e).__name__+'; inspect backups and service before continuing'); break
            if actions and actions[-1]['status']=='CRITICAL': break
        if not args.no_tls_config and not any(x['status'] in ('CRITICAL','ROLLED_BACK','FAILED') for x in actions):
            for s in services:
                migrate_config(s)
                if actions and actions[-1]['status']=='CRITICAL': break
    else:
        for n,l in lineages.items():
            c=l['certs'][0] if l['certs'] else {}; action('certbot:'+n,'AUDIT','RSA >=4096' if c.get('algorithm')=='rsaEncryption' and c.get('bits',0)>=4096 else 'Review for migration; apply has additional safety gates')
        for s in services:
            action(s['scope']+':'+s['kind'],'AUDIT','Inventory only; not modified')
    return report()
if __name__=='__main__': sys.exit(main())
