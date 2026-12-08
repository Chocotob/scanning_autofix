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
