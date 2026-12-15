import ssl,http.client,fcntl,tarfile,time,signal
ROOT=P('/var/backups/tls-pqc-testing-nginx')
def note(t):sys.stderr.write('PROGRESS '+IP+' '+t+'\n');sys.stderr.flush()
def checked(args,timeout=20):
 rc,o,e=run(args,timeout=timeout)
 if rc:raise RuntimeError('Command failed '+args[0]+' '+(args[1] if len(args)>1 else '')+' rc='+str(rc))
 return o

def tls(n,version=None):
 c=ssl.create_default_context();c.minimum_version=ssl.TLSVersion.TLSv1_2
 if version:c.minimum_version=c.maximum_version=version
 with socket.create_connection(('127.0.0.1',443),timeout=6) as s:
  with c.wrap_socket(s,server_hostname=n) as t:
   der=t.getpeercert(binary_form=True);return {'domain':n,'protocol':t.version(),'certificate':cert_info(ssl.DER_cert_to_PEM_cert(der)),'sha256':digest(der)}
def http_status(n):
 c=http.client.HTTPSConnection('127.0.0.1',443,timeout=10);c.sock=ssl.create_default_context().wrap_socket(socket.create_connection(('127.0.0.1',443),timeout=8),server_hostname=n)
 try:c.request('GET','/',headers={'Host':n,'Connection':'close','User-Agent':'TLS-Testing-Rollout/1.0'});return c.getresponse().status
 finally:c.close()
def observe(names):return [{'domain':n,'tls':tls(n),'http_status':http_status(n)} for n in names]
def preflight():
 if HOST['class']!='Testing' or os.geteuid()!=0 or not HOST['domains']:raise RuntimeError('Testing with confirmed SNI/root only')
 _,o,_=run(['ip','-j','address']);ips={a['local'] for x in json.loads(o) for a in x.get('addr_info',[])}
 if IP not in ips:raise RuntimeError('IP not local')
 checked(['systemctl','is-active','--quiet','nginx']);pid=checked(['systemctl','show','nginx','--property=MainPID','--value']).strip();start=P('/proc/'+pid+'/cmdline').read_bytes().replace(b'\x00',b' ').decode(errors='replace')
 if re.search(r'(?:^|\s)-p\s+',start):raise RuntimeError('Custom Nginx prefix needs review')
 custom=re.search(r'(?:^|\s)-c\s+([^;\s]+)',start)
 if custom and P(custom.group(1).strip("\"'")).resolve()!=P('/etc/nginx/nginx.conf').resolve():raise RuntimeError('Non-default active Nginx config path: '+custom.group(1))
 state,raw=nginx_state()
 if not state.get('config_test_ok'):raise RuntimeError('Nginx config test failed')
 if re.search(r'(?m)^\s*ssl_conf_command\s+(?:Groups|Curves)\b',raw):raise RuntimeError('ssl_conf_command group override needs explicit merge')
 files={str(P(f).resolve()):P(f).resolve().read_bytes() for f in state['active_include_files']}
 for f in files:
  st=P(f).stat()
  if st.st_uid or st.st_mode&0o022:raise RuntimeError('Config ownership/writability gate')
 lineages=renewal_inventory();needed=[]
 for f,cs in state.get('certificates',{}).items():
  if not cs:raise RuntimeError('Referenced public certificate unreadable')
  c=cs[0]
  if c.get('algorithm')=='rsaEncryption' and c.get('bits',0)>=4096:continue
  le=next((le for le in lineages if f in [le['metadata'].get('cert'),le['metadata'].get('fullchain')]),None)
  if not le:raise RuntimeError('Non-policy certificate has no bound Certbot lineage')
  if le['hooks_present']:raise RuntimeError('Per-lineage hook needs specific review')
  if le['metadata'].get('authenticator') not in ['nginx','webroot','dns-cloudflare']:raise RuntimeError('Unsupported automatic Certbot authenticator')
  if le['lineage'] not in [x['lineage'] for x in needed]:needed.append(le)
 hooks=[str(f) for folder in ['pre','post','deploy'] for f in P('/etc/letsencrypt/renewal-hooks',folder).glob('*') if f.is_file()]
 if hooks:
  if IP!='68.183.231.35':raise RuntimeError('Global renewal hooks require separate review')
  for hook in hooks:
   lines=[l.strip() for l in P(hook).read_text().replace(chr(92)+chr(10),' ').splitlines() if l.strip() and not l.lstrip().startswith('#')]
   safe=lambda l:bool(re.fullmatch(r'(?:/usr/bin/|/bin/)?systemctl reload nginx(?: >/dev/null 2>&1)?(?: \|\| true)?|(?:/usr/sbin/)?nginx -t|set -[A-Za-z ]+|exit 0',l))
   def guard(l):
    try:t=shlex.split(l)
    except ValueError:return False
    return bool(t and t[0]=='[' and all(x in ['[',']','-n','-z','=','==','!=','||','exit','0','${RENEWED_LINEAGE:-}','$RENEWED_LINEAGE','${RENEWED_LINEAGE}'] or x=='/etc/letsencrypt/live/hashicorp-vault.loolootest.com' for x in t))
   if P(hook).stat().st_uid or P(hook).stat().st_mode&0o022:raise RuntimeError('Unsafe hook permissions')
   if not lines or not all(safe(l) or guard(l) for l in lines):raise RuntimeError('Deploy hook requires specific review: '+P(hook).name+' sha256='+digest(P(hook).read_bytes()))

 # Baseline trust, hostname and HTTP status must be confirmed before issuance/config changes.
 before=observe(HOST['domains']);return state,files,needed,before

def candidate(files,main_path='/etc/nginx/nginx.conf'):
 changed={};nginx=P(main_path).resolve();curves='X25519MLKEM768:X25519:secp384r1'
 for f,data in files.items():
  text=data.decode()
  for key,value in [('ssl_protocols','TLSv1.2 TLSv1.3'),('ssl_ecdh_curve',curves)]:
   pat=re.compile(r'^(\s*)'+key+r'\s+([^;\n]+);([^\n]*)$',re.M)
   if any('$' in m.group(2) for m in pat.finditer(text)):raise RuntimeError('Variable TLS directive')
   text=pat.sub(lambda m:m.group(1)+key+' '+value+';'+m.group(3),text)
  changed[f]=text
 text=changed[str(nginx)];matches=list(re.finditer(r'(?m)^\s*http\s*\{\s*$',text))
 if len(matches)!=1:raise RuntimeError('Cannot uniquely locate HTTP scope')
 # Add explicit global policy, while rewriting existing overrides consistently above.
 addition='\n    # TLS Testing rollout: RSA4096 leafs verified before enabling.\n    ssl_protocols TLSv1.2 TLSv1.3;\n    ssl_ecdh_curve '+curves+';\n'
 # Existing global directives must be replaced, not duplicated. Find immediate HTTP depth.
 start=matches[0].end();depth=1;global_keys=set()
 for line in text[start:].splitlines():
  line=re.sub(r'#.*','',line)
  if depth==1:
   m=re.match(r'\s*(ssl_protocols|ssl_ecdh_curve)\s+',line)
   if m:global_keys.add(m.group(1))
  depth+=line.count('{')-line.count('}')
  if depth==0:break
 addition='\n    # TLS Testing rollout\n'+('    ssl_protocols TLSv1.2 TLSv1.3;\n' if 'ssl_protocols' not in global_keys else '')+('    ssl_ecdh_curve '+curves+';\n' if 'ssl_ecdh_curve' not in global_keys else '')
 if global_keys=={'ssl_protocols','ssl_ecdh_curve'}:addition=''
 changed[str(nginx)]=text[:start]+addition+text[start:]
 return {f:t.encode() for f,t in changed.items() if t.encode()!=files[f]},curves

import glob,platform
ROOT=P('/var/backups/tls-pqc-testing-runtime')
RUNTIME=P('/opt/tls-pqc/nginx-1.30.9-openssl-3.5.10')
ARTIFACT=P('/var/lib/tls-pqc-runtime-build/1.30.9-openssl-3.5.10/out')
BIN=P('/usr/sbin/nginx');OLD=P('/usr/sbin/nginx.tls-pqc-distrib')
def boot_id():return P('/proc/sys/kernel/random/boot_id').read_text().strip()
def original_ssl():
 return {str(p):digest(p.read_bytes()) for p in [P('/usr/lib/x86_64-linux-gnu/libssl.so.3'),P('/usr/lib/x86_64-linux-gnu/libcrypto.so.3')] if p.exists()}
def prepare_candidate(files,changes,directory):
 mirror=directory/'candidate';mirror.mkdir(mode=0o700)
 mapping={f:mirror/(hashlib.sha256(f.encode()).hexdigest()+'.conf') for f in files}
 def inc(m):
  expr=m.group(2).strip().strip('"\'')
  if '$' in expr:raise RuntimeError('Variable include needs review')
  if not expr.startswith('/'):expr='/etc/nginx/'+expr
  matches=sorted(glob.glob(expr));out=[]
  for path in matches:
   resolved=str(P(path).resolve())
   if resolved not in mapping:raise RuntimeError('Include not bound to active files: '+resolved)
   out.append('include '+str(mapping[resolved])+';')
  return '\n'.join(out) if out else '# empty include glob'
 for f,data in files.items():mapping[f].write_text(re.sub(r'(?m)^([ \t]*)include[ \t]+([^;]+);',inc,changes.get(f,data).decode()))
 return mapping[str(P('/etc/nginx/nginx.conf').resolve())]
def rollback(directory):
 st=json.loads((directory/'state.json').read_text())
 for f,m in st['configs'].items():
  if digest(P(f).read_bytes()) not in [m['original_sha256'],m['candidate_sha256']]:raise RuntimeError('Concurrent config change: '+f)
 if BIN.is_symlink() and BIN.resolve() not in [RUNTIME/'nginx',RUNTIME/'nginx-entry']:raise RuntimeError('Concurrent nginx binary change')
 checked(['systemctl','stop','nginx'])
 for f,m in st['configs'].items():replace_config(P(f),(directory/m['backup']).read_bytes(),m['mode'],m['uid'],m['gid'])
 if BIN.is_symlink():BIN.unlink()
 if OLD.exists():checked(['dpkg-divert','--local','--rename','--remove','--divert',str(OLD),str(BIN)])
 if digest(BIN.read_bytes())!=st['old_binary_sha256']:raise RuntimeError('Original binary restore mismatch')
 checked([str(BIN),'-t']);checked(['systemctl','start','nginx']);time.sleep(2);after=observe(HOST['domains'])
 if [(x['tls']['sha256'],x['http_status']) for x in after]!=[(x['tls']['sha256'],x['http_status']) for x in st['before']]:raise RuntimeError('Rollback does not match baseline')
 checked(['systemctl','stop',st['unit']+'.timer']);st['status']='ROLLED_BACK';write_json(directory/'state.json',st);return {'status':'ROLLED_BACK','verified':True,'run_directory':str(directory)}
def review_modules(raw):
 modules=[P(x.strip().strip('"\'')).name for x in re.findall(r'(?m)^\s*load_module\s+([^;]+);',raw)]
 known={'ngx_http_geoip2_module.so','ngx_stream_geoip2_module.so','ngx_http_image_filter_module.so','ngx_http_xslt_filter_module.so','ngx_mail_module.so','ngx_stream_module.so'}
 if set(modules)-known:raise RuntimeError('Unreviewed dynamic module')
 body=re.sub(r'(?m)^\s*load_module[^\n]+','',raw);body=re.sub(r'(?m)#.*$','',body)
 for pattern in [r'\bgeoip2\b|\$geoip2_',r'\bimage_filter\w*\b',r'\bxslt_\w+\b']:
  if modules and re.search(pattern,body):raise RuntimeError('Active optional dynamic module feature requires compatible build')
 return modules
def worker_cache_probe(raw,path,write=False):
 import pwd,grp
 match=re.search(r'(?m)^[ \t]*user[ \t]+([^;\n]+);',raw)
 if not match:raise RuntimeError('Explicit worker identity required for temp-path checks')
 names=shlex.split(match.group(1));pw=pwd.getpwnam(names[0]);gid=grp.getgrnam(names[1]).gr_gid if len(names)>1 else pw.pw_gid
 groups=os.getgrouplist(pw.pw_name,gid)
 code="""import os,sys,tempfile
os.setgroups(__import__('json').loads(sys.argv[3]));os.setgid(int(sys.argv[2]));os.setuid(int(sys.argv[1]))
p=sys.argv[4]
if not os.access(p,os.X_OK):sys.exit(2)
if sys.argv[5]=='write':
 f=tempfile.NamedTemporaryFile(prefix='.tls-pqc-permission-',dir=p);f.write(b'permission probe');f.flush();f.close()
"""
 rc,o,e=run(['/usr/bin/python3','-c',code,str(pw.pw_uid),str(gid),json.dumps(groups),str(path),'write' if write else 'traverse'])
 return rc==0

def prepare_cache_parent(raw,path=P('/var/cache/nginx')):
 import stat
 existed=path.exists()
 if path.is_symlink():raise RuntimeError('Cache parent symlink requires review')
 path.mkdir(mode=0o755,exist_ok=True)
 st=path.stat()
 if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode&0o022:raise RuntimeError('Unsafe cache parent ownership/mode')
 # mkdir(mode=0755) is masked by umask(077); chmod is required even for a newly created directory.
 if not existed:path.chmod(0o755)
 if not worker_cache_probe(raw,path):
  if path.stat().st_mode&0o777==0o700:path.chmod(0o755)
  else:raise RuntimeError('Worker cannot traverse cache parent; preserve custom permissions for review')
 if not worker_cache_probe(raw,path):raise RuntimeError('Worker cache traversal failed')

def verify_cache_writes():
 _,raw=nginx_state();parent=P('/var/cache/nginx')
 if not worker_cache_probe(raw,parent):raise RuntimeError('Worker cannot traverse cache parent')
 checked_paths=[]
 for name in ['client_temp','proxy_temp','fastcgi_temp','uwsgi_temp','scgi_temp']:
  path=parent/name
  if path.is_dir():
   if not worker_cache_probe(raw,path,True):raise RuntimeError('Worker cannot write temp path: '+str(path))
   checked_paths.append(str(path))
 if not checked_paths:raise RuntimeError('No runtime temp directories verified')
 return checked_paths

def verify_buffered_io(directory):
 rc,o,e=run(['/usr/bin/python3','-','--bulk-test'],data=TEMP_IO_SOURCE,timeout=150)
 try:result=json.loads(o)
 except ValueError:raise RuntimeError('Buffered I/O probe did not return valid evidence')
 write_json(directory/'bulk-io-check.json',result)
 if rc or result.get('status')!='PASSED' or not result.get('bulk_test',{}).get('passed'):raise RuntimeError('Buffered upload/response disk I/O verification failed')
 return result

def apply_runtime():
 if 'TEMP_IO_SOURCE' not in globals():raise RuntimeError('Embedded buffered I/O checker required before rollout')
 if platform.machine()!='x86_64':raise RuntimeError('Artifact architecture mismatch')
 state,files,needed,before=preflight()
 build=run([str(BIN),'-V'])[2];flags=shlex.split(build.split('configure arguments:',1)[1]);old_prefix=next((x.split('=',1)[1] for x in flags if x.startswith('--prefix=')),'/usr/local/nginx')
 if not old_prefix.startswith('/'):raise RuntimeError('Invalid old runtime prefix')
 if needed:raise RuntimeError('Complete certificate migration first')
 _,raw=nginx_state()
 modules=review_modules(raw)
 if BIN.is_symlink() or OLD.exists() or checked(['dpkg-divert','--list',str(BIN)]).strip():raise RuntimeError('Existing binary customization/diversion needs review')
 if not ARTIFACT.joinpath('nginx').is_file():raise RuntimeError('Verified build artifact missing')
 expected={'nginx':'d1e2785b3c104e1c6f1aa9163a84c47edfdfdd002ac99075f3466c18c7f06e71','openssl':'3ee2eae213ed3ce98c2a059e3fe324c536c9805c798e0129df1787639e00dbf1'}
 for f in ['nginx','openssl']:
  p=ARTIFACT/f
  if digest(p.read_bytes())!=expected[f]:raise RuntimeError('Artifact hash mismatch')
  if p.stat().st_uid or p.stat().st_mode&0o022:raise RuntimeError('Unsafe artifact ownership')
 RUNTIME.mkdir(parents=True,mode=0o755,exist_ok=True)
 for f in ['nginx','openssl']:
  dest=RUNTIME/f
  if dest.exists() and digest(dest.read_bytes())!=digest((ARTIFACT/f).read_bytes()):raise RuntimeError('Runtime path collision')
  shutil.copyfile(ARTIFACT/f,dest);dest.chmod(0o755)
 version=run([str(RUNTIME/'nginx'),'-V'])[2]
 if 'OpenSSL 3.5.10' not in version:raise RuntimeError('Unexpected embedded OpenSSL')
 if re.search('libssl|libcrypto',checked(['ldd',str(RUNTIME/'nginx')])):raise RuntimeError('Nginx linked to shared system TLS library')
 prepare_cache_parent(raw)
 entry=RUNTIME/'nginx'
 if old_prefix!='/etc/nginx':
  entry=RUNTIME/'nginx-entry';entry.write_text('#!/bin/sh\nexec '+shlex.quote(str(RUNTIME/'nginx'))+' -p '+shlex.quote(old_prefix)+' "$@"\n');entry.chmod(0o755)
 if not modules:checked([str(RUNTIME/'nginx'),'-p',old_prefix,'-t'])
 changes,curves=candidate(files)
 if modules:
  for f,data in files.items():
   updated=re.sub(rb'(?m)^[ \t]*load_module[ \t]+[^;]+;[^\n]*',b'# Runtime migration: built-in mail/stream; unused optional module not loaded',changes.get(f,data))
   if updated!=data:changes[f]=updated
 ROOT.mkdir(mode=0o700,exist_ok=True);directory=ROOT/datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ');directory.mkdir(mode=0o700)
 draft=prepare_candidate(files,changes,directory);checked([str(RUNTIME/'nginx'),'-p',old_prefix,'-t','-c',str(draft)])
 st={'ip':IP,'status':'PREPARED','before':before,'configs':{},'old_binary_sha256':digest(BIN.read_bytes()),'runtime_sha256':digest((RUNTIME/'nginx').read_bytes()),'old_prefix':old_prefix,'runtime_entry':str(entry),'previous_dynamic_modules':modules,'module_migration':'mail/stream built in; optional geoip2/image/xslt only omitted after active-config absence check','boot_id_before':boot_id(),'system_ssl_before':original_ssl(),'version':version,'unit':'tls-pqc-runtime-'+directory.name.lower(),'renewal_verified':False,'lineages':[x['lineage'] for x in renewal_inventory() if any(x['metadata'].get(k) in state['certificates'] for k in ['cert','fullchain'])]}
 for i,(f,data) in enumerate(files.items()):
  backup='config-'+str(i);(directory/backup).write_bytes(data);m=P(f).stat();st['configs'][f]={'backup':backup,'original_sha256':digest(data),'candidate_sha256':digest(changes.get(f,data)),'mode':m.st_mode&0o777,'uid':m.st_uid,'gid':m.st_gid}
 write_json(directory/'state.json',st);(directory/'rollout.py').write_text(SOURCE_CODE);(directory/'rollout.py').chmod(0o600)
 checked(['systemd-run','--quiet','--unit='+st['unit'],'--on-active=30m','--timer-property=AccuracySec=1s','--','/usr/bin/python3',str(directory/'rollout.py'),'rollback',str(directory)])
 try:
  # No reboot, system OpenSSL or certificate changes. Only a reversible nginx binary diversion and TLS policy.
  checked(['systemctl','stop','nginx'])
  checked(['dpkg-divert','--local','--rename','--add','--divert',str(OLD),str(BIN)]);BIN.symlink_to(entry)
  for f,data in changes.items():m=st['configs'][f];replace_config(P(f),data,m['mode'],m['uid'],m['gid'])
  checked([str(BIN),'-t']);checked(['systemctl','start','nginx']);time.sleep(2);after=observe(HOST['domains'])
  st['attempt_after']=after;write_json(directory/'state.json',st)
  if [(x['tls']['sha256'],x['http_status']) for x in after]!=[(x['tls']['sha256'],x['http_status']) for x in before]:raise RuntimeError('Certificate or HTTP changed: '+str([(x['domain'],x['http_status'],y['http_status'],x['tls']['sha256']!=y['tls']['sha256']) for x,y in zip(before,after)]))
  pid=checked(['systemctl','show','nginx','--property=MainPID','--value']).strip()
  if P('/proc/'+pid+'/exe').resolve()!=RUNTIME/'nginx':raise RuntimeError('Running process not candidate')
  if boot_id()!=st['boot_id_before'] or original_ssl()!=st['system_ssl_before']:raise RuntimeError('Host boot/library gate')
  for n in HOST['domains']:
   rc,o,e=run([str(RUNTIME/'openssl'),'s_client','-connect','127.0.0.1:443','-servername',n,'-tls1_3','-groups','X25519MLKEM768','-ciphersuites','TLS_AES_256_GCM_SHA384','-CAfile','/etc/ssl/certs/ca-certificates.crt','-verify_hostname',n,'-verify_return_error','-brief'],timeout=10)
   if rc or not re.search('X25519MLKEM768',o+e) or not re.search('Verification: OK',o+e):raise RuntimeError('Local hybrid/trust verification failed: rc='+str(rc)+' hybrid='+str(bool(re.search('X25519MLKEM768',o+e)))+' trust='+str(bool(re.search('Verification: OK',o+e))))
  st['worker_temp_write_paths']=verify_cache_writes()
  st['bulk_io_verification']=verify_buffered_io(directory)
  st['status']='APPLIED_LOCAL_VERIFIED';st['after']=after;write_json(directory/'state.json',st)
  return {'status':st['status'],'ip':IP,'run_directory':str(directory),'before':before,'after':after,'pqc_deferred':False,'nginx_version':version,'renewed_lineages':[],'rebooted':False,'system_openssl_unchanged':True,'runtime':str(RUNTIME),'renewal_check_required':st['lineages']}
 except Exception as err:
  try:return {'status':'FAILED_ROLLED_BACK','reason':str(err),'rollback':rollback(directory),'run_directory':str(directory)}
  except Exception as rb:return {'status':'FAILED_NEEDS_ATTENTION','reason':str(err),'rollback_error':str(rb),'run_directory':str(directory)}
def main_runtime():
 mode=sys.argv[1]
 if mode=='apply':return apply_runtime()
 directory=P(sys.argv[2]).resolve()
 if directory.parent!=ROOT:raise RuntimeError('Wrong run directory')
 st=json.loads((directory/'state.json').read_text())
 if st['ip']!=IP:raise RuntimeError('Wrong host')
 if mode=='rollback':return rollback(directory)
 if mode=='renewcheck':
  if st['status']!='APPLIED_LOCAL_VERIFIED':raise RuntimeError('Not awaiting checks')
  for name in st['lineages']:
   note('renewal dry-run '+name)
   with (directory/('dryrun-'+name+'.log')).open('w') as f:r=subprocess.run(['certbot','renew','--cert-name',name,'--dry-run','--non-interactive','--no-random-sleep-on-renew'],stdout=f,stderr=subprocess.STDOUT,timeout=240)
   if r.returncode:raise RuntimeError('Renewal dry-run failed; root-only log: '+name)
  for f,m in st['configs'].items():
   if digest(P(f).read_bytes())!=m['candidate_sha256']:raise RuntimeError('Renewal changed config')
  checked(['nginx','-t']);live=observe(HOST['domains'])
  if [(x['tls']['sha256'],x['http_status']) for x in live]!=[(x['tls']['sha256'],x['http_status']) for x in st['before']]:raise RuntimeError('Live service changed after renewal dry-run')
  st['renewal_verified']=True;write_json(directory/'state.json',st);return {'status':'RENEWAL_VERIFIED','ip':IP,'run_directory':str(directory),'lineages':st['lineages']}
 if mode=='commit':
  if st['status']!='APPLIED_LOCAL_VERIFIED' or not st['renewal_verified'] or not st.get('bulk_io_verification',{}).get('bulk_test',{}).get('passed'):raise RuntimeError('External and renewal checks required')
  if boot_id()!=st['boot_id_before'] or original_ssl()!=st['system_ssl_before']:raise RuntimeError('Boot/system library changed')
  st['worker_temp_write_paths']=verify_cache_writes()
  checked(['systemctl','stop',st['unit']+'.timer']);st['status']='COMMITTED_EXTERNAL_VERIFIED';write_json(directory/'state.json',st);return {'status':st['status'],'ip':IP,'run_directory':str(directory),'rebooted':False,'system_openssl_unchanged':True}
 raise RuntimeError('Unknown mode')
try:
 os.umask(0o077);lock=open('/var/lock/tls-testing-rollout.lock','w');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);print(json.dumps(main_runtime()))
except Exception as error:print(json.dumps({'status':'BLOCKED_NO_APPLY','ip':IP,'reason':str(error)}));sys.exit(1)
