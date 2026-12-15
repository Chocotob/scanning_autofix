#!/usr/bin/env python3
"""Check isolated Nginx temp I/O. Default: no permission/config/service changes.
Creates and removes bounded synthetic probe files as the live worker identity.
--bulk-test starts a temporary loopback-only Nginx, never an application POST.
--fix-parent explicitly repairs only root-owned 0700 /var/cache/nginx to 0755.
"""
import argparse,ctypes,hashlib,http.client,http.server,json,os,pathlib,re,shlex,signal,socket,stat,subprocess,sys,tempfile,threading,time
P=pathlib.Path
RUNTIME=P('/opt/tls-pqc/nginx-1.30.9-openssl-3.5.10/nginx')
DEFAULTS={'client_body_temp_path':'client_temp','proxy_temp_path':'proxy_temp','fastcgi_temp_path':'fastcgi_temp','uwsgi_temp_path':'uwsgi_temp','scgi_temp_path':'scgi_temp'}
def command(args,timeout=15):
 p=subprocess.run(args,capture_output=True,text=True,timeout=timeout);return p.returncode,p.stdout,p.stderr

def live_identity():
 rc,out,err=command(['systemctl','show','nginx','--property=MainPID','--value']);pid=int(out.strip())
 if rc or pid<=1 or P('/proc',str(pid),'exe').resolve()!=RUNTIME:raise RuntimeError('Live master is not the scoped isolated Nginx runtime')
 workers=[]
 for child in P(f'/proc/{pid}/task/{pid}/children').read_text().split():
  cmd=P(f'/proc/{child}/cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')
  if 'nginx: worker process' not in cmd:continue
  fields={l.split(':',1)[0]:l.split(':',1)[1].split() for l in P(f'/proc/{child}/status').read_text().splitlines() if ':' in l}
  workers.append({'uid':int(fields['Uid'][1]),'gid':int(fields['Gid'][1]),'groups':sorted(map(int,fields['Groups']))})
 if not workers:raise RuntimeError('No direct live worker process could be bound to the master')
 if any(x!=workers[0] for x in workers):raise RuntimeError('Live worker identities differ; identities='+json.dumps(workers[:4]))
 if workers[0]['uid']==0:raise RuntimeError('Live worker runs as root; non-root permission validation requires role review; identity='+json.dumps(workers[0]))
 return pid,workers[0]

def paths_from_config(raw,build):
 flags=shlex.split(build.split('configure arguments:',1)[1]);result={}
 for key,name in DEFAULTS.items():
  flag='--'+('http-client-body-temp-path' if key=='client_body_temp_path' else 'http-'+key.replace('_','-'))+'='
  default=next((f.split('=',1)[1] for f in flags if f.startswith(flag)),None)
  overrides=[]
  for m in re.finditer(r'(?m)^[ \t]*'+key+r'[ \t]+([^;]+);',raw):
   tokens=shlex.split(m.group(1));overrides.append(tokens[0])
  values=list(dict.fromkeys(([default] if default else [])+overrides))
  if any(not x.startswith('/') or '$' in x for x in values):raise RuntimeError('Variable/relative temp path requires manual scope review')
  result[key]=values
 return result

def worker_probe(path,identity,write):
 code="""import os,sys,json,tempfile,hashlib
w=json.loads(sys.argv[1]);os.setgroups(w['groups']);os.setgid(w['gid']);os.setuid(w['uid'])
p=sys.argv[2]
if not os.access(p,os.X_OK):raise PermissionError('worker cannot traverse')
if sys.argv[3]=='write':
 data=b'tls-pqc-temp-probe\\n'*65536
 with tempfile.TemporaryFile(prefix='.tls-pqc-io-',dir=p) as f:
  f.write(data);f.flush();f.seek(0)
  if f.read()!=data:raise RuntimeError('probe readback mismatch')
"""
 rc,out,err=command(['/usr/bin/python3','-c',code,json.dumps(identity),str(path),'write' if write else 'traverse'])
 return {'passed':rc==0,'reason':None if rc==0 else ('permission_denied' if 'PermissionError' in err else 'worker_probe_failed')}

def metadata(path):
 if path.is_symlink():raise RuntimeError('Temp path symlink needs manual review: '+str(path))
 st=path.stat();return {'path':str(path),'mode':oct(stat.S_IMODE(st.st_mode)),'uid':st.st_uid,'gid':st.st_gid,'is_directory':stat.S_ISDIR(st.st_mode)}

def ensure_parent(path,identity,fix):
 m=metadata(path)
 if not m['is_directory'] or m['uid']!=0 or int(m['mode'],8)&0o022:raise RuntimeError('Unsafe cache parent ownership/mode')
 before=worker_probe(path,identity,False);changed=False
 if not before['passed'] and fix:
  if path!=P('/var/cache/nginx') or m['mode']!='0o700':raise RuntimeError('Only the known root-owned 0700 cache-parent defect may be fixed automatically')
  path.chmod(0o755);changed=True
 return {'before':m,'worker_before':before,'changed':changed,'after':metadata(path),'worker_after':worker_probe(path,identity,False)}

class Backend(http.server.BaseHTTPRequestHandler):
 protocol_version='HTTP/1.1'
 payload=b'PQC synthetic response\n'*(8*1024*1024//23+1)
 received=[]
 def log_message(self,*args):pass
 def do_POST(self):
  n=int(self.headers.get('Content-Length','0'))
  if self.path!='/upload' or n>3*1024*1024:self.send_error(400);return
  b=self.rfile.read(n);type(self).received.append(hashlib.sha256(b).hexdigest());out=str(len(b)).encode();self.send_response(200);self.send_header('Content-Length',str(len(out)));self.end_headers();self.wfile.write(out)
 def do_GET(self):
  if self.path!='/large':self.send_error(404);return
  self.send_response(200);self.send_header('Content-Length',str(len(self.payload)));self.end_headers()
  try:self.wfile.write(self.payload)
  except (BrokenPipeError,ConnectionResetError):pass

def bulk_test(paths,identity):
 """Force real client-body and proxy-response spooling using loopback-only fixtures."""
 import pwd,grp
 user=pwd.getpwuid(identity['uid']).pw_name;group=grp.getgrgid(identity['gid']).gr_name
 for x in [user,group]:
  if not re.fullmatch(r'[A-Za-z0-9_-]+',x):raise RuntimeError('Unsafe worker name')
 for key in ['client_body_temp_path','proxy_temp_path']:
  if len(paths[key])!=1:raise RuntimeError('Multiple temp overrides require per-location fixture review')
 def quote(x):return '"'+x.replace('\\','\\\\').replace('"','\\"')+'"'
 backend=http.server.ThreadingHTTPServer(('127.0.0.1',0),Backend);backend.daemon_threads=True;Backend.received=[];thread=threading.Thread(target=backend.serve_forever,daemon=True);thread.start()
 with tempfile.TemporaryDirectory(prefix='tls-pqc-bulk-') as td:
  root=P(td);listener=socket.socket();listener.bind(('127.0.0.1',0));port=listener.getsockname()[1];listener.close();log=root/'error.log';proc=None
  config=f'''user {user} {group};
worker_processes 1;
pid {root}/nginx.pid;
error_log {log} notice;
events {{ worker_connections 32; }}
http {{
 access_log off;
 client_body_temp_path {quote(paths['client_body_temp_path'][0])};
 proxy_temp_path {quote(paths['proxy_temp_path'][0])};
 client_max_body_size 3m;
 client_body_buffer_size 1k;
 client_body_in_file_only clean;
 proxy_request_buffering on;
 proxy_buffering on;
 proxy_buffer_size 4k;
 proxy_buffers 4 4k;
 proxy_busy_buffers_size 8k;
 proxy_temp_file_write_size 8k;
 proxy_max_temp_file_size 16m;
 server {{ listen 127.0.0.1:{port} sndbuf=16k; location / {{ proxy_pass http://127.0.0.1:{backend.server_port}; }} }}
}}
'''
  conf=root/'nginx.conf';conf.write_text(config)
  libc=ctypes.CDLL(None)
  def parent_exit_cleanup():libc.prctl(1,signal.SIGQUIT)
  try:
   proc=subprocess.Popen([str(RUNTIME),'-p',td+'/', '-c',str(conf),'-g','daemon off;'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,preexec_fn=parent_exit_cleanup)
   for _ in range(40):
    if proc.poll() is not None:raise RuntimeError('Synthetic Nginx failed to start')
    try:
     with socket.create_connection(('127.0.0.1',port),timeout=.2):break
    except OSError:time.sleep(.1)
   body=b'PQC synthetic upload\n'*(2*1024*1024//21+1);c=http.client.HTTPConnection('127.0.0.1',port,timeout=12);c.request('POST','/upload',body=body);r=c.getresponse();reply=r.read();upload=r.status==200 and reply==str(len(body)).encode() and hashlib.sha256(body).hexdigest() in Backend.received;c.close()
   c=http.client.HTTPConnection('127.0.0.1',port,timeout=15);c.connect();c.request('GET','/large');r=c.getresponse();time.sleep(.3);download=r.read();response=r.status==200 and hashlib.sha256(download).digest()==hashlib.sha256(Backend.payload).digest();c.close()
   logs=log.read_text(errors='replace');client_disk='client request body is buffered to a temporary file' in logs or 'a client request body is saved to a temporary file' in logs;proxy_disk='upstream response is buffered to a temporary file' in logs
   return {'passed':upload and response and client_disk and proxy_disk and 'Permission denied' not in logs,'upload_bytes':len(body),'upload_passed':upload,'response_bytes':len(download),'response_passed':response,'client_body_disk_confirmed':client_disk,'proxy_response_disk_confirmed':proxy_disk,'permission_denied': 'Permission denied' in logs,'production_http_requests_sent':False}
  finally:
   if proc is not None and proc.poll() is None:
    proc.send_signal(signal.SIGQUIT)
    try:proc.wait(timeout=8)
    except subprocess.TimeoutExpired:proc.terminate();proc.wait(timeout=5)
   backend.shutdown();backend.server_close()

def audit(fix=False,bulk=False):
 if os.geteuid()!=0:raise RuntimeError('Root required to use actual worker credentials')
 pid,identity=live_identity();boot=P('/proc/sys/kernel/random/boot_id').read_text().strip()
 rc,raw,err=command([str(RUNTIME),'-T'])
 if rc:raise RuntimeError('Active config validation failed')
 rc,out,build=command([str(RUNTIME),'-V']);paths=paths_from_config(raw,build)
 parent=ensure_parent(P('/var/cache/nginx'),identity,fix);results=[]
 for key,values in paths.items():
  for path in values:
   p=P(path)
   if not p.exists():results.append({'directive':key,'path':path,'exists':False,'passed':False,'reason':'not_present_default_may_be_overridden'});continue
   m=metadata(p)
   if not m['is_directory']:raise RuntimeError('Temp path not a directory')
   results.append({'directive':key,**m,**worker_probe(p,identity,True)})
 passed=parent['worker_after']['passed'] and bool(results) and all(x['passed'] for x in results)
 fixture=bulk_test(paths,identity) if bulk and passed else None
 pid_after,identity_after=live_identity()
 if pid_after!=pid or identity_after!=identity or P('/proc/sys/kernel/random/boot_id').read_text().strip()!=boot:raise RuntimeError('Production Nginx master/worker identity or boot changed during probe')
 return {'status':'PASSED' if passed and (not bulk or fixture['passed']) else 'IMPACT_CONFIRMED' if not parent['worker_before']['passed'] else 'NEEDS_REVIEW','worker':identity,'cache_parent':parent,'temp_paths':results,'bulk_test':fixture,'production_master_unchanged':True,'rebooted':False,'active_config_changed':False,'permissions_changed':parent['changed'],'service_reload_or_restart_performed':False}

def main():
 ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--fix-parent',action='store_true');ap.add_argument('--bulk-test',action='store_true');a=ap.parse_args()
 try:r=audit(a.fix_parent,a.bulk_test)
 except Exception as e:r={'status':'CHECK_FAILED','reason':str(e)}
 print(json.dumps(r));return 0 if r['status']=='PASSED' else 2
if __name__=='__main__':raise SystemExit(main())
