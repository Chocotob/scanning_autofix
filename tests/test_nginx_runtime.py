import unittest,ast,pathlib,tempfile,hashlib,json,re,glob
from unittest.mock import Mock
s=(pathlib.Path(__file__).resolve().parents[1]/'internal/nginx_runtime_rollout.py').read_text();tree=ast.parse(s)
def load(names,env):
 code=ast.Module(body=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in names],type_ignores=[]);exec(compile(code,'runtime','exec'),env);return env
class Gates(unittest.TestCase):
 def test_rollback_refuses_concurrent_config_before_service_stop(self):
  with tempfile.TemporaryDirectory() as d:
   p=pathlib.Path(d);f=p/'nginx.conf';f.write_text('concurrent admin edit');(p/'state.json').write_text(json.dumps({'configs':{str(f):{'original_sha256':'old','candidate_sha256':'new'}}}));checked=Mock();e=load(['rollback'],{'P':pathlib.Path,'json':json,'digest':lambda b:hashlib.sha256(b).hexdigest(),'checked':checked})
   with self.assertRaisesRegex(RuntimeError,'Concurrent config'):e['rollback'](p)
   checked.assert_not_called()
 def test_candidate_rewrites_active_includes_and_ignores_comments(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);inc=root/'ssl.conf';inc.write_text('ssl_protocols TLSv1.2 TLSv1.3;');main=str(pathlib.Path('/etc/nginx/nginx.conf').resolve());files={main:('# include /unbound/inactive.conf;\nhttp {\n include '+str(inc)+';\n}\n').encode(),str(inc):inc.read_bytes()};e=load(['prepare_candidate'],{'P':pathlib.Path,'hashlib':hashlib,'re':re,'glob':glob});draft=e['prepare_candidate'](files,{},root);text=draft.read_text();self.assertIn('# include /unbound/inactive.conf;',text);self.assertIn(str(root/'candidate'),text);self.assertNotIn(' include '+str(inc)+';',text)
 def test_module_review_refuses_used_geoip_feature(self):
  e=load(['review_modules'],{'P':pathlib.Path,'re':re})
  with self.assertRaisesRegex(RuntimeError,'Active optional'):e['review_modules']('load_module modules/ngx_http_geoip2_module.so;\ngeoip2 /data/db { x source=$remote_addr; }')
  self.assertEqual(e['review_modules']('load_module modules/ngx_mail_module.so;\nmail { }'),['ngx_mail_module.so'])
 def test_commit_requires_manager_check(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);r=root/'run';r.mkdir();(r/'state.json').write_text(json.dumps({'ip':'TEST','status':'APPLIED_LOCAL_VERIFIED','renewal_verified':False}));checked=Mock();e=load(['main_runtime'],{'sys':type('S',(),{'argv':['runtime','commit',str(r)]}),'P':pathlib.Path,'ROOT':root,'json':json,'IP':'TEST','checked':checked})
   with self.assertRaisesRegex(RuntimeError,'renewal checks required'):e['main_runtime']()
   checked.assert_not_called()
 def test_commit_rejects_missing_bulk_disk_io_evidence(self):
  with tempfile.TemporaryDirectory() as d:
   root=pathlib.Path(d);r=root/'run';r.mkdir();(r/'state.json').write_text(json.dumps({'ip':'TEST','status':'APPLIED_LOCAL_VERIFIED','renewal_verified':True}));checked=Mock();e=load(['main_runtime'],{'sys':type('S',(),{'argv':['runtime','commit',str(r)]}),'P':pathlib.Path,'ROOT':root,'json':json,'IP':'TEST','checked':checked})
   with self.assertRaisesRegex(RuntimeError,'checks required'):e['main_runtime']()
   checked.assert_not_called()

class RootOwnedPath(type(pathlib.Path())):
 def stat(self,*args,**kwargs):
  import os
  st=super().stat(*args,**kwargs);v=list(st);v[4]=0;return os.stat_result(v)
class CachePermissions(unittest.TestCase):
 def test_mkdir_under_private_umask_gets_explicit_traversable_mode(self):
  import os,stat
  with tempfile.TemporaryDirectory() as d:
   path=RootOwnedPath(d)/'cache';probe=lambda raw,p:bool(p.stat().st_mode&0o005==0o005);e=load(['prepare_cache_parent'],{'P':pathlib.Path,'worker_cache_probe':probe})
   old=os.umask(0o077)
   try:e['prepare_cache_parent']('user www-data;',path)
   finally:os.umask(old)
   self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o755)
 def test_existing_accessible_750_is_preserved(self):
  import stat
  with tempfile.TemporaryDirectory() as d:
   path=RootOwnedPath(d)/'cache';path.mkdir();path.chmod(0o750);e=load(['prepare_cache_parent'],{'P':pathlib.Path,'worker_cache_probe':lambda raw,p:True});e['prepare_cache_parent']('user www-data;',path);self.assertEqual(stat.S_IMODE(path.stat().st_mode),0o750)


if __name__=='__main__':unittest.main()
