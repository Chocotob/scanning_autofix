import importlib.util,pathlib,unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('io_check',pathlib.Path(__file__).resolve().parents[1]/'nginx_temp_io_check.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class PermissionGates(unittest.TestCase):
 def test_parses_all_compiled_temp_paths(self):
  flags='configure arguments: --http-client-body-temp-path=/var/cache/nginx/client_temp --http-proxy-temp-path=/var/cache/nginx/proxy_temp --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp --http-scgi-temp-path=/var/cache/nginx/scgi_temp'
  paths=m.paths_from_config('user www-data;',flags);self.assertEqual(len(paths),5);self.assertTrue(all(len(v)==1 for v in paths.values()))
 def test_audit_cannot_chmod_inaccessible_parent(self):
  before={'is_directory':True,'uid':0,'gid':0,'mode':'0o700'}
  with patch.object(m,'metadata',return_value=before),patch.object(m,'worker_probe',return_value={'passed':False}),patch.object(pathlib.PosixPath,'chmod') as chmod:
   r=m.ensure_parent(pathlib.Path('/var/cache/nginx'),{},False);chmod.assert_not_called();self.assertFalse(r['changed'])
 def test_repaired_group_access_750_is_preserved_even_with_fix_flag(self):
  before={'is_directory':True,'uid':0,'gid':33,'mode':'0o750'}
  with patch.object(m,'metadata',return_value=before),patch.object(m,'worker_probe',return_value={'passed':True}),patch.object(pathlib.PosixPath,'chmod') as chmod:
   r=m.ensure_parent(pathlib.Path('/var/cache/nginx'),{},True);chmod.assert_not_called();self.assertFalse(r['changed'])
 def test_fix_limited_to_known_cache_parent(self):
  before={'is_directory':True,'uid':0,'gid':0,'mode':'0o700'}
  with patch.object(m,'metadata',return_value=before),patch.object(m,'worker_probe',return_value={'passed':False}),patch.object(pathlib.PosixPath,'chmod') as chmod:
   with self.assertRaisesRegex(RuntimeError,'Only the known'):m.ensure_parent(pathlib.Path('/some/other/path'),{},True)
   chmod.assert_not_called()
 def test_relative_or_variable_path_refused(self):
  with self.assertRaisesRegex(RuntimeError,'Variable/relative'):m.paths_from_config('proxy_temp_path $dynamic;','configure arguments: --http-proxy-temp-path=/var/cache/nginx/proxy_temp')
if __name__=='__main__':unittest.main()
