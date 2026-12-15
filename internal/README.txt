Nginx isolated-runtime deployment template (not a standalone command)

nginx_runtime_rollout.py is the corrected deployment engine retained for review and future controlled rollout. It requires the existing TLS library helpers plus reviewed HOST, IP, SOURCE_CODE and TEMP_IO_SOURCE bindings from its deployment orchestrator. TEMP_IO_SOURCE must contain the exact checked nginx_temp_io_check.py source, also embedded in SOURCE_CODE so rollback scripts remain self-contained. It refuses to apply without this dependency before any mutation.

Fix: umask(077) masks mkdir(mode=0755). Explicitly chmod a newly created root cache parent before Nginx config testing/start; preserve existing permissions if the worker can traverse them, including root:www-data 0750. Only known inaccessible root-owned 0700 may be repaired automatically. No recursive chmod and no loosening child temp directories.

Apply requires live-worker temp writes and an isolated localhost-only large POST/response fixture with confirmed disk buffering before marking locally verified. Commit also requires renewal and bulk-I/O evidence, plus fresh worker temp writes. The fixture never calls application endpoints and does not restart/reload the production service. The deployment itself still switches the reviewed Nginx runtime with backup and rollback watchdog.

Use tls_pqc_tool.py --check-nginx-temp-io --test-buffered-io for checking existing Testing deployments. Explicitly add --fix-nginx-temp-parent only when repair is authorized. This is not a blanket approval to rerun the runtime deployment engine.
