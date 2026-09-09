#!/usr/bin/env python3
import hashlib,json,subprocess,sys
from pathlib import Path
R=Path(__file__).resolve().parents[1]
def h(p): return hashlib.sha256(Path(p).read_bytes()).hexdigest()
def req(x,m):
    if not x: raise ValueError(m)
def run(*a):
    p=subprocess.run(a,cwd=R,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    req(p.returncode==0,f"command failed: {' '.join(a)}: {p.stderr}")
try:
    c=json.loads((R/'REPOSITORY.json').read_text()); s=json.loads((R/'SNAPSHOT.json').read_text())
    req(c['repository']['full_name']=='taylorfrey529-ai/reaper-debian-repo','repo drift')
    req(c['repository']['visibility']=='private','repo must be private')
    req(c['signing']['key_fingerprint']=='EAE567EB437C007F46A58BDCA76356FF985B3F3B','key drift')
    req(c['snapshots']['current_snapshot_id']=='2026-09-09.3','snapshot id drift')
    req(c['snapshots']['current_snapshot_manifest_sha256']=='4353c4394f87439e79734798f8610561af95f8c9c7d4d89b835f43bd9a0ff727','manifest identity drift')
    req(c['pending_gate']=='consumer-bind-and-install-reaperctl-0.2.0-3','gate drift')
    req(h(R/'SNAPSHOT.sha256')==c['snapshots']['current_snapshot_manifest_sha256'],'manifest drift')
    req(s['snapshot_id']=='2026-09-09.3','snapshot metadata drift')
    expected={'reaper-workspace-status':('1.0.0-1','a2f5fa8679720368b30377d10a541f8dd95cddfa9d8e5b39e6b433f0e346fe8b'),'reaperctl':('0.2.0-3','edc1e704dcf0b0d3f9a95173909176897397161b121dc842eb40bb7409c8b4fc')}
    req({p['name'] for p in s['packages']}==set(expected),'package set drift')
    listed={}
    for line in (R/'SNAPSHOT.sha256').read_text().splitlines():
        d,p=line.split(maxsplit=1); p=p.lstrip('*').removeprefix('./'); q=R/p; req(q.is_file() and h(q)==d,f'member drift {p}'); listed[p]=d
    for p in s['packages']:
        v,d=expected[p['name']]; q=R/p['deb_path']; req(p['version']==v and p['deb_sha256']==d and h(q)==d,f"package drift {p['name']}")
        meta=[subprocess.check_output(['dpkg-deb','-f',str(q),f],text=True).strip() for f in ('Package','Version','Architecture')]
        req(meta==[p['name'],v,'all'],f"metadata drift {p['name']}")
    ctl=next(p for p in s['packages'] if p['name']=='reaperctl')
    req(ctl['source_commit']=='0e657d7f76665a1ea9b61f7426f8c82986d83c43','source drift')
    req(ctl['build_commit']=='b5843ebc8f95d4a24f86b98c02e6b6009abcf9e4' and ctl['build_run_id']=='34299004204','build provenance drift')
    req(ctl['cross_toolchain_reproducible'] is True and ctl['purge_clean_after_command_execution'] is True,'build gates drift')
    key=R/'keys/reaper-debian-repo.gpg'; req(h(key)=='7dc135b64febe59163cd293718cb02e2a2b3ad9ffe7ec01ecf9d9c93ec10e077','public key drift')
    run('gpgv','--keyring',str(key),str(R/'SNAPSHOT.sha256.asc'),str(R/'SNAPSHOT.sha256'))
    run('gpgv','--keyring',str(key),str(R/'dists/trixie/InRelease'))
    run('gpgv','--keyring',str(key),str(R/'dists/trixie/Release.gpg'),str(R/'dists/trixie/Release'))
except Exception as e:
    print(f'repository verification failed: {e}',file=sys.stderr); sys.exit(1)
print('Private Debian repository signed snapshot 2026-09-09.3 verification PASSED')
