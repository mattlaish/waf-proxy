#!/usr/bin/python3 -I
"""Fixed-scope Linux offline maintenance. Restore creates a staging image only."""
import argparse
import base64
import contextlib
import ctypes
import pwd
import re
import resource
import secrets
import tarfile
import fcntl
import hashlib
import io
import json
import os
import platform
import struct
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import time

ROOTS = ('etc/waf', 'var/lib/waf-proxy', 'var/log/waf', 'opt/waf-proxy',
         'usr/share/doc/waf-proxy', 'usr/sbin/waf-doctor', 'usr/sbin/waf-setup-interfaces', 'usr/sbin/waf-offline-maintenance', 'usr/bin/waf-proxy', 'usr/bin/waf-tlsfront', 'usr/bin/wafctl',
         'usr/lib/systemd/system/waf-proxy.service', 'usr/lib/systemd/system/waf-tls-frontend.service',
         'etc/systemd/system/waf-proxy.service.d', 'etc/systemd/system/waf-tls-frontend.service.d')
SWAP = {name:'usr/local/bin/'+name for name in ('waf-proxy','waf-tlsfront','wafctl')}
SWAP.update({name:'etc/systemd/system/'+name for name in ('waf-proxy.service','waf-tls-frontend.service')})
ROOTS += tuple(SWAP.values())
REQUIRED = ('etc/waf','var/lib/waf-proxy','var/log/waf')
HOME = Path('/var/lib/waf-maintenance')
ACK = 'OFFLINE_FENCED_AND_EXTERNAL_STATE_REVIEWED'


def require(ok, msg):
    if not ok: raise ValueError(msg)


def syncdir(p):
    fd=os.open(p,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def safe_path(root,rel):
    p=root
    for part in Path(rel).parts:
        p=p/part
        require(not p.is_symlink(),'symlink in scoped path: '+rel)
    return p


def digest(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1024*1024),b''): h.update(b)
    return h.hexdigest()


def file_observation(s):
    return (s.st_dev,s.st_ino,s.st_mode,s.st_nlink,s.st_uid,s.st_gid,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def observed_file_bytes(path,expected,dest=None):
    # Bounded by initial regular-file size; no final-component symlink/FIFO
    # following. Cooperative offline fence still required for parent paths.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        st=os.fstat(f.fileno())
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and file_observation(st)==file_observation(expected),'file identity changed: '+str(path))
        remaining=st.st_size; h=hashlib.sha256()
        while remaining:
            b=f.read(min(remaining,1024*1024));require(bool(b),'short source read');remaining-=len(b);h.update(b)
            if dest is not None: dest.write(b)
        require(not f.read(1),'source grew during read')
        require(file_observation(os.fstat(f.fileno()))==file_observation(st)==file_observation(path.lstat()),'source changed during read')
        return h.hexdigest()


def inventory(root,roots=ROOTS,*,allowed_paths=None,file_limit=None,excluded_paths=()):
    entries={}
    # Include bind mount boundaries on the same device, not just st_dev.
    mounts=set()
    for line in Path('/proc/self/mountinfo').read_text().splitlines():
        name=line.split()[4]
        for a,b in ((r'\040',' '),(r'\011','\t'),(r'\012','\n'),(r'\134','\\')): name=name.replace(a,b)
        mounts.add(name)
    def walk(p,dev):
        rel=p.relative_to(root).as_posix()
        if rel in excluded_paths:return
        require(allowed_paths is None or rel in allowed_paths,'unexpected scoped path: '+rel)
        s=p.lstat()
        require(s.st_dev==dev and str(p) not in mounts,'mount boundary: '+rel)
        directory=stat.S_ISDIR(s.st_mode)
        require(directory or (stat.S_ISREG(s.st_mode) and s.st_nlink==1),'unsafe file: '+rel)
        row=dict(kind='dir' if directory else 'file',mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid,
                 mtime_ns=s.st_mtime_ns,xattrs={k:base64.b64encode(os.getxattr(p,k,follow_symlinks=False)).decode() for k in sorted(os.listxattr(p,follow_symlinks=False))})
        if not directory:
            require(file_limit is None or s.st_size<=file_limit,'scoped file exceeds byte limit: '+rel)
            row.update(size=s.st_size,sha256=observed_file_bytes(p,s))
        entries[rel]=row
        if directory:
            if allowed_paths is None:
                for child in sorted(p.iterdir()): walk(child,dev)
            else:
                # Do not enumerate an unbounded directory before enforcing scope.
                for child in p.iterdir(): walk(child,dev)
    for rel in roots:
        p=safe_path(root,rel)
        if p.exists(): walk(p,p.parent.stat().st_dev)
    return entries


def metadata(p,row):
    os.chown(p,row['uid'],row['gid'],follow_symlinks=False); os.chmod(p,row['mode'])
    for k in os.listxattr(p,follow_symlinks=False):
        if k not in row['xattrs']: os.removexattr(p,k,follow_symlinks=False)
    for k,v in row['xattrs'].items(): os.setxattr(p,k,base64.b64decode(v),follow_symlinks=False)
    os.utime(p,ns=(row['mtime_ns'],row['mtime_ns']),follow_symlinks=False)


def copy_image(src,dst,entries):
    for rel,row in sorted(entries.items(),key=lambda t:(len(Path(t[0]).parts),t[0])):
        target=dst/rel; target.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
        if row['kind']=='dir': target.mkdir(exist_ok=True,mode=0o700)
        else:
            source=safe_path(src,rel); st=source.lstat()
            require(st.st_size==row['size'] and st.st_uid==row['uid'] and st.st_gid==row['gid'] and stat.S_IMODE(st.st_mode)==row['mode'] and st.st_mtime_ns==row['mtime_ns'],'source metadata changed before copy')
            with target.open('xb') as w:
                require(observed_file_bytes(source,st,w)==row['sha256'],'source digest changed before copy')
                w.flush(); metadata(target,row); os.fsync(w.fileno())
    for rel,row in sorted(entries.items(),key=lambda t:-len(Path(t[0]).parts)):
        if row['kind']=='dir': metadata(dst/rel,row)
    for p,dirs,files in os.walk(dst,topdown=False): syncdir(p)


def private(path):
    require(path.is_absolute() and path==path.resolve(),'absolute non-aliased path required')
    s=path.stat(); require(stat.S_ISDIR(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o700,'private 0700 owner directory required')


def write_json(path,obj):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:
        json.dump(obj,f,sort_keys=True,indent=2); f.write('\n'); f.flush(); os.fsync(f.fileno())
    syncdir(path.parent)


def read_json(path):
    def unique(pairs):
        obj={}
        for key,value in pairs:
            require(key not in obj,'duplicate JSON key')
            obj[key]=value
        return obj
    return json.loads(path.read_text(),object_pairs_hook=unique)


def verify(backup,guarded=False):
    private(backup)
    require({p.name for p in backup.iterdir()}=={'image','manifest.json'},'unexpected backup entries')
    f=backup/'manifest.json'; s=f.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600,'unsafe manifest')
    m=read_json(f); require(isinstance(m,dict) and set(m)=={'schema','entries'} and m.get('schema')==1,'unsupported backup schema')
    image=backup/'image'; private(image)
    markers=verify_restore_overlay(image,m,digest(f)) if guarded else ()
    actual=inventory(image,excluded_paths=markers); require(actual==m['entries'],'backup manifest mismatch')
    validate_soc_inventory(actual)
    require(all(actual.get(p,{}).get('kind')=='dir' for p in REQUIRED),'required roots missing')
    allowed=set(actual)
    for rel in actual: allowed.update(p.as_posix() for p in Path(rel).parents if p.as_posix()!='.')
    require({p.relative_to(image).as_posix() for p in image.rglob('*')}==allowed|set(markers),'extra image paths')
    return m


def snapshot(src,dest,entries,recheck,*,manifest=None,verify_fn=verify,prepare=None,publish=os.rename):
    private(dest.parent); require(not os.path.lexists(dest),'destination exists')
    # A conservative preflight, not a reservation or quota guarantee. Preserve
    # headroom even when backup shares the live filesystem.
    logical=sum(row.get('size',0) for row in entries.values())
    reserve=256*1024*1024 + len(entries)*8192
    require(shutil.disk_usage(dest.parent).free >= logical+reserve,'insufficient backup free-space headroom')
    stage=Path(tempfile.mkdtemp(prefix='.waf-incomplete-',dir=dest.parent))
    # Retain incomplete stage on failure (including process death) for review.
    image=stage/'image'; image.mkdir(mode=0o700)
    copy_image(src,image,entries); recheck()
    write_json(stage/'manifest.json',manifest if manifest is not None else {'schema':1,'entries':entries})
    if prepare is not None: prepare(stage)
    verify_fn(stage)
    if manifest is not None: recheck()
    require(not os.path.lexists(dest),'destination exists')
    publish(stage,dest); syncdir(dest.parent); return verify_fn(dest)


def backup_image(root,dest,check_offline=lambda:None,*,soc_checker=None,soc_checker_pin=None):
    entries=inventory(root)
    validate_soc_inventory(entries)
    if SOC_ROOT in entries:
        restore_activation_check(root)
        require(soc_checker is not None and exact_digest(soc_checker_pin),'SOC backup requires independently pinned checker')
        check_evidence_binary(soc_checker,soc_checker_pin)
    require(all(entries.get(p,{}).get('kind')=='dir' for p in REQUIRED),'required roots missing')
    def recheck():
        check_offline()
        require(inventory(root)==entries,'source changed during backup')
    # Full-image capture includes SOC only at the fixed managed state root.
    # Require semantic validation of the copied journal before publishing.
    def prepare(stage):
        if SOC_ROOT in entries:
            check_soc_image(stage/'image',entries,soc_checker,soc_checker_pin)
    return snapshot(root,dest,entries,recheck,manifest={'schema':1,'entries':entries},prepare=prepare,publish=publish_evidence)


# Certificate, key and secret files the configuration names may live outside
# the captured roots (for example /etc/letsencrypt). The backup never copies
# them. Owner decision 2026-12-23: list them (backup prints each with its
# current fingerprint) and require an explicit acknowledgement of that exact
# list before a restore is staged. Relative paths resolve under /etc/waf,
# the unit's working directory, and are therefore captured.
EXTERNAL_ENV_KEYS = ('WAF_ADMIN_TLS_CERT','WAF_ADMIN_TLS_KEY','WAF_TLS_SESSION_TICKET_SECRET_FILE',
                     'WAF_DASHBOARD_READER_TLS_CERT','WAF_DASHBOARD_READER_TLS_KEY','WAF_DASHBOARD_CURSOR_SECRET_FILE','WAF_PUBLISHER_KEY_FILE')


def external_dependencies(root):
    """Sorted absolute paths of configured TLS/secret files outside the backup roots."""
    found=set()
    def note(value):
        if not isinstance(value,str) or not value.strip():return
        v=value.strip()
        require(len(v)<=4096 and '\x00' not in v,'invalid configured file path')
        if not v.startswith('/'):return  # relative: under /etc/waf, captured
        norm=os.path.normpath(v)
        if not any(norm==('/'+r) or norm.startswith('/'+r+'/') for r in REQUIRED):found.add(norm)
    cfg=safe_path(root,'etc/waf/config.json')
    if raw_exists(cfg):
        st=cfg.lstat();require(stat.S_ISREG(st.st_mode) and 0<st.st_size<=40<<20,'unsafe config for external dependency scan')
        with cfg.open('rb') as f:c=json.loads(f.read((40<<20)+1))
        require(isinstance(c,dict),'invalid config for external dependency scan')
        for site in c.get('sites') or []:
            if isinstance(site,dict):
                for k in ('tls_cert','tls_key'):note(site.get(k))
    env=safe_path(root,'etc/waf/waf-proxy.env')
    if raw_exists(env):
        st=env.lstat();require(stat.S_ISREG(st.st_mode) and st.st_size<=1<<20,'unsafe environment file for external dependency scan')
        for line in env.read_text(encoding='utf-8',errors='strict').splitlines():
            line=line.strip()
            if not line or line.startswith('#') or '=' not in line:continue
            k,v=line.split('=',1)
            if k.strip() in EXTERNAL_ENV_KEYS:note(v.strip().strip('"').strip("'"))
    return sorted(found)


def external_ack_digest(paths):
    return hashlib.sha256(json.dumps(sorted(paths),separators=(',',':')).encode('utf-8')).hexdigest()


def external_report(paths):
    """One line per external file with its current fingerprint (or absence)."""
    out=[]
    for p in paths:
        try:
            st=os.lstat(p)
            fp=observed_file_bytes(Path(p),st) if stat.S_ISREG(st.st_mode) else 'not-a-regular-file'
        except FileNotFoundError:fp='missing'
        except OSError:fp='unreadable'
        out.append('EXTERNAL_FILE_NOT_IN_BACKUP path='+p+' sha256='+fp)
    return out


def require_external_ack(image,ack):
    deps=external_dependencies(image)
    if not deps:return
    d=external_ack_digest(deps)
    require(ack==d,'backup does not contain configured external files: '+', '.join(deps)+'; provide them separately and confirm with --external-files-provided '+d)


def lifecycle_image_state(root):
    # Cooperative, quiescent managed config only; the same trusted parent
    # paths and bounded byte custody as the existing offline image authority.
    rel='etc/waf/config.json'; path=safe_path(root,rel)
    if not raw_exists(path):return None
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and not st.st_mode&0o022 and 0<st.st_size<=40<<20,'unsafe lineage config')
    pin=observed_file_bytes(path,st)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        require(file_observation(os.fstat(f.fileno()))==file_observation(st),'lineage config identity changed');raw=f.read((40<<20)+1)
    require(len(raw)==st.st_size and hashlib.sha256(raw).hexdigest()==pin and observed_file_bytes(path,st)==pin,'lineage config changed')
    def unique(pairs):
        obj={};seen=set()
        for k,v in pairs:
            require(k.casefold() not in seen,'ambiguous lineage config key');seen.add(k.casefold());obj[k]=v
        return obj
    c=json.loads(raw,object_pairs_hook=unique);require(isinstance(c,dict),'invalid lineage config')
    for key in c:
        require(key.casefold() not in ('sites','site_lifecycle_version','retired_site_names') or key in ('sites','site_lifecycle_version','retired_site_names'),'noncanonical lineage field')
    version=c.get('site_lifecycle_version',0); retired=c.get('retired_site_names') or []; sites=c.get('sites') or []
    require(type(version) is int and version in (0,1) and isinstance(retired,list) and len(retired)<=4096 and isinstance(sites,list),'invalid lineage state')
    require(version==1 or not retired,'retirement version absent')
    require(all(isinstance(x,dict) and 'name' in x and not any(k.casefold()=='name' and k!='name' for k in x) for x in sites),'invalid lineage site')
    active=[x['name'] for x in sites]
    require(all(isinstance(x,str) and 0<len(x.encode('utf-8'))<=128 and x.strip()==x and all(32<=ord(ch)!=127 and ch!='\ufffd' for ch in x) for x in active+retired),'invalid lineage name')
    require(len({x.casefold() for x in active+retired})==len(active)+len(retired),'ambiguous or revived lineage')
    return (pin,version,frozenset(active),frozenset(retired))


def require_lineage_successor(current,target):
    if current is None or current[1]==0:return
    require(target is not None and target[1]==1,'restore loses known site lifecycle authority')
    require(current[3]<=target[3] and not current[3]&target[2],'restore revives or loses a retired site identity')
    require(current[2]<=target[2]|target[3],'restore loses a known active generation without retirement')


def current_recovery_inventory(root,binary,pin):
    # Existing offline custody model: service stopped and caller holds maintenance
    # and existing store locks. Check the current predecessor too, not just the
    # backup candidate: staging an older clean image must not bypass a live HOLD.
    cfg=safe_path(root,'etc/waf')
    if not raw_exists(cfg):return {}
    require(cfg.is_dir(),'current config directory refused')
    entries=inventory(root,roots=('etc/waf',))
    require_no_pending_draft_txn(entries)
    api=any(k.startswith('etc/waf/') and (k[len('etc/waf/'):] in API_STATE_NAMES or k.startswith('etc/waf/.api-') or k.startswith('etc/waf/.sitemap.json.tmp-')) for k in entries)
    review=package_review_state_present(entries)
    config_present="etc/waf/config.json" in entries
    if api or review or config_present:
        require(binary is not None and exact_digest(pin),'current state requires pinned compatible target checker')
        check_evidence_binary(binary,pin)
        if api:package_check_api_state(root,entries,binary,pin)
        if review or config_present:package_check_review_state(root,entries,binary,pin)
    require(inventory(root,roots=('etc/waf',))==entries,'current recovery inventory changed')
    return entries



def current_soc_restore_evidence(root):
    # Caller holds existing offline/maintenance/SOC/Audit locks. No current
    # checker subprocess under the already-held SOC lock. Only compare bytes
    # and metadata, never certify a legacy terminal or resume writes.
    d=safe_path(root,SOC_ROOT)
    if not raw_exists(d):return {}
    allowed={SOC_ROOT,SOC_ROOT+'/workflow.lock',SOC_ROOT+'/workflow.v1'}
    soc=inventory(root,roots=(SOC_ROOT,),allowed_paths=allowed,file_limit=4<<20)
    validate_soc_inventory(soc)
    base=safe_path(root,EVIDENCE_ROOT)
    roots=[]
    for child in base.iterdir():
        if child.name.startswith(EVIDENCE_AUDIT):
            require(child.name in EVIDENCE_LIMITS,'unexpected current SOC audit evidence')
            roots.append(EVIDENCE_ROOT+'/'+child.name)
    require(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT in roots and EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT+'.lock' in roots,'current SOC audit evidence missing')
    for rel in roots:
        row=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=EVIDENCE_LIMITS[Path(rel).name])
        require(row.get(rel,{}).get('kind')=='file','current SOC audit evidence refused')
        soc.update(row)
    return soc


def current_local_governance_evidence(root):
    # Caller owns the existing offline maintenance authority. Preserve an
    # exact current local-governance predecessor rather than reinterpret it.
    hist=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    d=safe_path(root,hist)
    if not raw_exists(d):return {}
    require(d.is_dir(),'unsafe current history directory')
    names={child.name for child in d.iterdir()}
    if not any(n.startswith(('retention-governance.','preservation-receipts.')) for n in names):return {}
    # Bound the observed image using the existing evidence namespace.
    metadata_names={n for n in names if n.startswith(('retention-governance.','preservation-receipts.'))}
    require(metadata_names<=set(HISTORY_LIMITS),'unknown current governance state')
    captured={}
    for name in sorted(metadata_names):
        rel=hist+'/'+name
        row=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=HISTORY_LIMITS[name])
        require(rel in row and row[rel]['kind']=='file','current governance evidence missing')
        captured.update(row)
    if not package_local_governance_observed(root,captured):return {}
    require(names<=set(HISTORY_LIMITS),'unexpected current history evidence')
    history=inventory(root,roots=(hist,),allowed_paths={hist}|{hist+'/'+n for n in names},file_limit=max(HISTORY_LIMITS.values()))
    require(all(history[rel]==row for rel,row in captured.items()),'current governance evidence changed')
    for name in names:
        row=history.get(hist+'/'+name,{})
        require(row.get('kind')=='file' and row.get('size',-1)>=0 and row['size']<=HISTORY_LIMITS[name],'current history evidence exceeds limit')
    base=safe_path(root,EVIDENCE_ROOT)
    roots=[]
    for child in base.iterdir():
        if child.name.startswith(EVIDENCE_AUDIT):
            require(child.name in EVIDENCE_LIMITS,'unexpected current governance Audit evidence')
            roots.append(EVIDENCE_ROOT+'/'+child.name)
    require(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT in roots and EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT+'.lock' in roots,'current governance Audit evidence missing')
    for rel in roots:
        row=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=EVIDENCE_LIMITS[Path(rel).name])
        require(row.get(rel,{}).get('kind')=='file','current governance Audit evidence refused')
        history.update(row)
    return history


def current_local_api_evidence(root,entries):
    # Existing stopped-writer custody; the captured API state and its retained
    # Audit predecessor must not be silently replaced by a different backup.
    if not package_local_api_observed(root,entries):return {}
    result={k:v for k,v in entries.items() if k.startswith('etc/waf/') and k[len('etc/waf/'):] in API_STATE_NAMES}
    base=safe_path(root,EVIDENCE_ROOT)
    roots=[]
    for child in base.iterdir():
        if child.name.startswith(EVIDENCE_AUDIT):
            require(child.name in EVIDENCE_LIMITS,'unexpected current API Audit evidence')
            roots.append(EVIDENCE_ROOT+'/'+child.name)
    require(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT in roots and EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT+'.lock' in roots,'current API Audit evidence missing')
    for rel in roots:
        row=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=EVIDENCE_LIMITS[Path(rel).name])
        require(row.get(rel,{}).get('kind')=='file','current API Audit evidence refused')
        result.update(row)
    return result


def require_local_api_restore_preservation(current,target):
    if not current:return
    scoped={k:v for k,v in target.items() if (k.startswith('etc/waf/') and k[len('etc/waf/'):] in API_STATE_NAMES) or k.startswith(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT)}
    require(scoped==current,'restore would change current local API state or Audit evidence')


def require_local_governance_restore_preservation(current,target):
    if not current:return
    hist=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    scoped={k:v for k,v in target.items() if k==hist or k.startswith(hist+'/') or k.startswith(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT)}
    require(scoped==current,'restore would change current local governance or Audit evidence')



def require_soc_restore_preservation(current,target):
    if not current:return
    # A staged older image must not discard current SOC/audit evidence. A
    # destructive or divergent historical restore needs separate adjudication.
    scoped={k:v for k,v in target.items() if k==SOC_ROOT or k.startswith(SOC_ROOT+'/') or k.startswith(EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT)}
    require(scoped==current,'restore would change current SOC or audit evidence')

def record_manual_recovery_custody(root,home,backup,receipt,pin,version,review_reference,check_offline):
    # This is a custody observation, not a semantic review, terminal receipt,
    # restore admission, or permission to activate. Caller owns existing offline
    # maintenance/state locks. Do not create missing journal/evidence files.
    private(home)
    require(backup.parent==home and receipt.parent==home and receipt.name==('review-custody-'+version+'.json'),'fixed private custody receipt path required')
    require(re.fullmatch(r'[0-9a-f]{32}',version) is not None and exact_digest(pin) and raw_text(review_reference,256),'exact version, manifest pin and review reference required')
    require(not raw_exists(receipt),'custody receipt already exists; preserve it')
    check_offline()
    with contextlib.ExitStack() as stack:
        journal=safe_path(root,REVIEW_STATE_ROOT)
        journal_present=raw_exists(journal)
        if journal_present:
            journal_st=journal.lstat()
            require(stat.S_ISDIR(journal_st.st_mode) and stat.S_IMODE(journal_st.st_mode)==0o700,'unsafe review journal directory')
            path=safe_path(root,REVIEW_STATE_ROOT+'/journal.lock')
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            stack.callback(os.close,fd)
            st=os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and st.st_size==0 and st.st_uid==journal_st.st_uid,'unsafe review journal lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            require(file_observation(path.lstat())==file_observation(st),'review journal lock changed')
        manifest=verify(backup)
        require(digest(backup/'manifest.json')==pin,'independent backup manifest pin mismatch')
        entries=manifest['entries']
        # Match the whole supported image, including retained audit, journal,
        # config and associated state; absence is not terminal evidence.
        require(inventory(root)==entries,'backup is not the exact current managed image')
        package_review_state_present(entries)
        audit_prefix='var/lib/waf-proxy/admin-audit.jsonl'
        if any(k==audit_prefix or k.startswith(audit_prefix+'.') and k!=audit_prefix+'.lock' for k in entries):
            require(entries.get(audit_prefix+'.lock',{}).get('kind')=='file','existing audit lock required for custody')
        check_offline()
        require(verify(backup)==manifest and digest(backup/'manifest.json')==pin and inventory(root)==entries,'custody evidence changed')
        require(raw_exists(journal)==journal_present,'review journal presence changed')
        if journal_present:
            require(file_observation(journal.lstat())==file_observation(journal_st) and file_observation(path.lstat())==file_observation(os.fstat(fd)),'review journal identity changed')
        body={'schema':1,'status':'MANUAL_RECOVERY_CUSTODY_ONLY','version':version,
              'review_reference':review_reference,'backup_manifest_sha256':pin,
              'backup_name':backup.name,'managed_entry_count':len(entries),
              'observed_at_unix_ns':time.time_ns(), 'review_journal_present':REVIEW_STATE_ROOT in entries,
              'result_inferred':False,'terminal_verified':False,'restore_admitted':False,
              'state_changed':False,'fence_released':False,'automatic_replay':False,
              'disposition':'PRESERVE_AND_HOLD_FOR_SEPARATE_AUTHORIZED_RECOVERY'}
        # Existing durable no-clobber publication; retain incomplete evidence
        # on failure, never modify a transaction journal or restore marker.
        raw=(json.dumps(body,sort_keys=True,indent=2)+'\n').encode()
        external_publish(receipt,raw)
        return body


def stage_restore(backup,dest,*,manifest_pin=None,soc_checker=None,soc_checker_pin=None,package_target=None,package_target_pin=None,lineage_root=None,check_lineage_offline=lambda:None,external_ack=None):
    m=verify(backup); pin=digest(backup/'manifest.json')
    require_external_ack(backup/'image',external_ack)
    require_no_pending_draft_txn(m['entries'])
    current_lineage=None
    current_recovery=None
    current_soc=None
    current_governance=None
    current_api=None
    if lineage_root is not None:
        check_lineage_offline(); current_lineage=lifecycle_image_state(lineage_root)
        require_lineage_successor(current_lineage,lifecycle_image_state(backup/'image'))
        current_recovery=current_recovery_inventory(lineage_root,package_target,package_target_pin)
        current_soc=current_soc_restore_evidence(lineage_root)
        require_soc_restore_preservation(current_soc,m['entries'])
        current_governance=current_local_governance_evidence(lineage_root)
        require_local_governance_restore_preservation(current_governance,m['entries'])
        current_api=current_local_api_evidence(lineage_root,current_recovery)
        require_local_api_restore_preservation(current_api,m['entries'])
    packaged='usr/bin/waf-proxy' in m['entries']
    api_state=any(k.startswith('etc/waf/') and (k[len('etc/waf/'):] in API_STATE_NAMES or k.startswith('etc/waf/.api-') or k.startswith('etc/waf/.sitemap.json.tmp-')) for k in m['entries'])
    review_state=package_review_state_present(m['entries'])
    outbox_state=package_outbox_present(m['entries'])
    governance_state=package_governance_present(m['entries'])
    history_state=package_history_present(m['entries'])
    incident_state=package_incident_present(m['entries'])
    managed_rules=check_rule_entry_custody(backup/'image',m['entries'])
    rule_tree='etc/waf/config.json' in m['entries']
    if packaged or api_state or review_state or outbox_state or governance_state or history_state or incident_state or managed_rules or rule_tree or SOC_ROOT in m['entries'] or manifest_pin is not None:
        require(exact_digest(manifest_pin) and pin==manifest_pin,'independent full backup manifest SHA-256 required')
    if SOC_ROOT in m['entries'] and not packaged:
        require(soc_checker is not None and exact_digest(soc_checker_pin),'SOC restore requires independently pinned checker')
        check_evidence_binary(soc_checker,soc_checker_pin)
    if packaged or api_state or review_state or outbox_state or governance_state or history_state or incident_state or managed_rules or rule_tree:
        require(package_target is not None and exact_digest(package_target_pin),'packaged restore requires independently pinned compatible target checker')
        check_evidence_binary(package_target,package_target_pin)
    def recheck():
        require(verify(backup)==m and digest(backup/'manifest.json')==pin,'backup changed')
        if lineage_root is not None:
            check_lineage_offline(); require(lifecycle_image_state(lineage_root)==current_lineage,'live lineage changed during stage')
            require_lineage_successor(current_lineage,lifecycle_image_state(backup/'image'))
            require(current_recovery_inventory(lineage_root,package_target,package_target_pin)==current_recovery,'current recovery inventory changed during stage')
            require(current_soc_restore_evidence(lineage_root)==current_soc,'current SOC evidence changed during stage')
            require_soc_restore_preservation(current_soc,m['entries'])
            require(current_local_governance_evidence(lineage_root)==current_governance,'current local governance evidence changed during stage')
            require_local_governance_restore_preservation(current_governance,m['entries'])
            require(current_local_api_evidence(lineage_root,current_recovery)==current_api,'current local API evidence changed during stage')
            require_local_api_restore_preservation(current_api,m['entries'])
    def prepare(stage):
        require(verify(stage)==m and digest(stage/'manifest.json')==pin,'staged full backup differs')
        if SOC_ROOT in m['entries'] and not packaged:
            check_soc_image(stage/'image',m['entries'],soc_checker,soc_checker_pin)
        if packaged:package_check_state(stage/'image',m['entries'],package_target,package_target_pin)
        else:
            check_rule_entry_custody(stage/'image',m['entries'])
            if rule_tree:check_managed_rule_target(stage/'image',m['entries'],package_target,package_target_pin,descriptor_exec=True)
            if api_state:package_check_api_state(stage/'image',m['entries'],package_target,package_target_pin)
            if review_state or rule_tree:
                package_check_review_state(stage/'image',m['entries'],package_target,package_target_pin)
                package_check_ha_audit_links(stage/'image',m['entries'],package_target,package_target_pin)
            if outbox_state:package_check_outbox(stage/'image',m['entries'],package_target,package_target_pin)
            if history_state:package_check_history(stage/'image',m['entries'],package_target,package_target_pin)
            if incident_state:package_check_incident(stage/'image',m['entries'],package_target,package_target_pin)
        create_restore_overlay(stage/'image',m,pin)
    return snapshot(backup/'image',dest,m['entries'],recheck,manifest=m,prepare=prepare,verify_fn=lambda p:verify(p,True),publish=publish_evidence)


def offline():
    for unit in ('waf-proxy.service','waf-tls-frontend.service'):
        r=subprocess.run(['/usr/bin/systemctl','show','--property=ActiveState','--value',unit],capture_output=True,text=True,timeout=10)
        require(r.returncode==0 and r.stdout.strip()=='inactive','unit not proven inactive: '+unit)


@contextlib.contextmanager
def locks(root,home,include_state=True,*,schema_recovery=False):
    with contextlib.ExitStack() as stack:
        for p,create in [(home/'maintenance.lock',True)]+([(safe_path(root,r),False) for r in ('var/lib/waf-proxy/security-event-history/history.lock','var/lib/waf-proxy/admin-audit.jsonl.lock','var/lib/waf-proxy/notification-outbox/outbox.lock','var/lib/waf-proxy/soc-workflow/workflow.lock')] if include_state else []):
            if not create and not p.exists():
                require(p.name!='workflow.lock' or not raw_exists(p.parent),'SOC journal lock missing')
                continue
            fd=os.open(p,os.O_NOFOLLOW|os.O_NONBLOCK|(os.O_RDWR|os.O_CREAT if create else os.O_RDONLY),0o600)
            stack.callback(os.close,fd); s=os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'unsafe lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(schema_recovery or not raw_exists(home/SCHEMA_INTENT),'schema migration HOLD; explicit recovery required')
        yield


def validate_elf(path):
    with path.open('rb') as f: h=f.read(64)
    machine={'x86_64':62,'aarch64':183}.get(platform.machine())
    require(machine is not None and len(h)==64 and h[:7]==b'\x7fELF\x02\x01\x01' and
            struct.unpack_from('<H',h,16)[0] in (2,3) and struct.unpack_from('<H',h,18)[0]==machine,
            'unsupported executable architecture/type: '+path.name)


def validate_approval(approval,backup):
    require(approval.get('schema')==1,'unsupported approval schema')
    old,new=approval['predecessor'],approval['target']
    require(set(old)==set(new)==set(SWAP),'approval must cover all five files')
    require(approval.get('operation') in ('upgrade','rollback'),'explicit upgrade or rollback operation required')
    for key in ('predecessor_version','target_version','compatibility_review'):
        require(isinstance(approval.get(key),str) and approval[key].strip(),'missing approval field: '+key)
    require(approval['predecessor_version']!=approval['target_version'],'distinct version labels required')
    require(approval.get('backup_manifest_sha256')==digest(backup/'manifest.json'),'approval is not bound to backup manifest')
    return old,new


def replace_file(src,dest,row,expected,replace):
    fd,temp=tempfile.mkstemp(prefix='.waf-upgrade-',dir=dest.parent); temp=Path(temp)
    try:
        with os.fdopen(fd,'wb') as w,src.open('rb') as r:
            shutil.copyfileobj(r,w); w.flush(); require(digest(temp)==expected,'replacement bytes changed')
            metadata(temp,row); os.fsync(w.fileno())
        size=temp.stat().st_size; replace(temp,dest); syncdir(dest.parent); return size
    finally:
        if temp.exists(): temp.unlink()


def upgrade(root,candidate,backup,approval,check_offline,replace=os.replace):
    restore_activation_check(root)
    check_offline()
    current=inventory(root); require(current==verify(backup)['entries'],'live tree differs from verified backup')
    require(not any(p in current for p in ('usr/bin/waf-proxy','usr/bin/wafctl','usr/bin/waf-tlsfront','usr/lib/systemd/system/waf-proxy.service','usr/lib/systemd/system/waf-tls-frontend.service')),'packaged or mixed install refused')
    old,new=validate_approval(approval,backup)
    for name,rel in SWAP.items():
        require(current.get(rel,{}).get('sha256')==old[name],'predecessor mismatch: '+name)
        p=safe_path(candidate,name); s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and digest(p)==new[name],'target mismatch: '+name)
        if not name.endswith('.service'):
            require(s.st_mode&0o111,'not executable: '+name); validate_elf(p)
    # R25 managed units require the matching installed helper. Do not
    # silently expand the existing five-file approval to install a sixth.
    require(not metadata_receipt_holds(backup.parent) and not raw_receipt_holds(backup.parent) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'raw rotation HOLD blocks source replacement (including metadata retention HOLD)')
    raw_guarded_source_target(root,candidate,current)
    if SOC_ROOT in current:
        check_soc_image(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    check_managed_rule_target(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    package_check_review_state(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    package_check_ha_audit_links(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    if package_outbox_present(current):package_check_outbox(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    if package_history_present(current):package_check_history(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    if package_incident_present(current):package_check_incident(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    if any(k.startswith('etc/waf/') and (k[len('etc/waf/'):] in API_STATE_NAMES or k.startswith('etc/waf/.api-') or k.startswith('etc/waf/.sitemap.json.tmp-')) for k in current):
        package_check_api_state(backup/'image',current,candidate/'waf-proxy',new['waf-proxy'])
    for name,rel in SWAP.items():
        require(shutil.disk_usage((root/rel).parent).free >= (candidate/name).stat().st_size + 256*1024*1024,'insufficient replacement free-space headroom: '+name)
    journal=backup.parent/'source-upgrade-incomplete.json'; done=backup.parent/'source-upgrade-complete.json'
    require(not any(os.path.lexists(p) for p in (journal,done,backup.parent/'source-upgrade-recovered.json')),'prior transaction requires operator review')
    check_offline()
    if package_outbox_present(current) or package_history_present(current) or package_incident_present(current) or "etc/waf/config.json" in current:
        require(inventory(root)==current and verify(backup)['entries']==current and digest(backup/'manifest.json')==approval['backup_manifest_sha256'],'source image changed after target state admission')
        check_evidence_binary(candidate/'waf-proxy',new['waf-proxy'])
    write_json(journal,{'schema':1,'backup':str(backup),'approval':approval})
    desired={k:dict(v) for k,v in current.items()}
    for name,rel in SWAP.items():
        check_offline(); dest=safe_path(root,rel)
        require(digest(dest)==old[name],'predecessor changed: '+name)
        size=replace_file(candidate/name,dest,current[rel],new[name],replace)
        desired[rel].update(sha256=new[name],size=size)
    require(inventory(root)==desired,'post-upgrade inventory mismatch')
    check_offline(); write_json(done,{'schema':1,'backup':str(backup),'target':new,'activation':'NOT_RUN'})
    journal.unlink(); syncdir(journal.parent)


def recover_source(root,backup,check_offline,replace=os.replace):
    # Only an interrupted pre-activation replacement. Never overwrite data.
    restore_activation_check(root)
    require(not metadata_receipt_holds(backup.parent) and not raw_receipt_holds(backup.parent) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'raw rotation HOLD blocks source recovery (including metadata retention HOLD)')
    journal=backup.parent/'source-upgrade-incomplete.json'
    done=backup.parent/'source-upgrade-complete.json'; recovered=backup.parent/'source-upgrade-recovered.json'
    require(not os.path.lexists(done) and not os.path.lexists(recovered),'completed/ambiguous receipt requires manual review')
    st=journal.lstat(); require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600,'unsafe journal')
    intent=read_json(journal); require(intent.get('schema')==1 and intent.get('backup')==str(backup),'journal backup mismatch')
    previous=verify(backup)['entries']; old,new=validate_approval(intent['approval'],backup)
    current=inventory(root); require(set(current)==set(previous),'live paths changed')
    for rel,row in current.items():
        if rel not in SWAP.values(): require(row==previous[rel],'persistent/config state changed: '+rel)
    for name,rel in SWAP.items():
        require(current[rel].get('sha256') in (old[name],new[name]),'unknown replacement identity: '+name)
        require(previous[rel].get('sha256')==old[name],'backup predecessor mismatch: '+name)
        require({k:v for k,v in current[rel].items() if k not in ('sha256','size')}=={k:v for k,v in previous[rel].items() if k not in ('sha256','size')},'replacement metadata changed: '+name)
    for name,rel in SWAP.items():
        check_offline(); dest=safe_path(root,rel)
        require(digest(dest) in (old[name],new[name]),'replacement changed during recovery')
        if digest(dest)!=old[name]: replace_file(backup/'image'/rel,dest,previous[rel],old[name],replace)
    require(inventory(root)==previous,'recovered inventory mismatch')
    check_offline(); write_json(recovered,{'schema':1,'backup':str(backup),'activation':'NOT_RUN'})
    journal.unlink(); syncdir(journal.parent)


def trusted_path(path):
    require(path.is_absolute() and path==path.resolve(),'absolute non-aliased input required')
    for p in (path,*path.parents):
        s=p.lstat()
        require(s.st_uid==0 and not s.st_mode&0o022,'input path must be root-owned and not group/world writable: '+str(p))


# R21: evidence-only scope, never a full host or runtime recovery image.
EVIDENCE_ROOT = 'var/lib/waf-proxy'
EVIDENCE_HISTORY = 'security-event-history'
EVIDENCE_AUDIT = 'admin-audit.jsonl'
EVIDENCE_SCOPE = 'local_admin_audit_security_history_governance_receipts'
DELIVERY_SCOPE = EVIDENCE_SCOPE + '_incident_delivery'
DELIVERY_LIMITS = {'active-incidents': {'incident.lock':0,'active.v1':4<<20}, 'notification-outbox':{'outbox.lock':0,'state.json':5<<20,'state.tmp':5<<20}}
EVIDENCE_ACK = 'OFFLINE_FIXED_EVIDENCE_PATHS_AND_ALL_WRITERS_FENCED'
EVIDENCE_LIMITS = {
    EVIDENCE_AUDIT: 5 << 20, EVIDENCE_AUDIT+'.1': 5 << 20,
    EVIDENCE_AUDIT+'.lock': 4096,
    **{EVIDENCE_AUDIT+f'.segment.{i:04d}':4 << 20 for i in range(1,8)},
}
HISTORY_LIMITS = {
    'history.lock':512, 'retention-clock.v1':160, 'events.jsonl':32 << 20,
    **{f'events.{i:04d}.jsonl':32 << 20 for i in range(1,4)},
    **{f'events.{i:04d}.{suffix}':256 for i in range(3) for suffix in ('seal','transition')},
    'retention-governance.v1':64, 'retention-governance.journal':256*2049,
    'retention-governance.head':65, 'retention-governance.custody':320,
    'preservation-receipts.v1':8 << 20, 'preservation-receipts.pending':8 << 20,
    'preservation-receipts.custody':320,
    **{f'preservation-receipts.archive.{i:04d}':2 << 20 for i in range(3)},
}


def exact_digest(value):
    return isinstance(value,str) and re.fullmatch(r'[0-9a-f]{64}',value) is not None


RESTORE_HOLD = '.waf-restore-hold'
RESTORE_DIRS = ('notification-outbox','active-incidents')
# Separate from the historical schema 2/3 evidence profiles: full-image
# schema 1 already inventories this managed state directory.
SOC_ROOT = EVIDENCE_ROOT+'/soc-workflow'

def validate_soc_inventory(entries):
    scoped={k for k in entries if k==SOC_ROOT or k.startswith(SOC_ROOT+'/')}
    if not scoped:return
    require(scoped=={SOC_ROOT,SOC_ROOT+'/workflow.lock',SOC_ROOT+'/workflow.v1'},'SOC inventory incomplete or unexpected')
    d=entries[SOC_ROOT]
    require(d['kind']=='dir' and d['mode']==0o700 and d['uid']!=0 and d['gid']!=0,'unsafe SOC directory')
    for name,limit in (('workflow.lock',0),('workflow.v1',4<<20)):
        f=entries[SOC_ROOT+'/'+name]
        require(f['kind']=='file' and f['mode']==0o600 and f['uid']==d['uid'] and f['gid']==d['gid'] and f['size']<=limit,'unsafe SOC file')
    require(entries[SOC_ROOT+'/workflow.v1']['size']>0,'empty SOC journal')

def check_soc_image(image,entries,binary,pin,*,descriptor_exec=False):
    validate_soc_inventory(entries)
    require(binary is not None and exact_digest(pin),'SOC backup requires independently pinned checker')
    service=pwd.getpwnam('waf'); d=entries[SOC_ROOT]
    require(service.pw_uid!=0 and service.pw_gid!=0 and (d['uid'],d['gid'])==(service.pw_uid,service.pw_gid),'SOC service ownership mismatch')
    before=check_evidence_binary(binary,pin)
    fd=os.open(safe_path(image,SOC_ROOT),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=package_checker(binary,pin,service,'-verify-soc-workflow-dir',fd) if descriptor_exec else subprocess.run([str(binary),'-verify-soc-workflow-dir',f'/proc/self/fd/{fd}'],pass_fds=(fd,),user=service.pw_uid,group=service.pw_gid,extra_groups=[],cwd='/',env={'PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL,capture_output=True,timeout=90)
        require(r.returncode==0 and r.stdout==b'SOC_JOURNAL_VERIFIED_NO_ACTIVATION\n' and not r.stderr,'SOC checker refused')
    finally:os.close(fd)
    require(check_evidence_binary(binary,pin)==before,'SOC checker identity changed')



def check_rule_entry_custody(image,entries):
    """Verify direct rule-file identity within the fixed managed image.

    Do not parse or follow Include/data references here. Full transitive
    legacy dependency custody remains an external qualification obligation.
    Missing/external direct entries cannot authorize replacement or restore.
    """
    rel='etc/waf/config.json'
    if rel not in entries:return False
    row=entries[rel]; path=safe_path(image,rel); st=path.lstat()
    require(row['kind']=='file' and 0<row['size']<=40*1024*1024 and st.st_size==row['size'],'invalid config image')
    require(observed_file_bytes(path,st)==row['sha256'],'config image changed')
    def unique(pairs):
        obj={};seen=set()
        for k,v in pairs:
            require(k.lower() not in seen,'ambiguous config key');seen.add(k.lower());obj[k.lower()]=v
        return obj
    # The source config is generated from canonical Go fields. Case aliases
    # are treated conservatively in this offline admission, not rewritten.
    with path.open('rb') as f: raw=f.read(40*1024*1024+1)
    require(len(raw)==row['size'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'config image changed')
    config=json.loads(raw,object_pairs_hook=unique)
    require(isinstance(config,dict),'invalid config image')
    policies=config.get('policies') or []
    require(isinstance(policies,list) and all(isinstance(p,dict) for p in policies),'invalid rule inventory')
    paths=[p.get('rules_path') for p in policies] if policies else [config.get('rules') or 'coraza.conf']
    for name in paths:
        require(isinstance(name,str) and 0<len(name)<=4096 and all(ord(c)>=32 for c in name),'invalid rule entry')
        require('\\' not in name and '//' not in name and not any(v in ('.','..') for v in name.split('/')),'noncanonical rule entry')
        rel=name[1:] if name.startswith('/') else 'etc/waf/'+name
        require(rel.startswith('etc/waf/') and entries.get(rel,{}).get('kind')=='file','rule entry outside captured image or missing')
        r=entries[rel]; p=safe_path(image,rel); st=p.lstat()
        require(st.st_size==r['size'] and r['size']>0 and observed_file_bytes(p,st)==r['sha256'],'rule entry image changed')
    sites=config.get('sites') or []
    require(isinstance(sites,list) and all(isinstance(site,dict) for site in sites),'invalid site inventory')
    return any(site.get('rule_version') is not None for site in sites)


def check_managed_rule_target(image,entries,binary,pin,*,descriptor_exec=False):
    # Fixed config inventory, separately pinned target executable. Older
    # targets lack the exact capability receipt and therefore refuse managed
    # source upgrade/rollback. This is not a universal package/root fence.
    check_rule_entry_custody(image,entries)
    rel='etc/waf/config.json'
    if rel not in entries:return
    # Use the exact target parser and inherited directory descriptor for the
    # complete closed Include/data dependency graph. The whole captured tree
    # is independently checked against the existing backup manifest.
    service=pwd.getpwnam('waf');require(service.pw_uid!=0 and service.pw_gid!=0,'nonroot checker required')
    dirfd=os.open(safe_path(image,'etc/waf'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        result=package_checker(binary,pin,service,'-verify-package-rule-dependencies-dir',dirfd)
        require(result.returncode==0 and result.stdout in (b'PACKAGE_RULE_DEPENDENCIES_VERIFIED_NO_ACTIVATION\n',b'PACKAGE_RULE_DEPENDENCIES_CORE_A_STATE_V1_VERIFIED_NO_ACTIVATION\n',b'PACKAGE_RULE_DEPENDENCIES_CORE_A_TLS_V1_VERIFIED_NO_ACTIVATION\n') and not result.stderr,'target cannot verify captured rule dependency closure')
    finally:os.close(dirfd)
    row=entries[rel]; path=safe_path(image,rel)
    require(row['kind']=='file' and 0<row['size']<=40*1024*1024,'invalid managed config inventory')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==row['size'],'unsafe managed config')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read(40*1024*1024+1)
        require(len(raw)==row['size'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'managed config identity mismatch')
        def unique(pairs):
            obj={}
            for k,v in pairs:
                require(k not in obj,'duplicate config key');obj[k]=v
            return obj
        config=json.loads(raw,object_pairs_hook=unique)
        require(isinstance(config,dict),'invalid config image')
        lifecycle_fields=[v for k,v in config.items() if k.lower()=='site_lifecycle_version']
        retired_fields=[v for k,v in config.items() if k.lower()=='retired_site_names']
        require(len(lifecycle_fields)<=1 and len(retired_fields)<=1,'ambiguous site lifecycle state')
        lifecycle=lifecycle_fields[0] if lifecycle_fields else 0
        require(type(lifecycle) is int and lifecycle in (0,1),'unsupported site lifecycle state')
        require(lifecycle==1 or not any(retired_fields),'retired site identities require versioned custody')
        history_fields=[v for k,v in config.items() if k.lower()=='durable_security_history_ingress']
        require(len(history_fields)<=1 and all(type(v) is bool for v in history_fields),'invalid durable history mode')
        if lifecycle==1 or any(history_fields):
            require(result.stdout in (b'PACKAGE_RULE_DEPENDENCIES_CORE_A_STATE_V1_VERIFIED_NO_ACTIVATION\n',b'PACKAGE_RULE_DEPENDENCIES_CORE_A_TLS_V1_VERIFIED_NO_ACTIVATION\n'),'target lacks core state custody compatibility')
        site_fields=[v for k,v in config.items() if k.lower()=='sites']
        require(len(site_fields)<=1,'ambiguous site inventory')
        sites=(site_fields[0] if site_fields else []) or []
        require(isinstance(sites,list) and all(isinstance(site,dict) for site in sites),'invalid site inventory')
        pins=[v for site in sites for k,v in site.items() if k.lower()=='tls_leaf_sha256']
        if any(pins):
            require(all(isinstance(v,str) and (not v or exact_digest(v)) for v in pins),'invalid TLS pin')
            require(result.stdout==b'PACKAGE_RULE_DEPENDENCIES_CORE_A_TLS_V1_VERIFIED_NO_ACTIVATION\n','target lacks captured TLS pin custody compatibility')
        if not any(any(k.lower()=='rule_version' and v is not None for k,v in site.items()) for site in sites):return
        service=pwd.getpwnam('waf');require(service.pw_uid!=0 and service.pw_gid!=0,'nonroot checker required')
        before=check_evidence_binary(binary,pin)
        os.lseek(fd,0,os.SEEK_SET)
        result=package_checker(binary,pin,service,'-verify-rule-version-config',fd) if descriptor_exec else subprocess.run([str(binary),'-verify-rule-version-config',f'/proc/self/fd/{fd}'],pass_fds=(fd,),user=service.pw_uid,group=service.pw_gid,extra_groups=[],cwd='/',env={'PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL,capture_output=True,timeout=90)
        require(result.returncode==0 and result.stdout==b'RULE_VERSION_CONFIG_VERIFIED_NO_ACTIVATION\n' and not result.stderr,'target lacks managed rule version compatibility')
        require(check_evidence_binary(binary,pin)==before and digest(path)==row['sha256'],'target or config identity changed')
    finally:os.close(fd)

def restore_marker_paths(manifest):
    entries=manifest['entries']
    base=EVIDENCE_ROOT
    paths=[base+'/'+RESTORE_HOLD]
    if package_review_state_present(entries) or any('etc/waf/'+name in entries for name in API_STATE_NAMES):
        paths.append('etc/waf/'+RESTORE_HOLD)
    for name in RESTORE_DIRS+('soc-workflow',):
        rel=base+'/'+name
        if rel in entries:
            require(entries[rel]['kind']=='dir','invalid restore delivery directory')
            paths.append(rel+'/'+RESTORE_HOLD)
    require(not any(k.endswith('/'+RESTORE_HOLD) for k in entries),'restore HOLD already present in backup; no restaging')
    return tuple(paths)


def restore_marker_body(manifest,pin):
    require(exact_digest(pin),'invalid restore manifest pin')
    return {'schema':'waf.restore-hold.v1','backup_schema':manifest['schema'],'manifest_sha256':pin,'activation':'not_approved','delivery_replay':'prohibited'}


def create_restore_overlay(image,manifest,pin):
    paths=restore_marker_paths(manifest); body=restore_marker_body(manifest,pin)
    for rel in paths:
        p=safe_path(image,rel);write_json(p,body)
        parent=p.parent.relative_to(image).as_posix()
        # Directory mtime is part of the original evidence manifest. Preserve
        # it after adding the explicit overlay; no original file is modified.
        if parent in manifest['entries']:metadata(p.parent,manifest['entries'][parent])
        syncdir(p.parent)
    verify_restore_overlay(image,manifest,pin)


def verify_restore_overlay(image,manifest,pin):
    paths=restore_marker_paths(manifest); body=restore_marker_body(manifest,pin)
    for rel in paths:
        p=safe_path(image,rel);require(private_json(p,4096)==body,'restore HOLD missing or mismatched')
    return paths


def restore_activation_check(root,*,reclaim_internal=False):
    for rel in ('etc/waf',EVIDENCE_ROOT,*(EVIDENCE_ROOT+'/'+n for n in RESTORE_DIRS+('soc-workflow',))):
        require(not raw_exists(safe_path(root,rel)/RESTORE_HOLD),'restored evidence activation HOLD')
    if not reclaim_internal:
        require(not any(raw_exists(safe_path(root,EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY)/n) for n in (METADATA_HOLD,METADATA_PENDING)),'metadata retention activation HOLD')


def evidence_inventory(root,uid,delivery=False,markers=(),*,reclaim_internal=False):
    base=safe_path(root,EVIDENCE_ROOT); hist=base/EVIDENCE_HISTORY
    if not markers:restore_activation_check(root,reclaim_internal=reclaim_internal)
    if reclaim_internal:
        require(not markers,"mixed restore and retention overlays refused")
        markers=tuple(EVIDENCE_ROOT+"/"+EVIDENCE_HISTORY+"/"+n for n in (METADATA_HOLD,METADATA_PENDING))
    s=hist.lstat()
    require(stat.S_ISDIR(s.st_mode) and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o700,'unsafe evidence history directory')
    def check(p,limit):
        s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600 and s.st_size<=limit,'unsafe or oversized evidence file: '+p.name)
    roots=[]
    for p in sorted(base.iterdir()):
        if p.name.startswith(EVIDENCE_AUDIT):
            require(p.name in EVIDENCE_LIMITS,'unexpected audit namespace entry: '+p.name)
            check(p,EVIDENCE_LIMITS[p.name]); roots.append(EVIDENCE_ROOT+'/'+p.name)
    require(all(EVIDENCE_ROOT+'/'+name in roots for name in (EVIDENCE_AUDIT,EVIDENCE_AUDIT+'.lock')),'missing audit base or lock')
    for p in sorted(hist.iterdir()):
        if reclaim_internal and p.name in (METADATA_HOLD,METADATA_PENDING):continue
        require(p.name in HISTORY_LIMITS,'unexpected history namespace entry: '+p.name)
        check(p,HISTORY_LIMITS[p.name])
    for name in ('history.lock','events.jsonl','retention-clock.v1'):
        require((hist/name).is_file(),'missing history base, clock or lock')
    roots.append(EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY)
    if delivery:
        for name,limits in DELIVERY_LIMITS.items():
            directory=base/name; ds=directory.lstat()
            require(stat.S_ISDIR(ds.st_mode) and ds.st_uid==uid and stat.S_IMODE(ds.st_mode)==0o700,'unsafe delivery evidence directory')
            seen={p.name for p in directory.iterdir() if p.relative_to(root).as_posix() not in markers}
            required=set(limits)-{'state.tmp'}
            require(required<=seen<=set(limits),'missing or unexpected delivery evidence entry')
            for p in directory.iterdir():
                if p.relative_to(root).as_posix() not in markers:check(p,limits[p.name])
            roots.append(EVIDENCE_ROOT+'/'+name)
    entries=inventory(root,roots,excluded_paths=markers)
    # Bound exact payload inventory even if a concurrent writer violated the fence.
    require(len(entries)<=1+len(EVIDENCE_LIMITS)+len(HISTORY_LIMITS)+(sum(1+len(v) for v in DELIVERY_LIMITS.values()) if delivery else 0),'too many evidence entries')
    for rel,row in entries.items():
        if rel in {EVIDENCE_ROOT+'/'+n for n in ([EVIDENCE_HISTORY]+(list(DELIVERY_LIMITS) if delivery else []))}:
            require(row['kind']=='dir' and row['uid']==uid and row['mode']==0o700,'history directory changed')
        else:
            name=Path(rel).name
            parent=Path(rel).parent.name
            limits=DELIVERY_LIMITS[parent] if delivery and parent in DELIVERY_LIMITS else HISTORY_LIMITS if parent==EVIDENCE_HISTORY else EVIDENCE_LIMITS
            require(name in limits and row['kind']=='file' and row['uid']==uid and row['mode']==0o600 and row['size']<=limits[name],'evidence inventory changed')
    return entries


def evidence_manifest(entries,delivery=False):
    return {'schema':3 if delivery else 2,'scope':DELIVERY_SCOPE if delivery else EVIDENCE_SCOPE,'entries':entries}


def private_json(path,limit):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600 and s.st_size<=limit,'unsafe evidence metadata')
    return read_json(path)


def verify_evidence(backup,uid,expected=None,admitted=False):
    private(backup)
    want={'image','manifest.json'} | ({'admission.json'} if admitted else set())
    require({p.name for p in backup.iterdir()}==want,'unexpected evidence backup entries')
    mp=backup/'manifest.json'; m=private_json(mp,1<<20)
    actual_digest=digest(mp)
    if expected is not None:
        require(exact_digest(expected) and actual_digest==expected,'independent manifest SHA-256 mismatch')
    image=backup/'image'; private(image)
    require(isinstance(m,dict) and type(m.get('schema')) is int and m['schema'] in (2,3),'unsupported evidence manifest schema')
    delivery=m['schema']==3
    markers=verify_restore_overlay(image,m,actual_digest) if admitted else ()
    actual=evidence_inventory(image,uid,delivery,markers)
    require(m==evidence_manifest(actual,delivery),'evidence manifest mismatch')
    allowed=set(actual)
    for rel in actual: allowed.update(p.as_posix() for p in Path(rel).parents if p.as_posix()!='.')
    require({p.relative_to(image).as_posix() for p in image.rglob('*')}==allowed|set(markers),'extra evidence image paths')
    if admitted:
        a=private_json(backup/'admission.json',8192)
        require(isinstance(a,dict) and set(a)=={'schema','backup_manifest_sha256','checker_sha256','result','activation'} and a['schema']==1 and a['backup_manifest_sha256']==actual_digest and exact_digest(a['checker_sha256']) and a['activation']=='not_approved','invalid admission metadata')
        validate_checker_result(a['result'],delivery)
    return m


def publish_evidence(stage,dest):
    # Linux atomic no-clobber publication, even if an empty destination appears
    # after preflight. No fallback to overwrite-capable rename.
    fn=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None)
    require(fn is not None,'atomic no-clobber publication unavailable')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]
    fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(stage),-100,os.fsencode(dest),1)!=0:
        err=ctypes.get_errno(); raise OSError(err,os.strerror(err),str(dest))


@contextlib.contextmanager
def evidence_locks(root,home,uid,delivery=False,*,soc_only=False):
    # Same maintenance lock and history -> audit ordering as live transactions.
    with locks(root,home,include_state=False), contextlib.ExitStack() as stack:
        observed=[]
        require(not (soc_only and delivery),'mixed evidence lock scope refused')
        paths=(EVIDENCE_AUDIT+'.lock','soc-workflow/workflow.lock') if soc_only else (EVIDENCE_HISTORY+'/history.lock',EVIDENCE_AUDIT+'.lock')+ (('active-incidents/incident.lock','notification-outbox/outbox.lock') if delivery else ())
        for rel in paths:
            path=safe_path(root,EVIDENCE_ROOT+'/'+rel)
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            stack.callback(os.close,fd); s=os.fstat(fd)
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==uid and stat.S_IMODE(s.st_mode)==0o600,'unsafe evidence lock')
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            observed.append((fd,path,s))
        def check():
            for fd,path,s in observed:
                for cur in (os.fstat(fd),path.lstat()):
                    require((cur.st_dev,cur.st_ino,cur.st_uid,cur.st_mode,cur.st_nlink,cur.st_size,cur.st_mtime_ns,cur.st_ctime_ns)==(s.st_dev,s.st_ino,s.st_uid,s.st_mode,s.st_nlink,s.st_size,s.st_mtime_ns,s.st_ctime_ns),'evidence lock changed')
        check(); yield check; check()


def backup_evidence(root,dest,uid,check_offline,delivery=False):
    check_offline()
    with evidence_locks(root,dest.parent,uid,delivery) as check_locks:
        check_offline(); entries=evidence_inventory(root,uid,delivery)
        def recheck():
            check_offline(); check_locks()
            require(evidence_inventory(root,uid,delivery)==entries,'evidence source changed during backup')
        return snapshot(root,dest,entries,recheck,manifest=evidence_manifest(entries,delivery),verify_fn=lambda p:verify_evidence(p,uid),publish=publish_evidence)


# Owner-approved byte custody only for interrupted/corrupt SOC state. This
# distinct schema is deliberately not accepted by verify(), verify_evidence(),
# stage_restore(), stage_evidence(), package or external receipt admission.
SOC_EVIDENCE_SCHEMA = 'waf.soc-recovery-evidence-only.v1'
SOC_EVIDENCE_RESIDUE_LIMIT = 16


def soc_evidence_inventory(root,uid,gid):
    require(uid>0 and gid>0,'non-root SOC service identity required')
    directory=safe_path(root,SOC_ROOT)
    ds=directory.lstat()
    require(stat.S_ISDIR(ds.st_mode) and ds.st_uid==uid and ds.st_gid==gid and stat.S_IMODE(ds.st_mode)==0o700,'unsafe SOC evidence directory')
    # Preserve raw bytes, including zero-length/corrupt committed/staged data.
    # Never parse a damaged file as a transaction or initialize a missing one.
    limits={'workflow.lock':0,'workflow.v1':4<<20,RESTORE_HOLD:4096}
    seen=set(); residue=0
    for child in directory.iterdir():
        name=child.name
        if re.fullmatch(r'\.workflow-[0-9]{1,20}',name):
            residue+=1; require(residue<=SOC_EVIDENCE_RESIDUE_LIMIT,'too many SOC residue files'); limits[name]=4<<20
        require(name in limits,'unexpected SOC evidence path: '+name)
        seen.add(name)
    require('workflow.lock' in seen,'SOC evidence lock missing')
    allowed={SOC_ROOT}|{SOC_ROOT+'/'+name for name in seen}
    entries=inventory(root,roots=(SOC_ROOT,),allowed_paths=allowed,file_limit=4<<20)
    require(set(entries)==allowed,'SOC evidence inventory changed')
    require(entries[SOC_ROOT]['kind']=='dir' and entries[SOC_ROOT]['uid']==uid and entries[SOC_ROOT]['gid']==gid and entries[SOC_ROOT]['mode']==0o700,'SOC evidence directory changed')
    for name in seen:
        row=entries[SOC_ROOT+'/'+name]
        owner=0 if name==RESTORE_HOLD else uid
        require(row['kind']=='file' and row['uid']==owner and (name==RESTORE_HOLD or row['gid']==gid) and row['mode']==0o600 and row['size']<=limits[name],'unsafe SOC evidence file: '+name)
    base=safe_path(root,EVIDENCE_ROOT)
    audit_names=set()
    for child in base.iterdir():
        if child.name.startswith(EVIDENCE_AUDIT):
            require(child.name in EVIDENCE_LIMITS,'unexpected audit evidence path: '+child.name)
            audit_names.add(child.name)
    require(EVIDENCE_AUDIT+'.lock' in audit_names,'audit evidence lock missing')
    # Missing active audit is evidence of an incomplete capture source, not
    # grounds to create it. Existing lock is mandatory for safe observation.
    for name in sorted(audit_names):
        rel=EVIDENCE_ROOT+'/'+name
        part=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=EVIDENCE_LIMITS[name])
        row=part.get(rel,{})
        require(row.get('kind')=='file' and row['uid']==uid and row['gid']==gid and row['mode']==0o600,'unsafe retained audit evidence: '+name)
        entries.update(part)
    # Preserve a present root-owned state HOLD as bytes, never interpret it.
    rel=EVIDENCE_ROOT+'/'+RESTORE_HOLD
    if raw_exists(safe_path(root,rel)):
        part=inventory(root,roots=(rel,),allowed_paths={rel},file_limit=4096)
        row=part.get(rel,{})
        require(row.get('kind')=='file' and row['uid']==0 and row['mode']==0o600,'unsafe retained state HOLD')
        entries.update(part)
    return entries


def soc_evidence_manifest(entries):
    return {'schema':SOC_EVIDENCE_SCHEMA,'scope':'soc_journal_residue_and_retained_admin_audit',
            'restore_admitted':False,'activation_approved':False,'result_inferred':False,
            'fence_released':False,'automatic_replay':False,'entries':entries}


def verify_soc_evidence(backup,uid,gid,expected=None):
    private(backup)
    require({p.name for p in backup.iterdir()}=={'image','manifest.json'},'unexpected SOC evidence backup entries')
    mp=backup/'manifest.json'; m=private_json(mp,1<<20)
    require(isinstance(m,dict) and m.get('schema')==SOC_EVIDENCE_SCHEMA,'unsupported SOC evidence schema')
    if expected is not None:
        require(exact_digest(expected) and digest(mp)==expected,'independent SOC evidence manifest SHA-256 mismatch')
    image=backup/'image'; private(image)
    entries=soc_evidence_inventory(image,uid,gid)
    require(m==soc_evidence_manifest(entries),'SOC evidence manifest mismatch')
    allowed=set(entries)
    for rel in entries: allowed.update(p.as_posix() for p in Path(rel).parents if p.as_posix()!='.')
    require({p.relative_to(image).as_posix() for p in image.rglob('*')}==allowed,'extra SOC evidence image paths')
    return m


def backup_soc_evidence(root,dest,uid,gid,check_offline):
    check_offline()
    with evidence_locks(root,dest.parent,uid,soc_only=True) as check_locks:
        check_offline(); entries=soc_evidence_inventory(root,uid,gid)
        def recheck():
            check_offline(); check_locks()
            require(soc_evidence_inventory(root,uid,gid)==entries,'SOC evidence source changed during capture')
        return snapshot(root,dest,entries,recheck,manifest=soc_evidence_manifest(entries),
                        verify_fn=lambda p:verify_soc_evidence(p,uid,gid),publish=publish_evidence)


def validate_checker_result(r,delivery=False):
    counts={'history_rows':200000,'history_segments':4,'governance_revisions':256,'receipt_records':2048,'source_prefix_matches':2048,'audit_rows':38<<20,'audit_segments':9,'registry_references':6144,'exact_references':6144,'unindexed_rows':38<<20,'historical_unknown_time':38<<20}
    require(isinstance(r,dict) and set(r)==set(counts)|{'schema','external_receipt','activation'}|({'delivery'} if delivery else set()) and r['schema']==('waf-evidence-admission-v2' if delivery else 'waf-evidence-admission-v1') and r['external_receipt']=='not_verified' and r['activation']=='not_approved','invalid evidence checker output')
    require(all(type(r[k]) is int and 0<=r[k]<=limit for k,limit in counts.items()),'invalid evidence checker counts')
    require(1<=r['history_segments'] and 1<=r['audit_segments'] and r['exact_references']==r['registry_references'] and r['source_prefix_matches']==r['receipt_records'] and r['receipt_records']<=r['registry_references']<=3*r['receipt_records'] and r['exact_references']+r['unindexed_rows']<=r['audit_rows'] and r['historical_unknown_time']<=r['audit_rows'],'inconsistent evidence checker counts')

    if delivery:
        d=r['delivery']; bounded={'active_incidents':4096,'pending_uncertain':256,'pending_retried':256,'pending_expired_at_check':256,'retained_accepted':256,'retained_refused':256,'retained_expired':256,'retained_receiver_assertions':256,**{k:(1<<64)-1 for k in ('transport_accepted','terminal_refused','expired','receiver_assertions')}}
        require(isinstance(d,dict) and set(d)==set(bounded)|{'incident_configured','replay','receiver_persistence'} and type(d['incident_configured']) is bool and d['replay']=='prohibited' and d['receiver_persistence']=='not_independently_verified','invalid delivery admission')
        require(all(type(d[k]) is int and 0<=d[k]<=v for k,v in bounded.items()),'invalid delivery counts')
        require((d['incident_configured'] or d['active_incidents']==0) and d['pending_retried']<=d['pending_uncertain'] and d['pending_expired_at_check']<=d['pending_uncertain'] and d['retained_accepted']+d['retained_refused']+d['retained_expired']<=256 and d['retained_accepted']<=d['transport_accepted'] and d['retained_refused']<=d['terminal_refused'] and d['retained_expired']<=d['expired'] and d['retained_receiver_assertions']<=min(d['retained_accepted'],d['receiver_assertions']) and d['receiver_assertions']<=d['transport_accepted'],'inconsistent delivery counts')


def check_evidence_binary(binary,pin):
    require(exact_digest(pin),'independent checker SHA-256 required')
    trusted_path(binary)
    s=binary.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_mode&0o111 and not s.st_mode&0o6000 and 'security.capability' not in os.listxattr(binary,follow_symlinks=False),'unsafe evidence checker binary')
    validate_elf(binary)
    require(digest(binary)==pin,'checker SHA-256 mismatch')
    return (s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)


def run_evidence_checker(stage,binary,pin,uid,gid,delivery=False,retention=False,reclaim=False):
    # The backup parent remains root-private. Pass only a directory descriptor
    # to the pinned executable running as the non-root service identity. Only
    # a synthetic wrapper directory (not an inventory entry) changes mode/group.
    require(os.geteuid()==0 and uid!=0 and gid!=0,'non-root evidence verifier identity required')
    before=check_evidence_binary(binary,pin)
    leaf=stage/'image'/EVIDENCE_ROOT
    fd=os.open(leaf,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    st=os.fstat(fd)
    try:
        require(st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o700,'unsafe stage wrapper')
        os.fchown(fd,0,gid);os.fchmod(fd,0o750)
        r=subprocess.run([str(binary),'-plan-metadata-retention-dir' if reclaim else '-plan-evidence-retention-dir' if retention else '-verify-delivery-evidence-dir' if delivery else '-verify-evidence-dir',f'/proc/self/fd/{fd}'],pass_fds=(fd,),user=uid,group=gid,extra_groups=[],cwd='/',env={'PATH':'/usr/bin:/bin','LANG':'C'},stdin=subprocess.DEVNULL,capture_output=True,timeout=90)
        require(r.returncode==0 and len(r.stdout)<=(16384 if retention else 8192) and not r.stderr,'native evidence checker refused')
        result=json.loads(r.stdout)
        if retention: validate_retention_plan(result,reclaim=reclaim)
        else: validate_checker_result(result,delivery)
    finally:
        os.fchmod(fd,0o700);os.fchown(fd,st.st_uid,st.st_gid);os.close(fd)
    require(check_evidence_binary(binary,pin)==before,'checker identity changed')
    return result


def stage_evidence(backup,dest,uid,gid,expected,binary,checker_pin):
    require(exact_digest(expected),'independent manifest SHA-256 required')
    require(backup.parent==dest.parent,'stage must share maintenance directory')
    with locks(Path('/'),backup.parent,include_state=False):
        m=verify_evidence(backup,uid,expected)
        check_evidence_binary(binary,checker_pin)
        def recheck():
            require(verify_evidence(backup,uid,expected)==m,'backup changed')
        def prepare(stage):
            require(verify_evidence(stage,uid,expected)==m,'staged evidence differs')
            result=run_evidence_checker(stage,binary,checker_pin,uid,gid,m['schema']==3)
            require(verify_evidence(stage,uid,expected)==m,'checker changed evidence')
            create_restore_overlay(stage/'image',m,expected)
            write_json(stage/'admission.json',{'schema':1,'backup_manifest_sha256':expected,'checker_sha256':checker_pin,'result':result,'activation':'not_approved'})
        return snapshot(backup/'image',dest,m['entries'],recheck,manifest=m,verify_fn=lambda p:verify_evidence(p,uid,expected,True),prepare=prepare,publish=publish_evidence)


# R30: only a newly created private derivative is truncated. This is not a
# restore image, a live journal purge, or a secure media erasure operation.
RETENTION_REHEARSAL_ACK = 'ISOLATED_COPY_ONLY_NO_ACTIVATION'
RETENTION_REHEARSAL_REASONS = {'policy_not_explicitly_set','sealed_history_present','preservation_evidence_present','uncertain_audit_time','incident_or_delivery_evidence_present','empty_history','legal_hold','nonexpired_rows','protected_or_uncertain_rows','no_eligible_batches'}


def validate_retention_plan(r,*,reclaim=False):
    keys={'schema','policy_head','policy_days','as_of','cutoff','source_sha256','source_bytes','rows','batches','remove_bitmap','selection_sha256','removed_batches','removed_rows','removed_bytes','derived_sha256','eligible','held_rows','nonexpired_rows','protected_rows','reasons','activation','scope'}
    if reclaim:keys.add('active_segment')
    require(isinstance(r,dict) and set(r)==keys and r['schema']==('waf.retention.reclaim.v1' if reclaim else 'waf.retention.rehearsal.v1') and r['scope']==('offline_active_metadata_batches_only' if reclaim else 'isolated_unsealed_metadata_batches_only') and r['activation']=='not_approved','invalid retention plan')
    if reclaim:require(type(r['active_segment']) is int and 0<=r['active_segment']<=3,'invalid active segment')
    require(exact_digest(r['policy_head']) and exact_digest(r['source_sha256']) and type(r['policy_days']) is int and 7<=r['policy_days']<=3650,'invalid retention policy binding')
    require(type(r['source_bytes']) is int and 0<=r['source_bytes']<=32<<20 and type(r['rows']) is int and 0<=r['rows']<=50000,'invalid retention plan bounds')
    require(all(type(r[k]) is int and 0<=r[k]<=r['rows'] for k in ('held_rows','nonexpired_rows','protected_rows')),'invalid retention counts')
    require(all(isinstance(r[k],str) and len(r[k])<=40 for k in ('as_of','cutoff')),'invalid retention time')
    require(isinstance(r['reasons'],list) and all(isinstance(x,str) and x in RETENTION_REHEARSAL_REASONS for x in r['reasons']) and len(r['reasons'])==len(set(r['reasons'])),'invalid retention reasons')
    require(type(r['eligible']) is bool and r['eligible']==(not r['reasons']),'invalid retention decision')
    require(all(exact_digest(r[k]) for k in ('derived_sha256','selection_sha256')),'invalid derived digest')
    require(type(r['batches']) is int and 0<=r['batches']<=r['rows'] and type(r['removed_batches']) is int and 0<=r['removed_batches']<=r['batches'] and type(r['removed_rows']) is int and r['removed_batches']<=r['removed_rows']<=r['rows'] and type(r['removed_bytes']) is int and 0<=r['removed_bytes']<=r['source_bytes'],'invalid deletion counts')
    require(isinstance(r['remove_bitmap'],str) and len(r['remove_bitmap'])<=8336,'invalid deletion bitmap')
    try: bits=base64.b64decode(r['remove_bitmap'],validate=True)
    except (ValueError,TypeError): raise ValueError('invalid deletion bitmap')
    require(len(bits)==(r['batches']+7)//8 and base64.b64encode(bits).decode()==r['remove_bitmap'] and hashlib.sha256(bits).hexdigest()==r['selection_sha256'] and sum(x.bit_count() for x in bits)==r['removed_batches'] and (not bits or not r['batches']%8 or bits[-1]>>(r['batches']%8)==0),'invalid deletion selection')
    if r['eligible']:
        require(r['removed_batches']>0 and r['removed_rows']>0 and r['removed_bytes']>0 and r['policy_head']!='0'*64,'unsafe eligible retention decision')
    else:
        require(r['removed_batches']==r['removed_rows']==r['removed_bytes']==0 and r['derived_sha256']==r['source_sha256'],'denied plan selected deletion')


def evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin,*,reclaim=False):
    # Existing independently pinned backup and trusted non-root checker.
    # The checker uses the existing private wrapper descriptor; its permission
    # change is reverted and all manifest entries are verified again.
    require(exact_digest(pin),'independent manifest SHA-256 required')
    manifest=verify_evidence(backup,uid,pin)
    require(manifest['schema']==3,'delivery evidence required for retention rehearsal')
    result=run_evidence_checker(backup,binary,checker_pin,uid,gid,True,retention=True,reclaim=reclaim)
    require(verify_evidence(backup,uid,pin)==manifest,'retention evidence changed')
    if result['eligible']:
        rel=metadata_active_rel(result) if reclaim else EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY+'/events.jsonl'
        row=manifest['entries'][rel]
        require(result['source_sha256']==row['sha256'] and result['source_bytes']==row['size'],'retention plan source mismatch')
    return result,manifest


def evidence_retention_rehearse(backup,dest,uid,gid,pin,binary,checker_pin,head,source,selection,ticket,reason):
    require(backup.parent==dest.parent and backup!=dest and dest.name not in ('.','..'),'rehearsal destination must be a new sibling')
    private(dest.parent); require(not os.path.lexists(dest),'destination exists')
    require(exact_digest(head) and exact_digest(source) and exact_digest(selection) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',ticket) and raw_text(reason,240),'invalid rehearsal authorization')
    plan,manifest=evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin)
    require(plan['eligible'] and plan['policy_head']==head and plan['source_sha256']==source and plan['selection_sha256']==selection,'retention admission denied or stale')
    require(shutil.disk_usage(dest.parent).free>=plan['source_bytes']+(256<<20),'insufficient rehearsal headroom')
    stage=Path(tempfile.mkdtemp(prefix='.waf-retention-incomplete-',dir=dest.parent));syncdir(dest.parent)
    # Before deletion, persist explicit authority, exact source and planned result.
    intent={'schema':'waf.retention.rehearsal.intent.v1','backup_manifest_sha256':pin,'checker_sha256':checker_pin,'operator_uid':os.geteuid(),'ticket':ticket,'reason':reason,'plan':plan,'activation':'not_approved','scope':'isolated_copy_only'}
    write_json(stage/'intent.json',intent)
    rel=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY+'/events.jsonl';p=safe_path(backup/'image',rel)
    st=p.lstat();row=manifest['entries'][rel]
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_size==row['size'],'invalid retention source')
    # The only ftruncate target is the descriptor created exclusively here.
    # Never open the backup or live journal for writing. No path-based truncate.
    target=stage/'derived-events.jsonl'
    fd=os.open(target,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'r+b') as w:
        require(observed_file_bytes(p,st,w)==source,'retention source changed during copy')
        w.flush();os.fsync(w.fileno());syncdir(stage)
        fs=os.fstat(w.fileno());named=target.lstat()
        require(fs.st_nlink==1 and (fs.st_dev,fs.st_ino)==(named.st_dev,named.st_ino) and fs.st_size==plan['source_bytes'] and fs.st_uid==os.geteuid() and stat.S_IMODE(fs.st_mode)==0o600 and digest(target)==source,'derived file identity mismatch')
        require(verify_evidence(backup,uid,pin)==manifest,'backup changed before rehearsal')
        bits=base64.b64decode(plan['remove_bitmap'],validate=True)
        w.seek(0); write_at=0; read_bytes=0; removed_bytes=0
        original=hashlib.sha256();kept=hashlib.sha256()
        for i in range(plan['batches']):
            line=w.readline((32<<10)+1)
            require(0<len(line)<32<<10 and line.endswith(b'\n'),'invalid derivative batch')
            original.update(line);read_bytes+=len(line)
            if bits[i//8]&(1<<(i%8)):
                removed_bytes+=len(line)
            else:
                # Compact forward within the exclusively created scratch inode.
                # Write offset never advances beyond the already-read source.
                require(write_at+len(line)<=read_bytes,'invalid compaction offset')
                require(os.pwrite(w.fileno(),line,write_at)==len(line),'short derivative write')
                kept.update(line);write_at+=len(line)
        require(not w.read(1) and read_bytes==plan['source_bytes'] and removed_bytes==plan['removed_bytes'] and original.hexdigest()==source and kept.hexdigest()==plan['derived_sha256'] and write_at==read_bytes-removed_bytes,'derivative selection mismatch')
        os.ftruncate(w.fileno(),write_at);os.fsync(w.fileno())
        require(os.fstat(w.fileno()).st_size==write_at and (target.lstat().st_dev,target.lstat().st_ino)==(fs.st_dev,fs.st_ino),'derived file identity changed')
    syncdir(stage)
    require(digest(target)==plan['derived_sha256'] and verify_evidence(backup,uid,pin)==manifest,'rehearsal evidence mismatch')
    result={'schema':'waf.retention.rehearsal.result.v1','state':'ISOLATED_RETENTION_REHEARSED_NO_ACTIVATION','intent_sha256':digest(stage/'intent.json'),'backup_manifest_sha256':pin,'source_sha256':source,'derived_sha256':digest(target),'removed_rows':plan['removed_rows'],'removed_logical_bytes':plan['removed_bytes'],'retained_rows':plan['rows']-plan['removed_rows'],'retained_logical_bytes':plan['source_bytes']-plan['removed_bytes'],'selection_sha256':plan['selection_sha256'],'activation':'not_approved','production_deletion':'disabled','secure_erasure':'not_established'}
    write_json(stage/'result.json',result);publish_evidence(stage,dest);syncdir(dest.parent)
    require(private_json(dest/'result.json',8192)==result and digest(dest/'derived-events.jsonl')==result['derived_sha256'] and digest(dest/'intent.json')==result['intent_sha256'],'rehearsal readback mismatch')
    return result


# Raw Coraza evidence is deliberately separate from admitted schemas 2/3.
# Access records in logWrap are ring/history/syslog; journald and external
# sinks are not a local raw access-file authority. Never invent or take over one.
RAW_ROOT = 'var/log/waf'
RAW_BASE = 'audit.log'
RAW_SCOPE = 'fixed_local_coraza_raw_audit_bytes'
RAW_ACK = 'OFFLINE_RAW_PATH_CONFIRMED_ALL_WRITERS_AND_ROTATORS_FENCED'
RAW_FILE_LIMIT = 32 << 20
RAW_FILE_COUNT = 4
RAW_TOTAL_LIMIT = RAW_FILE_COUNT * RAW_FILE_LIMIT
RAW_NAME = re.compile(r'audit\.log(?:\.([1-3])(?:\.gz)?)?')


def raw_inventory(root,uid,gid):
    directory=safe_path(root,RAW_ROOT)
    require(uid!=0 and gid!=0,'non-root raw evidence identity required')
    def observe():
        ds=directory.lstat()
        require(stat.S_ISDIR(ds.st_mode) and ds.st_uid==uid and ds.st_gid==gid and stat.S_IMODE(ds.st_mode) in (0o700,0o750),'unsafe raw log directory')
        observations={RAW_ROOT:file_observation(ds)}; slots=set(); total=0
        for p in directory.iterdir():
            match=RAW_NAME.fullmatch(p.name)
            require(match is not None,'unexpected raw log namespace entry: '+p.name)
            slot=match.group(1) or '0'
            require(slot not in slots and len(slots)<RAW_FILE_COUNT,'duplicate or excessive raw log slot')
            slots.add(slot); st=p.lstat()
            require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==uid and st.st_gid==gid and stat.S_IMODE(st.st_mode) in (0o600,0o640) and st.st_size<=RAW_FILE_LIMIT,'unsafe or oversized raw log: '+p.name)
            total+=st.st_size; require(total<=RAW_TOTAL_LIMIT,'raw log total exceeds byte limit')
            observations[RAW_ROOT+'/'+p.name]=file_observation(st)
        require('0' in slots,'missing raw audit.log')
        return observations
    before=observe()
    entries=inventory(root,(RAW_ROOT,),allowed_paths=set(before),file_limit=RAW_FILE_LIMIT)
    require(set(entries)==set(before) and observe()==before,'raw log inventory changed during scan')
    require(sum(row.get('size',0) for row in entries.values())<=RAW_TOTAL_LIMIT,'raw inventory exceeds byte limit')
    # Refuse any unexpected/mutated metadata before publication, even if the
    # individual file reader observed a consistent but different file.
    for rel,row in entries.items():
        st=before[rel]
        require(row['uid']==st[4] and row['gid']==st[5] and row['mode']==stat.S_IMODE(st[2]) and row['mtime_ns']==st[7] and (row['kind']=='dir' if rel==RAW_ROOT else row['kind']=='file' and row['size']==st[6]),'raw inventory metadata changed')
    return entries


def raw_manifest(entries):
    return {'schema':4,'scope':RAW_SCOPE,'coverage':{'coraza_raw_audit':'fixed_local_paths_only','access':'not_captured_ring_history_syslog','journal_and_external_sinks':'not_captured','format_and_completeness':'not_verified','rotation':'operator_external_not_managed','physical_deletion':'disabled','activation':'not_approved'},'entries':entries}


def raw_inventory_view(entries):
    files=[{'path':rel,'bytes':row['size'],'sha256':row['sha256'],'kind':'opaque_gzip' if rel.endswith('.gz') else 'raw_bytes'} for rel,row in sorted(entries.items()) if row['kind']=='file']
    return {'schema':'waf-raw-inventory-v1','scope':RAW_SCOPE,'coverage':raw_manifest(entries)['coverage'],'files':files,'file_count':len(files),'total_bytes':sum(f['bytes'] for f in files),'file_limit_bytes':RAW_FILE_LIMIT,'total_limit_bytes':RAW_TOTAL_LIMIT,'file_count_limit':RAW_FILE_COUNT,'storage_reclamation':'disabled'}


def verify_raw(backup,uid,gid,expected=None):
    private(backup)
    require({p.name for p in backup.iterdir()}=={'image','manifest.json'},'unexpected raw backup entries')
    mp=backup/'manifest.json'; m=private_json(mp,1<<20)
    if expected is not None:
        require(exact_digest(expected) and digest(mp)==expected,'independent raw manifest SHA-256 mismatch')
    require(isinstance(m,dict) and type(m.get('schema')) is int and m['schema']==4,'unsupported raw manifest schema')
    image=backup/'image'; private(image)
    # Only the fixed leaf and its two ancestors may appear, no other image scope.
    for parent,child in ((image,'var'),(image/'var','log'),(image/'var/log','waf')):
        require(stat.S_ISDIR(parent.lstat().st_mode) and {p.name for p in parent.iterdir()}=={child},'unexpected raw image paths')
    actual=raw_inventory(image,uid,gid)
    canonical=(json.dumps(raw_manifest(actual),sort_keys=True,indent=2)+'\n').encode()
    require(m==raw_manifest(actual) and mp.read_bytes()==canonical,'raw evidence manifest mismatch')
    if expected is not None:
        require(hashlib.sha256(canonical).hexdigest()==expected,'independent raw manifest SHA-256 mismatch')
    return m


def backup_raw(root,dest,uid,gid,check_offline):
    check_offline()
    with locks(root,dest.parent,include_state=False):
        check_offline(); entries=raw_inventory(root,uid,gid)
        manifest=raw_manifest(entries)
        require(len(json.dumps(manifest,sort_keys=True,indent=2).encode())+1<=1<<20,'raw manifest exceeds byte limit')
        def recheck():
            check_offline(); require(raw_inventory(root,uid,gid)==entries,'raw evidence source changed during capture')
        return snapshot(root,dest,entries,recheck,manifest=manifest,verify_fn=lambda p:verify_raw(p,uid,gid),publish=publish_evidence)


# R24: explicit offline rotation only. No copytruncate, shift, compression,
# automatic scheduling, runtime reopen or overwrite of historical slots.
RAW_PENDING = '.waf-raw-rotation.pending'


def raw_rotation_plan(entries):
    base=entries[RAW_ROOT+'/'+RAW_BASE]
    occupied={int(RAW_NAME.fullmatch(Path(rel).name).group(1)) for rel in entries if rel!=RAW_ROOT and rel!=RAW_ROOT+'/'+RAW_BASE}
    # Preserve existing numbering, never shift/reuse gaps below the high-water
    # slot. The numbers are storage slots, not a trusted chronology.
    next_slot=max(occupied,default=0)+1
    reason='empty_active' if base['size']==0 else 'slots_exhausted' if next_slot>3 else 'backup_and_fence_required'
    return {'schema':'waf-raw-rotation-plan-v1','active_bytes':base['size'],'active_sha256':base['sha256'],
            'occupied_slots':sorted(occupied),'next_archive':RAW_BASE+'.'+str(next_slot) if next_slot<=3 else None,
            'rotation_candidate':reason=='backup_and_fence_required','reason':reason,
            'physical_deletion':'disabled','activation':'not_approved','writer_fence':'operator_required'}


def raw_visible_process_guard(uid,paths,proc=Path('/proc')):
    # Defense in depth, NOT a persistent fence: external processes can open a
    # file after inspection or live outside this PID namespace. Fail closed on
    # denied inspection rather than silently treating invisible FDs as safe.
    identities={(st.st_dev,st.st_ino) for st in (p.lstat() for p in paths)}
    scanned=0
    for pid in proc.iterdir():
        if not pid.name.isdecimal(): continue
        try:
            status=(pid/'status').read_text()
            uids=re.search(r'^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s*$',status,re.M)
            require(uids is not None,'cannot inspect process identity: '+pid.name)
            require(uid not in map(int,uids.groups()),'service UID process still visible: '+pid.name)
            for fd in (pid/'fd').iterdir():
                scanned+=1; require(scanned<=1000000,'raw writer FD inspection limit exceeded')
                try: st=fd.stat()
                except (FileNotFoundError,ProcessLookupError): continue
                require((st.st_dev,st.st_ino) not in identities,'raw log open by visible process: '+pid.name)
        except (FileNotFoundError,ProcessLookupError):
            # Process exited. A descriptor disappearing is also harmless.
            continue
    return 'visible_process_scan_clear_not_a_fence'


def raw_exchange(a,b):
    fn=getattr(ctypes.CDLL(None,use_errno=True),'renameat2',None)
    require(fn is not None,'atomic raw exchange unavailable')
    fn.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_int,ctypes.c_char_p,ctypes.c_uint]; fn.restype=ctypes.c_int
    if fn(-100,os.fsencode(a),-100,os.fsencode(b),2)!=0:
        err=ctypes.get_errno(); raise OSError(err,os.strerror(err),str(a))


# R31: explicit root maintenance only, disabled without a one-shot approval.
# The original pinned backup is never altered. Only the active unsealed
# metadata journal is replaced, and only its retired inode is unlinked.
METADATA_HOLD = 'events.retention.hold'
METADATA_PENDING = 'events.retention.pending'
METADATA_PREFIX = 'metadata-retention-'
METADATA_APPROVAL = 'metadata-retention.approval.json'
METADATA_ACK = 'OFFLINE_FIXED_METADATA_PATHS_APPROVED_ALL_WRITERS_FENCED'
METADATA_SCOPE = 'offline_active_metadata_batches_only'


def metadata_active_rel(plan):
    i=plan['active_segment']
    require(type(i) is int and 0<=i<=3,'invalid active segment')
    return EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY+('/events.jsonl' if i==0 else f'/events.{i:04d}.jsonl')


def metadata_binding(plan,pin,checker_pin):
    return {'schema':'waf.metadata.retention.approval.v1','enabled':True,
            'scope':METADATA_SCOPE,'backup_manifest_sha256':pin,'checker_sha256':checker_pin,
            **{k:plan[k] for k in ('policy_head','source_sha256','selection_sha256','derived_sha256','active_segment')},
            'activation':'not_approved'}


def metadata_approval(home,plan,pin,checker_pin):
    path=home/METADATA_APPROVAL
    require(raw_exists(path),'metadata TTL disabled: explicit approval absent')
    obj=raw_receipt_json(path)
    expected=metadata_binding(plan,pin,checker_pin)
    require(set(obj)==set(expected)|{'ticket','reason'} and obj['enabled'] is True and all(obj[k]==v for k,v in expected.items()) and type(obj['active_segment']) is int,'metadata TTL disabled or stale approval')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',obj['ticket']) and raw_text(obj['reason'],240),'invalid metadata TTL approval')
    return obj


def metadata_same_plan(a,b):
    # Time can advance, but never broaden a previously approved selection.
    return {k:v for k,v in a.items() if k not in ('as_of','cutoff')}=={k:v for k,v in b.items() if k not in ('as_of','cutoff')}


def metadata_identity(path):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1,'unsafe metadata journal identity')
    return [s.st_dev,s.st_ino]


def metadata_row(path):
    s=path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_size<=32<<20,'unsafe metadata journal')
    return dict(kind='file',mode=stat.S_IMODE(s.st_mode),uid=s.st_uid,gid=s.st_gid,mtime_ns=s.st_mtime_ns,
                xattrs={k:base64.b64encode(os.getxattr(path,k,follow_symlinks=False)).decode() for k in sorted(os.listxattr(path,follow_symlinks=False))},size=s.st_size,sha256=observed_file_bytes(path,s))


def metadata_receipt_result(intent,prepared,published):
    p=intent['plan']
    return {'schema':'waf.metadata.retention.result.v1','state':'METADATA_RECLAIMED_OFFLINE_NO_ACTIVATION',
            'intent_sha256':metadata_json_sha(intent),'prepared_sha256':metadata_json_sha(prepared),'published_sha256':metadata_json_sha(published),
            'backup_manifest_sha256':intent['approval']['backup_manifest_sha256'],'policy_head':p['policy_head'],
            'active_segment':p['active_segment'],'source_sha256':p['source_sha256'],'derived_sha256':p['derived_sha256'],
            'removed_rows':p['removed_rows'],'removed_logical_bytes':p['removed_bytes'],'retained_rows':p['rows']-p['removed_rows'],
            'retained_logical_bytes':p['source_bytes']-p['removed_bytes'],'retired_inode_unlinked':True,
            'activation':'not_approved','secure_erasure':'not_established'}


def metadata_json_sha(obj):
    return hashlib.sha256((json.dumps(obj,sort_keys=True,indent=2)+'\n').encode()).hexdigest()


def metadata_publication(intent,prepared):
    return {'schema':'waf.metadata.retention.published.v1','intent_sha256':metadata_json_sha(intent),'prepared_sha256':metadata_json_sha(prepared),'activation':'not_approved'}


def metadata_read_receipt(receipt):
    pin=receipt.name.removeprefix(METADATA_PREFIX)
    require(receipt.name==METADATA_PREFIX+pin and exact_digest(pin),'invalid metadata receipt name')
    private(receipt)
    names=set()
    for p in receipt.iterdir():
        require(p.name in ('intent.json','prepared.json','published.json','result.json'),'unexpected metadata receipt entry');names.add(p.name)
    require('intent.json' in names and names<={'intent.json','prepared.json','published.json','result.json'},'metadata retention intent incomplete; HOLD')
    intent=raw_receipt_json(receipt/'intent.json'); plan=intent['plan']; approval=intent['approval']
    require(set(intent)=={'schema','approval','plan','backup','original_identity'} and intent['schema']=='waf.metadata.retention.intent.v1','invalid metadata retention intent')
    validate_retention_plan(plan,reclaim=True)
    expected=metadata_binding(plan,pin,approval['checker_sha256'])
    require(exact_digest(approval['checker_sha256']) and set(approval)==set(expected)|{'ticket','reason'} and approval['enabled'] is True and type(approval['active_segment']) is int and all(approval[k]==v for k,v in expected.items()) and plan['eligible'],'invalid historical metadata approval')
    require(re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',approval['ticket']) and raw_text(approval['reason'],240),'invalid historical metadata authorization')
    require(isinstance(intent['backup'],str) and intent['backup'] not in ('','.','..') and Path(intent['backup']).name==intent['backup'],'invalid metadata backup name')
    def valid_id(x):return isinstance(x,list) and len(x)==2 and all(type(n) is int and n>=0 for n in x) and x[1]>0
    require(valid_id(intent['original_identity']),'invalid original identity')
    prepared=None;published=None;result=None
    if 'prepared.json' in names:
        prepared=raw_receipt_json(receipt/'prepared.json')
        require(set(prepared)=={'schema','intent_sha256','successor_identity'} and prepared['schema']=='waf.metadata.retention.prepared.v1' and prepared['intent_sha256']==metadata_json_sha(intent) and valid_id(prepared['successor_identity']) and prepared['successor_identity'][0]==intent['original_identity'][0] and prepared['successor_identity']!=intent['original_identity'],'invalid metadata successor')
    if 'published.json' in names:
        require(prepared is not None,'metadata publication without prepared identity')
        published=raw_receipt_json(receipt/'published.json');require(published==metadata_publication(intent,prepared),'invalid metadata publication proof')
    if 'result.json' in names:
        require(published is not None,'metadata result without publication')
        result=raw_receipt_json(receipt/'result.json');require(result==metadata_receipt_result(intent,prepared,published) and result['retired_inode_unlinked'] is True,'invalid metadata retention result')
    return intent,prepared,published,result


def metadata_receipt_holds(home):
    private(home); holds=[]
    for count,p in enumerate(home.iterdir(),1):
        require(count<=RAW_HOME_ENTRY_LIMIT,'maintenance inventory exceeds guard limit')
        if not p.name.startswith(METADATA_PREFIX):continue
        if metadata_read_receipt(p)[3] is None:holds.append(p.name)
    return sorted(holds)


def metadata_inventory_matches(root,uid,manifest,rel,desired,internal=False):
    actual=evidence_inventory(root,uid,True,reclaim_internal=internal)
    expected={k:dict(v) for k,v in manifest['entries'].items()};expected[rel]=desired
    # The intentional creation/exchange/removal changes directory mtime only.
    if internal:
        hist=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
        expected[hist]['mtime_ns']=actual[hist]['mtime_ns']
    require(actual==expected,'metadata source differs from independently pinned backup')


def metadata_plan(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard=raw_visible_process_guard):
    home=backup.parent;private(home);check_offline()
    with evidence_locks(root,home,uid,True) as check_locks:
        require(not metadata_receipt_holds(home) and not raw_receipt_holds(home) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'prior maintenance HOLD')
        plan,manifest=evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin,reclaim=True)
        rel=metadata_active_rel(plan);row=manifest['entries'][rel]
        metadata_inventory_matches(root,uid,manifest,rel,row)
        guard(uid,[safe_path(root,rel)]);check_offline();check_locks()
        metadata_inventory_matches(root,uid,manifest,rel,row)
        return {'plan':plan,'approval_template':metadata_binding(plan,pin,checker_pin),'default':'disabled_without_exact_approval','activation':'not_approved'}


def metadata_create_successor(backup,rel,target,plan,row):
    src=safe_path(backup/'image',rel);st=src.lstat();bits=base64.b64decode(plan['remove_bitmap'],validate=True)
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as out:
        readfd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(readfd,'rb') as inp:
            require(file_observation(os.fstat(inp.fileno()))==file_observation(st),'backup journal identity changed')
            original=hashlib.sha256();kept=hashlib.sha256();total=removed=0
            for i in range(plan['batches']):
                line=inp.readline((32<<10)+1);require(0<len(line)<32<<10 and line.endswith(b'\n'),'invalid metadata batch')
                original.update(line);total+=len(line)
                if bits[i//8]&(1<<(i%8)):removed+=len(line)
                else:out.write(line);kept.update(line)
            require(not inp.read(1) and file_observation(os.fstat(inp.fileno()))==file_observation(st)==file_observation(src.lstat()),'backup journal changed')
            require(total==plan['source_bytes'] and removed==plan['removed_bytes'] and original.hexdigest()==plan['source_sha256'] and kept.hexdigest()==plan['derived_sha256'],'metadata selection changed')
        out.flush();metadata(target,row);os.fsync(out.fileno())
        require(metadata_identity(target)==[os.fstat(out.fileno()).st_dev,os.fstat(out.fileno()).st_ino],'successor identity changed')
    syncdir(target.parent)
    require(metadata_row(target)==row,'successor readback mismatch')


def metadata_reclaim(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard=raw_visible_process_guard,*,recover=False):
    home=backup.parent;private(home);require(os.geteuid()==0 and uid>0 and gid>0,'root maintenance and nonroot service identity required')
    require(raw_exists(home/METADATA_APPROVAL),'metadata TTL disabled: explicit approval absent')
    check_offline()
    with evidence_locks(root,home,uid,True) as check_locks:
        return _metadata_reclaim_locked(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard,check_locks,recover=recover)


def _metadata_reclaim_locked(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard,check_locks,*,recover=False,approval_for=metadata_approval,plan_manifest=None,reserve_bytes=256<<20):
    home=backup.parent
    check_offline();require(not raw_receipt_holds(home) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'raw rotation HOLD')
    receipt=home/(METADATA_PREFIX+pin);require(exact_digest(pin),'invalid backup pin')
    holds=metadata_receipt_holds(home)
    require(not any(h!=receipt.name for h in holds),'other metadata retention HOLD')
    plan,manifest=plan_manifest if plan_manifest is not None else evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin,reclaim=True)
    require(plan['eligible'],'metadata retention admission denied')
    approval=approval_for(home,plan,pin,checker_pin)
    rel=metadata_active_rel(plan);active=safe_path(root,rel);directory=active.parent;hold=directory/METADATA_HOLD;pending=directory/METADATA_PENDING
    original=manifest['entries'][rel];desired=dict(original,size=plan['source_bytes']-plan['removed_bytes'],sha256=plan['derived_sha256'])
    if not recover:
        require(not holds and not raw_exists(receipt) and not raw_exists(hold) and not raw_exists(pending),'prior metadata transaction; recovery required')
        metadata_inventory_matches(root,uid,manifest,rel,original);guard(uid,[active]);check_offline();check_locks()
        require(shutil.disk_usage(directory).free>=desired['size']+reserve_bytes,'insufficient metadata replacement headroom')
        metadata_inventory_matches(root,uid,manifest,rel,original)
        intent={'schema':'waf.metadata.retention.intent.v1','approval':approval,'plan':plan,'backup':backup.name,'original_identity':metadata_identity(active)}
        receipt.mkdir(mode=0o700);syncdir(home);raw_write_receipt(receipt/'intent.json',intent)
        write_json(hold,{'schema':1,'intent_sha256':metadata_json_sha(intent),'activation':'not_approved'})
        metadata_create_successor(backup,rel,pending,plan,desired)
        prepared={'schema':'waf.metadata.retention.prepared.v1','intent_sha256':metadata_json_sha(intent),'successor_identity':metadata_identity(pending)}
        raw_write_receipt(receipt/'prepared.json',prepared);published=result=None
    else:
        intent,prepared,published,result=metadata_read_receipt(receipt)
        require(prepared is not None and intent['approval']==approval and intent['backup']==backup.name and metadata_same_plan(intent['plan'],plan),'metadata recovery identity or selection changed')
    def validate_hold():
        require(raw_receipt_json(hold)=={'schema':1,'intent_sha256':metadata_json_sha(intent),'activation':'not_approved'},'metadata HOLD missing or changed')
    def exact(path,ident,row):return raw_exists(path) and metadata_identity(path)==ident and metadata_row(path)==row
    def recheck(want):
        validate_hold();check_offline();check_locks();require(verify_evidence(backup,uid,pin)==manifest,'backup changed')
        require(approval_for(home,plan,pin,checker_pin)==approval,'metadata approval changed')
        metadata_inventory_matches(root,uid,manifest,rel,want,True)
    oldid=intent['original_identity'];newid=prepared['successor_identity']
    # Recovery only advances from positively observed exact identities. A
    # missing HOLD after completed commit is already-complete, never replay.
    if result is not None and not raw_exists(hold):
        require(not raw_exists(pending) and exact(active,newid,desired),'completed metadata receipt differs; review required')
        metadata_inventory_matches(root,uid,manifest,rel,desired,True);return result
    validate_hold()
    if exact(active,oldid,original) and exact(pending,newid,desired):
        require(published is None and result is None,'metadata publication conflicts with prepared state')
        recheck(original);guard(uid,[active,pending]);recheck(original)
        require(exact(active,oldid,original) and exact(pending,newid,desired),'metadata prepared state changed')
        raw_exchange(active,pending);syncdir(directory)
    require(exact(active,newid,desired),'metadata active successor not exact; HOLD')
    recheck(desired)
    if raw_exists(pending):
        require(result is None and exact(pending,oldid,original),'retired metadata identity changed; HOLD')
        if published is None:
            published=metadata_publication(intent,prepared);raw_write_receipt(receipt/'published.json',published)
        require(published==metadata_publication(intent,prepared),'invalid metadata publication')
        guard(uid,[active,pending]);check_offline();check_locks();recheck(desired)
        require(exact(active,newid,desired) and exact(pending,oldid,original),'metadata retirement changed')
        # Only this exact retired inode is removed. No in-place writes to
        # the original journal, no sealed/archive or backup deletion.
        pending.unlink();syncdir(directory)
    else:require(published is not None,'retired metadata disappeared before publication proof; HOLD')
    syncdir(directory)
    recheck(desired);require(not raw_exists(pending) and exact(active,newid,desired),'metadata final state changed')
    expected=metadata_receipt_result(intent,prepared,published)
    if result is None:raw_write_receipt(receipt/'result.json',expected)
    require(metadata_read_receipt(receipt)[3]==expected,'metadata result readback mismatch')
    recheck(desired);validate_hold();hold.unlink();syncdir(directory)
    metadata_inventory_matches(root,uid,manifest,rel,desired,True);check_locks()
    return expected


# R32: recurring approval is separate from the R31 exact one-shot approval.
# A caller's maintenance scheduler provides a fresh independently pinned Schema 3
# backup each due invocation. No unit installation, service control or live TTL.
SCHEDULE_APPROVAL = 'metadata-schedule.approval.json'
SCHEDULE_AUDIT = 'metadata-schedule-audit'
SCHEDULE_INPUT = 'metadata-schedule.input.json'
SCHEDULE_SCHEMA = 'waf.metadata.schedule.approval.v1'
SCHEDULE_MAX_POLICIES = 16
SCHEDULE_MAX_ATTEMPTS = 256
SCHEDULE_TERMINAL = ('RECLAIMED','RECOVERED','NO_ELIGIBLE','POLICY_BLOCKED','CAPACITY_BLOCKED','REFUSED_OFFLINE','REFUSED_ADMISSION','REFUSED_FENCE','REFUSED_TRANSACTION')


def schedule_now():
    return int(time.time())


def schedule_validate(obj):
    keys={'schema','enabled','scope','policy_head','checker_sha256','starts_at','expires_at','interval_seconds','max_runs','max_rows_per_run','max_bytes_per_run','reserve_bytes','ticket','reason','activation'}
    require(isinstance(obj,dict) and set(obj)==keys and obj['schema']==SCHEDULE_SCHEMA and obj['enabled'] is True and obj['scope']==METADATA_SCOPE and obj['activation']=='not_approved','invalid or disabled recurring approval')
    require(exact_digest(obj['policy_head']) and obj['policy_head']!='0'*64 and exact_digest(obj['checker_sha256']),'invalid schedule policy or checker binding')
    for k,lo,hi in (('starts_at',1,2**53-1),('expires_at',1,2**53-1),('interval_seconds',3600,30*86400),('max_runs',1,90),('max_rows_per_run',1,50000),('max_bytes_per_run',1,32<<20),('reserve_bytes',256<<20,1<<40)):
        require(type(obj[k]) is int and lo<=obj[k]<=hi,'invalid schedule bound: '+k)
    require(0<obj['expires_at']-obj['starts_at']<=90*86400 and obj['interval_seconds']<=obj['expires_at']-obj['starts_at'],'invalid schedule validity window')
    require(isinstance(obj['ticket'],str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,63}',obj['ticket']) and raw_text(obj['reason'],240),'invalid schedule authorization')
    return obj


def schedule_current(home,pin,checker_pin):
    require(exact_digest(pin) and raw_exists(home/SCHEDULE_APPROVAL),'scheduled TTL disabled: recurring approval absent or unpinned')
    require(not raw_exists(home/METADATA_APPROVAL),'one-shot approval present; scheduled mode refused')
    obj=schedule_validate(raw_receipt_json(home/SCHEDULE_APPROVAL))
    require(metadata_json_sha(obj)==pin and obj['checker_sha256']==checker_pin,'schedule approval or checker changed')
    return obj


def schedule_time_allowed(policy,now):
    return policy['starts_at']<=now<policy['expires_at']


def schedule_exact_approval(policy,plan,pin,checker_pin):
    require(plan['eligible'] and plan['policy_head']==policy['policy_head'] and checker_pin==policy['checker_sha256'],'scheduled policy binding changed')
    require(0<plan['removed_rows']<=policy['max_rows_per_run'] and 0<plan['removed_bytes']<=policy['max_bytes_per_run'],'scheduled removal exceeds approved bounds')
    return dict(metadata_binding(plan,pin,checker_pin),ticket=policy['ticket'],reason=policy['reason'])


def schedule_capacity_view(root,plan,reserve):
    # Observed active capacity only; never extrapolate to sealed or external data.
    free=shutil.disk_usage(safe_path(root,metadata_active_rel(plan)).parent).free
    return schedule_capacity_evidence(plan,reserve,free)


def schedule_capacity_evidence(plan,reserve,free):
    # Validate recorded observations without trusting them as current free space.
    require(type(free) is int and free>=0,'invalid capacity observation')
    desired=plan['source_bytes']-plan['removed_bytes']
    blocked=free<desired+reserve
    full=plan['active_segment']==3 and (plan['rows']>=50000 or plan['source_bytes']>=32<<20)
    return {'schema':'waf.metadata.capacity.v1','active_segment':plan['active_segment'],'active_rows':plan['rows'],'active_logical_bytes':plan['source_bytes'],
            'row_limit':50000,'byte_limit':32<<20,'held_rows':plan['held_rows'],'protected_rows':plan['protected_rows'],'nonexpired_rows':plan['nonexpired_rows'],
            'eligible_removed_rows':plan['removed_rows'],'eligible_removed_logical_bytes':plan['removed_bytes'],'reasons':plan['reasons'],
            'observed_free_bytes':free,'required_free_bytes':desired+reserve,'replacement_headroom_blocked':blocked,'last_slot_at_limit':full,
            'status':'CAPACITY_BLOCKED' if blocked or (full and not plan['eligible']) else 'OBSERVED',
            'protected_policy':'never_evict_protected_or_sealed','net_space_recovery':'not_established','activation':'not_approved'}


def metadata_capacity(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard=raw_visible_process_guard):
    view=metadata_plan(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard)
    return schedule_capacity_view(root,view['plan'],256<<20)


def schedule_result(attempt,decision,status,transaction=None):
    return {'schema':'waf.metadata.schedule.result.v1','attempt_sha256':metadata_json_sha(attempt),
            'decision_sha256':metadata_json_sha(decision) if decision is not None else None,'status':status,
            'transaction_result_sha256':metadata_json_sha(transaction) if transaction is not None else None,'activation':'not_approved'}


def schedule_receipt(home,attempt,decision,policy):
    require(decision is not None,'missing scheduled decision')
    intent,_,_,result=metadata_read_receipt(home/(METADATA_PREFIX+attempt['backup_manifest_sha256']))
    plan=decision['plan']; approval=schedule_exact_approval(policy,plan,attempt['backup_manifest_sha256'],policy['checker_sha256'])
    require(result is not None and intent['backup']==attempt['backup'] and intent['approval']==approval and metadata_same_plan(intent['plan'],plan),'scheduled transaction receipt differs')
    return result


def schedule_read_run(home,run,policy,pin,number,previous,last):
    private(run);names={p.name for p in run.iterdir()}
    require(names<={'attempt.json','decision.json','result.json'} and 'attempt.json' in names,'incomplete or unknown scheduled audit; review required')
    a=raw_receipt_json(run/'attempt.json')
    require(set(a)=={'schema','schedule_sha256','run','started_at','backup','backup_manifest_sha256','previous_result_sha256','activation'} and a['schema']=='waf.metadata.schedule.attempt.v1' and a['schedule_sha256']==pin and type(a['run']) is int and a['run']==number and a['previous_result_sha256']==previous and a['activation']=='not_approved','invalid schedule attempt chain')
    require(type(a['started_at']) is int and schedule_time_allowed(policy,a['started_at']) and (last is None or a['started_at']>=last+policy['interval_seconds']) and number<=policy['max_runs'],'invalid historical schedule time or quota')
    require(exact_digest(a['backup_manifest_sha256']) and isinstance(a['backup'],str) and a['backup'] not in ('','.','..') and Path(a['backup']).name==a['backup'],'invalid scheduled backup binding')
    d=raw_receipt_json(run/'decision.json') if 'decision.json' in names else None
    if d is not None:
        require(set(d)=={'schema','attempt_sha256','plan','capacity'} and d['schema']=='waf.metadata.schedule.decision.v1' and d['attempt_sha256']==metadata_json_sha(a),'invalid scheduled decision')
        validate_retention_plan(d['plan'],reclaim=True)
        cap=d['capacity']
        require(isinstance(cap,dict) and 'observed_free_bytes' in cap,'invalid capacity evidence')
        expected=schedule_capacity_evidence(d['plan'],policy['reserve_bytes'],cap['observed_free_bytes'])
        require(metadata_json_sha(cap)==metadata_json_sha(expected),'inconsistent scheduled capacity evidence')
    r=raw_receipt_json(run/'result.json') if 'result.json' in names else None
    if r is not None:
        status=r.get('status');require(status in SCHEDULE_TERMINAL,'invalid scheduled result status')
        success=status in ('RECLAIMED','RECOVERED')
        # A refusal/no-op must never conceal an existing transaction, even a
        # partially written or malformed one. Preserve both records for review.
        require(success or not raw_exists(home/(METADATA_PREFIX+a['backup_manifest_sha256'])),'scheduled refusal conflicts with transaction receipt')
        tx=schedule_receipt(home,a,d,policy) if success else None
        require(r==schedule_result(a,d,status,tx),'invalid scheduled result binding')
        if status in ('NO_ELIGIBLE','CAPACITY_BLOCKED','POLICY_BLOCKED','RECLAIMED','RECOVERED'):
            require(d is not None,'missing scheduled terminal decision')
            plan=d['plan'];cap=d['capacity']
            policy_matches=plan['policy_head']==policy['policy_head']
            within_bounds=plan['removed_rows']<=policy['max_rows_per_run'] and plan['removed_bytes']<=policy['max_bytes_per_run']
            capacity_ok=cap['status']!='CAPACITY_BLOCKED'
            expected_status=('POLICY_BLOCKED' if not policy_matches else 'CAPACITY_BLOCKED' if not capacity_ok else 'NO_ELIGIBLE' if not plan['eligible'] else 'POLICY_BLOCKED' if not within_bounds else 'RECLAIMED')
            require(expected_status==('RECLAIMED' if success else status),'scheduled result contradicts decision')
        if status in ('REFUSED_OFFLINE','REFUSED_ADMISSION'):require(d is None,'unexpected decision for early refusal')
    return a,d,r


def schedule_history(home):
    base=home/SCHEDULE_AUDIT
    if not raw_exists(base):return {},0,set(),[]
    private(base);policies={};total=0;backups=set();pending=[]
    for directory in sorted(base.iterdir()):
        require(len(policies)<SCHEDULE_MAX_POLICIES and exact_digest(directory.name),'scheduled audit policy capacity or unknown entry')
        private(directory);p=schedule_validate(raw_receipt_json(directory/'approval.json'));pin=directory.name
        require(metadata_json_sha(p)==pin,'historical schedule approval changed')
        runs=sorted(x for x in directory.iterdir() if x.name!='approval.json');previous=last=None
        require(len(runs)<=p['max_runs'],'schedule audit exceeds approved run quota')
        for i,run in enumerate(runs,1):
            total+=1;require(total<=SCHEDULE_MAX_ATTEMPTS and run.name==f'run-{i:04d}','schedule audit capacity or sequence mismatch')
            a,d,r=schedule_read_run(home,run,p,pin,i,previous,last)
            require(a['backup_manifest_sha256'] not in backups,'scheduled backup pin reused');backups.add(a['backup_manifest_sha256'])
            last=a['started_at']
            if r is None:
                require(i==len(runs),'run after unresolved scheduled audit');pending.append((pin,i))
            previous=metadata_json_sha(r) if r is not None else None
        policies[pin]=(p,len(runs),last,previous)
    return policies,total,backups,pending


def metadata_scheduled_run(root,backup,uid,gid,pin,binary,checker_pin,check_offline,schedule_pin,guard=raw_visible_process_guard,*,expected_input=None):
    home=backup.parent;private(home);require(os.geteuid()==0 and uid>0 and gid>0,'root maintenance and nonroot service identity required')
    require(backup.name not in ('','.','..') and exact_digest(pin) and exact_digest(checker_pin),'independent backup/checker pin required')
    # Invalid/disabled policy creates no audit and no transaction. Due attempts
    # use the SAME exclusive maintenance + evidence locks as R31, not a new lock.
    policy=schedule_current(home,schedule_pin,checker_pin)
    with evidence_locks(root,home,uid,True) as check_locks:
        require(schedule_current(home,schedule_pin,checker_pin)==policy,'schedule changed')
        def check_input():
            if expected_input is not None:
                require(metadata_json_sha(schedule_input(raw_receipt_json(home/SCHEDULE_INPUT)))==expected_input,'scheduled input changed')
        check_input()
        histories,total,backups,pending=schedule_history(home)
        require(not pending,'unresolved scheduled audit; explicit review required')
        now=schedule_now();_,count,last,previous=histories.get(schedule_pin,(policy,0,None,None))
        def skip(status):return {'status':status,'activation':'not_approved'}
        if not schedule_time_allowed(policy,now):return skip('OUTSIDE_APPROVED_WINDOW')
        if count>=policy['max_runs']:return skip('RUN_QUOTA_EXHAUSTED')
        if last is not None and now<last:return skip('CLOCK_ROLLBACK')
        # Also fence rollback across approval rotations, not merely within one.
        if any(h[2] is not None and now<h[2] for h in histories.values()):return skip('CLOCK_ROLLBACK')
        if last is not None and now-last<policy['interval_seconds']:return skip('NOT_DUE')
        require(total<SCHEDULE_MAX_ATTEMPTS and (schedule_pin in histories or len(histories)<SCHEDULE_MAX_POLICIES),'scheduled audit capacity exhausted; preserve evidence')
        require(pin not in backups and not raw_exists(home/(METADATA_PREFIX+pin)),'fresh independently pinned backup required')
        require(not metadata_receipt_holds(home) and not raw_receipt_holds(home),'prior maintenance HOLD')
        base=home/SCHEDULE_AUDIT;directory=base/schedule_pin
        if not raw_exists(base):base.mkdir(mode=0o700);syncdir(home)
        if not raw_exists(directory):directory.mkdir(mode=0o700);syncdir(base);raw_write_receipt(directory/'approval.json',policy)
        run=directory/f'run-{count+1:04d}';run.mkdir(mode=0o700);syncdir(directory)
        attempt={'schema':'waf.metadata.schedule.attempt.v1','schedule_sha256':schedule_pin,'run':count+1,'started_at':now,'backup':backup.name,'backup_manifest_sha256':pin,'previous_result_sha256':previous,'activation':'not_approved'}
        raw_write_receipt(run/'attempt.json',attempt);decision=None
        def finish(status,transaction=None):
            result=schedule_result(attempt,decision,status,transaction);raw_write_receipt(run/'result.json',result)
            schedule_read_run(home,run,policy,schedule_pin,count+1,previous,last)
            return dict(result,capacity=decision['capacity'] if decision else None,transaction=transaction)
        phase='REFUSED_OFFLINE'
        try:
            check_offline();check_locks()
            require(not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'raw rotation HOLD')
            phase='REFUSED_ADMISSION'
            plan,manifest=evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin,reclaim=True)
            rel=metadata_active_rel(plan);original=manifest['entries'][rel]
            require(plan['source_sha256']==original['sha256'] and plan['source_bytes']==original['size'],'scheduled plan source differs')
            phase='REFUSED_FENCE'
            metadata_inventory_matches(root,uid,manifest,rel,original);guard(uid,[safe_path(root,rel)]);check_offline();check_locks()
            metadata_inventory_matches(root,uid,manifest,rel,original)
            capacity=schedule_capacity_view(root,plan,policy['reserve_bytes'])
            decision={'schema':'waf.metadata.schedule.decision.v1','attempt_sha256':metadata_json_sha(attempt),'plan':plan,'capacity':capacity}
            raw_write_receipt(run/'decision.json',decision)
            if plan['policy_head']!=policy['policy_head']:return finish('POLICY_BLOCKED')
            if capacity['status']=='CAPACITY_BLOCKED':return finish('CAPACITY_BLOCKED')
            if not plan['eligible']:return finish('NO_ELIGIBLE')
            if plan['removed_rows']>policy['max_rows_per_run'] or plan['removed_bytes']>policy['max_bytes_per_run']:return finish('POLICY_BLOCKED')
            def approve(h,p,b,c):
                check_input();cur=schedule_current(h,schedule_pin,c);current_time=schedule_now()
                require(cur==policy and current_time>=now and schedule_time_allowed(cur,current_time),'schedule expired, revoked or clock moved backwards')
                require(b==pin and metadata_same_plan(p,plan) and raw_receipt_json(run/'attempt.json')==attempt and raw_receipt_json(run/'decision.json')==decision and not raw_exists(run/'result.json'),'scheduled attempt or plan changed')
                require(shutil.disk_usage(safe_path(root,rel).parent).free>=cur['reserve_bytes'],'scheduled capacity reserve no longer available')
                return schedule_exact_approval(cur,p,b,c)
            phase='REFUSED_TRANSACTION'
            tx=_metadata_reclaim_locked(root,backup,uid,gid,pin,binary,checker_pin,check_offline,guard,check_locks,approval_for=approve,plan_manifest=(plan,manifest),reserve_bytes=policy['reserve_bytes'])
        except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):
            # No error text from checker, logs or filesystem is emitted. Never
            # finalize uncertainty after a transaction begins; R31 HOLD wins.
            hist=safe_path(root,EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY)
            if raw_exists(home/(METADATA_PREFIX+pin)) or any(raw_exists(hist/n) for n in (METADATA_HOLD,METADATA_PENDING)) or (decision is not None and not raw_exists(run/'decision.json')):
                return skip('HOLD')
            # A torn decision/result cannot be declared a clean refusal.
            if raw_exists(run/'result.json'):return skip('HOLD')
            if decision is not None and raw_receipt_json(run/'decision.json')!=decision:return skip('HOLD')
            return finish(phase)
        return finish('RECLAIMED',tx)


def schedule_input(obj):
    require(isinstance(obj,dict) and set(obj)=={'schema','backup','manifest_sha256','checker_sha256','schedule_sha256','ack'} and obj['schema']=='waf.metadata.schedule.input.v1' and obj['ack']==METADATA_ACK,'invalid scheduled input')
    require(isinstance(obj['backup'],str) and obj['backup'] not in ('','.','..') and Path(obj['backup']).name==obj['backup'] and all(exact_digest(obj[k]) for k in ('manifest_sha256','checker_sha256','schedule_sha256')),'invalid scheduled input binding')
    return obj


def schedule_backup_due(home,policy,schedule_pin):
    histories,total,backups,pending=schedule_history(home)
    require(not pending,'unresolved scheduled audit; explicit review required')
    now=schedule_now();_,count,last,_=histories.get(schedule_pin,(policy,0,None,None))
    require(schedule_time_allowed(policy,now),'outside approved window')
    require(count<policy['max_runs'],'run quota exhausted')
    require(all(h[2] is None or now>=h[2] for h in histories.values()),'clock rollback')
    require(last is None or now-last>=policy['interval_seconds'],'not due')
    require(total<SCHEDULE_MAX_ATTEMPTS and (schedule_pin in histories or len(histories)<SCHEDULE_MAX_POLICIES),'scheduled audit capacity exhausted; preserve evidence')
    return count+1,backups,now


def schedule_backup_fence(root,home):
    require(not metadata_receipt_holds(home) and not raw_receipt_holds(home) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'prior maintenance HOLD')


def metadata_schedule_capture(root,home,uid,gid,binary,checker_pin,check_offline,schedule_pin,guard=raw_visible_process_guard):
    # Capture-only stage: the output digest is a candidate, NEVER authority.
    # Fixed per-policy/run destination bounds retries without deleting backups.
    private(home);require(os.geteuid()==0 and uid>0 and gid>0,'root maintenance and nonroot service identity required')
    policy=schedule_current(home,schedule_pin,checker_pin);check_offline()
    with evidence_locks(root,home,uid,True) as check_locks:
        number,used,started=schedule_backup_due(home,policy,schedule_pin)
        dest=home/f'scheduled-backup-{schedule_pin}-{number:04d}'
        def fence():
            check_offline();check_locks();schedule_backup_fence(root,home)
            require(schedule_current(home,schedule_pin,checker_pin)==policy,'schedule changed during capture')
            require(schedule_now()>=started and schedule_time_allowed(policy,schedule_now()),'capture window expired or clock rollback')
        fence();check_evidence_binary(binary,checker_pin)
        entries=evidence_inventory(root,uid,True)
        paths=[safe_path(root,rel) for rel,row in entries.items() if row['kind']=='file' and not rel.endswith('.lock')]
        def recheck():
            fence();guard(uid,paths);fence()
            require(evidence_inventory(root,uid,True)==entries,'evidence source changed during scheduled capture')
        recheck()
        if raw_exists(dest):
            # Idempotent only for the exact still-current committed capture.
            require(verify_evidence(dest,uid)==evidence_manifest(entries,True),'existing capture stale; independently review a new explicit evidence backup')
        else:
            logical=sum(row.get('size',0) for row in entries.values())
            require(shutil.disk_usage(home).free>=logical+policy['reserve_bytes']+len(entries)*8192,'insufficient approved capture headroom')
            snapshot(root,dest,entries,recheck,manifest=evidence_manifest(entries,True),verify_fn=lambda p:verify_evidence(p,uid),publish=publish_evidence)
        recheck();require(shutil.disk_usage(home).free>=policy['reserve_bytes'],'capture reserve exhausted; retain backup for review');pin=digest(dest/'manifest.json')
        require(pin not in used and not raw_exists(home/(METADATA_PREFIX+pin)),'capture already consumed; independent review required')
        return {'status':'CAPTURED_NOT_APPROVED','backup':dest.name,'manifest_sha256':pin,'schedule_sha256':schedule_pin,'checker_sha256':checker_pin,'run':number,'activation':'not_approved'}


def metadata_schedule_publish_input(root,backup,uid,gid,pin,binary,checker_pin,check_offline,schedule_pin,previous_input_pin,guard=raw_visible_process_guard):
    # Separate explicit reviewer invocation: no capture-to-pin promotion and no
    # data mutation. Existing input may only be superseded by exact CAS consent.
    home=backup.parent;private(home);require(os.geteuid()==0 and uid>0 and gid>0,'root maintenance and nonroot service identity required')
    require(backup.name not in ('','.','..') and exact_digest(pin),'independent backup pin required')
    policy=schedule_current(home,schedule_pin,checker_pin);check_offline()
    obj=schedule_input({'schema':'waf.metadata.schedule.input.v1','backup':backup.name,'manifest_sha256':pin,'checker_sha256':checker_pin,'schedule_sha256':schedule_pin,'ack':METADATA_ACK})
    target=home/SCHEDULE_INPUT
    with evidence_locks(root,home,uid,True) as check_locks:
        number,used,started=schedule_backup_due(home,policy,schedule_pin)
        def fence():
            check_offline();check_locks();schedule_backup_fence(root,home)
            now=schedule_now()
            require(schedule_current(home,schedule_pin,checker_pin)==policy and now>=started and schedule_time_allowed(policy,now),'schedule changed, expired or clock rollback')
        def input_cas():
            if raw_exists(target):
                old=schedule_input(raw_receipt_json(target))
                require(exact_digest(previous_input_pin) and metadata_json_sha(old)==previous_input_pin,'existing input requires exact previous input SHA-256')
            else:
                require(previous_input_pin=='absent','expected previous input missing')
        fence();input_cas()
        require(pin not in used and not raw_exists(home/(METADATA_PREFIX+pin)),'fresh independently pinned backup required')
        plan,manifest=evidence_retention_plan(backup,uid,gid,pin,binary,checker_pin,reclaim=True)
        require(plan['policy_head']==policy['policy_head'],'retention policy changed')
        rel=metadata_active_rel(plan);row=manifest['entries'][rel]
        require(plan['source_sha256']==row['sha256'] and plan['source_bytes']==row['size'],'plan source differs')
        metadata_inventory_matches(root,uid,manifest,rel,row)
        guard(uid,[safe_path(root,rel)]);fence()
        metadata_inventory_matches(root,uid,manifest,rel,row);input_cas()
        # Durable atomic publication under the existing maintenance lock. On
        # interruption retain staging for review; never retry a data action.
        stage=Path(tempfile.mkdtemp(prefix='.waf-schedule-input-',dir=home))
        staged=stage/SCHEDULE_INPUT;raw_write_receipt(staged,obj)
        fence();input_cas();metadata_inventory_matches(root,uid,manifest,rel,row)
        if previous_input_pin=='absent':publish_evidence(staged,target)
        else:os.replace(staged,target)
        syncdir(home);syncdir(stage);stage.rmdir();syncdir(home)
        require(schedule_input(raw_receipt_json(target))==obj,'published input differs')
        return {'status':'INPUT_PUBLISHED_NOT_EXECUTED','input_sha256':metadata_json_sha(obj),'run':number,'backup':backup.name,'activation':'not_approved'}


def metadata_schedule_tick(root,home,uid,gid,check_offline,guard=raw_visible_process_guard):
    private(home)
    if not raw_exists(home/SCHEDULE_APPROVAL) or not raw_exists(home/SCHEDULE_INPUT):
        return {'status':'DISABLED_OR_NO_INPUT','activation':'not_approved'}
    a=schedule_input(raw_receipt_json(home/SCHEDULE_INPUT))
    return metadata_scheduled_run(root,home/a['backup'],uid,gid,a['manifest_sha256'],Path('/usr/bin/waf-proxy'),a['checker_sha256'],check_offline,a['schedule_sha256'],guard,expected_input=metadata_json_sha(a))


def metadata_schedule_reconcile(root,backup,uid,gid,pin,binary,checker_pin,check_offline,schedule_pin,number):
    # Explicit audit finalization only, never forward recovery or replay. After
    # interruption R31 recovery needs its own exact one-shot approval, even if
    # the recurring authorization expired. No evidence files are modified here.
    home=backup.parent;private(home);require(os.geteuid()==0 and uid>0 and gid>0 and exact_digest(schedule_pin) and type(number) is int and 1<=number<=90,'invalid schedule reconciliation')
    check_offline()
    with evidence_locks(root,home,uid,True) as check_locks:
        histories,_,_,pending=schedule_history(home)
        require((schedule_pin,number) in pending,'no unresolved scheduled run')
        policy,count,_,_=histories[schedule_pin];require(number==count and checker_pin==policy['checker_sha256'],'schedule reconciliation binding differs')
        directory=home/SCHEDULE_AUDIT/schedule_pin;run=directory/f'run-{number:04d}'
        prev=raw_receipt_json(directory/f'run-{number-1:04d}'/'result.json') if number>1 else None
        last=raw_receipt_json(directory/f'run-{number-1:04d}'/'attempt.json')['started_at'] if number>1 else None
        a,d,r=schedule_read_run(home,run,policy,schedule_pin,number,metadata_json_sha(prev) if prev else None,last)
        require(r is None and a['backup']==backup.name and a['backup_manifest_sha256']==pin,'scheduled recovery backup differs')
        require(not metadata_receipt_holds(home) and not raw_receipt_holds(home),'maintenance recovery incomplete')
        restore_activation_check(root);verify_evidence(backup,uid,pin);check_evidence_binary(binary,checker_pin)
        tx=schedule_receipt(home,a,d,policy);check_offline();check_locks()
        result=schedule_result(a,d,'RECOVERED',tx);raw_write_receipt(run/'result.json',result)
        schedule_history(home);return result


# R25: the private receipt directory itself is a durable cross-invocation
# HOLD from mkdir until a matching result is durably published. No separate
# mutable flag that could disagree with the receipt. Root-managed systemd
# preflight inspects it, including legacy R24 attempts.
RAW_RECEIPT_PREFIX = 'raw-rotation-'
RAW_HOME_ENTRY_LIMIT = 4096
RAW_GUARD_LINE = 'ExecStartPre=+/usr/sbin/waf-offline-maintenance raw-activation-check'


def raw_guarded_source_target(root,candidate,current):
    guarded=[RAW_GUARD_LINE in (candidate/name).read_text().splitlines() for name in ('waf-proxy.service','waf-tls-frontend.service')]
    if not any(guarded):return
    require(all(guarded),'inconsistent R25 managed unit guards')
    helper=safe_path(candidate,'tools/waf_offline_maintenance.py'); st=helper.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1,'unsafe candidate maintenance helper')
    row=current.get('usr/sbin/waf-offline-maintenance',{})
    require(row.get('kind')=='file' and row.get('uid')==0 and row.get('gid')==0 and row.get('mode')==0o755 and row.get('sha256')==observed_file_bytes(helper,st),'R25 requires independently provisioned exact maintenance helper; five-file replacement cannot install it')


def raw_result(intent):
    return {'schema':1,'status':'RAW_ROTATED_OFFLINE_NO_ACTIVATION',
            'manifest_sha256':intent['manifest_sha256'],'archive':intent['archive'],
            'archive_sha256':intent['original_sha256'],'archive_bytes':intent['original_bytes'],
            'original_inode_preserved':True,'new_active_bytes':0,
            'activation':'not_approved','physical_deletion':'disabled'}


def raw_text(value,limit):
    return isinstance(value,str) and value.strip()==value and 0<len(value.encode())<=limit and value.isprintable()


def raw_id(value):
    return type(value) is int and value>=0


def raw_receipt_json(path,limit=65536):
    obj=private_json(path,limit)
    require(isinstance(obj,dict) and path.read_bytes()==(json.dumps(obj,sort_keys=True,indent=2)+'\n').encode(),'noncanonical raw receipt')
    return obj


def raw_write_receipt(path,obj):
    require(len((json.dumps(obj,sort_keys=True,indent=2)+'\n').encode())<=65536,'raw receipt exceeds byte limit; HOLD')
    write_json(path,obj)


def raw_successor_proof(obj,pin):
    require(set(obj)=={'schema','manifest_sha256','device','inode','row'} and type(obj['schema']) is int and obj['schema']==1 and obj['manifest_sha256']==pin and raw_id(obj['device']) and raw_id(obj['inode']) and obj['inode']>0,'invalid successor proof')
    row=obj['row']; require(isinstance(row,dict) and set(row)=={'kind','mode','uid','gid','mtime_ns','xattrs','size','sha256'} and row['kind']=='file' and type(row['size']) is int and row['size']==0 and row['sha256']==hashlib.sha256(b'').hexdigest() and all(raw_id(row[k]) for k in ('mode','uid','gid','mtime_ns')) and row['uid']>0 and row['gid']>0 and row['mode'] in (0o600,0o640) and isinstance(row['xattrs'],dict),'invalid successor row')
    for k,v in row['xattrs'].items():
        require(isinstance(k,str) and bool(k) and isinstance(v,str),'invalid successor xattr'); require(base64.b64encode(base64.b64decode(v,validate=True)).decode()==v,'noncanonical successor xattr')
    return obj


def raw_read_receipt(receipt):
    pin=receipt.name.removeprefix(RAW_RECEIPT_PREFIX)
    require(receipt.name==RAW_RECEIPT_PREFIX+pin and exact_digest(pin),'invalid raw receipt name')
    private(receipt)
    names=set()
    for p in receipt.iterdir():
        require(p.name in ('intent.json','successor.json','recovery.json','result.json'),'unexpected raw receipt entry')
        names.add(p.name)
    require('intent.json' in names,'raw rotation intent absent; HOLD')
    intent=raw_receipt_json(receipt/'intent.json')
    require(set(intent)=={'schema','manifest_sha256','backup','ticket','reason','archive','original_sha256','original_bytes','original_device','original_inode','activation'} and type(intent['schema']) is int and intent['schema']==1 and intent['manifest_sha256']==pin and intent['activation']=='not_approved','invalid raw intent')
    name=intent['backup']; require(isinstance(name,str) and name not in ('','.','..') and Path(name).name==name and not name.startswith(RAW_RECEIPT_PREFIX),'invalid raw backup name')
    require(raw_text(intent['ticket'],128) and raw_text(intent['reason'],512) and intent['archive'] in ('audit.log.1','audit.log.2','audit.log.3') and exact_digest(intent['original_sha256']) and all(raw_id(intent[k]) for k in ('original_bytes','original_device','original_inode')) and 0<intent['original_bytes']<=RAW_FILE_LIMIT and intent['original_inode']>0,'invalid raw intent values')
    successor=raw_successor_proof(raw_receipt_json(receipt/'successor.json'),pin) if 'successor.json' in names else None
    recovery=None
    if 'recovery.json' in names:
        recovery=raw_receipt_json(receipt/'recovery.json')
        require(set(recovery)=={'schema','manifest_sha256','ticket','reason','successor'} and type(recovery['schema']) is int and recovery['schema']==1 and recovery['manifest_sha256']==pin and raw_text(recovery['ticket'],128) and raw_text(recovery['reason'],512),'invalid raw recovery receipt')
        observed=raw_successor_proof(recovery['successor'],pin)
        require(successor is None or successor==observed,'conflicting successor proof')
    complete='result.json' in names
    if complete:
        result=raw_receipt_json(receipt/'result.json')
        require(result==raw_result(intent) and type(result['schema']) is int and type(result['archive_bytes']) is int and type(result['new_active_bytes']) is int and result['original_inode_preserved'] is True,'invalid raw result; HOLD')
    return intent,successor,recovery,complete


def raw_receipt_holds(home):
    private(home); holds=[]
    for count,p in enumerate(home.iterdir(),1):
        require(count<=RAW_HOME_ENTRY_LIMIT,'maintenance inventory exceeds guard limit')
        if not p.name.startswith(RAW_RECEIPT_PREFIX): continue
        _,_,_,complete=raw_read_receipt(p)
        if not complete: holds.append(p.name)
    return sorted(holds)


def raw_exists(path):
    # Unlike os.path.lexists, do not turn denied inspection into absence.
    try:path.lstat()
    except FileNotFoundError:return False
    return True


def raw_activation_check(root,home):
    # No service start, no new lock or receipt, no automatic repair. Absence
    # of HOME is normal on a fresh/legacy installation. Direct launches and
    # alternate service units do not execute this systemd preflight.
    restore_activation_check(root)
    pending=safe_path(root,RAW_ROOT)/RAW_PENDING
    require(not raw_exists(pending),'raw rotation pending file; activation HOLD')
    if raw_exists(home):
        private(home)
        lock=home/'maintenance.lock'
        with contextlib.ExitStack() as stack:
            if raw_exists(lock):
                fd=os.open(lock,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
                stack.callback(os.close,fd); st=os.fstat(fd)
                require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600,'unsafe maintenance lock; activation HOLD')
                fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            require(not raw_receipt_holds(home) and not metadata_receipt_holds(home),'incomplete maintenance receipt; activation HOLD')
            require(not raw_exists(home/PACKAGE_INTENT) and not raw_exists(home/'source-upgrade-incomplete.json') and not raw_exists(home/SCHEMA_INTENT),'incomplete replacement or schema migration; activation HOLD')
            require(not raw_exists(pending),'raw rotation pending file; activation HOLD')
    restore_activation_check(root)
    return {'status':'RAW_ROTATION_GUARD_CLEAR','activation':'not_approved','scope':'managed_unit_preflight_only'}


def raw_recovery_state(root,backup,uid,gid,pin):
    # Caller holds maintenance lock and operator fence. Backup is independent
    # of the receipt; the supplied pin must be the original external pin.
    require(exact_digest(pin),'independent raw manifest SHA-256 required')
    saved=verify_raw(backup,uid,gid,pin); entries=saved['entries']
    receipt=backup.parent/(RAW_RECEIPT_PREFIX+pin)
    intent,successor,recovery,complete=raw_read_receipt(receipt)
    require(intent['backup']==backup.name,'raw intent backup mismatch')
    plan=raw_rotation_plan(entries); bkey=RAW_ROOT+'/'+RAW_BASE
    row=entries[bkey]; akey=RAW_ROOT+'/'+intent['archive']; pkey=RAW_ROOT+'/'+RAW_PENDING
    require(plan['rotation_candidate'] and plan['next_archive']==intent['archive'] and row['sha256']==intent['original_sha256'] and row['size']==intent['original_bytes'],'raw intent does not match independent backup')
    if complete: return {'phase':'committed','recoverable':False},None
    directory=safe_path(root,RAW_ROOT)
    current=inventory(root,(RAW_ROOT,),allowed_paths=set(entries)|{pkey,akey},file_limit=RAW_FILE_LIMIT)
    require(RAW_ROOT in current and bkey in current,'raw active or directory absent')
    require({k:v for k,v in current[RAW_ROOT].items() if k!='mtime_ns'}=={k:v for k,v in entries[RAW_ROOT].items() if k!='mtime_ns'},'raw directory metadata changed')
    require(all(current.get(k)==v for k,v in entries.items() if k not in (RAW_ROOT,bkey)),'prior raw archive changed')
    identities={}
    for rel,r in current.items():
        if rel==RAW_ROOT:continue
        st=(root/rel).lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==uid and st.st_gid==gid and stat.S_IMODE(st.st_mode) in (0o600,0o640),'unsafe recovery raw file')
        require(r['size']==st.st_size and r['mtime_ns']==st.st_mtime_ns and r['uid']==st.st_uid and r['gid']==st.st_gid and r['mode']==stat.S_IMODE(st.st_mode),'raw recovery identity changed')
        identities[rel]=(st.st_dev,st.st_ino)
    old=(intent['original_device'],intent['original_inode'])
    def original(key):return current.get(key)==row and identities.get(key)==old
    def empty(key):
        r=current.get(key,{})
        return r.get('kind')=='file' and r.get('size')==0 and r.get('sha256')==hashlib.sha256(b'').hexdigest() and all(r.get(k)==row[k] for k in ('uid','gid','mode','xattrs')) and identities.get(key)!=old
    if set(current)==set(entries) and original(bkey):
        return {'phase':'intent_only','recoverable':False},None
    if set(current)==set(entries)|{pkey} and original(bkey) and empty(pkey):phase,newkey='prepared',pkey
    elif set(current)==set(entries)|{pkey} and original(pkey) and empty(bkey):phase,newkey='exchanged',bkey
    elif set(current)==set(entries)|{akey} and original(akey) and empty(bkey):phase,newkey='published',bkey
    else:raise ValueError('ambiguous raw rotation evidence; HOLD')
    new=identities[newkey]
    observed={'schema':1,'manifest_sha256':pin,'device':new[0],'inode':new[1],'row':current[newkey]}
    bound=successor or (recovery['successor'] if recovery else None)
    require(bound is None or bound==observed,'raw successor identity or metadata changed; HOLD')
    # R24 did not pin the empty successor before exchange. Never initiate an
    # exchange of an unbound legacy pending file. After exchange, the old
    # inode is already displaced; explicit forward recovery may preserve it.
    recoverable=phase!='prepared' or bound is not None
    return {'phase':phase,'recoverable':recoverable,'successor_binding':'persisted' if bound else 'legacy_observed_only'},(intent,observed,recovery,current,identities,receipt)


def raw_rotation_inspect(root,backup,uid,gid,pin,check_offline):
    check_offline()
    with locks(root,backup.parent,include_state=False):
        check_offline(); state,_=raw_recovery_state(root,backup,uid,gid,pin); check_offline()
        return dict(state,manifest_sha256=pin,activation='not_approved',physical_deletion='disabled')


def raw_rotation_recover(root,backup,uid,gid,pin,ticket,reason,check_offline,guard=raw_visible_process_guard):
    require(raw_text(ticket,128) and raw_text(reason,512),'invalid recovery ticket or reason')
    check_offline()
    with locks(root,backup.parent,include_state=False):
        check_offline(); state,data=raw_recovery_state(root,backup,uid,gid,pin)
        require(state['recoverable'],'raw rotation state not recoverable; HOLD')
        intent,observed,recovery,current,identities,receipt=data
        directory=safe_path(root,RAW_ROOT); base=directory/RAW_BASE; pending=directory/RAW_PENDING; archive=directory/intent['archive']
        paths=[root/k for k in current if k!=RAW_ROOT]; guard(uid,paths)
        authorization={'schema':1,'manifest_sha256':pin,'ticket':ticket,'reason':reason,'successor':observed}
        if recovery is None:raw_write_receipt(receipt/'recovery.json',authorization)
        else:require(recovery==authorization,'recovery authorization differs; HOLD')
        check_offline(); guard(uid,paths)
        state2,data2=raw_recovery_state(root,backup,uid,gid,pin)
        require(state2['phase']==state['phase'] and data2[0:2]==data[0:2] and data2[3:5]==data[3:5] and data2[2]==authorization,'raw recovery evidence changed; HOLD')
        # Sync all observed regular files before name changes. Recheck exact
        # observations after sync; no deletion or rollback of evidence.
        for path in paths:
            fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            try:
                st=os.fstat(fd); require((st.st_dev,st.st_ino)==identities[path.relative_to(root).as_posix()],'recovery inode changed'); os.fsync(fd)
            finally:os.close(fd)
        check_offline();guard(uid,paths)
        state3,data3=raw_recovery_state(root,backup,uid,gid,pin)
        require(state3==state2 and data3==data2,'raw recovery evidence changed before publication')
        if state['phase']=='prepared':
            raw_exchange(base,pending);syncdir(directory)
            require(raw_recovery_state(root,backup,uid,gid,pin)[0]['phase']=='exchanged','raw recovery exchange mismatch')
        if state['phase'] in ('prepared','exchanged'):
            publish_evidence(pending,archive);syncdir(directory)
        check_offline();guard(uid,[base,archive]+[p for p in paths if p not in (base,pending,archive)])
        final,proof=raw_recovery_state(root,backup,uid,gid,pin)
        require(final['phase']=='published' and proof[0:2]==data[0:2] and proof[2]==authorization,'raw recovery final parity failed')
        syncdir(directory); result=raw_result(intent);write_json(receipt/'result.json',result)
        return dict(result,recovered=True,activation='not_approved')


def raw_rotate(root,backup,uid,gid,expected,ticket,reason,check_offline,guard=raw_visible_process_guard):
    require(exact_digest(expected),'independent raw manifest SHA-256 required')
    require(all(isinstance(x,str) and x.strip()==x and 0<len(x.encode())<=limit and x.isprintable() for x,limit in ((ticket,128),(reason,512))),'invalid rotation ticket or reason')
    check_offline(); private(backup.parent)
    with locks(root,backup.parent,include_state=False):
        check_offline(); saved=verify_raw(backup,uid,gid,expected); entries=raw_inventory(root,uid,gid)
        require(not backup.name.startswith(RAW_RECEIPT_PREFIX),'reserved raw receipt name')
        if os.path.lexists(backup.parent/(RAW_RECEIPT_PREFIX+expected)):raise FileExistsError('raw rotation receipt already exists')
        require(not metadata_receipt_holds(backup.parent) and not raw_receipt_holds(backup.parent),'prior incomplete rotation/retention; HOLD')
        require(entries==saved['entries'],'backup does not match current raw inventory')
        plan=raw_rotation_plan(entries); require(plan['rotation_candidate'],'raw rotation refused: '+plan['reason'])
        directory=safe_path(root,RAW_ROOT); base=directory/RAW_BASE; pending=directory/RAW_PENDING; archive=directory/plan['next_archive']
        paths=[root/p for p in entries if p!=RAW_ROOT]; guard(uid,paths)
        require(not os.path.lexists(pending) and not os.path.lexists(archive),'raw rotation destination exists')
        # Receipt is independent of the immutable backup, one attempt per pin.
        receipt=backup.parent/('raw-rotation-'+expected)
        receipt.mkdir(mode=0o700); syncdir(receipt.parent)
        original=base.lstat(); identity=(original.st_dev,original.st_ino); row=entries[RAW_ROOT+'/'+RAW_BASE]
        write_json(receipt/'intent.json',{'schema':1,'manifest_sha256':expected,'backup':backup.name,'ticket':ticket,'reason':reason,'archive':archive.name,'original_sha256':row['sha256'],'original_bytes':row['size'],'original_device':identity[0],'original_inode':identity[1],'activation':'not_approved'})
        check_offline(); guard(uid,paths)
        require(raw_inventory(root,uid,gid)==entries and verify_raw(backup,uid,gid,expected)==saved,'raw source or backup changed before rotation')
        # Sync the existing bytes before changing names. Keep the source inode.
        fd=os.open(base,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            require(file_observation(os.fstat(fd))==file_observation(original),'raw active identity changed')
            os.fsync(fd)
        finally: os.close(fd)
        fd=os.open(pending,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        try:
            os.fchown(fd,uid,gid); os.fchmod(fd,row['mode'])
            for k in os.listxattr(fd):
                if k not in row['xattrs']: os.removexattr(fd,k)
            for k,v in row['xattrs'].items(): os.setxattr(fd,k,base64.b64decode(v))
            os.fsync(fd); successor=os.fstat(fd)
        finally: os.close(fd)
        syncdir(directory)
        # The hidden file is deliberately not admitted by R23 raw inventory.
        # Any interrupted state remains visible and is not automatically repaired.
        check_offline(); guard(uid,paths+[pending])
        pkey=RAW_ROOT+'/'+RAW_PENDING
        stage=inventory(root,(RAW_ROOT,),allowed_paths=set(entries)|{pkey},file_limit=RAW_FILE_LIMIT)
        require(set(stage)==set(entries)|{pkey} and all(stage[k]==entries[k] for k in entries if k!=RAW_ROOT),'raw evidence changed before exchange')
        require({k:v for k,v in stage[RAW_ROOT].items() if k!='mtime_ns'}=={k:v for k,v in entries[RAW_ROOT].items() if k!='mtime_ns'},'raw directory metadata changed')
        fresh=stage[pkey]; require(fresh['kind']=='file' and fresh['size']==0 and fresh['sha256']==hashlib.sha256(b'').hexdigest() and all(fresh[k]==row[k] for k in ('uid','gid','mode','xattrs')),'unsafe raw successor')
        require(file_observation(base.lstat())==file_observation(original) and file_observation(pending.lstat())==file_observation(successor),'raw exchange identity changed')
        require(not os.path.lexists(archive),'raw archive destination appeared')
        raw_write_receipt(receipt/'successor.json',{'schema':1,'manifest_sha256':expected,'device':successor.st_dev,'inode':successor.st_ino,'row':fresh})
        check_offline(); guard(uid,paths+[pending])
        require(inventory(root,(RAW_ROOT,),allowed_paths=set(stage),file_limit=RAW_FILE_LIMIT)==stage and file_observation(base.lstat())==file_observation(original) and file_observation(pending.lstat())==file_observation(successor),'raw evidence changed after successor proof')
        raw_exchange(base,pending); syncdir(directory)
        require((pending.lstat().st_dev,pending.lstat().st_ino)==identity and (base.lstat().st_dev,base.lstat().st_ino)==(successor.st_dev,successor.st_ino),'raw exchange identity mismatch')
        require(observed_file_bytes(pending,pending.lstat())==row['sha256'] and base.lstat().st_size==0,'raw exchange bytes mismatch')
        # No-clobber even when an external archive appears after the exchange.
        publish_evidence(pending,archive); syncdir(directory)
        check_offline(); guard(uid,[base,archive]+[p for p in paths if p!=base])
        after=raw_inventory(root,uid,gid); akey=RAW_ROOT+'/'+archive.name; bkey=RAW_ROOT+'/'+RAW_BASE
        require(set(after)==set(entries)|{akey} and after[akey]==row and after[bkey]==fresh and all(after[k]==entries[k] for k in entries if k not in (RAW_ROOT,bkey)),'raw rotation final parity failed')
        require((archive.lstat().st_dev,archive.lstat().st_ino)==identity and (base.lstat().st_dev,base.lstat().st_ino)==(successor.st_dev,successor.st_ino),'raw rotation final inode mismatch')
        require(verify_raw(backup,uid,gid,expected)==saved,'raw backup changed during rotation')
        result=raw_result({'manifest_sha256':expected,'archive':archive.name,'original_sha256':row['sha256'],'original_bytes':row['size']})
        write_json(receipt/'result.json',result); return result


# R26: offline, independently pinned receiver signatures for exact backup copies.
# These are statements of byte verification at signing time, not remote storage
# monitoring, semantic restore admission, WORM, or authorization to delete.
EXTERNAL_SCHEMA = 'waf.external-evidence-receipt.v1'
EXTERNAL_LIMIT = 8192
EXTERNAL_CAP = 512
ED25519_SPKI = bytes.fromhex('302a300506032b6570032100')
ED25519_PKCS8 = bytes.fromhex('302e020100300506032b657004220420')


def external_bytes(path,limit):
    private(path.parent)
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=limit,'unsafe external receipt/key input')
    import io
    buf=io.BytesIO(); observed_file_bytes(path,st,buf); return buf.getvalue()


def external_canonical(obj):
    return (json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode('ascii')


def external_decode(raw):
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,'duplicate receipt key');out[k]=v
        return out
    obj=json.loads(raw.decode('ascii'),object_pairs_hook=unique)
    require(isinstance(obj,dict) and raw==external_canonical(obj),'noncanonical external receipt')
    return obj


def external_request(pin,schema,uid,gid,receiver,key_pin,challenge):
    require(exact_digest(pin) and exact_digest(key_pin) and exact_digest(challenge) and challenge!='0'*64,'independent manifest, public-key pin and nonzero challenge required')
    require(type(schema) is int and schema in (2,3,4),'unsupported external evidence schema')
    require(all(type(n) is int and 0<n<2**32-1 for n in (uid,gid)),'explicit non-root source UID/GID required')
    require(isinstance(receiver,str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,63}',receiver),'invalid receiver identity')
    return {'manifest_sha256':pin,'evidence_schema':schema,'source_uid':uid,'source_gid':gid,'receiver_id':receiver,'receiver_key_sha256':key_pin,'challenge':challenge}


def external_subject(backup,request):
    schema=request['evidence_schema'];pin=request['manifest_sha256'];uid=request['source_uid'];gid=request['source_gid']
    m=verify_raw(backup,uid,gid,pin) if schema==4 else verify_evidence(backup,uid,pin)
    require(m['schema']==schema,'external evidence schema mismatch')
    files=[r for r in m['entries'].values() if r['kind']=='file']
    # The original schema-2/3 verifier checks UID, not GID. Bind the explicit
    # source group too; never silently rewrite original ownership.
    require(all(r['uid']==uid and r['gid']==gid for r in m['entries'].values()),'external evidence owner/group mismatch')
    require(digest(backup/'manifest.json')==pin,'manifest changed during receipt validation')
    return {**request,'scope':m['scope'],'file_count':len(files),'payload_bytes':sum(r['size'] for r in files)}


def external_openssl(args,pass_fds=()):
    binary=Path('/usr/bin/openssl');trusted_path(binary)
    require(stat.S_ISREG(binary.lstat().st_mode) and os.access(binary,os.X_OK),'trusted OpenSSL executable required')
    # Keep the compiled-in system OpenSSL configuration and crypto policy.
    # Reject unsupported Ed25519; never disable policy or inject a provider.
    r=subprocess.run([str(binary),*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=15,pass_fds=pass_fds,env={'PATH':'/usr/bin:/bin','LANG':'C'})
    require(r.returncode==0,'external receipt cryptographic operation refused')
    return r.stdout


def external_public(pub,pin):
    require(len(pub)==44 and pub.startswith(ED25519_SPKI) and hashlib.sha256(pub).hexdigest()==pin,'independent Ed25519 public-key pin mismatch')
    return pub


def external_verify_signature(body,signature,pub):
    require(len(signature)==64,'invalid Ed25519 signature length')
    with tempfile.TemporaryDirectory(prefix='waf-receipt-crypto-') as d:
        p=Path(d);(p/'body').write_bytes(external_canonical(body));(p/'sig').write_bytes(signature);(p/'pub').write_bytes(pub)
        external_openssl(['pkeyutl','-verify','-rawin','-pubin','-keyform','DER','-inkey',str(p/'pub'),'-in',str(p/'body'),'-sigfile',str(p/'sig')])


def external_sign(body,key,pin):
    private(key.parent)
    before=key.lstat(); require(stat.S_ISREG(before.st_mode) and before.st_nlink==1 and before.st_uid==os.geteuid() and stat.S_IMODE(before.st_mode)==0o600 and before.st_size==48,'unsafe Ed25519 private key')
    fd=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        require(file_observation(os.fstat(fd))==file_observation(before) and os.pread(fd,16,0)==ED25519_PKCS8,'invalid Ed25519 PKCS8 DER key')
        ref='/proc/self/fd/'+str(fd)
        pub=external_public(external_openssl(['pkey','-inform','DER','-in',ref,'-pubout','-outform','DER'],(fd,)),pin)
        with tempfile.TemporaryDirectory(prefix='waf-receipt-crypto-') as d:
            msg=Path(d)/'body';msg.write_bytes(external_canonical(body))
            sig=external_openssl(['pkeyutl','-sign','-rawin','-keyform','DER','-inkey',ref,'-in',str(msg)],(fd,))
        require(file_observation(os.fstat(fd))==file_observation(before)==file_observation(key.lstat()),'receiver key changed during signing')
    finally:os.close(fd)
    external_verify_signature(body,sig,pub)
    return sig


def external_publish(path,raw):
    private(path.parent);require(not raw_exists(path),'external receipt destination exists')
    require(0<len(raw)<=EXTERNAL_LIMIT,'external receipt exceeds byte limit')
    # Same-directory no-clobber publication. On failure retain the temp file,
    # never truncate an existing receipt or remove evidence.
    fd,tmp=tempfile.mkstemp(prefix='.external-incomplete-',dir=path.parent)
    with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())
    publish_evidence(Path(tmp),path);syncdir(path.parent)
    require(external_bytes(path,EXTERNAL_LIMIT)==raw,'external receipt readback mismatch')


def external_issue(backup,request,key,destination):
    from datetime import datetime,timezone
    subject=external_subject(backup,request)
    body={'schema':EXTERNAL_SCHEMA,**subject,'assertion':'receiver_verified_exact_backup_bytes','issued_at':datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'restore_admission':'not_established','retention_persistence':'not_established','activation':'not_approved'}
    sig=external_sign(body,key,request['receiver_key_sha256'])
    require(external_subject(backup,request)==subject,'receiver backup changed before receipt publication')
    raw=external_canonical({'body':body,'signature':sig.hex()})
    external_publish(destination,raw)
    return {'status':'EXTERNAL_RECEIVER_ASSERTION_ISSUED','receipt_sha256':hashlib.sha256(raw).hexdigest(),'activation':'not_approved'}


def external_check(backup,request,receipt,public):
    from datetime import datetime
    raw=external_bytes(receipt,EXTERNAL_LIMIT);obj=external_decode(raw)
    require(set(obj)=={'body','signature'} and isinstance(obj['body'],dict) and isinstance(obj['signature'],str) and re.fullmatch(r'[0-9a-f]{128}',obj['signature']),'invalid external receipt envelope')
    body=obj['body']; pub=external_public(external_bytes(public,44),request['receiver_key_sha256'])
    # Verify signature before reading potentially large backup data. Match all
    # fields exactly against independently supplied case parameters and bytes.
    external_verify_signature(body,bytes.fromhex(obj['signature']),pub)
    stamp=body.get('issued_at');require(isinstance(stamp,str) and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ',stamp),'invalid receiver timestamp')
    datetime.strptime(stamp,'%Y-%m-%dT%H:%M:%SZ') # receiver assertion, not trusted time
    subject=external_subject(backup,request)
    want={'schema':EXTERNAL_SCHEMA,**subject,'assertion':'receiver_verified_exact_backup_bytes','issued_at':stamp,'restore_admission':'not_established','retention_persistence':'not_established','activation':'not_approved'}
    require(external_canonical(body)==external_canonical(want),'external receipt subject or assertion mismatch')
    return raw,{'status':'EXTERNAL_RECEIVER_SIGNATURE_VERIFIED','receipt_sha256':hashlib.sha256(raw).hexdigest(),**subject,'issued_at':stamp,'time_trust':'receiver_asserted_only','retention_persistence':'not_established','restore_admission':'not_established','activation':'not_approved','physical_deletion':'disabled'}


def external_registry(home,create=False):
    private(home);p=home/'external-receipts'
    if not raw_exists(p):
        if not create:return p
        p.mkdir(mode=0o700);syncdir(home)
    private(p);return p


def external_import(home,backup,request,receipt,public):
    raw,result=external_check(backup,request,receipt,public)
    reg=external_registry(home,True);dest=reg/(request['challenge']+'.json')
    if raw_exists(dest):
        require(external_bytes(dest,EXTERNAL_LIMIT)==raw,'challenge already bound to different receipt')
        return {**result,'custody':'already_recorded'}
    count=0
    for p in reg.iterdir():
        count+=1;require(count<EXTERNAL_CAP,'external receipt capacity exhausted')
        require(re.fullmatch(r'[0-9a-f]{64}\.json',p.name) is not None,'incomplete or unexpected external receipt custody entry')
    external_publish(dest,raw)
    return {**result,'custody':'recorded'}


def external_lookup(home,backup,request,public):
    reg=external_registry(home);private(reg)
    _,result=external_check(backup,request,reg/(request['challenge']+'.json'),public)
    return {**result,'custody':'recorded_reverified'}


# E07.2 managed native replacement. Use the existing fixed-scope full image,
# maintenance/state locks, independently approved digest and no-activation
# boundary. No automatic retry, package DB surgery, or state overwrite.
PACKAGE_INTENT = 'package-replacement-incomplete.json'
PACKAGE_RESULT = 'package-replacement-result.json'
PACKAGE_LIMIT = 512 << 20
PACKAGE_FILES = {
    'usr/bin/waf-proxy':0o755, 'usr/bin/wafctl':0o755,
    'usr/bin/waf-tlsfront':0o755, 'usr/sbin/waf-doctor':0o755,
    'usr/sbin/waf-offline-maintenance':0o755, 'usr/sbin/waf-setup-interfaces':0o755,
    'usr/lib/systemd/system/waf-proxy.service':0o644,
    'usr/lib/systemd/system/waf-tls-frontend.service':0o644,
}
PACKAGE_STATE_ROOTS = REQUIRED + ('etc/systemd/system/waf-proxy.service.d','etc/systemd/system/waf-tls-frontend.service.d')


def package_approval_file(path,pin):
    trusted_path(path)
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==0 and stat.S_IMODE(st.st_mode)==0o600 and 0<st.st_size<=65536,'unsafe package approval')
    with tempfile.TemporaryFile() as buf:
        require(exact_digest(pin) and observed_file_bytes(path,st,buf)==pin,'package approval digest mismatch')
        buf.seek(0)
        def unique(pairs):
            obj={}
            for k,v in pairs:
                require(k not in obj,'duplicate approval key');obj[k]=v
            return obj
        obj=json.load(buf,object_pairs_hook=unique)
    require(isinstance(obj,dict) and set(obj)=={'schema','format','operation','predecessor_version','target_version','architecture','backup_manifest_sha256','package_sha256','target_files','compatibility_review'},'invalid package approval shape')
    require(type(obj['schema']) is int and obj['schema']==1 and obj['format'] in ('deb','rpm') and obj['operation'] in ('upgrade','rollback'),'invalid package approval operation')
    for key in ('predecessor_version','target_version','architecture'):
        require(isinstance(obj[key],str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9.+:~_-]{0,127}',obj[key]) is not None,'invalid package identity')
    require(obj['predecessor_version']!=obj['target_version'],'distinct package versions required')
    require(exact_digest(obj['backup_manifest_sha256']) and exact_digest(obj['package_sha256']),'independent package and backup pins required')
    require(isinstance(obj['target_files'],dict) and set(obj['target_files'])==set(PACKAGE_FILES) and all(exact_digest(v) for v in obj['target_files'].values()),'exact target runtime file digest set required')
    require(raw_text(obj['compatibility_review'],1024),'compatibility review reference required')
    return obj


def package_env():
    return {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C','LC_ALL':'C','DEBIAN_FRONTEND':'noninteractive'}


def package_query(args):
    r=subprocess.run(args,env=package_env(),stdin=subprocess.DEVNULL,capture_output=True,timeout=30)
    require(r.returncode==0 and 0<len(r.stdout)<=4096 and not r.stderr,'native package query refused')
    return r.stdout.decode('ascii').strip('\n')


def package_identity(fmt,package=None):
    if fmt=='deb':
        if package is None:
            status,name,version,arch=package_query(['/usr/bin/dpkg-query','-W','-f=${db:Status-Abbrev}\\n${Package}\\n${Version}\\n${Architecture}\\n','waf-proxy']).splitlines()
            require(status=='ii ','native package is not fully installed')
        else:
            name,version,arch=(package_query(['/usr/bin/dpkg-deb','-f',str(package),k]) for k in ('Package','Version','Architecture'))
    else:
        args=['/usr/bin/rpm','-q' if package is None else '-qp','--qf','%{NAME}\\n%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n%{ARCH}\\n', 'waf-proxy' if package is None else str(package)]
        name,version,arch=package_query(args).splitlines()
    require(name=='waf-proxy','unexpected package name')
    return (version,arch)


def package_expected(approval,which):
    return (approval[which+'_version'],approval['architecture'])


def package_output(args,dest,*,source=None,limit=PACKAGE_LIMIT):
    # Native archive readers stream only to a private file, never extract
    # package paths into the host. Inputs are independently approved artifacts.
    def constrain():resource.setrlimit(resource.RLIMIT_FSIZE,(limit,limit))
    with contextlib.ExitStack() as stack:
        inp=stack.enter_context(source.open('rb')) if source is not None else subprocess.DEVNULL
        out=stack.enter_context(dest.open('xb'))
        r=subprocess.run(args,stdin=inp,stdout=out,stderr=subprocess.DEVNULL,env=package_env(),timeout=120,preexec_fn=constrain)
        require(r.returncode==0,'native package payload reader refused')
        out.flush();os.fsync(out.fileno())
    require(0<dest.stat().st_size<=limit,'package payload size refused')


def package_guard_present(package,fmt,stage):
    # The new managed replacement must retain the incoming pre-replacement
    # admission contract. This is a marker check on a separately reviewed
    # exact package, not proof of arbitrary scriptlet behavior.
    marker=b'WAF_MANAGED_PACKAGE_ADMISSION_V1'
    control=stage/'control.archive'
    if fmt=='deb':
        package_output(['/usr/bin/dpkg-deb','--ctrl-tarfile',str(package)],control,limit=8<<20)
        seen=set()
        with tarfile.open(control,mode='r:') as t:
            for member in t:
                name=member.name.removeprefix('./')
                if name not in ('preinst','prerm'):continue
                require(name not in seen and member.isfile() and 0<member.size<=65536,'invalid package control member')
                with t.extractfile(member) as r:require(marker in r.read(65537),'package guard marker missing')
                seen.add(name)
        require(seen=={'preinst','prerm'},'package control guard missing')
    else:
        package_output(['/usr/bin/rpm','-qp','--qf','%{PREIN}',str(package)],control,limit=65536)
        require(marker in control.read_bytes(),'package guard marker missing')


def package_extract(package,fmt,stage,expected):
    archive=stage/'payload.archive'
    if fmt=='deb':
        package_output(['/usr/bin/dpkg-deb','--fsys-tarfile',str(package)],archive)
        paths={('lib/systemd/system/'+Path(k).name if k.startswith('usr/lib/systemd/system/') else k):k for k in PACKAGE_FILES}
        seen=set()
        with tarfile.open(archive,mode='r:') as t:
            for member in t:
                name=member.name.removeprefix('./')
                if name not in paths:continue
                rel=paths[name];require(rel not in seen and member.isfile() and 0<member.size<=128<<20,'invalid/duplicate runtime package member')
                seen.add(rel); out=stage/Path(rel).name
                with t.extractfile(member) as r, out.open('xb') as w:shutil.copyfileobj(r,w)
        require(seen==set(PACKAGE_FILES),'runtime package member missing')
    else:
        package_output(['/usr/bin/rpm2cpio',str(package)],archive)
        for rel in PACKAGE_FILES:
            package_output(['/usr/bin/cpio','-i','--to-stdout','--quiet','./'+rel,rel],stage/Path(rel).name,source=archive,limit=128<<20)
    for rel,mode in PACKAGE_FILES.items():
        f=stage/Path(rel).name
        require(digest(f)==expected[rel],'approved runtime member digest mismatch')
        f.chmod(mode)
    return stage/'waf-proxy'


def package_checker(binary,pin,service,flag,fd=None,evidence_fd=None):
    # The executable is in a root-private staging directory. Use an inherited
    # read-only executable descriptor rather than making that directory public.
    before=check_evidence_binary(binary,pin)
    require(service.pw_uid!=0 and service.pw_gid!=0,'non-root package checker required')
    exe=os.open(binary,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(exe)
        require((st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)==before,'package checker identity changed')
        args=[f'/proc/self/fd/{exe}',flag]
        fds=(exe,) if fd is None else (exe,fd)
        if evidence_fd is not None:
            require(flag=='-verify-package-ha-audit-dirs' and fd is not None,'invalid paired package evidence descriptors')
            fds=(exe,fd,evidence_fd)
            args.append(f'/proc/self/fd/{fd}:/proc/self/fd/{evidence_fd}')
        elif fd is not None:args.append(f'/proc/self/fd/{fd}')
        r=subprocess.run(args,pass_fds=fds,user=service.pw_uid,group=service.pw_gid,extra_groups=[],cwd='/',env=package_env(),stdin=subprocess.DEVNULL,capture_output=True,timeout=90)
        require(check_evidence_binary(binary,pin)==before,'package checker identity changed')
        return r
    finally:os.close(exe)


# E07.2: known configuration-side API state, never a generic JSON migrator.
API_STATE_NAMES = frozenset(('sitemap.json','api-operations.json','api-schema.json','api-contracts.json',
    'api-positive-schema.json','api-identity.json','api-sequence.json','api-object-locators.json',
    'api-object-relationships.json','api-bola-candidates.json','api-bola-policy.json','api-graphql.json',
    'api-sequence.key','api-object-locator.key','api-object-relationship.key','api-state-manifest.json'))
API_V1_MIGRATION = API_STATE_NAMES - {'sitemap.json','api-sequence.json','api-sequence.key','api-object-locator.key','api-object-relationship.key'}
SCHEMA_INTENT = 'api-schema-migration-incomplete.json'
SCHEMA_RESULT = 'api-schema-migration-complete.json'


REVIEW_STATE_ROOT = 'etc/waf/config.json.policy-review'


def package_review_state_present(entries):
    # Refuse alternate review journals in the fixed managed config tree rather
    # than treating unknown state as an empty supported inventory.
    roots={ '/'.join(k.split('/')[:i+1]) for k in entries if k.startswith('etc/waf/')
            for i,part in enumerate(k.split('/')) if part.endswith('.policy-review') }
    require(roots<={REVIEW_STATE_ROOT},'unsupported policy journal location')
    if roots:
        require(entries.get(REVIEW_STATE_ROOT,{}).get('kind')=='dir','policy journal directory missing')
    return bool(roots)


def require_no_pending_draft_txn(entries):
    # Auxiliary draft recovery has its own exact retained Audit linkage. Backup
    # remains possible, but an unresolved marker cannot be discarded by restore,
    # target replacement, identity migration, or an older reader.
    require('etc/waf/config.json.draft.txn' not in entries,
            'pending auxiliary draft transaction evidence; preserve and reconcile before maintenance')


def package_check_review_state(image,entries,binary,pin):
    require_no_pending_draft_txn(entries)
    peer_root=REVIEW_STATE_ROOT+'/peer-v1'
    peer_state=any(k==peer_root or k.startswith(peer_root+'/') for k in entries)
    require(not any(k.endswith('.ha-sync.json') for k in entries if k.startswith('etc/waf/')),
            'legacy HA receipt evidence cannot authorize restore or replacement')
    row=entries.get('etc/waf/config.json')
    if row is not None:
        require(row.get('kind')=='file' and 0<row.get('size',0)<=LOCAL_IDENTITY_MAX_CONFIG,'unsafe config identity image')
        path=safe_path(image,'etc/waf/config.json')
        st=path.lstat();require(st.st_size==row['size'],'config identity image size changed')
        buf=io.BytesIO();require(observed_file_bytes(path,st,buf)==row['sha256'],'config identity image changed')
        raw=buf.getvalue()
        _,_,ids=local_identity_scan(raw)
        if ids:local_identity_target_check(image,binary,pin)
        obj=json.loads(raw)
        require(not any(k.casefold()=='ha' and k!='ha' for k in obj),'noncanonical HA config field')
        ha=obj.get('ha')
        if ha is None:ha={}
        require(isinstance(ha,dict),'invalid HA config object')
        peer_fields={'peer_transactions','node_id','peer_node_id','peer_cert_sha256'}
        require(not any(k.casefold() in peer_fields and k not in peer_fields for k in ha),'noncanonical HA peer field')
        peer_state=peer_state or any(k in ha for k in peer_fields)
    if peer_state:
        require(row is not None,'peer state requires exact managed config')
        service=pwd.getpwnam('waf')
        fd=os.open(safe_path(image,'etc/waf'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            r=package_checker(binary,pin,service,'-verify-package-ha-peer-dir',fd)
            require(r.returncode==0 and r.stdout==b'PACKAGE_HA_PEER_V1_VERIFIED_NO_ACTIVATION\n' and not r.stderr,
                    'target cannot verify HA peer state; offline HOLD')
        finally:os.close(fd)
    if not package_review_state_present(entries):return
    service=pwd.getpwnam('waf')
    fd=os.open(safe_path(image,'etc/waf'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=package_checker(binary,pin,service,'-verify-package-review-journal-dir',fd)
        require(r.returncode==0 and r.stdout==b'PACKAGE_REVIEW_JOURNAL_VERIFIED_NO_ACTIVATION\n' and not r.stderr,'target cannot verify committed policy journal; offline HOLD')
    finally:os.close(fd)


def package_local_api_observed(image,entries):
    local=False; total=0
    for name in sorted(API_STATE_NAMES):
        if not name.endswith('.json'):continue
        rel='etc/waf/'+name; row=entries.get(rel)
        if row is None:continue
        require(row.get('kind')=='file' and 0<row.get('size',-1)<=32<<20,'API state image refused')
        total+=row['size'];require(total<=128<<20,'API state aggregate limit')
        path=safe_path(image,rel);st=path.lstat();buf=io.BytesIO()
        require(st.st_size==row['size'] and observed_file_bytes(path,st,buf)==row['sha256'],'API state image changed')
        # Check decoded strings as well as canonical writer bytes: escaped
        # namespace text must not permit an older target to accept this image.
        stack=[json.loads(buf.getvalue())]
        while stack:
            item=stack.pop()
            if isinstance(item,str):local=local or item.startswith('local:acct_')
            elif isinstance(item,list):stack.extend(item)
            elif isinstance(item,dict):stack.extend(item.values())
    return local


def package_check_api_state(image,entries,binary,pin):
    # The directory FD permits only the independently approved target's
    # read-only checker to inspect the original state; no loader/autosave.
    service=pwd.getpwnam('waf')
    require(entries.get('etc/waf',{}).get('kind')=='dir','fixed config directory absent')
    fd=os.open(safe_path(image,'etc/waf'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=package_checker(binary,pin,service,'-verify-package-api-state-dir',fd)
        require(r.returncode==0 and r.stdout==b'PACKAGE_API_STATE_VERIFIED_NO_ACTIVATION\n' and not r.stderr,'target cannot verify API state format')
        if package_local_api_observed(image,entries):
            r=package_checker(binary,pin,service,'-verify-package-api-local-actors-dir',fd)
            require(r.returncode==0 and r.stdout==b'PACKAGE_API_LOCAL_ACTORS_V1_VERIFIED_NO_ACTIVATION\n' and not r.stderr,
                    'target lacks local API actor compatibility; offline HOLD')
    finally:os.close(fd)


def migrate_api_v1_bytes(raw):
    return migrate_api_version_bytes(raw,0,1)


def migrate_api_version_bytes(raw,predecessor,successor):
    # Modify only the exact top-level version token (or insert it). Never
    # reserialize numbers, nested fields, evidence IDs or secret values.
    require(0<len(raw)<=32<<20,'state migration byte limit')
    text=raw.decode('utf-8')
    def unique(pairs):
        out={}
        for k,v in pairs:
            require(k not in out,'duplicate state key');out[k]=v
        return out
    def invalid_constant(_):raise ValueError('non-JSON constant')
    decoder=json.JSONDecoder(object_pairs_hook=unique,parse_constant=invalid_constant)
    obj=decoder.decode(text.lstrip(' \t\r\n'))
    require(isinstance(obj,dict) and bool(obj),'state object required')
    require(not any(k.lower()=='version' and k!='version' for k in obj),'noncanonical version key')
    require(type(obj.get('version',0)) is int and obj.get('version',0)==predecessor,'exact predecessor version required')
    require(obj.get('pending') is None,'unresolved state cannot migrate')
    require((predecessor,successor) in ((0,1),(1,2),(1,3),(2,3)),'unsupported forward migration')
    start=len(text)-len(text.lstrip(' \t\r\n')); i=start+1
    def ws(pos):
        while pos<len(text) and text[pos] in ' \t\r\n':pos+=1
        return pos
    while True:
        i=ws(i); k,end=decoder.raw_decode(text,i); i=ws(end)
        require(text[i]==':','invalid state object');i=ws(i+1)
        _,end=decoder.raw_decode(text,i)
        if k=='version':return (text[:i]+str(successor)+text[end:]).encode('utf-8')
        i=ws(end)
        if text[i]=='}':break
        require(text[i]==',','invalid state delimiter');i+=1
    require(predecessor==0,'explicit predecessor required')
    return (text[:start+1]+'"version":'+str(successor)+','+text[start+1:]).encode('utf-8')


def migrate_legacy_operation_identity_bytes(raw):
    # Explicit semantic migration of the existing v0 operation image. The
    # live loader already derives empty IDs/fingerprints from these fields.
    # Preserve every other JSON token (including large integers and escapes).
    versioned=migrate_api_v1_bytes(raw)
    text=versioned.decode('utf-8')
    decoder=json.JSONDecoder()
    def ws(pos):
        while pos<len(text) and text[pos] in ' \t\r\n':pos+=1
        return pos
    def members(pos):
        pos=ws(pos);require(text[pos]=='{','operation migration object required');pos=ws(pos+1)
        while text[pos]!='}':
            key,end=decoder.raw_decode(text,pos);pos=ws(end)
            require(isinstance(key,str) and text[pos]==':','invalid operation migration member')
            start=ws(pos+1);value,end=decoder.raw_decode(text,start)
            yield key,value,start,end
            pos=ws(end)
            if text[pos]=='}':break
            require(text[pos]==',','invalid operation migration delimiter');pos=ws(pos+1)
    top={key:(value,start,end) for key,value,start,end in members(0)}
    require('operations' in top,'operation migration inventory missing')
    rows,start,_=top['operations']
    # A semantic plan must actually materialize historical identities.
    # Empty inventories can still use the original version-only plan.
    require(isinstance(rows,list) and rows,'no legacy operation rows to migrate')
    require(len(rows)<=10000,'operation migration exceeds existing inventory capacity')
    edits=[];seen=set();pos=ws(start+1)
    for row in rows:
        require(isinstance(row,dict),'operation migration row required')
        fields={key:(value,a,b) for key,value,a,b in members(pos)}
        identity_fields=('site','method','path','id','fingerprint')
        require(all(k in fields for k in identity_fields),'operation migration identity fields missing')
        # The Go decoder may accept case-insensitive struct field aliases.
        # Do not derive or replace a field with an ambiguous decoded value.
        canonical_fields=(*identity_fields,'discovery_path')
        require(not any(k.lower() in canonical_fields and k not in canonical_fields for k in fields),'noncanonical legacy operation identity field')
        site,method,path,identity,fingerprint=(fields[k][0] for k in ('site','method','path','id','fingerprint'))
        require(all(isinstance(v,str) for v in (site,method,path,identity,fingerprint)),'operation migration identity fields must be strings')
        require(not row.get('discovery_path'),'legacy reclassification requires separate review')
        # Go's strings.ToLower/ToUpper and TrimSpace differ from Python for
        # some Unicode inputs. Limit derivation to the exact shared ASCII
        # domain; refuse unsupported inputs rather than invent identities.
        require(site.strip(' ') and method and path.startswith('/') and
                all(32<=ord(c)<=126 for c in site+method),'unsupported legacy operation identity domain')
        canonical_site=site.strip(' ').lower();canonical_method=method.upper()
        expected_id=hashlib.sha256((canonical_site+'|'+canonical_method+'|'+path).encode('utf-8')).hexdigest()[:32]
        expected_fp=hashlib.sha256((canonical_method+' '+path).encode('utf-8')).hexdigest()
        require(identity in ('',expected_id) and fingerprint in ('',expected_fp),'legacy operation identity conflicts with source')
        require(expected_id not in seen,'legacy operation identity collision');seen.add(expected_id)
        for key,current,expected in (('id',identity,expected_id),('fingerprint',fingerprint,expected_fp)):
            if not current:
                _,a,b=fields[key];edits.append((a,b,json.dumps(expected)))
        _,end=decoder.raw_decode(text,pos);pos=ws(end)
        if text[pos]==',':pos=ws(pos+1)
        else:require(text[pos]==']','invalid operation migration inventory delimiter')
    require(text[pos]==']','operation migration inventory incomplete')
    require(edits,'no empty legacy operation identity fields to materialize')
    parts=[];last=0
    for a,b,value in sorted(edits):
        parts.extend((text[last:a],value));last=b
    parts.append(text[last:]);result=''.join(parts).encode('utf-8')
    require(len(result)<=32<<20,'migration successor too large')
    return result


def schema_plan(backup,name,pin,binary,checker_pin,*,materialize_operation_identity=False):
    require(name in API_V1_MIGRATION,'unsupported migration target; no implicit conversion')
    require(not materialize_operation_identity or name=='api-operations.json','semantic identity migration supports API operations only')
    require(exact_digest(pin),'independent backup manifest pin required')
    old=verify(backup)['entries'];require(digest(backup/'manifest.json')==pin,'schema backup pin mismatch')
    rel='etc/waf/'+name; row=old.get(rel,{})
    require(row.get('kind')=='file' and 0<row.get('size',0)<=32<<20,'missing or oversized migration state')
    package_check_api_state(backup/'image',old,binary,checker_pin)
    path=safe_path(backup/'image',rel);raw=path.read_bytes()
    require(hashlib.sha256(raw).hexdigest()==row['sha256'],'schema source changed')
    version=json.loads(raw).get('version',0)
    operation='legacy_zero_to_one'
    if materialize_operation_identity:
        require(version==0,'semantic identity migration requires legacy version zero')
        new=migrate_legacy_operation_identity_bytes(raw);operation='legacy_zero_to_one_materialized_operation_identity'
    elif version==0:new=migrate_api_v1_bytes(raw)
    elif name in ('api-schema.json','api-bola-policy.json','api-graphql.json','api-positive-schema.json','api-identity.json') and version==1:
        new=migrate_api_version_bytes(raw,1,2);operation='clean_one_to_two'
    elif name in ('api-schema.json','api-bola-policy.json') and version==2:
        new=migrate_api_version_bytes(raw,2,3);operation='clean_two_to_three'
    elif name=='api-contracts.json' and version in (1,2):
        new=migrate_api_version_bytes(raw,version,3);operation='clean_'+str(version)+'_to_three'
    else:raise ValueError('unsupported explicit state migration')
    require(len(new)<=32<<20,'migration successor too large')
    plan={'schema':1,'backup_manifest_sha256':pin,'checker_sha256':checker_pin,'path':rel,
          'before_sha256':row['sha256'],'after_sha256':hashlib.sha256(new).hexdigest(),
          'before_size':len(raw),'after_size':len(new),'operation':operation}
    require(verify(backup)['entries']==old and digest(backup/'manifest.json')==pin,'schema backup changed')
    return plan,old,new


def schema_expected_rows(old,plan):
    rows={k:dict(v) for k,v in old.items()};rows[plan['path']].update(sha256=plan['after_sha256'],size=plan['after_size']);return rows


def schema_observed(root,old,plan):
    actual=package_stable_rows(inventory(root))
    if actual==package_stable_rows(old):return 'predecessor'
    if actual==package_stable_rows(schema_expected_rows(old,plan)):return 'target'
    return 'conflict'


def schema_guard(root,home,check_offline,*,recover=False):
    require(root==Path('/'),'live schema migration requires fixed host root')
    check_offline();package_quiescent();restore_activation_check(root)
    require(not raw_receipt_holds(home) and not metadata_receipt_holds(home) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'prior maintenance HOLD')
    require(not any(raw_exists(home/n) for n in (PACKAGE_INTENT,'source-upgrade-incomplete.json',SCHEMA_RESULT)),'prior replacement or migration requires review')
    require(raw_exists(home/SCHEMA_INTENT)==recover,'unexpected schema migration intent state')


def schema_apply(root,home,backup,name,pin,binary,checker_pin,plan_pin,check_offline,*,materialize_operation_identity=False):
    schema_guard(root,home,check_offline)
    plan,old,new=schema_plan(backup,name,pin,binary,checker_pin,materialize_operation_identity=materialize_operation_identity)
    require(exact_digest(plan_pin) and metadata_json_sha(plan)==plan_pin,'independently approved migration plan required')
    require(inventory(root)==old,'live tree differs from approved backup')
    installed=[r for r in ('usr/bin/waf-proxy','usr/local/bin/waf-proxy') if r in old]
    require(len(installed)==1 and old[installed[0]].get('sha256')==checker_pin,'migration checker must match exact installed runtime')
    # Validate the successor in a private copy of the configuration directory.
    # Preserve actual modes/ownership/xattrs; only the chosen state file changes.
    stage=Path(tempfile.mkdtemp(prefix='.waf-schema-preflight-',dir=home))
    scoped={k:v for k,v in old.items() if k=='etc/waf' or (k.startswith('etc/waf/') and k[len('etc/waf/'):] in API_STATE_NAMES)}
    require(shutil.disk_usage(home).free>=sum(v.get('size',0) for v in scoped.values())+(256<<20),'insufficient migration staging headroom')
    copy_image(backup/'image',stage,scoped)
    successor=stage/'successor.json';fd=os.open(successor,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(new);f.flush();os.fsync(f.fileno())
    syncdir(stage)
    rel=plan['path'];replace_file(successor,safe_path(stage,rel),old[rel],plan['after_sha256'],os.replace)
    # The staged file is the approved successor, not the predecessor. Use
    # the successor's exact manifest row for the local-actor and target checks.
    staged_rows=schema_expected_rows(scoped,plan)
    package_check_api_state(stage,staged_rows,binary,checker_pin)
    schema_guard(root,home,check_offline)
    require(inventory(root)==old and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin and digest(successor)==plan['after_sha256'],'migration preflight changed')
    check_evidence_binary(binary,checker_pin)
    require(shutil.disk_usage((root/rel).parent).free>=len(new)+(256<<20),'insufficient migration replacement headroom')
    intent={'schema':1,'backup':str(backup),'plan':plan,'plan_sha256':plan_pin,'activation':'NOT_RUN'}
    write_json(home/SCHEMA_INTENT,intent)
    check_offline();require(inventory(root)==old,'live state changed after intent')
    replace_file(successor,safe_path(root,rel),old[rel],plan['after_sha256'],os.replace)
    require(schema_observed(root,old,plan)=='target','migration successor mismatch; HOLD')
    package_check_api_state(root,schema_expected_rows(old,plan),binary,checker_pin)
    check_offline();package_quiescent()
    require(schema_observed(root,old,plan)=='target' and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin,'migration final state changed; HOLD')
    result=dict(intent,status='API_SCHEMA_MIGRATED_NO_ACTIVATION',observed='target')
    write_json(home/SCHEMA_RESULT,result);(home/SCHEMA_INTENT).unlink();syncdir(home);return result


def schema_recover(root,home,backup,name,pin,binary,checker_pin,plan_pin,check_offline,*,observed=None,review=None,materialize_operation_identity=False):
    schema_guard(root,home,check_offline,recover=True)
    plan,old,_=schema_plan(backup,name,pin,binary,checker_pin,materialize_operation_identity=materialize_operation_identity)
    intent={'schema':1,'backup':str(backup),'plan':plan,'plan_sha256':plan_pin,'activation':'NOT_RUN'}
    require(exact_digest(plan_pin) and metadata_json_sha(plan)==plan_pin and private_json(home/SCHEMA_INTENT,65536)==intent,'migration intent does not match independent inputs')
    installed=[r for r in ('usr/bin/waf-proxy','usr/local/bin/waf-proxy') if r in old]
    require(len(installed)==1 and old[installed[0]].get('sha256')==checker_pin,'recovery checker must match exact installed runtime')
    side=schema_observed(root,old,plan)
    if observed is None:return dict(intent,status='API_SCHEMA_MIGRATION_HOLD',observed=side)
    require(side in ('target','predecessor') and observed==side and raw_text(review,512),'exact observed side and review required')
    # Recovery always restores the original bytes; never repeats migration.
    if side=='target':
        check_offline();require(schema_observed(root,old,plan)==side,'migration state changed')
        rel=plan['path'];replace_file(safe_path(backup/'image',rel),safe_path(root,rel),old[rel],plan['before_sha256'],os.replace)
    package_check_api_state(root,old,binary,checker_pin)
    check_offline();package_quiescent()
    require(schema_observed(root,old,plan)=='predecessor' and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin,'migration recovery mismatch; HOLD')
    result=dict(intent,status='API_SCHEMA_PREDECESSOR_RESTORED_NO_ACTIVATION',observed='predecessor',review_reference=review)
    write_json(home/SCHEMA_RESULT,result);(home/SCHEMA_INTENT).unlink();syncdir(home);return result


def package_governance_present(entries):
    prefix=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY+'/'
    return any(k.startswith(prefix+name) for k in entries
               for name in ('retention-governance.','preservation-receipts.'))


def package_local_governance_observed(image,entries):
    # Compatibility for the additive local actor representation. Check the
    # captured bytes, not current account names: deleted accounts can still
    # own historical evidence. Old OIDC-only images keep their existing path.
    if not package_governance_present(entries):return False
    root=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    prefix=root+'/'
    local=False
    for rel,row in sorted(entries.items()):
        if not (rel.startswith(prefix+'retention-governance.') or
                rel.startswith(prefix+'preservation-receipts.')):continue
        name=rel[len(prefix):]
        require(name in HISTORY_LIMITS and row.get('kind')=='file' and 0<=row.get('size',-1)<=HISTORY_LIMITS[name],
                'unknown or oversized governance state')
        path=safe_path(image,rel);st=path.lstat()
        require(st.st_size==row['size'],'governance image size changed')
        buf=io.BytesIO()
        require(observed_file_bytes(path,st,buf)==row['sha256'],'governance image changed')
        # The shipping canonical JSON writer emits the local prefix literally.
        # A match elsewhere in a record conservatively requires the checker.
        local=local or b'"local:acct_' in buf.getvalue()
    return local


def package_check_governance(image,entries,binary,pin):
    if not package_local_governance_observed(image,entries):return
    root=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    require(binary is not None and exact_digest(pin),'local governance requires independently pinned compatible target')
    service=pwd.getpwnam('waf')
    fd=os.open(safe_path(image,root),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=package_checker(binary,pin,service,'-verify-package-governance-dir',fd)
        require(r.returncode==0 and r.stdout==b'PACKAGE_GOVERNANCE_V1_VERIFIED_NO_ACTIVATION\\n' and not r.stderr,
                'target cannot verify committed local governance state; offline HOLD')
    finally:os.close(fd)



def package_history_present(entries):
    root=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    return any(k==root or k.startswith(root+'/') for k in entries)


def package_incident_present(entries):
    root=EVIDENCE_ROOT+'/active-incidents'
    return any(k==root or k.startswith(root+'/') for k in entries)


def package_check_committed_dir(image,entries,binary,pin,root,limits,flag,receipt):
    # Reuse pinned target execution; compare the exact bounded backup inventory
    # before and after. This admits compatibility, not activation or replay.
    scoped={k:v for k,v in entries.items() if k==root or k.startswith(root+'/')}
    if not scoped:return
    require(binary is not None and exact_digest(pin),'committed state requires pinned compatible target')
    service=pwd.getpwnam('waf');owner=(service.pw_uid,service.pw_gid)
    d=scoped.get(root,{})
    require(d.get('kind')=='dir' and d.get('mode')==0o700 and (d.get('uid'),d.get('gid'))==owner,'unsafe committed state directory')
    for rel,row in scoped.items():
        if rel==root:continue
        name=rel[len(root)+1:]
        require(name in limits and row.get('kind')=='file' and row.get('mode')==0o600 and (row.get('uid'),row.get('gid'))==owner and 0<=row.get('size',-1)<=limits[name],'unknown or unsafe committed state member')
    def observe():
        return inventory(image,roots=(root,),allowed_paths=set(scoped),file_limit=max(limits.values()))
    require(observe()==scoped,'committed state inventory changed')
    path=safe_path(image,root)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        before=file_observation(os.fstat(fd))
        require(file_observation(path.lstat())==before,'committed state directory changed')
        r=package_checker(binary,pin,service,flag,fd)
        require(r.returncode==0 and r.stdout==receipt and not r.stderr,'target cannot verify committed state; offline HOLD')
        require(file_observation(os.fstat(fd))==before and file_observation(path.lstat())==before and observe()==scoped,'committed state changed after verification')
    finally:os.close(fd)


def package_check_history(image,entries,binary,pin):
    package_check_committed_dir(image,entries,binary,pin,EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY,HISTORY_LIMITS,
        '-verify-package-history-dir',b'PACKAGE_HISTORY_V1_VERIFIED_NO_ACTIVATION\n')
    # A retained receipt registry references the actual Admin Audit bytes.
    # The existing history-only decoder cannot prove that cross-store link.
    package_check_evidence_links(image,entries,binary,pin)


def package_check_evidence_links(image,entries,binary,pin):
    hist=EVIDENCE_ROOT+'/'+EVIDENCE_HISTORY
    if hist+'/preservation-receipts.v1' not in entries:return
    require(binary is not None and exact_digest(pin),'receipt links require pinned compatible target')
    service=pwd.getpwnam('waf')
    audit_prefix=EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT
    scoped={k:v for k,v in entries.items() if k==hist or k.startswith(hist+'/') or k.startswith(audit_prefix)}
    def observe():
        return evidence_inventory(image,service.pw_uid)
    require(observe()==scoped,'captured history/audit evidence inventory changed')
    path=safe_path(image,EVIDENCE_ROOT)
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        before=file_observation(os.fstat(fd))
        require(file_observation(path.lstat())==before,'captured evidence root changed')
        r=package_checker(binary,pin,service,'-verify-package-evidence-links-dir',fd)
        require(r.returncode==0 and r.stdout==b'PACKAGE_EVIDENCE_LINKS_V1_VERIFIED_NO_ACTIVATION\n' and not r.stderr,
                'target cannot verify captured preservation/audit links; offline HOLD')
        require(file_observation(os.fstat(fd))==before and file_observation(path.lstat())==before and observe()==scoped,
                'captured history/audit evidence changed after verification')
    finally:os.close(fd)


def package_check_incident(image,entries,binary,pin):
    package_check_committed_dir(image,entries,binary,pin,EVIDENCE_ROOT+'/active-incidents',{'incident.lock':0,'active.v1':4<<20},
        '-verify-package-incident-dir',b'PACKAGE_INCIDENT_V1_VERIFIED_NO_ACTIVATION\n')


def package_check_ha_audit_links(image,entries,binary,pin):
    # Verify the actual retained HA receipt-to-Audit relationship in a captured
    # image, not an external fencing claim. Never run under live Audit locks.
    peer=REVIEW_STATE_ROOT+'/peer-v1'
    audit=EVIDENCE_ROOT+'/'+EVIDENCE_AUDIT
    peer_rows={k:v for k,v in entries.items() if k==peer or k.startswith(peer+'/')}
    if not any(k.startswith(peer+'/') for k in peer_rows):return
    audit_rows={k:v for k,v in entries.items() if k.startswith(audit)}
    require(binary is not None and exact_digest(pin) and peer_rows.get(peer,{}).get('kind')=='dir','HA evidence requires pinned compatible target')
    require(audit in audit_rows and audit+'.lock' in audit_rows,'HA captured Audit absent')
    for rel,row in audit_rows.items():
        name=rel[len(EVIDENCE_ROOT)+1:]
        require(name in EVIDENCE_LIMITS and row.get('kind')=='file' and 0<=row.get('size',-1)<=EVIDENCE_LIMITS[name],'HA captured Audit inventory refused')
    def observe():
        current={EVIDENCE_ROOT+'/'+p.name for p in safe_path(image,EVIDENCE_ROOT).iterdir() if p.name.startswith(EVIDENCE_AUDIT)}
        require(current==set(audit_rows),'HA captured Audit membership changed')
        return (inventory(image,roots=(peer,),allowed_paths=set(peer_rows),file_limit=1<<20),
                inventory(image,roots=tuple(sorted(audit_rows)),allowed_paths=set(audit_rows),file_limit=5<<20))
    require(observe()==(peer_rows,audit_rows),'HA captured evidence changed')
    service=pwd.getpwnam('waf')
    cfg=safe_path(image,'etc/waf'); evidence=safe_path(image,EVIDENCE_ROOT)
    fd=os.open(cfg,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        ad=os.open(evidence,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            cb=file_observation(os.fstat(fd)); ab=file_observation(os.fstat(ad))
            require(file_observation(cfg.lstat())==cb and file_observation(evidence.lstat())==ab,'HA evidence directory changed')
            r=package_checker(binary,pin,service,'-verify-package-ha-audit-dirs',fd,evidence_fd=ad)
            require(r.returncode==0 and r.stdout==b'PACKAGE_HA_AUDIT_LINKS_V1_VERIFIED_NO_ACTIVATION\n' and not r.stderr,'target cannot verify retained HA and Audit linkage; offline HOLD')
            require(file_observation(os.fstat(fd))==cb and file_observation(cfg.lstat())==cb and file_observation(os.fstat(ad))==ab and file_observation(evidence.lstat())==ab and observe()==(peer_rows,audit_rows),'HA captured evidence changed after verification')
        finally:os.close(ad)
    finally:os.close(fd)


def package_check_state(image,entries,binary,pin):
    service=pwd.getpwnam('waf')
    require(entries.get('etc/waf/config.json',{}).get('kind')=='file','fixed config absent from package image')
    r=package_checker(binary,pin,service,'-package-lifecycle-capability')
    require(r.returncode==0 and r.stdout==b'PACKAGE_LIFECYCLE_V1_NO_ACTIVATION\n' and not r.stderr,'target lacks managed package capability')
    package_check_api_state(image,entries,binary,pin)
    package_check_review_state(image,entries,binary,pin)
    package_check_ha_audit_links(image,entries,binary,pin)
    if package_history_present(entries):package_check_history(image,entries,binary,pin)
    if package_incident_present(entries):package_check_incident(image,entries,binary,pin)
    check_managed_rule_target(image,entries,binary,pin,descriptor_exec=True)
    if SOC_ROOT in entries:check_soc_image(image,entries,binary,pin,descriptor_exec=True)
    if package_outbox_present(entries):package_check_outbox(image,entries,binary,pin)


def package_outbox_present(entries):
    spool=EVIDENCE_ROOT+'/notification-outbox'
    return any(k==spool or k.startswith(spool+'/') for k in entries)


def package_check_outbox(image,entries,binary,pin):
    # Reuse the same pinned committed-state decoder for packaged and
    # standalone maintenance. Backup alone may preserve unresolved evidence;
    # this check admits only a complete committed image, never repairs it.
    spool=EVIDENCE_ROOT+'/notification-outbox'
    lock=spool+'/outbox.lock'; rel=spool+'/state.json'
    scoped={k:v for k,v in entries.items() if k==spool or k.startswith(spool+'/')}
    if not scoped:return
    require(set(scoped)=={spool,lock,rel},'outbox incomplete, pending or unexpected; maintenance HOLD')
    service=pwd.getpwnam('waf')
    owner=(service.pw_uid,service.pw_gid)
    d=scoped[spool]; l=scoped[lock]; row=scoped[rel]
    require(d['kind']=='dir' and d['mode']==0o700 and (d['uid'],d['gid'])==owner and l['kind']=='file' and l['mode']==0o600 and l['size']==0 and (l['uid'],l['gid'])==owner,'unsafe outbox inventory')
    require(row['kind']=='file' and 0<row['size']<=5<<20 and (row['uid'],row['gid'])==owner and row['mode']==0o600,'unsafe outbox state image')
    require(inventory(image,roots=(spool,),allowed_paths=set(scoped),file_limit=5<<20)==scoped,'outbox inventory changed')
    path=safe_path(image,rel)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and stat.S_IMODE(st.st_mode)==0o600 and (st.st_uid,st.st_gid)==owner and st.st_size==row['size'] and file_observation(path.lstat())==file_observation(st),'unsafe outbox descriptor')
        with os.fdopen(os.dup(fd),'rb') as f:raw=f.read((5<<20)+1)
        require(len(raw)==row['size'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'outbox image changed')
        os.lseek(fd,0,os.SEEK_SET)
        result=package_checker(binary,pin,service,'-verify-package-outbox',fd)
        require(result.returncode==0 and result.stdout==b'PACKAGE_OUTBOX_VERIFIED_NO_ACTIVATION\n' and not result.stderr,'target cannot verify committed outbox')
        require(file_observation(os.fstat(fd))==file_observation(st) and file_observation(path.lstat())==file_observation(st) and inventory(image,roots=(spool,),allowed_paths=set(scoped),file_limit=5<<20)==scoped,'outbox inventory changed after verification')
    finally:os.close(fd)


def package_stable_rows(entries,roots=None):
    # Package managers touch directory mtime when installing their entries;
    # preserve all other recorded state metadata and all file mtime/content.
    return {k:{a:b for a,b in v.items() if a!='mtime_ns' or v['kind']!='dir'} for k,v in entries.items() if roots is None or any(k==r or k.startswith(r+'/') for r in roots)}


def package_quiescent():
    # Supplemental visible-process check; not a host-wide package-manager
    # mutex, cgroup fence, or protection from privileged/unseen processes.
    service=pwd.getpwnam('waf');require(service.pw_uid!=0,'nonroot waf identity required')
    for pid in Path('/proc').iterdir():
        if not pid.name.isdecimal():continue
        try:
            status=(pid/'status').read_text();comm=(pid/'comm').read_text().strip()
            uid=re.search(r'^Uid:\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s+([0-9]+)\s*$',status,re.M)
            require(uid is not None and service.pw_uid not in map(int,uid.groups()),'WAF writer still visible')
            require(comm not in ('dpkg','dpkg-deb','rpm','rpm2cpio','apt','apt-get','dnf','dnf5','yum','microdnf'),'native package process still visible')
        except (FileNotFoundError,ProcessLookupError):continue


def package_postconditions(root,backup,approval,observed):
    old=verify(backup)['entries']; now=inventory(root)
    require(digest(backup/'manifest.json')==approval['backup_manifest_sha256'],'package backup pin mismatch')
    require(package_identity(approval['format'])==package_expected(approval,observed),'installed native package identity mismatch')
    require(not any(k in now for k in SWAP.values()),'mixed source/package installation refused')
    require(package_stable_rows(now,PACKAGE_STATE_ROOTS)==package_stable_rows(old,PACKAGE_STATE_ROOTS),'protected state differs; retain package HOLD')
    if observed=='predecessor':
        require(package_stable_rows(now)==package_stable_rows(old),'predecessor inventory differs')
    else:
        for rel,mode in PACKAGE_FILES.items():
            row=now.get(rel,{})
            require(row.get('kind')=='file' and row.get('sha256')==approval['target_files'][rel] and row.get('mode')==mode and row.get('uid')==0 and row.get('gid')==0,'installed runtime member mismatch')
        package_check_state(backup/'image',old,safe_path(root,'usr/bin/waf-proxy'),approval['target_files']['usr/bin/waf-proxy'])
    require(inventory(root)==now and verify(backup)['entries']==old and digest(backup/'manifest.json')==approval['backup_manifest_sha256'],'package postcondition changed')
    return {'schema':1,'status':'PACKAGE_'+observed.upper()+'_OBSERVED_NO_ACTIVATION','activation':'NOT_RUN','state_scope':'fixed_protected_paths','package_manager_database_recovery':'not_proven'}


def package_replace(root,home,backup,approval,approval_pin,package,check_offline):
    require(root==Path('/'),'managed native package execution requires actual fixed host root')
    require(not any(raw_exists(home/n) for n in (PACKAGE_INTENT,PACKAGE_RESULT,'source-upgrade-incomplete.json')),'prior replacement receipt requires operator review')
    restore_activation_check(root)
    require(not raw_receipt_holds(home) and not metadata_receipt_holds(home) and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'maintenance HOLD')
    package_quiescent()
    old=verify(backup)['entries'];require(digest(backup/'manifest.json')==approval['backup_manifest_sha256'] and inventory(root)==old,'live state differs from approved full image')
    require(not any(k in old for k in SWAP.values()) and set(PACKAGE_FILES)<=set(old),'complete existing native package inventory required')
    require(package_identity(approval['format'])==package_expected(approval,'predecessor'),'installed predecessor mismatch')
    trusted_path(package);st=package.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and 0<st.st_size<=PACKAGE_LIMIT,'unsafe approved package file')
    require(shutil.disk_usage(home).free>=st.st_size+PACKAGE_LIMIT+(len(PACKAGE_FILES)*128<<20)+256*1024*1024,'insufficient staging headroom')
    stage=Path(tempfile.mkdtemp(prefix='.waf-package-preflight-',dir=home))
    target=stage/('candidate.'+approval['format'])
    with target.open('xb') as w:
        require(observed_file_bytes(package,st,w)==approval['package_sha256'],'approved package digest mismatch');w.flush();os.fsync(w.fileno())
    require(package_identity(approval['format'],target)==package_expected(approval,'target'),'target package identity mismatch')
    if approval['format']=='deb':
        op='gt' if approval['operation']=='upgrade' else 'lt'
        require(subprocess.run(['/usr/bin/dpkg','--compare-versions',approval['target_version'],op,approval['predecessor_version']],env=package_env(),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0,'package version direction mismatch')
    package_guard_present(target,approval['format'],stage)
    binary=package_extract(target,approval['format'],stage,approval['target_files'])
    package_check_state(backup/'image',old,binary,approval['target_files']['usr/bin/waf-proxy'])
    check_offline();package_quiescent()
    require(inventory(root)==old and verify(backup)['entries']==old and digest(target)==approval['package_sha256'] and digest(backup/'manifest.json')==approval['backup_manifest_sha256'] and package_identity(approval['format'])==package_expected(approval,'predecessor'),'state or package changed before replacement')
    syncdir(stage)
    token=secrets.token_hex(32)
    intent={'schema':1,'format':approval['format'],'backup':str(backup),'approval_sha256':approval_pin,'approval':approval,'token':token,'stage':str(stage),'activation':'NOT_RUN'}
    write_json(home/PACKAGE_INTENT,intent)
    env=package_env();env['WAF_PACKAGE_TRANSACTION']=token
    if approval['format']=='deb':cmd=['/usr/bin/dpkg','--force-confold','--install',str(target)]
    else:cmd=['/usr/bin/rpm','-U']+(['--oldpackage'] if approval['operation']=='rollback' else [])+[str(target)]
    # No dependency fetching or force/skip-script bypass. Any nonzero exit,
    # timeout, signal or postcondition failure retains the durable intent.
    check_offline()
    with (stage/'native-manager.log').open('xb') as log:
        try:r=subprocess.run(cmd,env=env,stdin=subprocess.DEVNULL,stdout=log,stderr=subprocess.STDOUT,timeout=600)
        finally:log.flush();os.fsync(log.fileno());syncdir(stage)
    write_json(stage/'native-manager-result.json',{'schema':1,'exit_code':r.returncode,'log_sha256':digest(stage/'native-manager.log'),'activation':'NOT_RUN'})
    require(r.returncode==0,'native replacement failed; package HOLD; no replay')
    check_offline();package_quiescent();result=package_postconditions(root,backup,approval,'target');check_offline();package_quiescent()
    result.update(approval_sha256=approval_pin,backup_manifest_sha256=approval['backup_manifest_sha256'],package_sha256=approval['package_sha256'],stage=str(stage),native_manager_exit=0,manager_log_sha256=digest(stage/'native-manager.log'))
    write_json(home/PACKAGE_RESULT,result);(home/PACKAGE_INTENT).unlink();syncdir(home)
    return result


def package_observe(root,home,backup,approval,approval_pin,check_offline,*,observed=None,review=None):
    intent=private_json(home/PACKAGE_INTENT,131072)
    require(isinstance(intent,dict) and intent.get('schema')==1 and intent.get('format')==approval['format'] and intent.get('backup')==str(backup) and intent.get('approval_sha256')==approval_pin and intent.get('approval')==approval and exact_digest(intent.get('token')) and intent.get('activation')=='NOT_RUN','package intent binding mismatch')
    stage=Path(intent.get('stage',''))
    require(stage.parent==home and stage.name.startswith('.waf-package-preflight-'),'package stage binding mismatch')
    private(stage)
    target=safe_path(stage,'candidate.'+approval['format'])
    require(target.is_file() and digest(target)==approval['package_sha256'],'retained approved package changed')
    require(not raw_exists(home/PACKAGE_RESULT),'terminal receipt plus intent requires independent manual review')
    restore_activation_check(root)
    require(not raw_receipt_holds(home) and not metadata_receipt_holds(home) and not raw_exists(home/'source-upgrade-incomplete.json') and not raw_exists(safe_path(root,RAW_ROOT)/RAW_PENDING),'other maintenance HOLD')
    check_offline();package_quiescent()
    if observed is None:
        # Only report observed predicates, not repair, activation or replay.
        matches=[]
        for value in ('predecessor','target'):
            try:package_postconditions(root,backup,approval,value);matches.append(value)
            except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError):pass
        check_offline();package_quiescent();return {'status':'PACKAGE_HOLD','exact_observations':matches,'activation':'NOT_RUN','automatic_recovery':'prohibited'}
    require(raw_text(review,1024),'explicit independent reconciliation review required')
    result=package_postconditions(root,backup,approval,observed);check_offline();package_quiescent()
    result.update(approval_sha256=approval_pin,backup_manifest_sha256=approval['backup_manifest_sha256'],package_sha256=approval['package_sha256'],stage=str(stage),review_reference=review,native_manager_exit='not_observed')
    write_json(home/PACKAGE_RESULT,result);(home/PACKAGE_INTENT).unlink();syncdir(home)
    return result



# Explicit local account migration. Keep unrelated configuration bytes exactly
# intact: only insert/replace the account_id member of legacy user objects.
LOCAL_IDENTITY_MAX_CONFIG = 40 << 20
LOCAL_IDENTITY_MAX_ACCOUNTS = 1024

def local_identity_scan(raw):
    require(0<len(raw)<=LOCAL_IDENTITY_MAX_CONFIG,'local identity config byte limit')
    text=raw.decode('utf-8')
    def unique(pairs):
        obj={}
        for k,v in pairs:
            require(k not in obj,'duplicate config key');obj[k]=v
        return obj
    def bad_constant(_):raise ValueError('non-JSON constant')
    dec=json.JSONDecoder(object_pairs_hook=unique,parse_constant=bad_constant)
    def ws(i):
        while i<len(text) and text[i] in ' \t\r\n':i+=1
        return i
    def members(start):
        require(text[start]=='{','config object required')
        i=ws(start+1);out={}
        while text[i]!='}':
            key,end=dec.raw_decode(text,i);require(isinstance(key,str),'object key required')
            pos=ws(end);require(text[pos]==':','invalid object member')
            pos=ws(pos+1);value,end=dec.raw_decode(text,pos)
            require(key not in out,'duplicate config key');out[key]=(value,pos,end)
            i=ws(end)
            if text[i]=='}':break
            require(text[i]==',','invalid object separator');i=ws(i+1)
        return out
    obj=dec.decode(text.lstrip(' \t\r\n'))
    require(isinstance(obj,dict),'config object required')
    root=members(ws(0))
    require(not any(k.casefold()=='users' and k!='users' for k in root),'noncanonical users key')
    if 'users' not in root or root['users'][0] is None:return text,[],set()
    rows,start,end=root['users']
    require(isinstance(rows,list),'unsupported account inventory')
    if not rows:return text,[],set()
    pos=ws(start+1);blanks=[];ids=set();usernames=set()
    for index,row in enumerate(rows):
        require(isinstance(row,dict) and text[pos]=='{','invalid user row')
        fields=members(pos)
        canonical={'account_id','username','password_hash','role','disabled'}
        require(not any(k.casefold() in canonical and k not in canonical for k in fields),'noncanonical account key')
        user=row.get('username');ph=row.get('password_hash');role=row.get('role')
        require(isinstance(user,str) and bool(user.strip()) and not user.strip().casefold().startswith('oidc:') and user.casefold() not in usernames,'invalid or duplicate username')
        usernames.add(user.casefold())
        require(isinstance(ph,str) and bool(ph) and role in ('admin','operator','reviewer','viewer') and type(row.get('disabled',False)) is bool,'invalid account fields')
        aid=row.get('account_id','')
        require(isinstance(aid,str),'invalid account identity')
        if aid:
            require(re.fullmatch(r'acct_[0-9a-f]{32}',aid) is not None and aid not in ids,'invalid or duplicate stable identity')
            ids.add(aid)
        elif 'account_id' in fields:
            _,a,b=fields['account_id'];blanks.append((index,a,b,False))
        else:
            blanks.append((index,pos+1,pos+1,True))
        _,finish=dec.raw_decode(text,pos);pos=ws(finish)
        if index+1<len(rows):
            require(text[pos]==',','invalid users separator');pos=ws(pos+1)
    require(text[pos]==']' and pos+1==end,'invalid users array')
    return text,blanks,ids

def local_identity_successor(raw,assignments):
    text,blanks,ids=local_identity_scan(raw)
    require(isinstance(assignments,list) and 0<len(assignments)==len(blanks)<=LOCAL_IDENTITY_MAX_ACCOUNTS,'exact bounded nonempty migration assignments required')
    patches=[]
    for (index,a,b,insert),item in zip(blanks,assignments):
        require(isinstance(item,dict) and set(item)=={'index','account_id'} and type(item['index']) is int and item['index']==index,'migration account index mismatch')
        aid=item['account_id']
        require(isinstance(aid,str) and re.fullmatch(r'acct_[0-9a-f]{32}',aid) is not None and aid not in ids,'invalid or duplicate migration ID')
        ids.add(aid)
        value=json.dumps(aid)
        patches.append((a,b,('"account_id":'+value+',') if insert else value))
    for a,b,value in reversed(patches):text=text[:a]+value+text[b:]
    new=text.encode('utf-8')
    require(len(new)<=LOCAL_IDENTITY_MAX_CONFIG,'migration successor exceeds config budget')
    _,remaining,observed=local_identity_scan(new)
    require(not remaining and observed==ids,'migration successor identity mismatch')
    return new

def local_identity_target_check(image,binary,pin):
    service=pwd.getpwnam('waf')
    fd=os.open(safe_path(image,'etc/waf'),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        r=package_checker(binary,pin,service,'-verify-package-local-identity-dir',fd)
        require(r.returncode==0 and r.stdout==b'PACKAGE_LOCAL_IDENTITY_V1_VERIFIED_NO_ACTIVATION\n' and not r.stderr,'target cannot verify stable local identity; downgrade refused')
    finally:os.close(fd)

def local_identity_inputs(backup,pin,binary,checker_pin,assignments=None):
    require(exact_digest(pin) and exact_digest(checker_pin),'independent backup and checker pins required')
    old=verify(backup)['entries']
    rel='etc/waf/config.json';row=old.get(rel,{})
    require(digest(backup/'manifest.json')==pin and row.get('kind')=='file' and row.get('mode')==0o600 and 0<row.get('size',0)<=LOCAL_IDENTITY_MAX_CONFIG,'unsafe or unpinned source config')
    require(rel+'.draft' not in old,'resolve existing config draft before identity migration')
    # Do not reinterpret or discard pending/uncertain policy transactions.
    package_check_review_state(backup/'image',old,binary,checker_pin)
    local_identity_target_check(backup/'image',binary,checker_pin)
    path=safe_path(backup/'image',rel);st=path.lstat()
    require(st.st_size==row['size'],'source config size changed')
    buf=io.BytesIO();require(observed_file_bytes(path,st,buf)==row['sha256'],'source config changed')
    raw=buf.getvalue()
    _,blanks,ids=local_identity_scan(raw)
    if assignments is None:
        require(0<len(blanks)<=LOCAL_IDENTITY_MAX_ACCOUNTS,'no legacy blank IDs or migration plan exceeds bounded account inventory')
        assignments=[]
        for index,_,_,_ in blanks:
            aid='acct_'+secrets.token_hex(16)
            require(aid not in ids,'account ID collision');ids.add(aid)
            assignments.append({'index':index,'account_id':aid})
    new=local_identity_successor(raw,assignments)
    plan={'schema':1,'operation':'local_stable_identity_v1','backup_manifest_sha256':pin,'checker_sha256':checker_pin,'path':rel,
          'before_sha256':row['sha256'],'after_sha256':hashlib.sha256(new).hexdigest(),'before_size':len(raw),'after_size':len(new),'assignments':assignments}
    require(verify(backup)['entries']==old and digest(backup/'manifest.json')==pin,'migration backup changed')
    return plan,old,new

def local_identity_plan_file(path):
    require(path.parent==HOME and path.name not in ('.','..'),'plan must be direct maintenance child')
    return private_json(path,256<<10)

def local_identity_migration(root,home,backup,pin,binary,checker_pin,plan_path,plan_pin,check_offline,*,action,observed=None,review=None):
    schema_guard(root,home,check_offline,recover=action!='apply')
    stored=local_identity_plan_file(plan_path)
    require(isinstance(stored,dict) and exact_digest(plan_pin) and digest(plan_path)==plan_pin,'independently pinned identity plan required')
    plan,old,new=local_identity_inputs(backup,pin,binary,checker_pin,stored.get('assignments'))
    require(stored==plan,'identity plan no longer matches exact predecessor')
    installed=[r for r in ('usr/bin/waf-proxy','usr/local/bin/waf-proxy') if r in old]
    require(len(installed)==1 and old[installed[0]].get('sha256')==checker_pin,'checker must match installed runtime')
    intent={'schema':1,'backup':str(backup),'plan':plan,'plan_sha256':plan_pin,'activation':'NOT_RUN'}
    if action=='apply':
        require(inventory(root)==old,'live tree differs from approved backup')
        stage=Path(tempfile.mkdtemp(prefix='.waf-local-identity-',dir=home))
        successor=stage/'successor.json'
        fd=os.open(successor,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
        with os.fdopen(fd,'wb') as f:f.write(new);f.flush();os.fsync(f.fileno())
        syncdir(stage)
        # The exact target bytes are validated by the installed, pinned
        # checker as the service identity in a private staged image.
        image=stage/'image';image.mkdir(mode=0o700)
        scoped={k:v for k,v in old.items() if k in ('etc/waf',plan['path'])}
        copy_image(backup/'image',image,scoped)
        replace_file(successor,safe_path(image,plan['path']),old[plan['path']],plan['after_sha256'],os.replace)
        local_identity_target_check(image,binary,checker_pin)
        schema_guard(root,home,check_offline)
        require(inventory(root)==old and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin and digest(plan_path)==plan_pin and digest(successor)==plan['after_sha256'],'migration inputs changed')
        write_json(home/SCHEMA_INTENT,intent)
        check_offline();package_quiescent()
        require(inventory(root)==old,'live state changed after identity intent')
        replace_file(successor,safe_path(root,plan['path']),old[plan['path']],plan['after_sha256'],os.replace)
        require(schema_observed(root,old,plan)=='target','identity successor mismatch; HOLD')
        local_identity_target_check(root,binary,checker_pin)
        package_check_review_state(root,schema_expected_rows(old,plan),binary,checker_pin)
        check_offline();package_quiescent()
        require(schema_observed(root,old,plan)=='target' and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin and digest(plan_path)==plan_pin,'identity final state changed; HOLD')
        result=dict(intent,status='LOCAL_IDENTITY_MIGRATED_NO_ACTIVATION',observed='target')
        write_json(home/SCHEMA_RESULT,result);(home/SCHEMA_INTENT).unlink();syncdir(home);return result
    require(private_json(home/SCHEMA_INTENT,256<<10)==intent,'identity intent does not match independent inputs')
    side=schema_observed(root,old,plan)
    if action=='inspect':return dict(intent,status='LOCAL_IDENTITY_MIGRATION_HOLD',observed=side)
    require(action=='recover' and side in ('target','predecessor') and observed==side and raw_text(review,512),'exact observed side and review required')
    # Only rollback the exact still-offline migration. Never regenerate IDs
    # or restore a predecessor after a conflicting state observation.
    if side=='target':
        check_offline();package_quiescent();require(schema_observed(root,old,plan)==side,'identity state changed')
        rel=plan['path'];replace_file(safe_path(backup/'image',rel),safe_path(root,rel),old[rel],plan['before_sha256'],os.replace)
    local_identity_target_check(root,binary,checker_pin)
    package_check_review_state(root,old,binary,checker_pin)
    check_offline();package_quiescent()
    require(schema_observed(root,old,plan)=='predecessor' and verify(backup)['entries']==old and digest(backup/'manifest.json')==pin,'identity recovery mismatch; HOLD')
    result=dict(intent,status='LOCAL_IDENTITY_PREDECESSOR_RESTORED_NO_ACTIVATION',observed='predecessor',review_reference=review)
    write_json(home/SCHEMA_RESULT,result);(home/SCHEMA_INTENT).unlink();syncdir(home);return result

def main():
    p=argparse.ArgumentParser(description=__doc__); subs=p.add_subparsers(dest='action',required=True)
    for action in ('backup','verify','stage-restore','upgrade-source','recover-source','evidence-backup','evidence-verify','evidence-stage','raw-inventory','raw-backup','raw-verify','raw-rotation-plan','raw-rotate','raw-rotation-inspect','raw-rotation-recover','raw-activation-check','soc-evidence-backup','soc-evidence-verify'):
        q=subs.add_parser(action)
        if action not in ('raw-inventory','raw-rotation-plan','raw-activation-check'): q.add_argument('backup',type=Path)
        if action in ('raw-inventory','raw-backup','raw-rotation-plan','raw-rotate','raw-rotation-inspect','raw-rotation-recover'): q.add_argument('--ack',required=True,choices=[RAW_ACK])
        if action in ('raw-verify','raw-rotate','raw-rotation-inspect','raw-rotation-recover'): q.add_argument('--manifest-sha256',required=True)
        if action in ('raw-rotate','raw-rotation-recover'): q.add_argument('--ticket',required=True); q.add_argument('--reason',required=True)
        if action in ('stage-restore','evidence-stage'): q.add_argument('destination',type=Path)
        if action in ('verify','evidence-verify'): q.add_argument('--staged',action='store_true')
        if action=='verify':
            q.add_argument('--manual-recovery-receipt',type=Path);q.add_argument('--manifest-sha256');q.add_argument('--review-version');q.add_argument('--review-reference');q.add_argument('--ack',choices=[ACK])
        if action in ('backup','stage-restore'):
            q.add_argument('--soc-checker',type=Path); q.add_argument('--soc-checker-sha256')
        if action=='stage-restore':
            q.add_argument('--manifest-sha256');q.add_argument('--package-target',type=Path);q.add_argument('--package-target-sha256')
            q.add_argument('--external-files-provided',help='digest printed at backup; confirms configured files outside the backup are provided separately')
        if action=='soc-evidence-backup': q.add_argument('--ack',required=True,choices=[EVIDENCE_ACK])
        if action=='soc-evidence-verify': q.add_argument('--manifest-sha256',required=True)
        if action=='evidence-backup':
            q.add_argument('--ack',required=True,choices=[EVIDENCE_ACK]); q.add_argument('--include-delivery',action='store_true')
        if action in ('evidence-verify','evidence-stage'): q.add_argument('--manifest-sha256',required=True)
        if action=='evidence-stage': q.add_argument('--checker',required=True,type=Path); q.add_argument('--checker-sha256',required=True)
        if action=='upgrade-source': q.add_argument('candidate',type=Path); q.add_argument('approval',type=Path)
        if action in ('backup','upgrade-source','recover-source'): q.add_argument('--ack',required=True,choices=[ACK])
    for action in ('local-identity-plan','local-identity-migrate','local-identity-inspect','local-identity-recover'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path);q.add_argument('plan',type=Path)
        q.add_argument('--manifest-sha256',required=True);q.add_argument('--checker',type=Path,required=True);q.add_argument('--checker-sha256',required=True)
        if action!='local-identity-plan':q.add_argument('--plan-sha256',required=True);q.add_argument('--ack',required=True,choices=[ACK])
        if action=='local-identity-recover':q.add_argument('--observed',required=True,choices=['target','predecessor']);q.add_argument('--review-reference',required=True)
    for action in ('api-schema-plan','api-schema-migrate','api-schema-inspect','api-schema-recover'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path);q.add_argument('state',choices=sorted(API_V1_MIGRATION));q.add_argument('--manifest-sha256',required=True);q.add_argument('--checker',type=Path,required=True);q.add_argument('--checker-sha256',required=True)
        q.add_argument('--materialize-operation-identity',action='store_true',help='explicit legacy v0 API operation identity migration; bind to reviewed plan')
        if action!='api-schema-plan':q.add_argument('--plan-sha256',required=True);q.add_argument('--ack',required=True,choices=[ACK])
        if action=='api-schema-recover':q.add_argument('--observed',required=True,choices=['target','predecessor']);q.add_argument('--review-reference',required=True)
    for action in ('package-replace','package-inspect','package-reconcile'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path);q.add_argument('approval',type=Path);q.add_argument('--approval-sha256',required=True);q.add_argument('--ack',required=True,choices=[ACK])
        if action=='package-replace':q.add_argument('package',type=Path)
        if action=='package-reconcile':q.add_argument('--observed',required=True,choices=['target','predecessor']);q.add_argument('--review-reference',required=True)
    for action in ('evidence-retention-plan','evidence-retention-rehearse'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path);q.add_argument('--manifest-sha256',required=True);q.add_argument('--checker',required=True,type=Path);q.add_argument('--checker-sha256',required=True)
        if action=='evidence-retention-rehearse':
            q.add_argument('destination',type=Path);q.add_argument('--ack',required=True,choices=[RETENTION_REHEARSAL_ACK]);q.add_argument('--expected-head',required=True);q.add_argument('--source-sha256',required=True);q.add_argument('--selection-sha256',required=True);q.add_argument('--ticket',required=True);q.add_argument('--reason',required=True)
    for action in ('metadata-retention-plan','metadata-retention-apply','metadata-retention-recover','metadata-retention-capacity','metadata-retention-scheduled-run','metadata-retention-schedule-reconcile'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path);q.add_argument('--manifest-sha256',required=True);q.add_argument('--checker',required=True,type=Path);q.add_argument('--checker-sha256',required=True);q.add_argument('--ack',required=True,choices=[METADATA_ACK])
        if action in ('metadata-retention-scheduled-run','metadata-retention-schedule-reconcile'):q.add_argument('--schedule-sha256',required=True)
        if action=='metadata-retention-schedule-reconcile':q.add_argument('--run',required=True,type=int)
    for action in ('external-receipt-issue','external-receipt-check','external-receipt-import','external-receipt-lookup'):
        q=subs.add_parser(action);q.add_argument('backup',type=Path)
        q.add_argument('--manifest-sha256',required=True);q.add_argument('--evidence-schema',type=int,choices=(2,3,4),required=True)
        q.add_argument('--source-uid',type=int,required=True);q.add_argument('--source-gid',type=int,required=True)
        q.add_argument('--receiver-id',required=True);q.add_argument('--receiver-key-sha256',required=True);q.add_argument('--challenge',required=True)
        if action=='external-receipt-issue':
            q.add_argument('--receiver-private-key',type=Path,required=True);q.add_argument('--receipt',type=Path,required=True)
        else:
            q.add_argument('--receiver-public-key',type=Path,required=True)
            if action!='external-receipt-lookup':q.add_argument('--receipt',type=Path,required=True)
    q=subs.add_parser('metadata-retention-schedule-capture');q.add_argument('--schedule-sha256',required=True);q.add_argument('--checker-sha256',required=True);q.add_argument('--ack',required=True,choices=[METADATA_ACK])
    q=subs.add_parser('metadata-retention-schedule-publish-input');q.add_argument('backup',type=Path);q.add_argument('--manifest-sha256',required=True);q.add_argument('--schedule-sha256',required=True);q.add_argument('--checker-sha256',required=True);q.add_argument('--previous-input-sha256',required=True);q.add_argument('--ack',required=True,choices=[METADATA_ACK])
    subs.add_parser('metadata-retention-scheduled-tick')
    a=p.parse_args(); require(os.geteuid()==0,'root required'); os.umask(0o077)
    if a.action=='raw-activation-check':
        print(json.dumps(raw_activation_check(Path('/'),HOME),sort_keys=True));return
    private(HOME)
    if a.action.startswith('local-identity-'):
        require(a.backup.parent==HOME and a.plan.parent==HOME,'backup and plan must be direct maintenance children')
        with locks(Path('/'),HOME,schema_recovery=a.action in ('local-identity-inspect','local-identity-recover')):
            if a.action=='local-identity-plan':
                plan,_,_=local_identity_inputs(a.backup,a.manifest_sha256,a.checker,a.checker_sha256)
                write_json(a.plan,plan)
                result={'status':'LOCAL_IDENTITY_PLAN_NOT_APPLIED','plan_sha256':digest(a.plan),'account_count':len(plan['assignments'])}
            else:
                result=local_identity_migration(Path('/'),HOME,a.backup,a.manifest_sha256,a.checker,a.checker_sha256,a.plan,a.plan_sha256,offline,
                    action={'local-identity-migrate':'apply','local-identity-inspect':'inspect','local-identity-recover':'recover'}[a.action],
                    observed=getattr(a,'observed',None),review=getattr(a,'review_reference',None))
        print(json.dumps(result,sort_keys=True));return
    if a.action.startswith('api-schema-'):
        require(a.backup.parent==HOME and a.backup.name not in ('.','..'),'backup must be direct child of maintenance directory')
        with locks(Path('/'),HOME,schema_recovery=a.action in ('api-schema-inspect','api-schema-recover')):
            if a.action=='api-schema-plan':
                plan,_,_=schema_plan(a.backup,a.state,a.manifest_sha256,a.checker,a.checker_sha256,materialize_operation_identity=a.materialize_operation_identity);result={'status':'API_SCHEMA_PLAN_NOT_APPROVED','plan':plan,'plan_sha256':metadata_json_sha(plan)}
            elif a.action=='api-schema-migrate':result=schema_apply(Path('/'),HOME,a.backup,a.state,a.manifest_sha256,a.checker,a.checker_sha256,a.plan_sha256,offline,materialize_operation_identity=a.materialize_operation_identity)
            else:result=schema_recover(Path('/'),HOME,a.backup,a.state,a.manifest_sha256,a.checker,a.checker_sha256,a.plan_sha256,offline,observed=a.observed if a.action=='api-schema-recover' else None,review=a.review_reference if a.action=='api-schema-recover' else None,materialize_operation_identity=a.materialize_operation_identity)
        print(json.dumps(result,sort_keys=True));return
    require(not raw_exists(HOME/SCHEMA_INTENT),'schema migration HOLD; explicit recovery required')
    if a.action in ('package-replace','package-inspect','package-reconcile'):
        require(a.backup.parent==HOME and a.backup.name not in ('.','..'),'backup must be direct child of maintenance directory')
        approval=package_approval_file(a.approval,a.approval_sha256)
        with locks(Path('/'),HOME):
            offline()
            if a.action=='package-replace': result=package_replace(Path('/'),HOME,a.backup,approval,a.approval_sha256,a.package,offline)
            else: result=package_observe(Path('/'),HOME,a.backup,approval,a.approval_sha256,offline,observed=a.observed if a.action=='package-reconcile' else None,review=a.review_reference if a.action=='package-reconcile' else None)
        print(json.dumps(result,sort_keys=True));return
    require(not raw_exists(HOME/PACKAGE_INTENT) or a.action=='verify','package replacement HOLD; inspect/reconcile explicitly')
    if a.action in ('metadata-retention-schedule-capture','metadata-retention-schedule-publish-input'):
        service=pwd.getpwnam('waf');require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        checker=Path('/usr/bin/waf-proxy')
        if a.action=='metadata-retention-schedule-capture':
            result=metadata_schedule_capture(Path('/'),HOME,service.pw_uid,service.pw_gid,checker,a.checker_sha256,offline,a.schedule_sha256)
        else:
            require(a.backup.parent==HOME and a.backup.name not in ('.','..'),'backup must be direct child of '+str(HOME))
            result=metadata_schedule_publish_input(Path('/'),a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,checker,a.checker_sha256,offline,a.schedule_sha256,a.previous_input_sha256)
        print(json.dumps(result,sort_keys=True));return
    if a.action=='metadata-retention-scheduled-tick':
        service=pwd.getpwnam('waf');require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        result=metadata_schedule_tick(Path('/'),HOME,service.pw_uid,service.pw_gid,offline)
        print(json.dumps(result,sort_keys=True))
        if result['status'] in ('HOLD','CAPACITY_BLOCKED','POLICY_BLOCKED','CLOCK_ROLLBACK') or result['status'].startswith('REFUSED_'):raise SystemExit(3)
        return
    if a.action not in ('raw-inventory','raw-rotation-plan'): require(a.backup.parent==HOME and a.backup.name not in ('.','..'),'backup must be direct child of '+str(HOME))
    if a.action.startswith('metadata-retention-'):
        service=pwd.getpwnam('waf');require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        args=(Path('/'),a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,a.checker,a.checker_sha256,offline)
        if a.action=='metadata-retention-plan':result=metadata_plan(*args)
        elif a.action=='metadata-retention-capacity':result=metadata_capacity(*args)
        elif a.action=='metadata-retention-scheduled-run':result=metadata_scheduled_run(*args,a.schedule_sha256)
        elif a.action=='metadata-retention-schedule-reconcile':result=metadata_schedule_reconcile(*args,a.schedule_sha256,a.run)
        else:result=metadata_reclaim(*args,recover=a.action=='metadata-retention-recover')
        print(json.dumps(result,sort_keys=True))
        if result.get('status') in ('HOLD','CAPACITY_BLOCKED','POLICY_BLOCKED','CLOCK_ROLLBACK') or result.get('status','').startswith('REFUSED_'):raise SystemExit(3)
        return
    if a.action.startswith('external-receipt-'):
        request=external_request(a.manifest_sha256,a.evidence_schema,a.source_uid,a.source_gid,a.receiver_id,a.receiver_key_sha256,a.challenge)
        with locks(Path('/'),HOME,include_state=False):
            if a.action=='external-receipt-issue':
                require(a.receipt.parent==HOME,'receipt output must be direct child of maintenance directory')
                result=external_issue(a.backup,request,a.receiver_private_key,a.receipt)
            elif a.action=='external-receipt-check':_,result=external_check(a.backup,request,a.receipt,a.receiver_public_key)
            elif a.action=='external-receipt-import':result=external_import(HOME,a.backup,request,a.receipt,a.receiver_public_key)
            else:result=external_lookup(HOME,a.backup,request,a.receiver_public_key)
        print(json.dumps(result,sort_keys=True));return
    if a.action.startswith('raw-'):
        service=pwd.getpwnam('waf'); require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        if a.action=='raw-inventory':
            offline()
            with locks(Path('/'),HOME,include_state=False):
                offline(); entries=raw_inventory(Path('/'),service.pw_uid,service.pw_gid); offline()
                require(raw_inventory(Path('/'),service.pw_uid,service.pw_gid)==entries,'raw evidence changed during inventory')
                print(json.dumps(raw_inventory_view(entries),sort_keys=True))
        elif a.action=='raw-rotation-plan':
            offline()
            with locks(Path('/'),HOME,include_state=False):
                offline(); require(not metadata_receipt_holds(HOME) and not raw_receipt_holds(HOME),'prior incomplete rotation/retention; HOLD'); entries=raw_inventory(Path('/'),service.pw_uid,service.pw_gid)
                raw_visible_process_guard(service.pw_uid,[Path('/')/p for p in entries if p!=RAW_ROOT]); offline()
                require(raw_inventory(Path('/'),service.pw_uid,service.pw_gid)==entries,'raw inventory changed during planning')
                print(json.dumps(raw_rotation_plan(entries),sort_keys=True))
        elif a.action=='raw-rotate':
            print(json.dumps(raw_rotate(Path('/'),a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,a.ticket,a.reason,offline),sort_keys=True))
        elif a.action=='raw-rotation-inspect':
            print(json.dumps(raw_rotation_inspect(Path('/'),a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,offline),sort_keys=True))
        elif a.action=='raw-rotation-recover':
            print(json.dumps(raw_rotation_recover(Path('/'),a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,a.ticket,a.reason,offline),sort_keys=True))
        elif a.action=='raw-backup':
            backup_raw(Path('/'),a.backup,service.pw_uid,service.pw_gid,offline)
            print('RAW_EVIDENCE_CAPTURED_NOT_ADMITTED manifest_sha256='+digest(a.backup/'manifest.json'))
        else:
            require(exact_digest(a.manifest_sha256),'independent raw manifest SHA-256 required')
            with locks(Path('/'),HOME,include_state=False):
                verify_raw(a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256)
            print('RAW_EVIDENCE_BYTES_VERIFIED_NOT_ADMITTED')
        return
    if a.action in ('soc-evidence-backup','soc-evidence-verify'):
        service=pwd.getpwnam('waf'); require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        if a.action=='soc-evidence-backup':
            backup_soc_evidence(Path('/'),a.backup,service.pw_uid,service.pw_gid,offline)
            print('SOC_EVIDENCE_CAPTURED_NOT_ADMITTED manifest_sha256='+digest(a.backup/'manifest.json'))
        else:
            require(exact_digest(a.manifest_sha256),'independent SOC evidence manifest SHA-256 required')
            with locks(Path('/'),HOME,include_state=False):
                verify_soc_evidence(a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256)
            print('SOC_EVIDENCE_BYTES_VERIFIED_NOT_ADMITTED')
        return
    if a.action.startswith('evidence-'):
        service=pwd.getpwnam('waf'); require(service.pw_uid!=0 and service.pw_gid!=0,'non-root waf identity required')
        if a.action.startswith('evidence-retention-'):
            with locks(Path('/'),HOME,include_state=False):
                if a.action=='evidence-retention-plan': result,_=evidence_retention_plan(a.backup,service.pw_uid,service.pw_gid,a.manifest_sha256,a.checker,a.checker_sha256)
                else: result=evidence_retention_rehearse(a.backup,a.destination,service.pw_uid,service.pw_gid,a.manifest_sha256,a.checker,a.checker_sha256,a.expected_head,a.source_sha256,a.selection_sha256,a.ticket,a.reason)
            print(json.dumps(result,sort_keys=True));return
        if a.action=='evidence-backup':
            backup_evidence(Path('/'),a.backup,service.pw_uid,offline,a.include_delivery)
            print('EVIDENCE_CAPTURED_NOT_ADMITTED manifest_sha256='+digest(a.backup/'manifest.json'))
        elif a.action=='evidence-verify':
            with locks(Path('/'),HOME,include_state=False):
                verify_evidence(a.backup,service.pw_uid,a.manifest_sha256,a.staged)
            print('EVIDENCE_STAGE_HOLD_VERIFIED_NO_ACTIVATION' if a.staged else 'EVIDENCE_BYTES_VERIFIED_NOT_ADMITTED')
        else:
            require(a.destination.parent==HOME and a.destination.name not in ('.','..'),'stage must be direct child of maintenance directory')
            stage_evidence(a.backup,a.destination,service.pw_uid,service.pw_gid,a.manifest_sha256,a.checker,a.checker_sha256)
            print('DELIVERY_EVIDENCE_STAGED_REPLAY_PROHIBITED' if private_json(a.destination/'manifest.json',1<<20)['schema']==3 else 'EVIDENCE_STAGED_ADMITTED_NO_ACTIVATION')
        return
    if a.action=='verify' and any(x is not None for x in (a.manual_recovery_receipt,a.manifest_sha256,a.review_version,a.review_reference,a.ack)):
        require(not a.staged and all(x is not None for x in (a.manual_recovery_receipt,a.manifest_sha256,a.review_version,a.review_reference,a.ack)),'manual recovery custody requires all options and an unstaged backup')
        offline()
        with locks(Path('/'),HOME):
            result=record_manual_recovery_custody(Path('/'),HOME,a.backup,a.manual_recovery_receipt,a.manifest_sha256,a.review_version,a.review_reference,offline)
        print(json.dumps(result,sort_keys=True));return
    if a.action in ('verify','stage-restore'):
        if a.action=='stage-restore':offline()
        with locks(Path('/'),HOME,include_state=a.action=='stage-restore'):
            if a.action=='verify': verify(a.backup,a.staged)
            else:
                require(a.destination.parent==HOME,'staging destination must be direct child of maintenance directory'); stage_restore(a.backup,a.destination,manifest_pin=a.manifest_sha256,soc_checker=a.soc_checker,soc_checker_pin=a.soc_checker_sha256,package_target=a.package_target,package_target_pin=a.package_target_sha256,lineage_root=Path('/'),check_lineage_offline=offline,external_ack=a.external_files_provided)
    else:
        offline()
        with locks(Path('/'),HOME):
            offline()
            if a.action=='backup':
                m=backup_image(Path('/'),a.backup,offline,soc_checker=a.soc_checker,soc_checker_pin=a.soc_checker_sha256)
                print('FULL_IMAGE_CAPTURED manifest_sha256='+digest(a.backup/'manifest.json')+(' soc_checker_sha256='+a.soc_checker_sha256 if SOC_ROOT in m['entries'] else ' soc_fixed_path_absent'))
                ext=external_dependencies(a.backup/'image')
                if ext:
                    for line in external_report(ext):print(line)
                    print('EXTERNAL_FILES_ACK_DIGEST '+external_ack_digest(ext))
            elif a.action=='recover-source': recover_source(Path('/'),a.backup,offline)
            else:
                trusted_path(a.candidate)
                for name in SWAP: trusted_path(a.candidate/name)
                trusted_path(a.approval)
                st=a.approval.lstat(); require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==0 and not st.st_mode&0o022,'approval must be root-owned and not group/world writable')
                upgrade(Path('/'),a.candidate,a.backup,read_json(a.approval),offline)
    print('OFFLINE_MAINTENANCE_OK: no service activation; not release qualification')


if __name__=='__main__':
    try: main()
    except (OSError,ValueError,KeyError,TypeError,subprocess.SubprocessError,tarfile.TarError) as e:
        raise SystemExit('OFFLINE_MAINTENANCE_REFUSED: '+str(e))
