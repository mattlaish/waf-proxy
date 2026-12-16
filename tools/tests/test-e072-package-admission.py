#!/usr/bin/env python3
import os
import fcntl
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
class Admission(unittest.TestCase):
    def run_guard(self,fmt,state='inactive',mode='upgrade',scenario='existing',manager_rc=0,admission='valid'):
        with tempfile.TemporaryDirectory() as td:
            base=Path(td); root=base/'root';root.mkdir(); tools=base/'bin';tools.mkdir()
            if scenario!='clean':(root/'etc/waf').mkdir(parents=True)
            if scenario=='mixed':
                p=root/'usr/local/bin/waf-proxy';p.parent.mkdir(parents=True);p.touch()
            if scenario=='symlink':(root/'etc/waf/config.json').symlink_to('/etc/passwd')
            if scenario=='hardlink':
                p=root/'etc/waf/config.json';p.touch();os.link(p,root/'etc/waf/alias')
            systemctl=tools/'systemctl';systemctl.write_text('#!/bin/sh\nprintf "%s\\n" "$FIXTURE_STATE"\nexit "$FIXTURE_RC"\n');systemctl.chmod(0o755)
            if fmt=='deb':
                s=(ROOT/'packaging/deb/maintainer/preinst').read_text();arg=mode
            else:
                s=(ROOT/'packaging/rpm/waf-proxy.spec').read_text().split('\n%pre\n',1)[1].split('getent group waf',1)[0]+'\nexit 0\n';s=s.replace('%%h','%h');arg='2' if mode=='upgrade' else '1'
            # Only fixed path prefix replacement; no execution of real host commands or user creation.
            for path in ('/etc/','/var/','/usr/local/'):
                s=s.replace(path,str(root)+path)
            script=base/'guard.sh';script.write_text(s)
            env=dict(os.environ,PATH=str(tools)+':/usr/bin:/bin',FIXTURE_STATE=state,FIXTURE_RC=str(manager_rc))
            env.pop('WAF_PACKAGE_TRANSACTION',None)
            if scenario=='clean' or admission=='absent' or scenario in ('mixed','symlink','hardlink'):
                return subprocess.run(['/bin/sh',str(script),arg],env=env,capture_output=True,text=True,timeout=5).returncode
            if os.geteuid()!=0:self.skipTest('managed scriptlet fixture requires root-owned private handoff')
            home=root/'var/lib/waf-maintenance';home.mkdir(parents=True,mode=0o700)
            token='a'*64;intent=home/'package-replacement-incomplete.json'
            intent.write_text(json.dumps({'schema':1,'format':fmt,'token':token,'activation':'NOT_RUN'}));intent.chmod(0o600)
            lock=home/'maintenance.lock';lock.touch(mode=0o600);lock.chmod(0o600)
            env['WAF_PACKAGE_TRANSACTION']='b'*64 if admission=='wrong-token' else token
            with lock.open('rb') as f:
                if admission!='unlocked':fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
                return subprocess.run(['/bin/sh',str(script),arg],env=env,capture_output=True,text=True,timeout=5).returncode
    def test_clean_install(self):
        for fmt in ('deb','rpm'):
            with self.subTest(fmt=fmt):self.assertEqual(self.run_guard(fmt,mode='install',scenario='clean'),0)
    def test_offline_upgrade(self):
        for fmt in ('deb','rpm'):
            with self.subTest(fmt=fmt):self.assertEqual(self.run_guard(fmt),0)
    def test_managed_replacement_requires_live_handoff(self):
        for fmt in ('deb','rpm'):
            for admission in ('absent','wrong-token','unlocked'):
                with self.subTest(fmt=fmt,admission=admission):self.assertNotEqual(self.run_guard(fmt,admission=admission),0)
    def test_unknown_or_running_refused(self):
        for fmt in ('deb','rpm'):
            for state,rc in [('active',0),('failed',0),('activating',0),('deactivating',0),('',1),('inactive',1)]:
                with self.subTest(fmt=fmt,state=state,rc=rc):self.assertNotEqual(self.run_guard(fmt,state,manager_rc=rc),0)
    def test_unsafe_state_and_mixed_install(self):
        for fmt in ('deb','rpm'):
            for scenario in ('mixed','symlink','hardlink'):
                with self.subTest(fmt=fmt,scenario=scenario):self.assertNotEqual(self.run_guard(fmt,scenario=scenario),0)
    def test_no_implicit_activation(self):
        deb=(ROOT/'packaging/deb/maintainer/postinst').read_text()
        rpm=(ROOT/'packaging/rpm/waf-proxy.spec').read_text().split('\n%post\n',1)[1].split('\n%preun\n',1)[0]
        for script in (deb,rpm):
            self.assertNotRegex(script,r'(?m)^\s*(?:if\s+)?systemctl\s+(?:try-restart|restart|start|enable|preset)\b')
if __name__=='__main__':unittest.main(verbosity=2)
