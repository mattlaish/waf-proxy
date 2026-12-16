#!/usr/bin/env python3
"""Offline E052 selected component entrypoint; reuse the current shared harness.
No full Runtime or native IdP/Coraza qualification.
"""
import os, pathlib, subprocess, sys
root = pathlib.Path(sys.argv[1] if len(sys.argv)>1 else pathlib.Path(__file__).resolve().parents[2]).resolve()
env = {**os.environ, 'WAF_COMPONENT_RUN': '^TestE05[12]', 'PYTHONDONTWRITEBYTECODE': '1'}
# Preserve the historical test selection; avoid an inherited fixture-build side effect.
for name in ('WAF_R21_CHECKER','WAF_R21_FIXTURE_DIR','WAF_R22_FIXTURE_DIR','WAF_R28_TRIPLE_DIR','WAF_R14_SYNTHETIC_EXPORT_DIR'):
    env.pop(name, None)
sys.exit(subprocess.run([sys.executable, str(root/'tools/tests/run-e053-review-component.py'), str(root)], env=env).returncode)
