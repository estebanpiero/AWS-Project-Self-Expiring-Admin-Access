#!/usr/bin/env python3
"""Offline consistency checks, no dependencies beyond Python 3.

1. statemachine/jit-revoke.asl.json is valid JSON and every Next/Default/StartAt
   points at a real state, and every state is reachable.
2. The Definition inlined in cloudformation/jit-admin.yaml is identical to it.
3. The ASL contains no Terraform template directives ("%{") that templatefile()
   would try to interpret, and only the three expected ${...} placeholders.

Usage (from code/):  python3 tests/check-sync.py
"""
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
asl_text = (root / "statemachine" / "jit-revoke.asl.json").read_text()
cfn_text = (root / "cloudformation" / "jit-admin.yaml").read_text()
errors = []

asl = json.loads(asl_text)
states = asl["States"]

# 1. graph checks
targets = {asl["StartAt"]}
for name, st in states.items():
    for key in ("Next", "Default"):
        if key in st:
            targets.add(st[key])
    for c in st.get("Choices", []) + st.get("Catch", []):
        targets.add(c["Next"])
missing = targets - states.keys()
if missing:
    errors.append(f"transitions to unknown states: {sorted(missing)}")
unreachable = states.keys() - targets
if unreachable:
    errors.append(f"unreachable states: {sorted(unreachable)}")
for name, st in states.items():
    terminal = st.get("End") or st["Type"] in ("Fail", "Succeed", "Choice")
    if not terminal and "Next" not in st:
        errors.append(f"state {name} has neither Next nor End")

# 2. CloudFormation inline copy
m = re.search(r"^      Definition:\n(.*?)\n\n  # ---", cfn_text, re.S | re.M)
if not m:
    errors.append("could not find the inline Definition in jit-admin.yaml")
elif json.loads(m.group(1)) != asl:
    errors.append("CloudFormation inline Definition differs from statemachine/jit-revoke.asl.json")

# 3. placeholders
if "%{" in asl_text:
    errors.append("ASL contains '%{', which Terraform templatefile() treats as a directive")
placeholders = set(re.findall(r"\$\{(\w+)\}", asl_text))
if placeholders != {"JitGroupId", "TopicArn", "TtlMinutes", "RevokeSessions", "InstanceArn", "PermissionSetArn"}:
    errors.append(f"unexpected placeholders: {sorted(placeholders)}")

if errors:
    print("FAIL")
    for e in errors:
        print(" -", e)
    sys.exit(1)
print(f"OK: {len(states)} states, all reachable; CloudFormation copy in sync; placeholders {sorted(placeholders)}")
