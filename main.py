import os
import sys
import json
import re
import time
from typing import List, Dict, Any

class CheckResult:
    def __init__(self, control_id: str, name: str, passed: bool, details: str, severity: str):
        self.control_id = control_id
        self.name = name
        self.passed = passed
        self.details = details
        self.severity = severity
        self.authors = "t.me/Bengamin_Button t.me/XillenAdapter"
    def to_dict(self) -> Dict[str, Any]:
        return {
            "control_id": self.control_id,
            "name": self.name,
            "passed": self.passed,
            "details": self.details,
            "severity": self.severity,
            "authors": self.authors,
        }

class Profile:
    def __init__(self, name: str, controls: List[Dict[str, Any]]):
        self.name = name
        self.controls = controls
    @staticmethod
    def load(path: str) -> 'Profile':
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        return Profile(data.get("name", os.path.basename(path)), data.get("controls", []))

def read_text(path: str) -> str:
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        return f.read()

def run_regex_check(control: Dict[str, Any], root: str) -> CheckResult:
    pattern = control.get("pattern", ".*")
    paths = control.get("paths", ["."])
    flags = control.get("flags", [])
    rx_flags = 0
    if "i" in flags:
        rx_flags |= re.IGNORECASE
    rx = re.compile(pattern, rx_flags)
    hits = []
    for p in paths:
        full = os.path.join(root, p)
        if os.path.isdir(full):
            for r, _, files in os.walk(full):
                for fn in files:
                    fp = os.path.join(r, fn)
                    try:
                        text = read_text(fp)
                    except Exception:
                        continue
                    if rx.search(text):
                        hits.append(fp)
        elif os.path.isfile(full):
            try:
                text = read_text(full)
                if rx.search(text):
                    hits.append(full)
            except Exception:
                pass
    passed = (len(hits) == 0) if control.get("invert", False) else (len(hits) > 0)
    det = f"hits={len(hits)} pattern={pattern}"
    return CheckResult(control.get("id","RX-001"), control.get("name","Regex check"), passed, det, control.get("severity","medium"))

def run_exists_check(control: Dict[str, Any], root: str) -> CheckResult:
    required = control.get("required", [])
    missing = []
    for p in required:
        full = os.path.join(root, p)
        if not os.path.exists(full):
            missing.append(p)
    passed = len(missing) == 0
    det = "missing=" + ",".join(missing)
    return CheckResult(control.get("id","FS-001"), control.get("name","File exists"), passed, det, control.get("severity","low"))

def run_size_check(control: Dict[str, Any], root: str) -> CheckResult:
    target = os.path.join(root, control.get("path",""))
    min_kb = int(control.get("min_kb", 1))
    ok = False
    if os.path.exists(target):
        try:
            size = os.path.getsize(target) // 1024
            ok = size >= min_kb
            det = f"size_kb={size} min_kb={min_kb}"
        except Exception as e:
            det = f"error={e}"
    else:
        det = "file_not_found"
    return CheckResult(control.get("id","SZ-001"), control.get("name","Min size"), ok, det, control.get("severity","low"))

def run_profile(profile: Profile, root: str) -> Dict[str, Any]:
    results: List[CheckResult] = []
    for c in profile.controls:
        t = c.get("type")
        if t == "regex":
            results.append(run_regex_check(c, root))
        elif t == "exists":
            results.append(run_exists_check(c, root))
        elif t == "size":
            results.append(run_size_check(c, root))
        else:
            results.append(CheckResult(c.get("id","GEN-001"), c.get("name","Unknown"), False, "unknown_type", c.get("severity","info")))
    total = len(results)
    passed = sum(1 for r in results if r.passed)
    failed = total - passed
    score = int((passed / total) * 100) if total else 0
    report = {
        "generated_at": int(time.time()),
        "root": root,
        "profile": profile.name,
        "authors": "t.me/Bengamin_Button t.me/XillenAdapter",
        "summary": {"total": total, "passed": passed, "failed": failed, "score": score},
        "results": [r.to_dict() for r in results]
    }
    return report

def default_profile() -> Dict[str, Any]:
    return {
        "name": "Default CIS-like",
        "controls": [
            {"id": "RX-SEC1", "name": "No TODO in code", "type": "regex", "pattern": r"TODO|FIXME", "paths": ["."], "invert": True, "severity": "low"},
            {"id": "FS-README", "name": "README present", "type": "exists", "required": ["README.md"], "severity": "medium"},
            {"id": "SZ-LOCK", "name": "Lockfile size", "type": "size", "path": "package-lock.json", "min_kb": 1, "severity": "low"}
        ]
    }

def write_json(path: str, obj: Dict[str, Any]):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

def main():
    if len(sys.argv) < 2:
        print("t.me/Bengamin_Button t.me/XillenAdapter")
        print("usage: main.py <root> [profile.json] [out.json]")
        sys.exit(1)
    root = sys.argv[1]
    prof_path = sys.argv[2] if len(sys.argv) > 2 else None
    out_path = sys.argv[3] if len(sys.argv) > 3 else "compliance.report.json"
    if prof_path and os.path.exists(prof_path):
        profile = Profile.load(prof_path)
    else:
        profile = Profile(default_profile()["name"], default_profile()["controls"])
    rep = run_profile(profile, root)
    write_json(out_path, rep)
    print(out_path)

if __name__ == '__main__':
    main()

print("t.me/Bengamin_Button t.me/XillenAdapter")
