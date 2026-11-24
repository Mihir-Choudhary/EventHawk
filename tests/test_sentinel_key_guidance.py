"""Sentinel's no-key warning, its config errors and its guide describe what the code does.

Codex audit A3-05, confirmed: with no SENTINEL_ARTIFACT_KEY the build warned
that integrity "uses a path-derived HMAC key ... NOT adversarial forgery", and
docs/16 said the same; the code has since keyed the checksums with the
analyst's own secret in the profile (persistence._user_secret), bound to the
folder path.  An invalid hex key falls back to that secret, not to a path key.

Run: python tests/test_sentinel_key_guidance.py
"""
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    tmp = tempfile.mkdtemp(prefix="sent_key_")
    empty = os.path.join(tmp, "evtx")
    os.makedirs(empty)
    env = {k: v for k, v in os.environ.items() if k != "SENTINEL_ARTIFACT_KEY"}
    env["PYTHONIOENCODING"] = "utf-8"
    p = subprocess.run([sys.executable, "-m", "sentinel", "build", "--evtx", empty, "--output",
                        os.path.join(tmp, "out")], cwd=ROOT, env=env, capture_output=True, text=True,
                       encoding="utf-8", errors="replace", timeout=300)
    out = p.stdout + p.stderr
    check("the build ran far enough to warn (no EVTX: exit 1)", p.returncode == 1, f"rc {p.returncode}")
    check("the no-key warning does not describe a path-derived key", "path-derived" not in out,
          [l for l in out.splitlines() if "SENTINEL_ARTIFACT_KEY" in l][:1])
    check("…it names the stored secret instead", "secret" in out.lower(),
          [l for l in out.splitlines() if "SENTINEL_ARTIFACT_KEY" in l][:1])

    with open(os.path.join(ROOT, "docs", "16-sentinel-baseline.md"), encoding="utf-8") as fh:
        doc = fh.read()
    para = next((l for l in doc.splitlines() if l.startswith("**Integrity.**")), "")
    check("the guide does not say the key is derived from the folder's path alone",
          "derived from the artifact folder's path" not in para, para[:160])
    check("the guide names the stored secret", "secret" in para.lower(), para[:160])

    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
