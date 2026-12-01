"""PowerShell's own escapes (`t, `n ...) are not obfuscation; backticks breaking a word are.

Gemini audit 4, GEM4-120 (reproduced by Claude): the backtick rule matched
any line with two backtick-letter pairs, so an ordinary line holding `t and
`n (a tab and a new line) was flagged as obfuscation (and tagged T1027).
A backtick now counts when the letter after it is not a PowerShell escape
letter (0 a b e f n r t u v): that is only ever a word split up.

Synthetic script text.  Run: python tests/test_ps_tick_escapes_not_obfuscation.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  -- {detail}" if detail else ""), flush=True)


def main() -> int:
    from evtx_tool.analysis.ps_extractor.content_analysis import analyze_script_block
    T = chr(96)                                    # the backtick
    plain = f'Write-Output "Name{T}tValue{T}nNext{T}tLine"'
    check("tab and newline escapes are not obfuscation", not analyze_script_block(plain).has_obfuscation)
    for text in (f"In{T}vo{T}ke-Expression $x", f"I{T}nv{T}oke-WebRequest", f'& ("{T}I"+"{T}EX") $x'):
        check(f"a word split by backticks is obfuscation: {text[:24]}", analyze_script_block(text).has_obfuscation)
    ok = sum(1 for _, c in CHECKS if c)
    print(f"\n{ok}/{len(CHECKS)} checks passed")
    return 0 if ok == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
