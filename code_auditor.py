import re
import sys

def audit_code_security(file_path):
    print("=" * 68)
    print(f"       AUTOMATED STATIC CODE SECURITY AUDITOR (SAST): {file_path}")
    print("=" * 68)

    RULES = [
        {
            "id": "SEC-001",
            "name": "Unvalidated Parameter in Access Control (IDOR / BOLA)",
            "severity": "CRITICAL",
            "regex": r"(params|request|args|self\.path)\.get\(['\"](id|user_id|account_id)['\"]|split\(['\"]id=['\"]\)",
            "risk": "Accepts user-controlled ID directly from URL without checking session ownership.",
            "fix": "Enforce session binding: Verify if requested ID matches `session.get('user_id')`."
        },
        {
            "id": "SEC-002",
            "name": "Client-Controlled Privilege Parameter (Privilege Escalation)",
            "severity": "HIGH",
            "regex": r"(params|request|args)\.get\(\s*['\"](role|is_admin|admin|privilege)['\"]",
            "risk": "Trusts client query string or form data to assign permissions or roles.",
            "fix": "Store roles strictly in signed JWTs or server-side database session tables."
        },
        {
            "id": "SEC-003",
            "name": "Hardcoded Sensitive Secret / API Key",
            "severity": "HIGH",
            "regex": r"['\"][A-Za-z0-9_]*(KEY|SECRET|PASSWORD|TOKEN)['\"]\s*:\s*['\"][A-Za-z0-9_\-]{8,}['\"]",
            "risk": "Sensitive credentials committed directly into plaintext source code.",
            "fix": "Load secrets dynamically from environment variables using `os.environ.get()`."
        }
    ]

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except Exception as e:
        print(f"[-] Could not read file: {e}")
        return

    findings = []
    for line_num, line in enumerate(lines, 1):
        for rule in RULES:
            if re.search(rule["regex"], line, re.IGNORECASE):
                findings.append({
                    "rule": rule,
                    "line_num": line_num,
                    "code_snippet": line.strip()
                })

    print(f"[*] Audited {len(lines)} lines of source code.")
    print(f"[*] Security vulnerabilities detected: {len(findings)}\n")

    if not findings:
        print("[✓] CLEAN SCAN: No high-risk insecure coding patterns detected.")
        return

    for idx, f in enumerate(findings, 1):
        r = f["rule"]
        print(f"[{idx}] {r['severity']}: {r['name']} ({r['id']})")
        print(f"    • Location    : Line {f['line_num']}")
        print(f"    • Code Snippet: {f['code_snippet']}")
        print(f"    • Real Risk   : {r['risk']}")
        print(f"    • How to Fix  : {r['fix']}")
        print("-" * 68)

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 ~/code_auditor.py <target_file.py>")
        sys.exit(1)
    audit_code_security(sys.argv[1].strip())
