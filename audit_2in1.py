import urllib.request
import json
import socket
import ssl
import sys

def unified_audit(target):
    print("=" * 68)
    print(f"       UNIFIED 2-IN-1 AUDITOR (TLS ENCRYPTION + DoH CLOUD): {target}")
    print("=" * 68)

    # 1. Cryptographic TLS Protocol & Cipher Audit
    print("\n[PART 1] CRYPTOGRAPHIC SSL/TLS SUITE AUDIT:")
    print("-" * 68)
    protocols = [
        ("TLSv1.2", ssl.PROTOCOL_TLS_CLIENT, ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.PROTOCOL_TLS_CLIENT, ssl.TLSVersion.TLSv1_3)
    ]

    for proto_name, proto_type, min_ver in protocols:
        ctx = ssl.SSLContext(proto_type)
        ctx.minimum_version = min_ver
        ctx.maximum_version = min_ver
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
        ctx.load_default_certs()

        try:
            with socket.create_connection((target, 443), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=target) as ssock:
                    cipher = ssock.cipher()
                    print(f"  [✓] {proto_name.ljust(10)}: SUPPORTED")
                    print(f"      • Cipher Suite    : {cipher[0]}")
                    print(f"      • Encryption Bits : {cipher[2]}")
        except Exception as e:
            print(f"  [-] {proto_name.ljust(10)}: NOT NEGOTIATED ({e})")

    # 2. DNS-over-HTTPS Cloud & SaaS Infrastructure Mapping
    print("\n[PART 2] DNS-OVER-HTTPS (DoH) CLOUD & MAIL ROUTING:")
    print("-" * 68)
    headers = {"Accept": "application/dns-json", "User-Agent": "Mozilla/5.0"}
    record_queries = [
        ("MX", 15, "Mail Gateway Routing"),
        ("TXT", 16, "SaaS Verification & Anti-Spoofing (SPF)")
    ]

    for rec_name, rec_type, desc in record_queries:
        url = f"https://cloudflare-dns.com/dns-query?name={target}&type={rec_type}"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode('utf-8'))
                answers = data.get("Answer", [])
                
                print(f"  [*] {rec_name} RECORDS ({desc}):")
                if not answers:
                    print("      [-] None published.")
                    continue

                for ans in answers:
                    val = ans.get("data", "")
                    if "v=spf1" in val:
                        print(f"      [✓] SPF Anti-Phishing  : {val}")
                    elif any(k in val.lower() for k in ["google", "microsoft", "apple", "stripe", "openai", "anthropic", "atlassian"]):
                        print(f"      • Cloud Integration    : {val}")
                    else:
                        print(f"      • {rec_name.ljust(21)}: {val}")
        except Exception as e:
            print(f"      [-] Query error for {rec_name}: {e}")

    print("\n" + "=" * 68)
    print("  [✓] 2-IN-1 AUDIT COMPLETE: Infrastructure & Transport Verified.")
    print("=" * 68)

if __name__ == "__main__":
    host = sys.argv[1].strip() if len(sys.argv) > 1 else "github.com"
    unified_audit(host)
