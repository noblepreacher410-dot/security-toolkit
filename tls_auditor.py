import socket
import ssl
import sys

def audit_remote_tls(hostname, port=443):
    print("=" * 65)
    print(f"       SSL/TLS CIPHER & PROTOCOL AUDITOR: {hostname}:{port}")
    print("=" * 65)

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
            with socket.create_connection((hostname, port), timeout=4) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cipher = ssock.cipher()
                    version = ssock.version()
                    print(f"  [✓] {proto_name.ljust(10)}: SUPPORTED")
                    print(f"      • Negotiated Version : {version}")
                    print(f"      • Cipher Suite       : {cipher[0]}")
                    print(f"      • Encryption Bits    : {cipher[2]}")
        except ssl.SSLError as e:
            print(f"  [-] {proto_name.ljust(10)}: REJECTED ({e.reason})")
        except Exception as e:
            print(f"  [-] Connection error for {proto_name}: {e}")

if __name__ == "__main__":
    target = sys.argv[1].strip() if len(sys.argv) > 1 else "github.com"
    audit_remote_tls(target)
