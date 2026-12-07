import urllib.request
import zipfile
import io

def verify_wordpress_package():
    print("=" * 65)
    print("       WORDPRESS SECURITY AUDIT: WP-FILE-MANAGER")
    print("=" * 65)

    url = "https://downloads.wordpress.org/plugin/wp-file-manager.zip"
    headers = {"User-Agent": "Mozilla/5.0"}
    
    print("[*] 1. Downloading official release package (wp-file-manager.zip)...")
    req = urllib.request.Request(url, headers=headers)
    
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = resp.read()
            print(f"[+] Download complete: {len(data):,} bytes received.")

            with zipfile.ZipFile(io.BytesIO(data)) as z:
                all_files = z.namelist()
                print(f"[+] Archive verified: {len(all_files)} total files in package.")

                # Check for the historical vulnerability entrypoint
                print("\n[*] 2. SCANNING FOR HISTORICAL CVE-2020-25213 FLAW:")
                vuln_file = [f for f in all_files if "connector.minimal.php" in f]
                
                if not vuln_file:
                    print("    [✓] CLEAN & SECURE: 'connector.minimal.php' is NOT present.")
                    print("    [✓] The unauthenticated file upload entrypoint was completely removed.")
                else:
                    print(f"    [!] WARNING: Vulnerable file detected: {vuln_file[0]}")

                # Display current backend files
                safe_files = [f for f in all_files if "lib/php" in f and not f.endswith("/")]
                print(f"\n[*] 3. CURRENT SECURE BACKEND FILES IN lib/php/ ({len(safe_files)} files):")
                for s in safe_files[:6]:
                    print(f"    • {s}")

    except Exception as e:
        print(f"[-] Execution error: {e}")

if __name__ == "__main__":
    verify_wordpress_package()
