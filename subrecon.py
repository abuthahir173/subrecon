#!/usr/bin/env python3
import argparse, json, sys, time
from concurrent.futures import ThreadPoolExecutor, as_completed
import dns.resolver
import requests

def get_crtsh(domain, timeout=15):
    subs = set()
    try:
        r = requests.get(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=timeout, headers={"User-Agent": "subrecon/1.0"})
        if r.status_code == 200 and r.text.strip():
            for entry in r.json():
                for name in entry.get("name_value", "").splitlines():
                    name = name.strip().lower()
                    if name.endswith(domain) and "*" not in name:
                        subs.add(name)
    except Exception as e:
        print(f"[!] crt.sh error: {e}", file=sys.stderr)
    return subs

def get_hackertarget(domain, timeout=15):
    subs = set()
    try:
        r = requests.get(f"https://api.hackertarget.com/hostsearch/?q={domain}", timeout=timeout, headers={"User-Agent": "subrecon/1.0"})
        if r.status_code == 200 and "error" not in r.text.lower():
            for line in r.text.splitlines():
                if "," in line:
                    subs.add(line.split(",")[0].strip().lower())
    except Exception as e:
        print(f"[!] hackertarget error: {e}", file=sys.stderr)
    return subs

def load_wordlist(domain, path):
    subs = set()
    with open(path, "r", errors="ignore") as f:
        for line in f:
            word = line.strip().lower()
            if word and not word.startswith("#"):
                # If wordlist already contains full subdomain format, keep it; else append domain
                if word.endswith(domain):
                    subs.add(word)
                else:
                    subs.add(f"{word}.{domain}")
    return subs

def resolve_subdomain(sub, timeout=2):
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(sub, "A")
        return sub, ",".join(sorted({a.to_text() for a in answers}))
    except Exception:
        return sub, None

def detect_wildcard(domain):
    fake = f"thisisnotreal-{int(time.time())}.{domain}"
    _, ip = resolve_subdomain(fake)
    if ip:
        print(f"[!] Wildcard DNS detected: *.{domain} -> {ip}")
    return ip

def main():
    p = argparse.ArgumentParser()
    p.add_argument("-d", "--domain", required=True)
    p.add_argument("-t", "--threads", type=int, default=100)
    p.add_argument("-w", "--wordlist", required=True)
    p.add_argument("-o", "--output", default="subdomains.txt")
    p.add_argument("--json", dest="json_file")
    p.add_argument("--active-only", action="store_true", help="Skip crt.sh/HackerTarget and brute-force only")
    p.add_argument("--timeout", type=float, default=2.0)
    args = p.parse_args()

    domain = args.domain.lower().strip().rstrip(".")
    candidates = set()

    if not args.active_only:
        print("[*] Querying crt.sh ...")
        candidates |= get_crtsh(domain)
        print("[*] Querying HackerTarget ...")
        candidates |= get_hackertarget(domain)
        print(f"[*] Passive candidates: {len(candidates)}")

    print(f"[*] Loading wordlist: {args.wordlist}")
    # For huge wordlists, streaming would be better, but set is fine up to ~1M in memory (~80-150MB)
    candidates |= load_wordlist(domain, args.wordlist)
    print(f"[*] Total candidates to resolve: {len(candidates)}")

    wildcard_ip = detect_wildcard(domain)

    found = {}
    print(f"[*] Resolving with {args.threads} threads (timeout {args.timeout}s)...")
    start = time.time()
    with ThreadPoolExecutor(max_workers=args.threads) as ex:
        futures = {ex.submit(resolve_subdomain, sub, args.timeout): sub for sub in candidates}
        for i, fut in enumerate(as_completed(futures), 1):
            sub, ip = fut.result()
            if ip and not (wildcard_ip and ip == wildcard_ip):
                found[sub] = ip
                print(f"[+] {sub} -> {ip}")
            if i % 1000 == 0:
                print(f"[*] Progress: {i}/{len(candidates)} resolved ({time.time()-start:.1f}s)")

    print(f"\n[*] Done. Live subdomains: {len(found)} in {time.time()-start:.1f}s")

    with open(args.output, "w") as f:
        for sub in sorted(found):
            f.write(sub + "\n")
    print(f"[*] Saved: {args.output}")

    if args.json_file:
        with open(args.json_file, "w") as f:
            json.dump(found, f, indent=2, sort_keys=True)
        print(f"[*] Saved JSON: {args.json_file}")

if __name__ == "__main__":
    main()
