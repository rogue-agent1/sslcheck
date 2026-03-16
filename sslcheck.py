#!/usr/bin/env python3
"""sslcheck - SSL/TLS certificate checker."""
import ssl, socket, argparse, json, sys, datetime

def check_cert(host, port=443, timeout=5):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                version = ssock.version()
                
                not_after = ssl.cert_time_to_seconds(cert['notAfter'])
                not_before = ssl.cert_time_to_seconds(cert['notBefore'])
                now = datetime.datetime.now().timestamp()
                days_left = (not_after - now) / 86400
                
                san = []
                for type_val in cert.get('subjectAltName', []):
                    san.append(type_val[1])
                
                subject = dict(x[0] for x in cert.get('subject', []))
                issuer = dict(x[0] for x in cert.get('issuer', []))
                
                return {
                    'host': host, 'port': port, 'valid': days_left > 0,
                    'days_left': int(days_left),
                    'not_before': cert['notBefore'], 'not_after': cert['notAfter'],
                    'subject': subject.get('commonName', ''),
                    'issuer': issuer.get('organizationName', issuer.get('commonName', '')),
                    'san': san, 'serial': cert.get('serialNumber', ''),
                    'version': version, 'cipher': cipher[0] if cipher else '',
                    'bits': cipher[2] if cipher else 0,
                }
    except Exception as e:
        return {'host': host, 'port': port, 'valid': False, 'error': str(e)}

def main():
    p = argparse.ArgumentParser(description='SSL certificate checker')
    p.add_argument('hosts', nargs='+', help='Hostnames to check')
    p.add_argument('-p', '--port', type=int, default=443)
    p.add_argument('-j', '--json', action='store_true')
    p.add_argument('--warn', type=int, default=30, help='Warn if expiring within N days')
    args = p.parse_args()

    results = []
    for host in args.hosts:
        h = host.split(':')
        hostname = h[0]
        port = int(h[1]) if len(h) > 1 else args.port
        result = check_cert(hostname, port)
        results.append(result)

    if args.json:
        print(json.dumps(results, indent=2)); return

    for r in results:
        if 'error' in r:
            print(f"  ✗ {r['host']}:{r['port']} — {r['error']}")
            continue
        
        if r['days_left'] <= 0: icon = '✗'
        elif r['days_left'] <= args.warn: icon = '⚠'
        else: icon = '✓'
        
        print(f"  {icon} {r['host']}:{r['port']}")
        print(f"    Subject: {r['subject']}")
        print(f"    Issuer:  {r['issuer']}")
        print(f"    Expires: {r['not_after']} ({r['days_left']} days)")
        print(f"    TLS:     {r['version']} / {r['cipher']} ({r['bits']} bits)")
        if len(r['san']) > 1:
            print(f"    SANs:    {', '.join(r['san'][:5])}" + (' ...' if len(r['san']) > 5 else ''))
        print()

if __name__ == '__main__':
    main()
