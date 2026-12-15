"""Run inside a test guest. Both names must share an operator-owned echo server.
HTTP GET / and UDP sle-echo must return the observed IPv4 in plain text.
"""
import argparse
import concurrent.futures
import http.client
import ipaddress
import json
import socket
import sys
from collections import Counter


def probe(index):
    domain, expected = pairs[index % 2]
    transport = 'udp' if index % 4 < 2 else 'tcp'
    try:
        ip = socket.gethostbyname(domain)
        if transport == 'udp':
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5)
                sock.connect((ip, args.port))
                sock.send(b'sle-echo')
                observed = sock.recv(64).decode().strip()
        else:
            conn = http.client.HTTPConnection(ip, args.port, timeout=5)
            try:
                conn.request('GET', '/', headers={'Host': domain})
                observed = conn.getresponse().read(64).decode().strip()
            finally:
                conn.close()
        result = 'ok' if observed == expected else 'wrong'
    except (OSError, UnicodeError, http.client.HTTPException):
        result = 'unavailable'
    return transport + '_' + result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('special')
    parser.add_argument('default')
    parser.add_argument('special_ip', type=ipaddress.IPv4Address)
    parser.add_argument('default_ip', type=ipaddress.IPv4Address)
    parser.add_argument('--port', type=int, default=42686)
    parser.add_argument('--count', type=int, default=250)
    args = parser.parse_args()
    if args.special_ip == args.default_ip or args.count < 4:
        parser.error('require two distinct exits and at least four probes')
    pairs = [(args.special, str(args.special_ip)), (args.default, str(args.default_ip))]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        counts = Counter(pool.map(probe, range(args.count)))
    print(json.dumps(counts, sort_keys=True))
    sys.exit(int(counts['tcp_ok'] + counts['udp_ok'] != args.count))
