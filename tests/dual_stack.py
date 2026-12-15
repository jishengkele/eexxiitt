"""Single-guest acceptance for an operator-controlled, dual-stack echo server.
The TCP and UDP service reads a session nonce and returns the source IP in ASCII.
Run only against two names resolving to that service. No guest settings change.
"""
import argparse
import collections
import concurrent.futures
import ipaddress
import os
import socket
import sys
import time


def probe(i):
    family = (socket.AF_INET, socket.AF_INET6)[(i // 2) % 2]
    kind = (socket.SOCK_STREAM, socket.SOCK_DGRAM)[(i // 4) % 2]
    label = ('tcp' if kind == socket.SOCK_STREAM else 'udp') + ('4' if family == socket.AF_INET else '6')
    name = args.names[i % 2]
    want = args.sources[2 * (i % 2) + (i // 2) % 2]
    try:
        addr = socket.getaddrinfo(name, args.port, family, kind)[0][4]
        with socket.socket(family, kind) as s:
            s.settimeout(5)
            s.connect(addr)
            s.sendall(nonce)
            if kind == socket.SOCK_STREAM:
                data = s.makefile('rb').read(65)
            else:
                data = s.recv(65)
        actual = ipaddress.ip_address(data.decode().strip())
        return label + ('_ok' if actual == want else '_wrong')
    except (ValueError, OSError):
        return label + '_failed'
    finally:
        time.sleep(args.delay)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('names', nargs=2, help='special and control names')
    parser.add_argument('sources', nargs=4, type=ipaddress.ip_address,
                        help='expected special IPv4 IPv6 then control IPv4 IPv6')
    parser.add_argument('--port', type=int, default=42686)
    parser.add_argument('--count', type=int, default=16)
    parser.add_argument('--delay', type=float, default=0.5)
    args = parser.parse_args()
    nonce = os.environ.get('ECHO_NONCE', '').encode()
    if not 16 <= len(nonce) <= 64 or args.delay < 0.1 or args.count < 8:
        parser.error('require ECHO_NONCE (16-64 bytes), delay >= 0.1 and count >= 8')
    if [ip.version for ip in args.sources] != [4, 6, 4, 6] or len(set(args.sources)) != 4:
        parser.error('require distinct IPv4 and IPv6 exits')
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        counts = collections.Counter(pool.map(probe, range(args.count)))
    print(dict(counts))
    sys.exit(int(any(not k.endswith('_ok') for k in counts)))
