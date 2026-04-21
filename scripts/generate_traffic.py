#!/usr/bin/env python3
"""
generate_traffic.py - emits synthetic traffic to exercise the engine.

Profiles:
  baseline   : steady TCP/UDP mix at --pps over --duration seconds
  burst      : baseline for half the duration, then 10x burst for the remainder
  portscan   : single source SYNs N unique destination ports
  synflood   : SYN flood with no SYN-ACKs (simulated via raw scapy send)

Requires root (or CAP_NET_RAW) because scapy sends raw frames.

Examples:
  sudo ./generate_traffic.py --profile baseline --iface lo --pps 500 --duration 30
  sudo ./generate_traffic.py --profile portscan --iface lo --ports 200 --src 10.0.0.9
"""

import argparse
import random
import sys
import time

try:
    from scapy.all import IP, TCP, UDP, Ether, sendp  # type: ignore
except ImportError:
    print("scapy not installed; pip install -r scripts/requirements.txt", file=sys.stderr)
    sys.exit(2)


def rand_ip(prefix="10.0"):
    return f"{prefix}.{random.randint(0,255)}.{random.randint(1,254)}"


def send_baseline(iface, pps, duration):
    interval = 1.0 / pps if pps > 0 else 0
    end = time.time() + duration
    sent = 0
    while time.time() < end:
        proto = random.choice(["tcp", "udp"])
        if proto == "tcp":
            pkt = Ether() / IP(src=rand_ip(), dst=rand_ip("10.1")) / TCP(
                sport=random.randint(1024, 65535),
                dport=random.choice([80, 443, 22, 3306, 5432]),
                flags="A")
        else:
            pkt = Ether() / IP(src=rand_ip(), dst=rand_ip("10.1")) / UDP(
                sport=random.randint(1024, 65535),
                dport=random.choice([53, 123, 161]))
        sendp(pkt, iface=iface, verbose=False)
        sent += 1
        if interval:
            time.sleep(interval)
    return sent


def send_burst(iface, pps, duration):
    half = duration / 2
    a = send_baseline(iface, pps, half)
    b = send_baseline(iface, pps * 10, duration - half)
    return a + b


def send_portscan(iface, src, dst, ports, delay_ms):
    sent = 0
    for port in range(1, ports + 1):
        pkt = Ether() / IP(src=src, dst=dst) / TCP(
            sport=random.randint(1024, 65535),
            dport=port,
            flags="S")
        sendp(pkt, iface=iface, verbose=False)
        sent += 1
        time.sleep(delay_ms / 1000.0)
    return sent


def send_synflood(iface, src, dst, count):
    # Intentionally no SYN-ACKs; the SynDominanceRule should see the ratio pop.
    sent = 0
    for _ in range(count):
        pkt = Ether() / IP(src=src, dst=dst) / TCP(
            sport=random.randint(1024, 65535),
            dport=random.choice([80, 443, 8080]),
            flags="S")
        sendp(pkt, iface=iface, verbose=False)
        sent += 1
    return sent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--profile", required=True,
                    choices=["baseline", "burst", "portscan", "synflood"])
    ap.add_argument("--iface", default="lo")
    ap.add_argument("--pps", type=int, default=500)
    ap.add_argument("--duration", type=float, default=30.0)
    ap.add_argument("--src", default="10.0.0.9")
    ap.add_argument("--dst", default="10.1.0.5")
    ap.add_argument("--ports", type=int, default=200)
    ap.add_argument("--delay-ms", type=float, default=1.0)
    ap.add_argument("--count", type=int, default=2000)
    args = ap.parse_args()

    start = time.time()
    if args.profile == "baseline":
        n = send_baseline(args.iface, args.pps, args.duration)
    elif args.profile == "burst":
        n = send_burst(args.iface, args.pps, args.duration)
    elif args.profile == "portscan":
        n = send_portscan(args.iface, args.src, args.dst, args.ports, args.delay_ms)
    elif args.profile == "synflood":
        n = send_synflood(args.iface, args.src, args.dst, args.count)
    else:
        raise SystemExit("unreachable")

    elapsed = time.time() - start
    print(f"sent {n} packets over {elapsed:.2f}s "
          f"({(n / elapsed if elapsed > 0 else 0):.1f} pps)")


if __name__ == "__main__":
    main()
