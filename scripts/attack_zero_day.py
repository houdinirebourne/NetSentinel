#!/usr/bin/env python3
"""
NetSentinel — Zero-Day Attack Simulation
============================================
Daha önce hiç görülmemiş, bilinmeyen bir saldırı simüle eder.
Anormal byte boyutları, rastgele portlar ve garip paketler üretir.

Snort/Suricata gibi imza tabanlı sistemlerin veritabanında bu patern yok
→ sessiz kalırlar. N-IPS'in Isolation Forest modeli "Bu normal trafik değil"
diyerek davranışsal olarak yakalar.

Usage (Kali Linux'tan):
    python3 attack_zero_day.py <TARGET_IP>
    python3 attack_zero_day.py <TARGET_IP> --ports 50 --rounds 5
"""

import argparse
import logging
import os
import random
import socket
import struct
import sys
import time

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-8s | %(message)s",
    datefmt="%H:%M:%S",
)
logger = logging.getLogger("zero-day-sim")


def send_anomalous_tcp(target: str, port: int, payload_size: int) -> bool:
    """Hedefe anormal boyutta TCP paketi gönder."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.5)
        s.connect((target, port))

        # Rastgele boyutta anlamsız veri gönder
        payload = os.urandom(payload_size)
        s.send(payload)

        # Kısa bekle ve kapat
        time.sleep(random.uniform(0.01, 0.1))
        s.close()
        return True
    except (socket.error, OSError):
        return False


def send_udp_flood(target: str, port: int, payload_size: int) -> bool:
    """Hedefe rastgele UDP paketi gönder."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        payload = os.urandom(payload_size)
        s.sendto(payload, (target, port))
        s.close()
        return True
    except (socket.error, OSError):
        return False


def generate_attack_profile() -> dict:
    """Her round için rastgele bir saldırı profili üret — her seferinde farklı."""
    profiles = [
        {
            "name": "Micro-Burst",
            "desc": "Çok kısa sürede çok sayıda bağlantı, sonra sessizlik",
            "port_range": (1024, 49151),
            "payload_min": 1,
            "payload_max": 10,
            "connections": random.randint(80, 150),
            "delay": 0.001,
            "proto": "tcp",
        },
        {
            "name": "Data Exfiltration Sim",
            "desc": "Büyük payload — veri sızdırma simülasyonu",
            "port_range": (8000, 9000),
            "payload_min": 50000,
            "payload_max": 65000,
            "connections": random.randint(30, 60),
            "delay": 0.1,
            "proto": "tcp",
        },
        {
            "name": "Port Knocking",
            "desc": "Belirli portlara sırayla dokunarak gizli servis açma denemesi",
            "port_range": (1, 1024),
            "payload_min": 0,
            "payload_max": 1,
            "connections": random.randint(60, 120),
            "delay": 0.05,
            "proto": "tcp",
        },
        {
            "name": "UDP Scatter",
            "desc": "Rastgele portlara UDP paketleri ile keşif",
            "port_range": (53, 65535),
            "payload_min": 100,
            "payload_max": 512,
            "connections": random.randint(80, 150),
            "delay": 0.02,
            "proto": "udp",
        },
        {
            "name": "Protocol Confusion",
            "desc": "HTTP portuna binary veri, SSH portuna HTTP gönderme",
            "port_range": (22, 443),
            "payload_min": 200,
            "payload_max": 2000,
            "connections": random.randint(50, 100),
            "delay": 0.05,
            "proto": "tcp",
        },
    ]
    return random.choice(profiles)


def main():
    parser = argparse.ArgumentParser(
        description="Zero-Day Attack Simulation — Novel/Unknown Patterns"
    )
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--rounds", type=int, default=5, help="Number of attack rounds (default: 5)")
    parser.add_argument("--pause", type=int, default=3, help="Pause between rounds in seconds (default: 3)")
    args = parser.parse_args()

    print("=" * 60)
    print("  🧬 Zero-Day Attack Simulation")
    print("  'Dünyada daha önce görülmemiş saldırı paternleri'")
    print("=" * 60)
    print(f"  Target:  {args.target}")
    print(f"  Rounds:  {args.rounds}")
    print("=" * 60)
    print()

    total_sent = 0
    total_failed = 0

    try:
        for round_num in range(1, args.rounds + 1):
            profile = generate_attack_profile()

            print(f"━━━ Round {round_num}/{args.rounds}: {profile['name']} ━━━")
            logger.info(f"  {profile['desc']}")
            logger.info(
                f"  Proto: {profile['proto'].upper()} | "
                f"Connections: {profile['connections']} | "
                f"Payload: {profile['payload_min']}-{profile['payload_max']} bytes"
            )

            sent = 0
            failed = 0

            for i in range(profile["connections"]):
                port = random.randint(*profile["port_range"])
                payload_size = random.randint(profile["payload_min"], profile["payload_max"])

                if profile["proto"] == "tcp":
                    success = send_anomalous_tcp(args.target, port, payload_size)
                else:
                    success = send_udp_flood(args.target, port, payload_size)

                if success:
                    sent += 1
                else:
                    failed += 1

                time.sleep(profile["delay"])

            total_sent += sent
            total_failed += failed
            logger.info(f"  Result: {sent} sent, {failed} failed")
            print()

            if round_num < args.rounds:
                time.sleep(args.pause)

    except KeyboardInterrupt:
        logger.info("Attack stopped by user")

    print("=" * 60)
    print(f"  Zero-Day simulation complete")
    print(f"  Total sent: {total_sent} | Failed: {total_failed}")
    print(f"  Unique attack profiles used: {args.rounds}")
    print("=" * 60)


if __name__ == "__main__":
    main()
