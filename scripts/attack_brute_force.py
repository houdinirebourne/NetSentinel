#!/usr/bin/env python3
"""
NetSentinel — Brute Force Attack Simulation
=============================================
Simulates a brute force login attack by making rapid, repeated
TCP connection attempts to a specific port (SSH/FTP/HTTP).

This creates the classic brute force pattern:
    - Same source IP → Same destination port
    - Many rapid connections in short time
    - Small payload per connection

Usage:
    python scripts/attack_brute_force.py <target_ip> --port 21 --attempts 200
"""

import argparse
import random
import socket
import sys
import time


# Common usernames and passwords for simulation
USERNAMES = ["admin", "root", "user", "test", "ftp", "guest", "oracle", "postgres"]
PASSWORDS = [
    "admin", "password", "123456", "root", "letmein", "welcome",
    "monkey", "dragon", "master", "qwerty", "login", "abc123",
    "admin123", "password123", "changeme", "test", "guest", "ftp",
    "anonymous", "passw0rd", "iloveyou", "trustno1", "sunshine",
]


def brute_force(target_ip: str, port: int, attempts: int, delay: float):
    """
    Simulate brute force attack by making rapid TCP connections.

    Args:
        target_ip: Target IP address
        port: Target port (21=FTP, 22=SSH, 80=HTTP)
        attempts: Number of login attempts
        delay: Delay between attempts in seconds
    """
    service_name = {21: "FTP", 22: "SSH", 23: "Telnet", 80: "HTTP", 3306: "MySQL"}.get(port, f"Port-{port}")

    print("=" * 60)
    print(f"  🔓 Brute Force Attack Simulation ({service_name})")
    print("=" * 60)
    print(f"  Target:     {target_ip}:{port}")
    print(f"  Service:    {service_name}")
    print(f"  Attempts:   {attempts}")
    print(f"  Delay:      {delay}s between attempts")
    print("=" * 60)
    print()

    successful = 0
    failed = 0
    errors = 0
    start_time = time.time()

    for i in range(attempts):
        username = random.choice(USERNAMES)
        password = random.choice(PASSWORDS)

        try:
            # Create TCP connection
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.5)
            s.connect((target_ip, port))

            # Send credential payload — no recv() to avoid blocking
            if port == 21:  # FTP
                s.send(f"USER {username}\r\nPASS {password}\r\n".encode())
            elif port == 22:  # SSH
                s.send(f"SSH-2.0-OpenSSH_8.9 {username}:{password}\r\n".encode())
            else:  # Generic HTTP
                s.send(f"GET / HTTP/1.1\r\nHost: {target_ip}\r\nAuthorization: Basic {username}:{password}\r\n\r\n".encode())

            failed += 1
            s.close()

        except (socket.error, ConnectionRefusedError, socket.timeout) as e:
            errors += 1

        # Progress every 25 attempts
        if (i + 1) % 25 == 0:
            elapsed = time.time() - start_time
            rate = (i + 1) / elapsed if elapsed > 0 else 0
            print(
                f"  🔑 Attempt {i + 1}/{attempts} | "
                f"User: {username} | "
                f"Rate: {rate:.1f} att/s | "
                f"Failed: {failed} | Errors: {errors}"
            )

        time.sleep(delay)

    elapsed = time.time() - start_time

    print()
    print("=" * 60)
    print(f"  ✅ Brute Force complete!")
    print(f"  📊 Total attempts: {attempts}")
    print(f"  ⏱️  Duration: {elapsed:.1f}s")
    print(f"  ⚡ Rate: {attempts / elapsed:.1f} attempts/sec")
    print(f"  ❌ Failed: {failed}")
    print(f"  ⚠️  Errors: {errors}")
    if successful:
        print(f"  ✅ Successful: {successful}")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Brute Force Attack Simulation")
    parser.add_argument("target", help="Target IP address")
    parser.add_argument("--port", type=int, default=21, help="Target port (default: 21)")
    parser.add_argument("--attempts", type=int, default=200, help="Number of attempts (default: 200)")
    parser.add_argument("--delay", type=float, default=0.05, help="Delay between attempts in seconds (default: 0.05)")
    args = parser.parse_args()

    if args.target in ("127.0.0.1", "localhost"):
        print("⚠️  Loopback target won't be seen by Zeek on en0!")
        sys.exit(1)

    brute_force(args.target, args.port, args.attempts, args.delay)
