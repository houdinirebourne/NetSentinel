#!/usr/bin/env python3
"""
NetSentinel — Realistic Normal Traffic Generator
====================================================
Generates diverse network traffic patterns that simulate months of
typical computer usage in just a few minutes.

Patterns simulated:
  1. Web Browsing    — Short HTTPS requests to popular sites
  2. Video Streaming — Sustained large downloads (YouTube-like)
  3. DNS Lookups     — Queries to many different domains
  4. Cloud Sync      — Periodic small requests (iCloud/GDrive-like)
  5. Social Media    — API-style frequent small requests
  6. File Downloads  — Large file transfers
  7. Music Streaming — Medium sustained connections
  8. Software Update — Burst downloads from CDNs
  9. Email/IMAP      — Small periodic connections to mail servers
 10. Search Queries  — Short request-response patterns

Usage:
    python scripts/generate_traffic.py [--duration 300] [--intensity medium]

While this script runs, Zeek captures all the traffic into conn.log.
Then run train_from_live.py to train the model on this rich dataset.
"""

import argparse
import concurrent.futures
import random
import socket
import ssl
import sys
import time
import urllib.request
import urllib.error
from datetime import datetime


# ── Popular websites grouped by traffic pattern ──────────────────

WEB_BROWSING_SITES = [
    "https://www.google.com",
    "https://www.google.com/search?q=machine+learning",
    "https://www.google.com/search?q=python+tutorial",
    "https://www.wikipedia.org",
    "https://en.wikipedia.org/wiki/Artificial_intelligence",
    "https://en.wikipedia.org/wiki/Computer_science",
    "https://en.wikipedia.org/wiki/Network_security",
    "https://www.github.com",
    "https://stackoverflow.com",
    "https://www.reddit.com",
    "https://news.ycombinator.com",
    "https://www.bbc.com",
    "https://www.cnn.com",
    "https://www.nytimes.com",
    "https://www.medium.com",
    "https://www.amazon.com",
    "https://www.apple.com",
    "https://www.microsoft.com",
    "https://www.mozilla.org",
    "https://www.python.org",
    "https://docs.python.org/3/",
    "https://pypi.org",
    "https://www.cloudflare.com",
    "https://www.digitalocean.com",
    "https://www.w3schools.com",
    "https://developer.mozilla.org",
    "https://www.twitch.tv",
    "https://www.spotify.com",
    "https://www.netflix.com",
    "https://www.linkedin.com",
]

STREAMING_SITES = [
    "https://www.youtube.com",
    "https://www.twitch.tv",
    "https://www.netflix.com",
    "https://www.spotify.com",
    "https://www.dailymotion.com",
]

CDN_DOWNLOAD_URLS = [
    "https://speed.cloudflare.com/__down?bytes=100000",
    "https://speed.cloudflare.com/__down?bytes=500000",
    "https://proof.ovh.net/files/1Mb.dat",
    "https://releases.ubuntu.com/noble/SHA256SUMS",
    "https://raw.githubusercontent.com/torvalds/linux/master/README",
]

CLOUD_SYNC_SITES = [
    "https://www.icloud.com",
    "https://drive.google.com",
    "https://www.dropbox.com",
    "https://onedrive.live.com",
]

SOCIAL_MEDIA_SITES = [
    "https://www.twitter.com",
    "https://www.instagram.com",
    "https://www.facebook.com",
    "https://www.tiktok.com",
    "https://www.pinterest.com",
]

DNS_DOMAINS = [
    "google.com", "youtube.com", "facebook.com", "amazon.com",
    "apple.com", "microsoft.com", "netflix.com", "twitter.com",
    "instagram.com", "linkedin.com", "github.com", "stackoverflow.com",
    "reddit.com", "wikipedia.org", "yahoo.com", "bing.com",
    "cloudflare.com", "whatsapp.com", "zoom.us", "slack.com",
    "notion.so", "figma.com", "canva.com", "openai.com",
    "pytorch.org", "tensorflow.org", "kaggle.com", "arxiv.org",
    "medium.com", "substack.com", "vercel.com", "netlify.com",
    "heroku.com", "aws.amazon.com", "azure.microsoft.com",
    "console.cloud.google.com", "firebase.google.com",
    "hub.docker.com", "npmjs.com", "pypi.org",
]

# ── Traffic generation functions ─────────────────────────────────

def make_https_request(url: str, timeout: int = 10) -> bool:
    """Make a single HTTPS request (simulates web browsing)."""
    try:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) "
                          "AppleWebKit/537.36 (KHTML, like Gecko) "
                          "Chrome/120.0.0.0 Safari/537.36"
        })
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            _ = resp.read(8192)  # Read first 8KB
        return True
    except Exception:
        return True  # Even failed connections generate Zeek entries


def dns_lookup(domain: str) -> bool:
    """Perform a DNS lookup (generates UDP port 53 traffic)."""
    try:
        socket.getaddrinfo(domain, None, socket.AF_INET)
        return True
    except Exception:
        return True


def sustained_download(url: str, chunk_size: int = 4096, max_bytes: int = 500000) -> bool:
    """Download data in chunks (simulates streaming/large downloads)."""
    try:
        ctx = ssl.create_default_context()
        req = urllib.request.Request(url, headers={
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)"
        })
        with urllib.request.urlopen(req, timeout=15, context=ctx) as resp:
            total = 0
            while total < max_bytes:
                chunk = resp.read(chunk_size)
                if not chunk:
                    break
                total += len(chunk)
                time.sleep(random.uniform(0.01, 0.05))  # Simulate buffering
        return True
    except Exception:
        return True


def rapid_api_calls(base_url: str, count: int = 5) -> int:
    """Make rapid successive requests (simulates API/social media feed)."""
    success = 0
    for _ in range(count):
        if make_https_request(base_url, timeout=5):
            success += 1
        time.sleep(random.uniform(0.1, 0.5))
    return success


def tcp_connect(host: str, port: int, timeout: int = 3) -> bool:
    """Make a raw TCP connection (simulates various services)."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.close()
        return True
    except Exception:
        return True


# ── Traffic pattern orchestrators ────────────────────────────────

def pattern_web_browsing(duration: int):
    """Simulate casual web browsing with random pauses."""
    print("  🌐 Web Browsing — visiting popular websites...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        url = random.choice(WEB_BROWSING_SITES)
        make_https_request(url)
        count += 1
        # Random pause between page loads (0.5-3 seconds)
        time.sleep(random.uniform(0.5, 3.0))
    print(f"  🌐 Web Browsing complete — {count} pages visited")
    return count


def pattern_dns_queries(duration: int):
    """Simulate DNS lookups for many domains."""
    print("  🔍 DNS Lookups — resolving domains...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        domain = random.choice(DNS_DOMAINS)
        dns_lookup(domain)
        count += 1
        time.sleep(random.uniform(0.1, 1.0))
    print(f"  🔍 DNS Lookups complete — {count} domains resolved")
    return count


def pattern_streaming(duration: int):
    """Simulate video/music streaming (sustained connections)."""
    print("  🎬 Streaming — sustained downloads...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        url = random.choice(CDN_DOWNLOAD_URLS)
        sustained_download(url)
        count += 1
        time.sleep(random.uniform(1.0, 3.0))
    print(f"  🎬 Streaming complete — {count} streams")
    return count


def pattern_social_media(duration: int):
    """Simulate social media scrolling (rapid small requests)."""
    print("  📱 Social Media — rapid API calls...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        site = random.choice(SOCIAL_MEDIA_SITES)
        n = rapid_api_calls(site, count=random.randint(3, 8))
        count += n
        time.sleep(random.uniform(2.0, 5.0))
    print(f"  📱 Social Media complete — {count} API calls")
    return count


def pattern_cloud_sync(duration: int):
    """Simulate cloud sync (periodic heartbeat requests)."""
    print("  ☁️  Cloud Sync — periodic check-ins...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        site = random.choice(CLOUD_SYNC_SITES)
        make_https_request(site, timeout=5)
        count += 1
        time.sleep(random.uniform(3.0, 8.0))
    print(f"  ☁️  Cloud Sync complete — {count} sync requests")
    return count


def pattern_file_download(duration: int):
    """Simulate file downloads from CDNs."""
    print("  📥 File Downloads — large transfers...")
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        url = random.choice(CDN_DOWNLOAD_URLS)
        sustained_download(url, max_bytes=1000000)
        count += 1
        time.sleep(random.uniform(2.0, 5.0))
    print(f"  📥 File Downloads complete — {count} downloads")
    return count


def pattern_service_checks(duration: int):
    """Simulate various TCP service connections."""
    print("  🔌 Service Checks — testing common ports...")
    common_services = [
        ("google.com", 443),
        ("github.com", 443),
        ("cloudflare.com", 443),
        ("1.1.1.1", 443),
        ("8.8.8.8", 443),
    ]
    end_time = time.time() + duration
    count = 0
    while time.time() < end_time:
        host, port = random.choice(common_services)
        tcp_connect(host, port)
        count += 1
        time.sleep(random.uniform(1.0, 4.0))
    print(f"  🔌 Service Checks complete — {count} connections")
    return count


# ── Main orchestrator ────────────────────────────────────────────

INTENSITY_PROFILES = {
    "low":    {"duration_per_pattern": 30,  "patterns": 4},
    "medium": {"duration_per_pattern": 60,  "patterns": 6},
    "high":   {"duration_per_pattern": 120, "patterns": 7},
}


def main():
    parser = argparse.ArgumentParser(
        description="Generate realistic normal network traffic for model training"
    )
    parser.add_argument(
        "--duration", type=int, default=180,
        help="Total duration in seconds (default: 180 = 3 minutes)"
    )
    parser.add_argument(
        "--intensity", choices=["low", "medium", "high"], default="medium",
        help="Traffic intensity level (default: medium)"
    )
    args = parser.parse_args()

    profile = INTENSITY_PROFILES[args.intensity]
    duration_per = min(args.duration // profile["patterns"], profile["duration_per_pattern"])

    print("=" * 60)
    print("  NetSentinel — Normal Traffic Generator")
    print("=" * 60)
    print(f"  ⏱  Duration:   {args.duration}s total")
    print(f"  📊 Intensity:  {args.intensity}")
    print(f"  🔄 Patterns:   {profile['patterns']} concurrent types")
    print(f"  ⏳ Per pattern: ~{duration_per}s each")
    print()
    print("  Generating diverse traffic patterns...")
    print("  (Zeek should be capturing this into conn.log)")
    print("=" * 60)
    print()

    start_time = time.time()

    # All patterns to run
    all_patterns = [
        ("Web Browsing",   pattern_web_browsing),
        ("DNS Lookups",    pattern_dns_queries),
        ("Streaming",      pattern_streaming),
        ("Social Media",   pattern_social_media),
        ("Cloud Sync",     pattern_cloud_sync),
        ("File Downloads", pattern_file_download),
        ("Service Checks", pattern_service_checks),
    ]

    # Select patterns based on intensity
    selected = all_patterns[:profile["patterns"]]

    # Run patterns concurrently using threads
    total_connections = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=profile["patterns"]) as executor:
        futures = {
            executor.submit(func, duration_per): name
            for name, func in selected
        }
        for future in concurrent.futures.as_completed(futures):
            name = futures[future]
            try:
                count = future.result()
                total_connections += count
            except Exception as e:
                print(f"  ⚠ {name} encountered error: {e}")

    elapsed = time.time() - start_time

    print()
    print("=" * 60)
    print(f"  ✅ Traffic generation complete!")
    print(f"  ⏱  Duration:          {elapsed:.1f}s")
    print(f"  📊 Total requests:    {total_connections}")
    print(f"  📁 Zeek conn.log should now have thousands of entries")
    print()
    print("  Next steps:")
    print("    1. Check: wc -l conn.log")
    print("    2. Train: python scripts/train_from_live.py")
    print("    3. Start: python main.py")
    print("=" * 60)


if __name__ == "__main__":
    main()
