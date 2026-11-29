"""
NetSentinel — Baseline Data Generator (v2 — Window Features)
================================================================
Generates realistic synthetic 'normal' network traffic data
for training the Isolation Forest model.

v2: Now includes simulated window-based behavioral features to match
the updated FeatureExtractor (16-dimensional vectors).

Normal users typically:
    - Visit 2-4 different ports (80, 443, 53, 22)
    - Make 3-8 connections per minute
    - Have connection rates of 0.1-0.5/s
    - Have average durations of 1-10 seconds
    - Have very low failed connection ratios (~0-5%)
"""

import csv
import os
import random
import logging
from collections import Counter

logger = logging.getLogger("netsentinel.utils.generate_baseline")

# --- Realistic Traffic Profiles ---
TRAFFIC_PROFILES = {
    "http_browsing": {
        "proto": "tcp",
        "resp_port": 80,
        "duration": (0.1, 5.0),
        "orig_bytes": (200, 2000),
        "resp_bytes": (1000, 50000),
        "orig_pkts": (5, 30),
        "resp_pkts": (10, 100),
        "conn_state": "SF",
        "weight": 0.30,
        # Window feature ranges for this traffic TYPE
        "window": {
            "unique_dst_ports_60s": (1, 3),
            "conn_count_60s": (2, 6),
            "conn_rate_10s": (0.1, 0.4),
            "avg_duration_60s": (0.5, 4.0),
            "failed_conn_ratio_60s": (0.0, 0.05),
        },
    },
    "https_browsing": {
        "proto": "tcp",
        "resp_port": 443,
        "duration": (0.2, 10.0),
        "orig_bytes": (500, 5000),
        "resp_bytes": (2000, 100000),
        "orig_pkts": (10, 50),
        "resp_pkts": (20, 150),
        "conn_state": "SF",
        "weight": 0.35,
        "window": {
            "unique_dst_ports_60s": (1, 4),
            "conn_count_60s": (3, 10),
            "conn_rate_10s": (0.1, 0.6),
            "avg_duration_60s": (1.0, 8.0),
            "failed_conn_ratio_60s": (0.0, 0.03),
        },
    },
    "dns_lookup": {
        "proto": "udp",
        "resp_port": 53,
        "duration": (0.001, 0.5),
        "orig_bytes": (30, 100),
        "resp_bytes": (50, 500),
        "orig_pkts": (1, 3),
        "resp_pkts": (1, 3),
        "conn_state": "SF",
        "weight": 0.20,
        "window": {
            "unique_dst_ports_60s": (1, 2),
            "conn_count_60s": (2, 8),
            "conn_rate_10s": (0.1, 0.5),
            "avg_duration_60s": (0.01, 0.3),
            "failed_conn_ratio_60s": (0.0, 0.1),
        },
    },
    "ssh_session": {
        "proto": "tcp",
        "resp_port": 22,
        "duration": (10.0, 300.0),
        "orig_bytes": (500, 10000),
        "resp_bytes": (1000, 20000),
        "orig_pkts": (50, 500),
        "resp_pkts": (50, 500),
        "conn_state": "SF",
        "weight": 0.10,
        "window": {
            "unique_dst_ports_60s": (1, 2),
            "conn_count_60s": (1, 3),
            "conn_rate_10s": (0.0, 0.2),
            "avg_duration_60s": (30.0, 200.0),
            "failed_conn_ratio_60s": (0.0, 0.02),
        },
    },
    "ntp_sync": {
        "proto": "udp",
        "resp_port": 123,
        "duration": (0.01, 0.1),
        "orig_bytes": (40, 80),
        "resp_bytes": (40, 80),
        "orig_pkts": (1, 2),
        "resp_pkts": (1, 2),
        "conn_state": "SF",
        "weight": 0.05,
        "window": {
            "unique_dst_ports_60s": (1, 2),
            "conn_count_60s": (1, 2),
            "conn_rate_10s": (0.0, 0.1),
            "avg_duration_60s": (0.01, 0.1),
            "failed_conn_ratio_60s": (0.0, 0.0),
        },
    },
}

# Window feature names — must match FeatureExtractor.WINDOW_FEATURE_NAMES
WINDOW_FEATURE_NAMES = [
    "unique_dst_ports_60s",
    "conn_count_60s",
    "conn_rate_10s",
    "avg_duration_60s",
    "failed_conn_ratio_60s",
]


def _random_in_range(low: float, high: float) -> float:
    return round(random.uniform(low, high), 6)


def _random_int_range(low: int, high: int) -> int:
    return random.randint(low, high)


def generate_record(profile_name: str, profile: dict, base_ts: float) -> dict:
    """Generate a single synthetic connection record with window features."""
    duration = _random_in_range(*profile["duration"])
    orig_bytes = _random_int_range(*profile["orig_bytes"])
    resp_bytes = _random_int_range(*profile["resp_bytes"])
    orig_pkts = _random_int_range(*profile["orig_pkts"])
    resp_pkts = _random_int_range(*profile["resp_pkts"])

    record = {
        "ts": base_ts + random.uniform(0, 60),
        "uid": f"C{random.randint(100000, 999999)}",
        "id.orig_h": f"192.168.1.{random.randint(2, 254)}",
        "id.orig_p": random.randint(1024, 65535),
        "id.resp_h": f"10.0.0.{random.randint(1, 50)}",
        "id.resp_p": profile["resp_port"],
        "proto": profile["proto"],
        "service": profile_name.split("_")[0],
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "conn_state": profile["conn_state"],
        "missed_bytes": 0,
        "orig_pkts": orig_pkts,
        "orig_ip_bytes": orig_bytes + (orig_pkts * 40),
        "resp_pkts": resp_pkts,
        "resp_ip_bytes": resp_bytes + (resp_pkts * 40),
    }

    # Add window-based behavioral features
    window = profile.get("window", {})
    for wf_name in WINDOW_FEATURE_NAMES:
        low, high = window.get(wf_name, (0.0, 0.0))
        record[wf_name] = _random_in_range(low, high)

    return record


def generate_baseline_csv(
    output_path: str = "data/baseline_normal.csv",
    num_records: int = 2000,
    seed: int = 42,
) -> str:
    """
    Generate a CSV file of synthetic normal traffic for model training.

    Args:
        output_path: Where to save the CSV.
        num_records: Number of records to generate.
        seed: Random seed for reproducibility.

    Returns:
        Path to the generated CSV file.
    """
    random.seed(seed)

    # Build weighted profile list
    profiles = []
    for name, config in TRAFFIC_PROFILES.items():
        count = int(num_records * config["weight"])
        profiles.extend([(name, config)] * count)

    while len(profiles) < num_records:
        name, config = random.choice(list(TRAFFIC_PROFILES.items()))
        profiles.append((name, config))

    random.shuffle(profiles)

    # Generate records
    base_ts = 1609459200.0  # 2021-01-01 00:00:00 UTC
    records = []
    for i, (name, profile) in enumerate(profiles):
        record = generate_record(name, profile, base_ts + (i * 0.5))
        record["_profile"] = name
        records.append(record)

    # Write CSV
    os.makedirs(os.path.dirname(output_path), exist_ok=True)

    fieldnames = [k for k in records[0].keys() if k != "_profile"]
    with open(output_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for record in records:
            row = {k: v for k, v in record.items() if k != "_profile"}
            writer.writerow(row)

    print(f"✅ {num_records} normal trafik kaydı oluşturuldu → {output_path}")

    # Print distribution
    dist = Counter(r["_profile"] for r in records)
    print("\nTrafik dağılımı:")
    for profile, count in sorted(dist.items(), key=lambda x: -x[1]):
        pct = count / num_records * 100
        print(f"  {profile:20s}: {count:4d} kayıt ({pct:.1f}%)")

    # Print sample window features
    print("\nÖrnek window feature'ları (ilk 3 kayıt):")
    for i in range(3):
        r = records[i]
        print(f"  {r['_profile']:15s} | ports={r['unique_dst_ports_60s']:.0f} "
              f"conns={r['conn_count_60s']:.0f} "
              f"rate={r['conn_rate_10s']:.2f}/s "
              f"avg_dur={r['avg_duration_60s']:.2f}s "
              f"fail={r['failed_conn_ratio_60s']:.2%}")

    return output_path


if __name__ == "__main__":
    generate_baseline_csv()
