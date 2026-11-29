"""
NetSentinel — Streamlit Dashboard
====================================
Real-time monitoring dashboard for the N-IPS system.

Sections:
    1. System Status & Key Metrics
    2. Live Anomaly Alerts
    3. Blocked IPs (only active)
    4. Live Traffic Feed with timestamps

Usage:
    streamlit run src/dashboard/app.py
"""

import time
import os
import sys
from datetime import datetime

import redis
import streamlit as st
import yaml
import pandas as pd

# Ensure project root is in path (for streamlit run)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))

from src.storage.database import DatabaseManager


# ─── Page Configuration ──────────────────────────────────────
st.set_page_config(
    page_title="NetSentinel — N-IPS Dashboard",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)


# ─── Load Config ─────────────────────────────────────────────
@st.cache_resource
def load_config():
    with open("config.yaml", "r") as f:
        return yaml.safe_load(f)


@st.cache_resource
def get_redis_client():
    config = load_config()
    rc = config.get("redis", {})
    return redis.Redis(
        host=rc.get("host", "127.0.0.1"),
        port=rc.get("port", 6379),
        password=rc.get("password", "") or None,
        decode_responses=True,
    )


@st.cache_resource
def get_database():
    return DatabaseManager()


# ─── Helpers ─────────────────────────────────────────────────
def stream_id_to_time(stream_id: str) -> str:
    """Redis stream ID (e.g. '1773761016444-0') → readable time."""
    try:
        ms = int(stream_id.split("-")[0])
        dt = datetime.fromtimestamp(ms / 1000)
        return dt.strftime("%H:%M:%S")
    except (ValueError, IndexError):
        return ""


# ─── Data Fetching Functions ─────────────────────────────────
def fetch_stream(client, stream_name, count=50):
    """Fetch the latest entries from a Redis stream."""
    try:
        entries = client.xrevrange(stream_name, count=count)
        records = []
        for entry_id, fields in entries:
            fields["_id"] = entry_id
            fields["_time"] = stream_id_to_time(entry_id)
            records.append(fields)
        return records
    except redis.RedisError:
        return []


def fetch_stream_length(client, stream_name):
    """Get the total number of entries in a Redis stream."""
    try:
        return client.xlen(stream_name)
    except redis.RedisError:
        return 0


def clear_all_streams(client):
    """Clear all Redis streams for a fresh start."""
    streams = [
        "stream:connections",
        "stream:alerts",
        "stream:mitigation",
    ]
    for stream in streams:
        try:
            client.delete(stream)
        except redis.RedisError:
            pass


# ─── Custom CSS ──────────────────────────────────────────────
def inject_css():
    st.markdown("""
    <style>
        .stApp {
            background-color: #0e1117;
        }

        div[data-testid="stMetric"] {
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            border: 1px solid #0f3460;
            border-radius: 12px;
            padding: 16px 20px;
            box-shadow: 0 4px 15px rgba(0, 0, 0, 0.3);
        }

        div[data-testid="stMetric"] label {
            color: #8892b0 !important;
            font-size: 0.85rem !important;
            text-transform: uppercase;
            letter-spacing: 1px;
        }

        div[data-testid="stMetric"] [data-testid="stMetricValue"] {
            color: #e6f1ff !important;
            font-size: 2rem !important;
            font-weight: 700 !important;
        }

        .anomaly-alert {
            background: linear-gradient(135deg, #1a0000 0%, #2d0000 100%);
            border-left: 4px solid #e94560;
            border-radius: 8px;
            padding: 12px 16px;
            margin: 6px 0;
            color: #ff6b6b;
            font-family: 'Courier New', monospace;
            font-size: 0.85rem;
        }

        .blocked-ip {
            background: linear-gradient(135deg, #0a1628 0%, #162447 100%);
            border-left: 4px solid #f39c12;
            border-radius: 8px;
            padding: 12px 16px;
            margin: 6px 0;
            color: #f5c842;
            font-family: 'Courier New', monospace;
            font-size: 0.85rem;
        }

        .main-header {
            background: linear-gradient(135deg, #0f3460 0%, #1a1a2e 50%, #16213e 100%);
            border: 1px solid #0f3460;
            border-radius: 16px;
            padding: 24px 32px;
            margin-bottom: 24px;
            text-align: center;
            box-shadow: 0 8px 32px rgba(15, 52, 96, 0.3);
        }

        .main-header h1 {
            color: #e6f1ff;
            font-size: 2.2rem;
            margin: 0;
            letter-spacing: 2px;
        }

        .main-header p {
            color: #8892b0;
            margin: 8px 0 0 0;
            font-size: 1rem;
        }

        .status-active { color: #2ecc71; font-weight: bold; }
        .status-inactive { color: #e74c3c; font-weight: bold; }

        [data-testid="stSidebar"] {
            background: linear-gradient(180deg, #0e1117 0%, #1a1a2e 100%);
        }
    </style>
    """, unsafe_allow_html=True)


# ─── Dashboard Sections ──────────────────────────────────────
def render_header(redis_ok: bool):
    """Render the main header with system status."""
    status = "ACTIVE" if redis_ok else "OFFLINE"
    status_class = "status-active" if redis_ok else "status-inactive"
    status_emoji = "🟢" if redis_ok else "🔴"

    st.markdown(f"""
    <div class="main-header">
        <h1>🛡️ NetSentinel</h1>
        <p>Unsupervised Network Anomaly Detection & Autonomous IPS</p>
        <p>{status_emoji} System Status: <span class="{status_class}">{status}</span></p>
    </div>
    """, unsafe_allow_html=True)


def render_metrics(client, config):
    """Render the top-level metric cards."""
    rc = config.get("redis", {})

    total_connections = fetch_stream_length(client, rc.get("stream_connections", "stream:connections"))
    total_alerts = fetch_stream_length(client, rc.get("stream_alerts", "stream:alerts"))
    total_mitigations = fetch_stream_length(client, rc.get("stream_mitigation", "stream:mitigation"))

    alert_rate = (total_alerts / total_connections * 100) if total_connections > 0 else 0

    col1, col2, col3, col4 = st.columns(4)
    with col1:
        st.metric("Total Connections", f"{total_connections:,}")
    with col2:
        st.metric("Anomalies Detected", f"{total_alerts:,}")
    with col3:
        st.metric("IPs Blocked", f"{total_mitigations:,}")
    with col4:
        st.metric("Anomaly Rate", f"{alert_rate:.1f}%")


def render_alerts(client, config):
    """Render the anomaly alerts section with timestamps."""
    st.markdown("### 🚨 Anomaly Alerts")

    rc = config.get("redis", {})
    alerts = fetch_stream(client, rc.get("stream_alerts", "stream:alerts"), count=20)

    if not alerts:
        st.info("No anomalies detected yet. System is monitoring...")
        return

    for alert in alerts:
        source_ip = alert.get("source_ip", "?")
        dest_port = alert.get("dest_port", "?")
        proto = alert.get("proto", "?")
        score = alert.get("anomaly_score", "?")
        alert_time = alert.get("_time", "")

        try:
            score_display = f"{float(score):.4f}"
        except (ValueError, TypeError):
            score_display = str(score)

        st.markdown(f"""
        <div class="anomaly-alert">
            ⚠️ <b>[{alert_time}]</b> {source_ip} → Port {dest_port} ({proto})
            &nbsp;|&nbsp; Score: {score_display}
        </div>
        """, unsafe_allow_html=True)


def render_blocked_ips(client, config):
    """Render the blocked IPs section — only active BLOCKs."""
    st.markdown("### 🔒 Blocked IPs")

    rc = config.get("redis", {})
    mitigations = fetch_stream(client, rc.get("stream_mitigation", "stream:mitigation"), count=50)

    if not mitigations:
        st.info("No IPs currently blocked.")
        return

    # Track active blocks: BLOCK adds, UNBLOCK removes
    # Entries are newest-first, so we need to track what's currently active
    active_ips = {}
    unblocked_ips = set()

    for entry in mitigations:
        action = entry.get("action", "?")
        ip = entry.get("ip", "?")
        entry_time = entry.get("_time", "")

        if action == "UNBLOCK":
            unblocked_ips.add(ip)
        elif action == "BLOCK" and ip not in unblocked_ips:
            if ip not in active_ips:
                active_ips[ip] = entry_time

    if not active_ips:
        st.info("No IPs currently blocked.")
        return

    for ip, blocked_time in active_ips.items():
        st.markdown(f"""
        <div class="blocked-ip">
            🔒 <b>[{blocked_time}]</b> {ip}
            &nbsp;|&nbsp; Status: ACTIVE
        </div>
        """, unsafe_allow_html=True)


def render_traffic_feed(client, config):
    """Render the live traffic feed with timestamps.
    Anomalous connections (matching alerted IPs) are highlighted in red.
    """
    st.markdown("### 📡 Live Traffic Feed")

    rc = config.get("redis", {})
    connections = fetch_stream(client, rc.get("stream_connections", "stream:connections"), count=30)

    if not connections:
        st.info("No traffic data yet. Waiting for Zeek input...")
        return

    # Get ACTIVELY blocked IPs to highlight anomalous traffic
    rc_mit = rc.get("stream_mitigation", "stream:mitigation")
    mitigations = fetch_stream(client, rc_mit, count=100)
    blocked_ips = set()
    unblocked_ips = set()
    for entry in mitigations:
        action = entry.get("action", "")
        ip = entry.get("ip", "")
        if action == "UNBLOCK":
            unblocked_ips.add(ip)
        elif action == "BLOCK" and ip not in unblocked_ips:
            blocked_ips.add(ip)

    rows = []
    for conn in connections:
        source_ip = conn.get("id.orig_h", "?")
        rows.append({
            "Time": conn.get("_time", ""),
            "Source IP": source_ip,
            "Src Port": conn.get("id.orig_p", "?"),
            "Dest IP": conn.get("id.resp_h", "?"),
            "Dst Port": conn.get("id.resp_p", "?"),
            "Proto": conn.get("proto", "?"),
            "Duration": conn.get("duration", "?"),
            "Orig Bytes": conn.get("orig_bytes", "?"),
            "Resp Bytes": conn.get("resp_bytes", "?"),
            "State": conn.get("conn_state", "?"),
            "⚠️": "🔴" if source_ip in blocked_ips else "",
        })

    df = pd.DataFrame(rows)

    def highlight_anomalous(row):
        if row["⚠️"] == "🔴":
            return ["background-color: rgba(233, 69, 96, 0.25); color: #ff6b6b;"] * len(row)
        return [""] * len(row)

    styled_df = df.style.apply(highlight_anomalous, axis=1)
    st.dataframe(styled_df, width='stretch', hide_index=True)


def render_sidebar(client, config):
    """Render the sidebar with config and controls."""
    st.sidebar.markdown("## ⚙️ Configuration")

    model_config = config.get("model", {})
    mitigation_config = config.get("mitigation", {})

    st.sidebar.markdown("### Isolation Forest")
    st.sidebar.code(
        f"n_estimators:  {model_config.get('n_estimators', 100)}\n"
        f"contamination: {model_config.get('contamination', 0.05)}\n"
        f"max_samples:   {model_config.get('max_samples', 'auto')}\n"
        f"random_state:  {model_config.get('random_state', 42)}",
        language="yaml",
    )

    st.sidebar.markdown("### Firewall Mitigation")
    dry_run = mitigation_config.get("dry_run", True)
    dry_run_status = "🟡 DRY-RUN" if dry_run else "🔴 LIVE"
    st.sidebar.code(
        f"mode:          {dry_run_status}\n"
        f"ttl_seconds:   {mitigation_config.get('ttl_seconds', 300)}\n"
        f"max_blocked:   {mitigation_config.get('max_blocked_ips', 500)}\n"
        f"enabled:       {mitigation_config.get('enabled', True)}",
        language="yaml",
    )

    # Clear data button
    st.sidebar.markdown("---")
    st.sidebar.markdown("### 🗑️ Data Controls")
    if st.sidebar.button("🔄 Clear All Data", use_container_width=True):
        clear_all_streams(client)
        st.sidebar.success("✅ All streams cleared!")
        time.sleep(1)
        st.rerun()

    if st.sidebar.button("🔓 Unblock All IPs", use_container_width=True):
        rc = config.get("redis", {})
        mit_stream = rc.get("stream_mitigation", "stream:mitigation")
        mitigations = fetch_stream(client, mit_stream, count=100)
        # Find actively blocked IPs
        unblocked = set()
        blocked = {}
        for entry in mitigations:
            action = entry.get("action", "")
            ip = entry.get("ip", "")
            if action == "UNBLOCK":
                unblocked.add(ip)
            elif action == "BLOCK" and ip not in unblocked:
                blocked[ip] = True
        # Publish UNBLOCK for each active block
        count = 0
        for ip in blocked:
            client.xadd(mit_stream, {
                "action": "UNBLOCK",
                "ip": ip,
                "reason": "manual_unblock",
                "_time": datetime.now().strftime("%H:%M:%S"),
            })
            count += 1
        if count > 0:
            st.sidebar.success(f"🔓 {count} IP(s) unblocked!")
        else:
            st.sidebar.info("No IPs currently blocked.")
        time.sleep(1)
        st.rerun()

    st.sidebar.markdown("---")
    st.sidebar.markdown(
        f"🕐 Last refresh: {datetime.now().strftime('%H:%M:%S')}"
    )


# ─── Charts (from SQLite Database) ───────────────────────────
def render_charts():
    """Render analytics charts from the SQLite database."""
    db = get_database()
    stats = db.get_anomaly_stats()

    if stats["total"] == 0:
        st.markdown("### 📊 Analytics")
        st.info("No data yet. Start NetSentinel and generate traffic to see charts.")
        return

    st.markdown("### 📊 Analytics")

    col1, col2, col3 = st.columns(3)

    # Chart 1: Traffic Timeline
    with col1:
        st.markdown("#### 📈 Traffic Timeline")
        timeline = db.get_traffic_timeline(bucket_seconds=10)
        if timeline:
            df_timeline = pd.DataFrame(timeline)
            df_timeline["time"] = pd.to_datetime(
                df_timeline["time_bucket"], unit="s", utc=True
            ).dt.tz_convert("Europe/Istanbul").dt.tz_localize(None)
            df_timeline["normal"] = df_timeline["total"] - df_timeline["anomalies"]

            chart_data = df_timeline.set_index("time")[["normal", "anomalies"]]
            st.area_chart(chart_data, color=["#2ecc71", "#e74c3c"])
        else:
            st.caption("Waiting for data...")

    # Chart 2: Protocol Distribution
    with col2:
        st.markdown("#### 🔄 Protocol Distribution")
        protocols = db.get_protocol_distribution()
        if protocols:
            df_proto = pd.DataFrame(protocols)
            st.bar_chart(df_proto.set_index("protocol")["count"], color="#3498db")
        else:
            st.caption("Waiting for data...")

    # Chart 3: Top Source IPs
    with col3:
        st.markdown("#### 🔥 Top Source IPs")
        top_ips = db.get_top_source_ips(limit=5)
        if top_ips:
            df_ips = pd.DataFrame(top_ips)
            df_ips["normal_count"] = df_ips["total_connections"] - df_ips["anomaly_count"]
            chart = df_ips.set_index("source_ip")[["normal_count", "anomaly_count"]]
            st.bar_chart(chart, color=["#2ecc71", "#e74c3c"])
        else:
            st.caption("Waiting for data...")

    # Summary stats
    col_a, col_b, col_c = st.columns(3)
    with col_a:
        st.metric("📦 DB Records", f"{stats['total']:,}")
    with col_b:
        st.metric("🔴 Anomalies", f"{stats['anomalies']:,}")
    with col_c:
        rate = stats['anomaly_rate'] * 100
        st.metric("📊 Anomaly Rate", f"{rate:.1f}%")



# ─── Main Application ────────────────────────────────────────
def main():
    inject_css()

    config = load_config()
    client = get_redis_client()

    # Check Redis connection
    try:
        client.ping()
        redis_ok = True
    except redis.ConnectionError:
        redis_ok = False

    # Header
    render_header(redis_ok)

    if not redis_ok:
        st.error("❌ Cannot connect to Redis. Start Redis with: `brew services start redis`")
        return

    # Metrics row
    render_metrics(client, config)

    st.markdown("---")

    # Alerts | Blocked IPs
    col_left, col_right = st.columns(2)

    with col_left:
        render_alerts(client, config)

    with col_right:
        render_blocked_ips(client, config)

    st.markdown("---")

    # Charts from database
    render_charts()

    st.markdown("---")

    # Live Traffic Feed
    render_traffic_feed(client, config)

    # Sidebar
    render_sidebar(client, config)

    # Auto-refresh
    refresh = config.get("dashboard", {}).get("refresh_interval", 2)
    time.sleep(refresh)
    st.rerun()


if __name__ == "__main__":
    main()
