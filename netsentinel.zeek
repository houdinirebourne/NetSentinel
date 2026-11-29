##
## NetSentinel — Zeek Optimized Fast-Detection Profile
## ================================================

# ── Saldırı Tespiti (Hızlı) ──
redef tcp_SYN_timeout = 2secs;
redef tcp_reset_delay = 1sec;
redef tcp_close_delay = 1sec;

# ── Normal Trafik Toleransı (Dengeli) ──
redef tcp_attempt_delay = 5secs;
redef tcp_inactivity_timeout = 5secs;
redef udp_inactivity_timeout = 5secs;

# ── Zeek Internal Timer (CRITICAL for fast detection) ──
redef table_expire_interval = 1sec;   # Connection table scan hızı (default 10s)

# ── Log Format & Hızlı Yazma ──
redef LogAscii::use_json = F;
redef Log::flush_interval = 0.5secs;

event zeek_init()
    {
    print fmt("✅ NetSentinel config loaded! SYN=%s inact=%s table_expire=%s flush=%s",
              tcp_SYN_timeout, tcp_inactivity_timeout, table_expire_interval, Log::flush_interval);
    }
