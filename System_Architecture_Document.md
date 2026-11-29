# System Architecture Document

## Unsupervised Network Anomaly Detection and Autonomous Intrusion Prevention System (N-IPS)

**Author:** Onur Akkaya — 20190702070  
**Course:** CSE 492 — Engineering Project  
**Date:** February 2026  
**Project Advisor:** Onur Demir  
**Academic Advisor:** Gürhan Küçük  
**Institution:** Yeditepe University, Department of Computer Engineering

---

## Table of Contents

1. [Functional and Non-Functional Requirements](#1-functional-and-non-functional-requirements)
2. [System Architecture Diagram](#2-system-architecture-diagram)
3. [Threat Model (STRIDE Analysis)](#3-threat-model-stride-analysis)
4. [User Model](#4-user-model)

---

## 1. Functional and Non-Functional Requirements

### 1.1 Functional Requirements

The following functional requirements specify the observable behaviors and capabilities the N-IPS system must exhibit under operational conditions.

| ID | Requirement | Description | Priority |
|----|-------------|-------------|----------|
| **FR-01** | Real-Time Traffic Ingestion | The system shall ingest live network traffic via Zeek IDS, parsing raw packets into structured connection logs (`conn.log`) including source/destination IP, port, protocol, duration, and byte counts. | Critical |
| **FR-02** | Asynchronous Message Queuing | Zeek-generated log entries shall be published to a Redis Pub/Sub channel (or Redis Stream) in real-time, decoupling the ingestion layer from the analysis layer to prevent pipeline stalls under high-throughput conditions. | Critical |
| **FR-03** | Feature Extraction & Vectorization | A Python worker process shall consume messages from the Redis broker and transform raw log fields into a numerical feature vector suitable for machine learning inference. Features shall include: connection duration, protocol type (one-hot encoded), source/destination byte ratios, packet counts, and port entropy. | Critical |
| **FR-04** | Unsupervised Anomaly Detection | The system shall employ the **Isolation Forest** algorithm (Scikit-learn `sklearn.ensemble.IsolationForest`) trained on a baseline of benign network traffic to classify each incoming feature vector as *normal* (inlier) or *anomalous* (outlier) without requiring labeled training data. | Critical |
| **FR-05** | Autonomous Firewall Mitigation | Upon detecting an anomalous connection, the system shall autonomously invoke the host operating system's firewall utility (`pfctl` on macOS, `iptables` on Linux) to insert a dynamic blocking rule for the offending source IP address. | Critical |
| **FR-06** | Real-Time Dashboard Visualization | A **Streamlit**-based web dashboard shall display: (a) a live feed of ingested connections, (b) real-time anomaly scores, (c) a list of currently blocked IP addresses, and (d) aggregate detection statistics (total connections, anomaly count, block count). | High |
| **FR-07** | Automated Model Retraining | The system shall support periodic retraining of the Isolation Forest model on accumulated baseline data to adapt to evolving network conditions, triggered either by a time interval or a manual command from the Security Administrator. | Medium |
| **FR-08** | Logging and Audit Trail | All detection events, mitigation actions, and system state changes shall be logged with ISO 8601 timestamps to a persistent log file for forensic analysis and academic evaluation. | High |
| **FR-09** | Configurable Sensitivity Threshold | The anomaly detection `contamination` parameter and the Isolation Forest `n_estimators` shall be configurable via a YAML/JSON configuration file, allowing the Security Administrator to tune detection sensitivity without modifying source code. | Medium |
| **FR-10** | Firewall Rule Expiration (TTL) | Blocked IP addresses shall be automatically unblocked after a configurable Time-To-Live (TTL) period to prevent indefinite denial of service to potentially benign hosts. | Medium |

### 1.2 Non-Functional Requirements

Non-functional requirements establish the quality attributes, constraints, and performance benchmarks the system must satisfy.

| ID | Requirement | Description | Target Metric |
|----|-------------|-------------|---------------|
| **NFR-01** | Mitigation Latency | The end-to-end latency from anomaly detection to active firewall rule insertion shall not exceed **100 milliseconds**. | ≤ 100 ms |
| **NFR-02** | Throughput | The system shall sustain analysis of at least **1,000 connections per second** without message queue overflow or dropped events. | ≥ 1,000 conn/s |
| **NFR-03** | Detection Accuracy | The Isolation Forest model shall achieve a minimum **F1-Score of 0.85** across Port Scanning, DoS, and Brute Force attack scenarios in controlled benchmarks. | F1 ≥ 0.85 |
| **NFR-04** | False Positive Rate | The system shall maintain a False Positive Rate (FPR) below **5%** under normal operating conditions to minimize unnecessary firewall interventions. | FPR ≤ 5% |
| **NFR-05** | System Availability | The core detection and mitigation pipeline shall maintain **99% uptime** during active monitoring sessions. | ≥ 99% |
| **NFR-06** | Horizontal Scalability | The architecture shall support the addition of multiple Python worker processes consuming from the same Redis stream, enabling horizontal scaling of the analysis layer. | N workers |
| **NFR-07** | Platform Portability | The system shall operate on both **macOS** (using `pfctl`) and **Linux** (using `iptables`) with firewall abstraction ensuring identical behavior. | Cross-platform |
| **NFR-08** | Resource Efficiency | Peak memory consumption of the Python ML worker shall not exceed **2 GB RAM** under sustained load. | ≤ 2 GB |
| **NFR-09** | Security Hardening | The Redis broker shall be bound to `localhost` only, and the Streamlit dashboard shall require token-based access to prevent unauthorized control-plane exposure. | Localhost-only |
| **NFR-10** | Academic Reproducibility | The entire system shall be deployable using a single `docker-compose.yml` or shell script, enabling reproducible evaluation by academic reviewers. | Single-command deploy |

---

## 2. System Architecture Diagram

### 2.1 High-Level Pipeline Architecture

The following Mermaid diagram illustrates the end-to-end data flow of the N-IPS system, from network traffic ingestion to autonomous mitigation and visual monitoring.

```mermaid
graph TB
    subgraph ATTACKER_NODE ["🖥️ Attacker Node (Intel i5 — Kali Linux)"]
        A1["Nmap\n(Port Scanning)"]
        A2["Hping3\n(DoS / SYN Flood)"]
        A3["Hydra\n(SSH Brute Force)"]
    end

    subgraph TARGET_NETWORK ["🌐 Target Network Segment"]
        NET["Network Traffic\n(TCP/UDP/ICMP)"]
    end

    subgraph DEFENDER_HOST ["🛡️ Defender Host (M4 Pro — macOS)"]

        subgraph INGESTION_LAYER ["Layer 1: Ingestion"]
            ZEEK["Zeek IDS\n(Real-Time Packet Parser)"]
            CONN_LOG["conn.log\n(Structured Logs)"]
        end

        subgraph BROKER_LAYER ["Layer 2: Message Broker"]
            REDIS["Redis\n(In-Memory Pub/Sub Stream)"]
        end

        subgraph ANALYSIS_LAYER ["Layer 3: ML Analysis Engine"]
            WORKER["Python Worker\n(Pandas + NumPy)"]
            FEATURE["Feature Extraction\n& Vectorization"]
            IF_MODEL["Isolation Forest\n(Scikit-learn)"]
            DECISION{{"Anomaly\nDetected?"}}
        end

        subgraph MITIGATION_LAYER ["Layer 4: Autonomous Mitigation"]
            PFCTL["pfctl / iptables\n(OS Firewall)"]
            BLOCK["Dynamic IP\nBlock Rule"]
        end

        subgraph MONITORING_LAYER ["Layer 5: Monitoring & Visualization"]
            STREAMLIT["Streamlit Dashboard\n(Real-Time Web UI)"]
            LOGS["Audit Log\n(JSON / CSV)"]
        end

    end

    A1 --> NET
    A2 --> NET
    A3 --> NET
    NET --> ZEEK
    ZEEK --> CONN_LOG
    CONN_LOG --> REDIS
    REDIS --> WORKER
    WORKER --> FEATURE
    FEATURE --> IF_MODEL
    IF_MODEL --> DECISION
    DECISION -- "Yes ⚠️" --> PFCTL
    PFCTL --> BLOCK
    DECISION -- "No ✅" --> LOGS
    DECISION -- "Yes ⚠️" --> LOGS
    BLOCK -.->|"Feedback"| STREAMLIT
    LOGS --> STREAMLIT
    REDIS -.->|"Live Feed"| STREAMLIT

    style ATTACKER_NODE fill:#1a1a2e,stroke:#e94560,stroke-width:2px,color:#ffffff
    style DEFENDER_HOST fill:#0f3460,stroke:#16213e,stroke-width:2px,color:#ffffff
    style TARGET_NETWORK fill:#1a1a2e,stroke:#533483,stroke-width:2px,color:#ffffff
    style INGESTION_LAYER fill:#16213e,stroke:#0f3460,color:#ffffff
    style BROKER_LAYER fill:#1a1a2e,stroke:#e94560,color:#ffffff
    style ANALYSIS_LAYER fill:#162447,stroke:#1f4068,color:#ffffff
    style MITIGATION_LAYER fill:#1b1b2f,stroke:#e43f5a,color:#ffffff
    style MONITORING_LAYER fill:#0f3460,stroke:#53a8b6,color:#ffffff
```

### 2.2 Sequence Diagram — Anomaly Detection & Mitigation Flow

```mermaid
sequenceDiagram
    participant Attacker as 🖥️ Attacker Node
    participant Network as 🌐 Network
    participant Zeek as 📡 Zeek IDS
    participant Redis as ⚡ Redis Broker
    participant Worker as 🐍 Python Worker
    participant IFModel as 🧠 Isolation Forest
    participant Firewall as 🔥 pfctl / iptables
    participant Dashboard as 📊 Streamlit

    Attacker->>Network: Malicious Packets (SYN Flood)
    Network->>Zeek: Raw Traffic Capture
    Zeek->>Zeek: Parse & Extract Fields
    Zeek->>Redis: Publish conn.log Entry
    Redis->>Worker: Deliver Message (FIFO)
    Worker->>Worker: Feature Extraction (Vectorize)
    Worker->>IFModel: Predict(feature_vector)
    IFModel-->>Worker: anomaly_score = -0.72 (OUTLIER)

    rect rgb(139, 0, 0)
        Note over Worker,Firewall: ⚠️ AUTONOMOUS MITIGATION
        Worker->>Firewall: Block IP (pfctl -t blocklist -T add <IP>)
        Firewall-->>Worker: ACK (Rule Inserted)
    end

    Worker->>Redis: Publish Alert Event
    Redis->>Dashboard: Real-Time Alert Update
    Worker->>Dashboard: Log Event (blocked_ip, timestamp, score)
    Dashboard->>Dashboard: Render Updated UI
```

### 2.3 State Diagram — Connection Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Captured: Packet Arrives

    Captured --> Parsed: Zeek Extracts Fields
    Parsed --> Queued: Published to Redis

    Queued --> Processing: Worker Consumes
    Processing --> FeatureExtracted: Vectorization Complete

    FeatureExtracted --> Classified: Isolation Forest Inference

    Classified --> Normal: score > threshold (Inlier)
    Classified --> Anomalous: score ≤ threshold (Outlier)

    Normal --> Logged: Record in Audit Log
    Logged --> [*]

    Anomalous --> Mitigating: Firewall Rule Insertion
    Mitigating --> Blocked: IP Added to Blocklist
    Blocked --> Logged_Alert: Record Alert + Block Action
    Logged_Alert --> Dashboard_Update: Push to Streamlit
    Dashboard_Update --> [*]

    Blocked --> Expired: TTL Elapsed
    Expired --> Unblocked: Remove Firewall Rule
    Unblocked --> [*]
```

---

## 3. Threat Model (STRIDE Analysis)

The STRIDE methodology is applied to systematically identify threats against the N-IPS system itself, as well as the threats the system is designed to detect and mitigate within the monitored network.

### 3.1 System Context

The N-IPS operates as a **defensive autonomous agent** positioned between the network ingestion point (Zeek) and the host operating system's firewall. The threat model considers both **external threats** (attacks the system must detect) and **internal threats** (attacks against the N-IPS components themselves).

### 3.2 Threat Categories

#### S — Spoofing Identity

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| S-01 | IP Address Spoofing by Attacker | Zeek Ingestion Layer | An attacker forges source IP addresses in packet headers to evade IP-based blocking rules, making the Isolation Forest model attribute anomalous traffic to innocent hosts. | Implement MAC-IP binding validation at the Zeek layer. Incorporate flow-level features (e.g., TCP handshake completion) that inherently fail for spoofed connections. |
| S-02 | Unauthorized Dashboard Access | Streamlit Dashboard | An unauthorized user accesses the Streamlit dashboard and impersonates a Security Administrator to manipulate firewall rules or disable monitoring. | Enforce token-based authentication on the Streamlit interface. Bind the dashboard to `localhost` or a VPN-restricted subnet. |
| S-03 | Redis Client Spoofing | Redis Broker | A rogue process on the host connects to the Redis instance and injects fabricated log entries to trigger false positive blocks or suppress real alerts. | Configure Redis with `requirepass` authentication, bind to `127.0.0.1`, and restrict client connections via OS-level firewalling. |

#### T — Tampering with Data

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| T-01 | Log File Tampering | Zeek conn.log / Audit Logs | An attacker with local access modifies or deletes Zeek log files or audit trails to remove evidence of intrusion. | Set immutable file attributes (`chattr +i` on Linux). Write logs to an append-only Redis Stream as a secondary store. Implement log integrity checksums. |
| T-02 | Model Poisoning | Isolation Forest Model | An attacker gradually introduces low-volume malicious traffic during the training phase, causing the model to learn attack patterns as "normal" behavior. | Train the model exclusively on verified clean-room baseline traffic. Implement statistical drift detection to alert when the training distribution shifts significantly. |
| T-03 | Firewall Rule Manipulation | pfctl / iptables | A compromised process on the host modifies or flushes firewall rules, removing blocks inserted by the autonomous agent. | Run the mitigation agent with minimum required privileges. Monitor firewall rule state with a watchdog process. Use `pfctl -s rules` checksums to detect unauthorized changes. |

#### R — Repudiation

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| R-01 | Unattributed Mitigation Actions | Mitigation Layer | The system blocks an IP but there is no verifiable record of which detection event triggered the action, making forensic analysis and academic evaluation impossible. | Every mitigation action shall include a cryptographic hash linking it to the originating detection event. All entries are logged with ISO 8601 timestamps, anomaly scores, and the triggering feature vector. |
| R-02 | Attacker Denies Activity | Network Layer | An attacker denies having conducted a port scan or brute force attempt from their IP. | Zeek captures full connection metadata with timestamps. Correlate Zeek logs with system audit logs to build an irrefutable timeline. |

#### I — Information Disclosure

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| I-01 | Redis Data Exposure | Redis Broker | An unauthenticated Redis instance exposes connection metadata (IP addresses, ports, protocol details) to unauthorized clients. | Redis shall be configured with `requirepass`, bound to `127.0.0.1` only, and inaccessible from external network interfaces. |
| I-02 | Dashboard Data Leakage | Streamlit Dashboard | The Streamlit dashboard inadvertently exposes internal network topology, blocked IP addresses, or anomaly model parameters to unauthorized viewers. | Restrict dashboard access to authenticated sessions. Avoid exposing raw model internals (e.g., `contamination` parameter, decision boundaries) on the public-facing UI. |
| I-03 | Model Parameter Extraction | ML Analysis Engine | An attacker reverse-engineers the Isolation Forest model parameters by probing the system with crafted traffic and observing blocking patterns. | Introduce randomized response delays and jitter in mitigation timing to obscure the decision boundary. Rate-limit connections from individual source IPs. |

#### D — Denial of Service

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| D-01 | Redis Queue Overflow | Redis Broker | A volumetric DoS attack generates connection logs at a rate exceeding the Python worker's processing capacity, causing Redis memory exhaustion. | Configure Redis `maxmemory` with an eviction policy (`allkeys-lru`). Implement backpressure signaling from the worker to Zeek. Deploy multiple worker instances for horizontal scaling. |
| D-02 | Zeek Resource Exhaustion | Zeek Ingestion Layer | A sustained high-bandwidth attack overwhelms Zeek's packet processing capacity, causing packet drops and blind spots. | Deploy Zeek with `AF_PACKET` or PF_RING for kernel-bypass packet capture. Set BPF filters to limit capture scope to relevant subnets. |
| D-03 | Firewall Rule Table Exhaustion | pfctl / iptables | The autonomous agent inserts an excessive number of block rules (e.g., during a distributed attack), exhausting the firewall's rule table capacity and degrading system performance. | Implement rule aggregation (CIDR-based blocking for related IPs). Enforce a maximum rule count with oldest-first eviction. Use TTL-based auto-expiration (FR-10). |
| D-04 | Adversarial Alert Flooding | ML Analysis Engine | An attacker generates traffic patterns that are just anomalous enough to trigger continuous alerts, overwhelming the Security Administrator via the dashboard. | Implement alert deduplication and rate-limiting on the dashboard. Group alerts by source IP with a cooldown period. |

#### E — Elevation of Privilege

| Threat ID | Threat Description | Affected Component | Attack Scenario | Mitigation Strategy |
|-----------|--------------------|--------------------|-----------------|---------------------|
| E-01 | Agent Privilege Escalation | Python Worker / Mitigation Layer | The Python worker process, which requires elevated privileges to manipulate firewall rules, is exploited, granting the attacker root-level access to the host. | Apply the **Principle of Least Privilege**: the worker shall run as a non-root user with `sudo` access restricted exclusively to `pfctl` / `iptables` commands via a dedicated `sudoers` entry. |
| E-02 | Dashboard Command Injection | Streamlit Dashboard | A malicious input to the dashboard's search or filter fields is injected into a system command, allowing arbitrary code execution on the host. | All user inputs shall be sanitized and parameterized. Dashboard operations shall never invoke shell commands directly. Use Python subprocess APIs with `shell=False`. |

### 3.3 Threat Model Summary Matrix

```mermaid
graph LR
    S["🎭 Spoofing\n(3 threats)"] --> S1["S-01: IP Spoofing"]
    S --> S2["S-02: Dashboard Impersonation"]
    S --> S3["S-03: Redis Client Spoofing"]

    T["🔧 Tampering\n(3 threats)"] --> T1["T-01: Log Tampering"]
    T --> T2["T-02: Model Poisoning"]
    T --> T3["T-03: Rule Manipulation"]

    R["📝 Repudiation\n(2 threats)"] --> R1["R-01: Unattributed Actions"]
    R --> R2["R-02: Attacker Denies Activity"]

    I["👁️ Info Disclosure\n(3 threats)"] --> I1["I-01: Redis Data Exposure"]
    I --> I2["I-02: Dashboard Data Leakage"]
    I --> I3["I-03: Model Parameter Extraction"]

    D["🚫 Denial of Service\n(4 threats)"] --> D1["D-01: Redis Overflow"]
    D --> D2["D-02: Zeek Exhaustion"]
    D --> D3["D-03: Rule Table Exhaustion"]
    D --> D4["D-04: Alert Flooding"]

    E["⬆️ Elevation of Privilege\n(2 threats)"] --> E1["E-01: Agent Privilege Escalation"]
    E --> E2["E-02: Command Injection"]

    style S fill:#e94560,stroke:#1a1a2e,color:#fff
    style T fill:#f39c12,stroke:#1a1a2e,color:#fff
    style R fill:#3498db,stroke:#1a1a2e,color:#fff
    style I fill:#9b59b6,stroke:#1a1a2e,color:#fff
    style D fill:#e74c3c,stroke:#1a1a2e,color:#fff
    style E fill:#2ecc71,stroke:#1a1a2e,color:#fff
```

---

## 4. User Model

The N-IPS system is designed around two principal actors with distinct roles, responsibilities, and interaction surfaces. This user model follows UML actor conventions.

### 4.1 Actor Definitions

#### Actor 1: Security Administrator (Human Operator)

| Attribute | Description |
|-----------|-------------|
| **Actor Type** | Human (Primary) |
| **Role** | Monitoring, configuration, and oversight of the N-IPS system |
| **Interface** | Streamlit Web Dashboard (browser-based) |
| **Authentication** | Token-based session authentication |
| **Privileges** | Read access to all dashboards; write access to configuration parameters; manual override of firewall rules |

**Responsibilities:**

1. **Monitor** the real-time dashboard displaying live traffic metrics, anomaly alerts, and blocked IP addresses.
2. **Configure** detection parameters (Isolation Forest `contamination` threshold, `n_estimators`, TTL for firewall rules) through the dashboard or configuration files.
3. **Override** autonomous decisions by manually unblocking a false-positive IP or force-blocking a suspicious IP.
4. **Review** audit logs and detection reports for academic evaluation and forensic analysis.
5. **Trigger** model retraining when the network baseline has evolved or after significant infrastructure changes.

**Interaction Flow:**

```mermaid
graph TB
    SA["👤 Security Administrator"] --> |"Monitors"| DASH["📊 Streamlit Dashboard"]
    SA --> |"Configures"| CONFIG["⚙️ config.yaml"]
    SA --> |"Reviews"| LOGS["📄 Audit Logs"]
    SA --> |"Triggers"| RETRAIN["🔄 Model Retraining"]
    SA --> |"Overrides"| FW_MANUAL["🔥 Manual Firewall Rules"]

    DASH --> |"Displays"| METRICS["Live Metrics"]
    DASH --> |"Displays"| ALERTS["Anomaly Alerts"]
    DASH --> |"Displays"| BLOCKED["Blocked IPs"]

    style SA fill:#3498db,stroke:#2c3e50,stroke-width:2px,color:#fff
    style DASH fill:#2ecc71,stroke:#27ae60,color:#fff
```

---

#### Actor 2: Autonomous Agent (Software Process)

| Attribute | Description |
|-----------|-------------|
| **Actor Type** | System / Software (Automated) |
| **Role** | Real-time anomaly detection and autonomous firewall mitigation |
| **Interface** | Redis message broker (input), OS firewall API (output) |
| **Authentication** | Process-level OS permissions with restricted `sudoers` entry |
| **Privileges** | Read access to Redis stream; execute access to `pfctl` / `iptables` block/unblock commands only |

**Responsibilities:**

1. **Consume** connection log messages from the Redis Pub/Sub stream (Layer 2 → Layer 3).
2. **Extract** features from raw log entries and transform them into numerical feature vectors.
3. **Classify** each connection as normal or anomalous using the trained Isolation Forest model.
4. **Execute** autonomous mitigation by invoking `pfctl -t blocklist -T add <IP>` (macOS) or `iptables -A INPUT -s <IP> -j DROP` (Linux) for detected threats.
5. **Expire** firewall rules after the configured TTL period.
6. **Publish** detection events and mitigation actions to the Redis stream for dashboard consumption.

**Interaction Flow:**

```mermaid
graph TB
    AGENT["🤖 Autonomous Agent"] --> |"Consumes"| REDIS["⚡ Redis Stream"]
    AGENT --> |"Classifies"| MODEL["🧠 Isolation Forest"]
    AGENT --> |"Executes"| FW["🔥 pfctl / iptables"]
    AGENT --> |"Publishes"| REDIS
    AGENT --> |"Logs"| AUDIT["📄 Audit Trail"]

    REDIS --> |"conn.log entries"| AGENT
    MODEL --> |"anomaly_score"| AGENT
    FW --> |"ACK"| AGENT

    style AGENT fill:#e94560,stroke:#c0392b,stroke-width:2px,color:#fff
    style REDIS fill:#f39c12,stroke:#e67e22,color:#fff
    style MODEL fill:#9b59b6,stroke:#8e44ad,color:#fff
    style FW fill:#e74c3c,stroke:#c0392b,color:#fff
```

---

### 4.2 Use Case Diagram

```mermaid
graph TB
    subgraph N_IPS_SYSTEM ["N-IPS System Boundary"]
        UC1["UC-01: Monitor Live Traffic"]
        UC2["UC-02: View Anomaly Alerts"]
        UC3["UC-03: Configure Detection Parameters"]
        UC4["UC-04: Override Firewall Rules"]
        UC5["UC-05: Review Audit Logs"]
        UC6["UC-06: Trigger Model Retraining"]
        UC7["UC-07: Ingest Network Traffic"]
        UC8["UC-08: Extract Features"]
        UC9["UC-09: Detect Anomalies"]
        UC10["UC-10: Block Malicious IP"]
        UC11["UC-11: Expire Firewall Rules"]
        UC12["UC-12: Publish Alerts"]
    end

    SA["👤 Security\nAdministrator"] --> UC1
    SA --> UC2
    SA --> UC3
    SA --> UC4
    SA --> UC5
    SA --> UC6

    AA["🤖 Autonomous\nAgent"] --> UC7
    AA --> UC8
    AA --> UC9
    AA --> UC10
    AA --> UC11
    AA --> UC12

    UC9 --> |"includes"| UC8
    UC10 --> |"includes"| UC9
    UC12 --> |"includes"| UC10

    style N_IPS_SYSTEM fill:#0f3460,stroke:#16213e,stroke-width:2px,color:#ffffff
    style SA fill:#3498db,stroke:#2c3e50,stroke-width:2px,color:#fff
    style AA fill:#e94560,stroke:#c0392b,stroke-width:2px,color:#fff
```

### 4.3 Actor Interaction Matrix

| Interaction Point | Security Administrator | Autonomous Agent |
|-------------------|:----------------------:|:----------------:|
| Streamlit Dashboard | ✅ Read / Write | ❌ No Access |
| Configuration Files | ✅ Read / Write | ✅ Read Only |
| Redis Broker | ❌ No Direct Access | ✅ Read / Write |
| OS Firewall (pfctl/iptables) | ✅ Manual Override | ✅ Automated Execution |
| Isolation Forest Model | ✅ Trigger Retraining | ✅ Inference Only |
| Audit Logs | ✅ Read Only | ✅ Write Only |
| Zeek IDS | ❌ No Direct Access | ✅ Consumes Output |

---

## Appendix A: Technology Stack Summary

| Layer | Technology | Version | Role |
|-------|-----------|---------|------|
| Ingestion | Zeek IDS | Latest stable | Real-time packet parsing and structured log generation |
| Broker | Redis | 7.x | In-memory Pub/Sub message queuing |
| Analysis | Python | 3.10+ | Core runtime for ML pipeline and orchestration |
| Analysis | Pandas / NumPy | Latest stable | Data manipulation and numerical computation |
| Analysis | Scikit-learn | Latest stable | Isolation Forest unsupervised anomaly detection |
| Mitigation | pfctl (macOS) | System-native | Dynamic firewall rule management |
| Mitigation | iptables (Linux) | System-native | Dynamic firewall rule management (alt. platform) |
| Dashboard | Streamlit | Latest stable | Real-time interactive web UI |
| Attack Sim. | Nmap / Hping3 / Hydra | Latest stable | Port scanning, DoS simulation, brute force testing |
| Attack OS | Kali Linux | Latest rolling | Attacker node operating system |

## Appendix B: Hardware Lab Configuration

| Node | Role | Hardware | OS |
|------|------|----------|-----|
| Defender Host | ML Engine + Autonomous Agent + Dashboard | Apple Silicon M4 Pro, 16 GB+ RAM | macOS Sequoia |
| Attacker Node | Threat generation and attack simulation | Intel i5, 8 GB RAM | Kali Linux (native or VM) |

---

*Document prepared for CSE 492 Engineering Project — Yeditepe University, Spring 2026.*
