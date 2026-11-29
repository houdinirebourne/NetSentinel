# NetSentinel — Demo Kurulum Rehberi

## Ön Gereksinimler

| Araç | Kontrol Komutu |
|------|---------------|
| Python 3.10+ | `python3 --version` |
| Redis | `redis-cli ping` → PONG |
| Zeek | `zeek --version` |
| Nmap | `nmap --version` |
| Hydra | `hydra -h` |
| Scapy | `pip show scapy` |

---

## Adım 1: Hotspot'a Bağlan

> ⚠️ **ÖNEMLİ:** Saldırı testleri için kendi telefonunun hotspot'unu kullan.
> Başkasının ağ cihazını taramak yasadışıdır!

1. iPhone'dan kişisel erişim noktasını aç
2. Mac'i hotspot'a bağla
3. IP adresini öğren:

```bash
ipconfig getifaddr en0
```

Bu IP'yi not al (örn: `172.20.10.4`). Tüm adımlarda kullanılacak.

---

## Adım 2: Redis'i Başlat

```bash
brew services start redis
```

Kontrol: `redis-cli ping` → `PONG`

---

## Adım 3: Model Eğitimi

### İlk Kez veya Yeni Ağda:

```bash
cd ~/Desktop/NetSentinel
source venv/bin/activate

# 1. Eski log varsa temizle
rm -f conn.log

# 2. Zeek'i başlat (IP'ni değiştir!)
sudo zeek -i en0 -C -f "host 172.20.10.4" netsentinel.zeek

# 3. BAŞKA terminalde normal trafik üret
cd ~/Desktop/NetSentinel && source venv/bin/activate
python scripts/generate_traffic.py --duration 300 --intensity high

# 4. generate_traffic bittikten sonra 2-3 dk bekle (conn.log sabitlensin)
wc -l conn.log  # 200+ satır olmalı

# 5. Modeli eğit
python scripts/train_from_live.py
```

Beklenen: `✅ Training complete!`

### Daha Önce Eğitildiyse:
Model (`models/isolation_forest.pkl`) kaydedilmiş durumda — tekrar eğitmeye gerek yok.

> ℹ️ **İki eğitim scripti var:** `train_from_live.py` (demo'da kullanılır) gerçek `conn.log` trafiğinden eğitir; `train_model.py` ise sentetik veri üreterek hızlı test için kullanılır. Production model her zaman `train_from_live.py` ile üretilir.

---

## Adım 4: Zeek'i Başlat (Terminal 1)

> ⚠️ **KRİTİK:** Zeek **mutlaka** `~/Desktop/NetSentinel` dizininden başlatılmalı!
> Aksi halde conn.log farklı dizine yazılır ve main.py göremez.

### ⚡ Hızlı Mod (Tüm saldırılar için — önerilen)
```bash
cd ~/Desktop/NetSentinel
sudo zeek -i en0 -C -f "host 172.20.10.4" netsentinel.zeek
```
> `netsentinel.zeek` dosyası Zeek timeout'larını ve table scan hızını optimize eder
> Tespit süresi: **~5-10 saniye** | Tüm saldırı türlerini yakalar ✅

### 🐢 Normal Mod (Artık kullanılmıyor — referans için)
```bash
cd ~/Desktop/NetSentinel
sudo zeek -i en0 -C -f "host 172.20.10.4" LogAscii::use_json=F
```
> ⚠️ Optimizasyon yapılmamış varsayılan Zeek ayarları. Tespit süresi **~5-8 dakika.**
> `netsentinel.zeek` ile Hızlı Mod her durumda tercih edilmelidir.

> Bu terminal açık kalacak. Ctrl+C ile durdurabilirsin.

---

## Adım 5: NetSentinel'i Başlat (Terminal 2)

```bash
cd ~/Desktop/NetSentinel
source venv/bin/activate
NETSENTINEL_SMTP_PASSWORD="YOUR_APP_PASSWORD" python main.py
```

> ⚠️ `YOUR_APP_PASSWORD` yerine Gmail App Password'ünü yaz. Şifre config'te tutulmaz, sadece terminalde yaşar.

Beklenen:
```
🟢 NetSentinel is ACTIVE — All components running
   Press Ctrl+C to stop
```

---

## Adım 6: Dashboard'u Aç (Terminal 3)

```bash
cd ~/Desktop/NetSentinel
source venv/bin/activate
streamlit run src/dashboard/app.py
```

Tarayıcıda `http://localhost:8501` açılacak.

---

## Adım 7: Saldırı Testleri (Terminal 4)

> Dashboard'da **Clear All Data** butonuna bas ve **1-2 dakika bekle** (baseline stabilize olsun).
> Her saldırı arasında **🔓 Unblock All IPs** butonuna bas veya IP bloğunun kalkmasını bekle (~3 dk).

### Saldırı 1: Nmap Port Scan ✅ (Hızlı Mod)
```bash
sudo nmap -sS -p 1-1000 172.20.10.1
```
> Gateway'in (telefonun) IP'sine saldır, kendi IP'ne değil!

### Saldırı 2: SYN Flood ✅ (Hızlı Mod)
```bash
cd ~/Desktop/NetSentinel && source venv/bin/activate
sudo python scripts/attack_syn_flood.py 172.20.10.1 --count 500 --rate 100
```

### Saldırı 3: Slowloris ✅ (Hızlı Mod)
```bash
cd ~/Desktop/NetSentinel && source venv/bin/activate
python scripts/attack_slowloris.py 172.20.10.1 --port 21 --sockets 50 --duration 120
```

### Saldırı 4: FTP Brute Force ✅ (Hızlı Mod)
```bash
cd ~/Desktop/NetSentinel && source venv/bin/activate
python scripts/attack_brute_force.py 172.20.10.1 --port 21 --attempts 300 --delay 0.05
```

### Saldırı 5: Zero-Day Simülasyonu ✅ (Hızlı Mod)
```bash
cd ~/Desktop/NetSentinel && source venv/bin/activate
sudo python scripts/attack_zero_day.py 172.20.10.1
```

### ⏱️ Beklenen Tespit Süreleri

| Saldırı | Tespit Süresi | Not |
|---------|--------------|-----|
| SYN Flood | ~7 saniye ⚡ | En hızlı — demo yıldızı |
| Zero-Day | ~12 saniye ⚡ | UDP scatter, hızlı timeout |
| Nmap | ~2 dakika | RST bağlantıları toplu işlenir |
| Brute Force | ~4 dakika | FTP sunucusu bağlantıyı açık tutar |
| Slowloris | Değişken | Bağlantı süresine bağlı |

---

## Adım 8: Dashboard'u İzle

Safari'de `http://localhost:8501` sayfasında:
- **Anomalies Detected** sayısı artmalı
- **Blocked IPs** bölümünde saldırgan IP'si görünmeli
- **Live Traffic Feed** tablosunda saldırı trafiği **kırmızı** olarak işaretlenmeli 🔴
- IP'ler **180 saniye (3 dakika)** sonra otomatik olarak engelden kaldırılır

---

## Durdurma

1. Terminal 4: saldırı bitene kadar bekle veya `Ctrl+C`
2. Terminal 3: `Ctrl+C` (Streamlit durur)
3. Terminal 2: `Ctrl+C` (NetSentinel graceful shutdown)
4. Terminal 1: `Ctrl+C` (Zeek durur)
5. Redis: `brew services stop redis`

---

## Hızlı Özet (4 Terminal)

```
Terminal 1:  cd ~/Desktop/NetSentinel && sudo zeek -i en0 -C -f "host <IP>" netsentinel.zeek
Terminal 2:  cd ~/Desktop/NetSentinel && source venv/bin/activate && NETSENTINEL_SMTP_PASSWORD="YOUR_APP_PASSWORD" python main.py
Terminal 3:  cd ~/Desktop/NetSentinel && source venv/bin/activate && streamlit run src/dashboard/app.py
Terminal 4:  Saldırı komutları (yukarıdaki listeye bak)
```

---

## Notlar

- **IP Değişikliği:** Hotspot'a her bağlandığında IP değişebilir. `ipconfig getifaddr en0` ile kontrol et ve Zeek komutundaki IP'yi güncelle.
- **Zeek Script:** `netsentinel.zeek` dosyası timeout'ları `redef` ile ayarlar. Komut satırı parametreleri Zeek tarafından görmezden gelinebilir, bu yüzden script dosyası kullanılır.
- **False Positive:** Uzun süreli arka plan bağlantıları (iCloud, QUIC) bazen false positive üretebilir. Rate eşiği (60 saniyelik kayan pencerede 50 anomali) bunu minimize eder.
- **DRY-RUN Modu:** Firewall engelleme şu an simülasyon modunda (`dry_run: true`). Gerçek engelleme için `config.yaml`'da `dry_run: false` yap.

---

## Gelecek Geliştirmeler

### Dual-Pipeline Mimarisi
Üretim ortamında tek Zeek yerine **iki Zeek instance** çalıştırılabilir:

```
┌─────────────────────────────────────────────────────┐
│                    en0 (Wi-Fi)                      │
├──────────────────────┬──────────────────────────────┤
│  Zeek-1 (Fast Path)  │   Zeek-2 (Slow Path)        │
│  timeout: 5 sn       │   timeout: 5 dk             │
│  → conn_fast.log     │   → conn_slow.log           │
├──────────────────────┴──────────────────────────────┤
│              Redis Broker (birleştirme)              │
├─────────────────────────────────────────────────────┤
│           Isolation Forest (tek model)               │
└─────────────────────────────────────────────────────┘
```

- **Fast Path:** Nmap, SYN Flood, Brute Force → **~5 saniyede** tespit
- **Slow Path:** Slowloris, Stealth Scan → **bütünsel duration** analizi
- Redis saniyede milyonlarca log taşıyabildiği için darboğaz oluşmaz

### ✅ Harici Veri Seti Entegrasyonu (TAMAMLANDI)
- CIC-IDS2017 benchmark veri seti ile değerlendirme yapıldı
- Sonuçlar: **F1: %78.8 | Precision: %92.7 | Recall: %68.5**
- Detaylar: `evaluation/results.txt` ve `evaluation/results_plot.png`
- Çalıştır: `python scripts/evaluate_model.py --data-dir data/cicids2017/`

### ✅ Email Bildirim Sistemi (TAMAMLANDI)
- Alarm tetiklendiğinde Gmail SMTP üzerinden bildirim atılır
- **Threading** ile pipeline bloklanmaz (NFR-01 ≤100ms korunur)
- **Rate limiting** (aynı IP için 5 dk cooldown) ile mail spam'i önlenir
- **Şifre env var'da** (`NETSENTINEL_SMTP_PASSWORD`), config'te değil — defense in depth (STRIDE I-01 önlemi)
- Dosya: `src/utils/email_notifier.py`
- Aktif et: `config.yaml` → `email.enabled: true` + env var ile çalıştır

### Zeek Intermediate Logging
- Zeek scripting ile bağlantı açıkken **ara raporlar** üretme
- Bağlantıyı kesmeden her 5 saniyede durum bildirimi
- Hem hızlı tepki hem tam bağlantı görünürlüğü
