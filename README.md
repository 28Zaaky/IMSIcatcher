<p align="center">
  <img src="logo.png" alt="IMSI Catcher" width="600">
</p>

# IMSI Catcher Platform

A GSM base station that intercepts SMS and injects messages to mobile phones.

> **⚠️ Legal Warning**
>
> This is a **surveillance and interception tool**. IMSI catchers are classified as interception devices under French law (Article 226-3 du Code Pénal). Manufacturing, importing, possessing, or using such devices without authorization carries penalties up to **5 years imprisonment and €300,000 fine**.
>
> **Radio frequencies are public domain** (managed by ANFR in France, equivalent authorities elsewhere). An IMSI catcher in open field indiscriminately captures all nearby phones. Even with written client authorization, private security audits cannot operate in open field. Testing is only legal in **RF-isolated environments** (Faraday cage) or with specific **ARCEP/government authorization**.
>
> European Directive 2002/58/EC (ePrivacy) regulates communication interception but does not prohibit academic research on cellular technologies.
>
> **This project is intended for:**
> - Academic research in RF-isolated laboratory environments
> - Authorized law enforcement training
>
> **This project is NOT intended for:**
> - Open field deployment without government authorization
> - Unauthorized surveillance or interception
> - Any illegal activity
>
> The authors assume no liability for misuse.

## Architecture

```mermaid
flowchart TB
    subgraph Hardware
        LimeSDR[LimeSDR Mini]
        RTLSDR[RTL-SDR v3]
        Android[Android Phone]
    end
    
    subgraph Osmocom
        TRX[osmo-trx-lms]
        BTS[osmo-bts-trx]
        BSC[osmo-bsc]
        MSC[osmo-msc]
        HLR[osmo-hlr]
    end
    
    subgraph Application
        Interceptor[SMS Interceptor]
        Injector[SMS Injector]
        Scanner[Passive Scanner]
        API[Flask REST API]
        DB[(SQLite)]
    end
    
    LimeSDR --> TRX --> BTS --> BSC --> MSC
    MSC <--> HLR
    MSC --> Interceptor
    Injector --> MSC
    RTLSDR --> Scanner
    Android --> Scanner
    Interceptor --> DB
    Scanner --> DB
    DB --> API
```

[Interactive diagram](docs/architecture/architecture.html)

## What it does

This platform deploys a rogue GSM cell that nearby phones connect to. Once connected, you can:

- **Read their SMS** — both incoming and outgoing messages are captured
- **Send them SMS** — inject messages that appear to come from any sender
- **Track devices** — log every IMSI that connects, build target profiles
- **Scan passively** — capture IMSIs without transmitting using RTL-SDR

The web dashboard lets operators monitor everything in real-time. Full audit trail for legal compliance.

## Status

| Feature | Implemented | Simulated | Hardware Validated |
|---------|:-----------:|:---------:|:------------------:|
| SMS Interception (log parsing) | ✅ | ✅ | ❌ |
| SMS Injection (VTY) | ✅ | ✅ | ❌ |
| Mass Broadcast | ✅ | ✅ | ❌ |
| PDU Encode/Decode | ✅ | ✅ | N/A |
| REST API (44 endpoints) | ✅ | ✅ | N/A |
| Web Dashboard | ✅ | ✅ | N/A |
| JWT + 2FA Auth | ✅ | ✅ | N/A |
| Passive Scanner (GSMTAP) | ✅ | ✅ | ❌ |
| Android Bridge (ADB) | ✅ | ✅ | ❌ |
| Osmocom Stack Config | ✅ | ✅ | ❌ |
| BTS RF Transmission | ✅ | ❌ | ❌ |
| AIMSICD Evasion | ✅ | ❌ | ❌ |

**Legend**: ✅ Done | ❌ Pending | N/A Not applicable

## Hardware (example setup)

| Component | Model | Price |
|-----------|-------|-------|
| SDR TX/RX | LimeSDR Mini 2.0 | 900€ |
| Jammer 3G/4G/5G | 8 antennas portable | 499€ |
| GSM Antennas | Nooelec RaTLSnake M6 v2 | 25€ |
| Laptop | ThinkPad T14 (16GB RAM, USB 3.0) | 800€ |
| Power Station | 500Wh (field ops) | 200€ |
| Cables | SMA, USB 3.0 | 20€ |
| Case | Peli Case 1510 | 180€ |
| **Total** | | **~2624€** |

*Models and prices are examples. Any SDR compatible with osmo-trx (LimeSDR, USRP, bladeRF) works.*

The jammer forces phones to downgrade from 4G/5G to 2G (GSM) where encryption is weak or absent. The fake BTS then captures all connections.

## Quick start

```bash
git clone https://github.com/28Zaaky/IMSIcatcher.git
cd IMSIcatcher
pip install -r requirements.txt
python quick_start.py
```

Opens the dashboard at `http://localhost:5000`. Default login is `admin` with the password shown in terminal.

### Docker

```bash
docker-compose up -d
```

Starts API, Osmocom stack (MSC, BSC, HLR), and GSMTAP receiver.

### Production (Debian 12)

```bash
sudo ./deploy/install_debian.sh
./scripts/start_stack.sh
python main.py api --host 0.0.0.0
```

## How the stack works

```
Phone connects via GSM air interface
         ↓
LimeSDR Mini (RF frontend)
         ↓
osmo-trx (baseband processing)
         ↓
osmo-bts (layer 1)
         ↓
osmo-bsc (radio resource management)
         ↓
osmo-msc (SMS routing) ←── we hook here to capture SMS
         ↓
Our Python code parses the logs, stores in SQLite, serves via Flask API
```

For passive scanning, RTL-SDR feeds gr-gsm which outputs GSMTAP packets. Our scanner decodes these to extract IMSIs without transmitting anything.

## Using the CLI

```bash
python main.py api          # start the REST API and dashboard
python main.py inject --imsi 208010123456789 --message "Test"
python main.py broadcast --file targets.txt --message "Alert"
python main.py scan --freq 925.4
python main.py status       # check if Osmocom processes are running
```

## API endpoints

The REST API has 44 endpoints. Main ones:

```bash
# authenticate
curl -X POST localhost:5000/api/v1/auth/login \
  -d '{"username":"admin","password":"..."}' \
  -H "Content-Type: application/json"

# get recent intercepted SMS
curl -H "Authorization: Bearer <token>" \
  localhost:5000/api/v1/intercept/live

# send an SMS
curl -X POST localhost:5000/api/v1/send \
  -H "Authorization: Bearer <token>" \
  -d '{"imsi":"208010123456789","message":"Hello","sender":"ALERT"}'
```

## Security

Authentication uses Argon2id for password hashing, JWT tokens with 30-minute expiry, optional 2FA via TOTP, and rate limiting. Every action is logged for audit.

## Project layout

```
config/osmocom/   — HLR, MSC, BSC, BTS, TRX configs
deploy/           — systemd, nginx, install scripts
scripts/          — stack control, SIM programming
src/api/          — Flask REST API with JWT auth
src/core/         — SMS interception and injection
src/scanner/      — passive scanner, Android bridge
src/web/          — dashboard HTML/JS
```

---

## Legal

Operating a GSM base station requires ARCEP authorization in France (equivalent authorities elsewhere). Radio frequencies are public domain — open field deployment captures all nearby devices indiscriminately. Research use requires RF-isolated environment (Faraday cage) or government authorization.

**AGPL-3.0 License** — see [LICENSE](LICENSE)

---

## Credits

This project builds on [oros42/imsi-catcher](https://github.com/oros42/imsi-catcher), a passive IMSI scanner using gr-gsm. We kept the passive scanning approach and added:

- **Active BTS** — full Osmocom stack to run a real GSM cell
- **SMS injection** — send messages via osmo-msc VTY
- **Web interface** — real-time dashboard with auth
- **REST API** — 44 endpoints for automation
- **Target tracking** — SQLite database with history
- **AIMSICD evasion** — countermeasures against detection apps

Dependencies: [Osmocom](https://osmocom.org/), [gr-gsm](https://github.com/ptrkrysik/gr-gsm), [pySim](https://github.com/osmocom/pysim), [3GPP TS 23.040](https://www.3gpp.org/)

**Contact**: 28zaakypor@proton.me
