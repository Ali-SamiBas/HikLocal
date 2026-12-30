<div align="center">
  <img src="assets/icon.png" alt="HikLocal Logo" width="96" height="96" />
  <h1>HikLocal</h1>
  <p><strong>Zero-cloud Windows desktop viewer for Hikvision NVR / DVR &amp; IP cameras over local Wi-Fi / LAN</strong></p>
  <p>
    <img src="https://img.shields.io/badge/Platform-Windows%2010%2F11-0078D6?logo=windows&logoColor=white" alt="Windows" />
    <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white" alt="Python 3.10+" />
    <img src="https://img.shields.io/badge/Protocol-RTSP%20%2B%20ISAPI-16a34a" alt="RTSP + ISAPI" />
    <img src="https://img.shields.io/badge/License-MIT-blue" alt="MIT License" />
  </p>
</div>

---

**HikLocal** lets you watch, rewind, listen to, and talk through your **Hikvision** security cameras directly on your Windows PC over your home or office Wi-Fi/LAN — **with zero cloud relays, no browser plugins, and no Hik-Connect account required.**

## ✨ Key Features

- **100% Local & Private** — Communicates exclusively with your recorder/cameras on your local network via `RTSP` and Hikvision `ISAPI` (HTTP Digest Auth).
- **Auto-Discovery (SADP)** — Automatically finds your Hikvision NVR/DVR on the Wi-Fi network with one click.
- **Per-Camera Tabs & Multi-View Grid** — Instantly switch between the `All` grid view and individual camera tabs (`1..N`), right-click any tab to rename cameras, and use the scroll wheel to digitally zoom (`1x–8x`) & pan.
- **24-Hour Visual History Timeline** — Queries recorded blocks directly from the NVR hard drive, renders an interactive zoomable 24-hour timeline, supports quick jumps (`-1h`, `-15m`, `-5m`, `-30s`, `+30s`, `+5m`) or exact `HH:MM:SS` seek, `Pause/Play`, playback speeds (`0.5x` – `4x`), and seamless segment transitions.
- **Quality & Encoder Control** — Switch instantly between `Auto`, `HD (Main Stream)`, and `SD (Smooth Sub-Stream)` with live resolution & FPS readout, or open **Encoder Settings** to configure resolution, bitrate, FPS, and `H.264`/`H.265` directly on the recorder.
- **Audio Listen & Two-Way Mic Talk** — Listen to live or recorded camera audio with volume control, and talk from your laptop microphone through the camera speaker (supports direct IP cameras, NVR Virtual Host `65001+`, and NVR Audio Out).
- **Snapshots & MP4 Clips** — Capture full-resolution `.jpg` snapshots and record `.mp4` video clips from either live view or historical playback.
- **Safe by Design** — Saved credentials are encrypted locally using **Windows DPAPI** (readable only by your Windows account on that PC), and login requests strictly perform a single Digest attempt per click to prevent accidental NVR brute-force lockouts.

---

## 🚀 Quick Start

### 1. Install Dependencies
Make sure [Python 3.10+](https://www.python.org/downloads/) is installed on Windows, then run:

```powershell
pip install -r requirements.txt
```

### 2. Launch HikLocal
```powershell
pythonw hik_viewer.pyw
```
*(Or double-click `hik_viewer.pyw` directly in Windows Explorer.)*

### 3. Connect
1. Click **Find** to auto-detect your Hikvision NVR/DVR on the same Wi-Fi, or enter its local IP (e.g. `192.168.1.100`).
2. Enter your recorder username (usually `admin`) and recorder password, then click **Connect**.

---

## ⌨️ Keyboard & Mouse Shortcuts

| Input | Action |
|---|---|
| `1` – `9` | Switch directly to Camera `1` – `9` |
| `0` / `Esc` | Return to `All` multi-camera grid (or reset zoom / exit fullscreen) |
| `Double-Click` | Enlarge clicked camera / return to grid |
| `Mouse Wheel` (on single camera) | Digital zoom `1.0x` – `8.0x` (drag to pan, right-click or `Z` to reset) |
| `Mouse Wheel` (on 24h timeline) | Zoom timeline between `24h` and `30m` precision |
| `L` | Return immediately to **LIVE** view |
| `Space` | Pause / Resume recorded playback |
| `M` | Toggle two-way microphone talk |
| `S` | Save `.jpg` snapshot to `Pictures\HikLocalViewer` |
| `F11` | Toggle fullscreen mode |

---

## 🇸🇦 نبذة بالعربي

**HikLocal** هو برنامج سطح مكتب خفيف ومفتوح المصدر لنظام **Windows** يتيح لك تشغيل ومراقبة كاميرات **Hikvision** مباشرة عبر شبكة الواي فاي المحلية (`LAN`) بدون الحاجة لأي اتصال سحابي أو حساب Hik-Connect:

- **اكتشاف تلقائي** لجهاز التسجيل (`NVR/DVR`) على نفس الشبكة.
- **تبويبات مستقلة لكل كاميرا** مع شبكة عرض جماعية وتسمية مخصصة وتقريب رقمي (`Zoom 8x`).
- **شريط زمني تفاعلي 24 ساعة** للرجوع للتسجيلات السابقة باليوم، الساعة، والثانية مع التحكم بالسرعة.
- **التحكم بالجودة** (`Auto` / `HD` / `SD`) وتعديل إعدادات الترميز (`H.264/H.265` والدقة والبت ريت).
- **سماع صوت الكاميرا والتحدث عبر المايك** (`Two-Way Audio`)، مع التقاط صور وتسجيل مقاطع `.mp4`.

---

## 📄 License

Released under the [MIT License](LICENSE).
