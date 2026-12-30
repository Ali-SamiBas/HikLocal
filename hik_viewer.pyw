"""
Hik Local Viewer v2
-------------------
Full-featured local Wi-Fi/LAN viewer for Hikvision NVR/DVR & IP cameras
(RTSP + ISAPI, zero cloud, zero external traffic).

Features:
- Per-camera selector tabs (All Grid + Cam 1 / Cam 2 / Cam 3 / Cam 4 ...)
  with right-click custom camera naming & mouse-wheel digital zoom/pan.
- Recorded History / Playback: date picker, 24-hour interactive visual timeline
  showing recorded segments on the NVR disk, quick jump (-1h, -15m, -5m, -30s,
  +30s, +5m), exact HH:MM:SS jump, Pause/Play, speed (0.5x/1x/2x/4x), Go Live.
- Stream Quality: instant Auto / HD (Main) / SD (Sub-stream) switching + live
  resolution/FPS readout + Recorder Stream Encoder Settings dialog (ISAPI).
- Audio & Two-Way Mic: Listen to camera audio (live & playback) with volume
  control + Two-Way Talk from laptop microphone to camera speaker / NVR audio
  (via direct camera IP, NVR Virtual Host 65001+, or NVR TwoWayAudio ISAPI).
- Snapshot (.jpg) & Video Clip Recording (.mp4).
"""
import os
import sys
import re
import json
import time
import math
import uuid
import queue
import select
import socket
import base64
import hashlib
import ipaddress
import threading
import collections
import http.client
import concurrent.futures as cf
import ctypes
import ctypes.wintypes as wt
from datetime import datetime, date, time as dtime, timedelta
from urllib.parse import quote, urlsplit

os.environ.setdefault("OPENCV_FFMPEG_CAPTURE_OPTIONS", "rtsp_transport;tcp")
os.environ.setdefault("OPENCV_LOG_LEVEL", "ERROR")

import av
import cv2
import numpy as np
import sounddevice as sd
import tkinter as tk
from tkinter import ttk, simpledialog, messagebox
from PIL import Image, ImageTk

av.logging.set_level(av.logging.ERROR)

APP = "Hik Local Viewer"
CFG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "HikLocalViewer")
CFG_FILE = os.path.join(CFG_DIR, "config.json")
SNAP_DIR = os.path.join(os.path.expanduser("~"), "Pictures", "HikLocalViewer")
CLIP_DIR = os.path.join(os.path.expanduser("~"), "Videos", "HikLocalViewer")
STALE_SEC = 8.0
AUDIO_OUT_RATE = 16000

# Dark control-room palette
BG_DARK = "#0f1117"
BG_BAR = "#171b24"
BG_BAR2 = "#1d2230"
BG_BTN = "#262d3d"
BG_BTN_HOVER = "#323b50"
ACCENT = "#2563eb"
ACCENT_LIVE = "#16a34a"
ACCENT_PLAY = "#d97706"
ACCENT_TALK = "#dc2626"
FG_MAIN = "#f1f5f9"
FG_MUTED = "#94a3b8"


# --------------------------------------------------------------------------- #
# Windows DPAPI (encrypt saved password for the current Windows user only)
# --------------------------------------------------------------------------- #
class _BLOB(ctypes.Structure):
    _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    buf = ctypes.create_string_buffer(data, len(data))
    inb = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = _BLOB()
    fn = ctypes.windll.crypt32.CryptProtectData if protect else ctypes.windll.crypt32.CryptUnprotectData
    if not fn(ctypes.byref(inb), None, None, None, None, 0x1, ctypes.byref(out)):
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def load_cfg() -> dict:
    try:
        with open(CFG_FILE, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cfg(cfg: dict):
    os.makedirs(CFG_DIR, exist_ok=True)
    old = load_cfg()
    merged = {**old, **cfg}
    if "password_dpapi" not in cfg and "password_dpapi" in old and cfg.get("_clear_pw"):
        merged.pop("password_dpapi", None)
    merged.pop("_clear_pw", None)
    with open(CFG_FILE, "w", encoding="utf-8") as f:
        json.dump(merged, f, indent=2, ensure_ascii=False)


def saved_password(cfg: dict):
    b = cfg.get("password_dpapi")
    if not b:
        return None
    try:
        return _dpapi(base64.b64decode(b), False).decode("utf-8")
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# Network Discovery (Hikvision SADP multicast + LAN port-scan fallback)
# --------------------------------------------------------------------------- #
def local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def same_lan_24(ip_a: str, ip_b: str) -> bool:
    try:
        na = ipaddress.ip_network(f"{ip_a}/24", strict=False)
        return ipaddress.ip_address(ip_b) in na
    except Exception:
        return False


def discover(timeout=3.0):
    ip = local_ip()
    if not ip:
        return []
    found = {}
    try:
        msg = ('<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>%s</Uuid>'
               '<Types>inquiry</Types></Probe>' % str(uuid.uuid4()).upper()).encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
        s.bind((ip, 0))
        s.settimeout(0.4)
        for _ in range(3):
            s.sendto(msg, ("239.255.255.250", 37020))
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            t = data.decode("utf-8", "ignore")
            if "ProbeMatch" not in t:
                continue
            g = lambda k: (re.search(r"<%s>(.*?)</%s>" % (k, k), t, re.S) or [None, ""])[1].strip()
            dip = g("IPv4Address") or addr[0]
            found[dip] = {"ip": dip, "model": g("DeviceDescription") or "Hikvision",
                          "http": int(g("HttpPort") or 80)}
        s.close()
    except OSError:
        pass
    if found:
        return list(found.values())

    net = ipaddress.ip_network(ip + "/24", strict=False)

    def chk(h):
        h = str(h)
        ok = []
        for p in (8000, 554):
            try:
                with socket.create_connection((h, p), 0.35):
                    ok.append(p)
            except OSError:
                pass
        return h, ok

    with cf.ThreadPoolExecutor(128) as ex:
        for h, ok in ex.map(chk, net.hosts()):
            if len(ok) == 2:
                found[h] = {"ip": h, "model": "Recorder", "http": 80}
    return list(found.values())


# --------------------------------------------------------------------------- #
# ISAPI HTTP Digest Client (GET / POST / PUT, single-attempt auth safety)
# --------------------------------------------------------------------------- #
class AuthError(Exception):
    pass


def digest_response(user, pw, realm, nonce, method, uri, qop, nc, cnonce, algo="MD5"):
    H = (lambda s: hashlib.sha256(s.encode()).hexdigest()) if algo.upper().startswith("SHA-256") \
        else (lambda s: hashlib.md5(s.encode()).hexdigest())
    ha1 = H(f"{user}:{realm}:{pw}")
    ha2 = H(f"{method}:{uri}")
    if qop:
        return H(f"{ha1}:{nonce}:{nc}:{cnonce}:{qop}:{ha2}")
    return H(f"{ha1}:{nonce}:{ha2}")


def parse_iso_naive(ts: str):
    """Parse Hikvision ISO timestamp ('2026-12-29T21:00:00Z' or '20261229T210000Z') as naive datetime."""
    ts = (ts or "").strip()
    m = re.match(r"(\d{4})-?(\d{2})-?(\d{2})T(\d{2}):?(\d{2}):?(\d{2})", ts)
    if not m:
        return None
    return datetime(*(int(x) for x in m.groups()))


def parse_iso_offset_sec(ts: str):
    m = re.search(r"([+-])(\d{2}):?(\d{2})$", (ts or "").strip())
    if not m:
        return None
    sign = 1 if m.group(1) == "+" else -1
    return sign * (int(m.group(2)) * 3600 + int(m.group(3)) * 60)


class ISAPI:
    def __init__(self, host, port, user, pw, timeout=6):
        self.host, self.port, self.user, self.pw, self.timeout = host, int(port), user, pw, timeout

    def _raw(self, method, path, body=None, auth=None, content_type="application/xml"):
        c = http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)
        try:
            payload = body.encode("utf-8") if isinstance(body, str) else (body or b"")
            h = {"Connection": "close"}
            if body is not None:
                h["Content-Type"] = content_type
                h["Content-Length"] = str(len(payload))
            elif method in ("POST", "PUT"):
                h["Content-Length"] = "0"
            if auth:
                h["Authorization"] = auth
            c.request(method, path, body=payload if (body is not None or method in ("POST", "PUT")) else None,
                      headers=h)
            r = c.getresponse()
            return r.status, (r.headers.get_all("WWW-Authenticate") or []), r.read().decode("utf-8", "ignore")
        finally:
            c.close()

    def build_auth_header(self, method, path, challenges, nc="00000001"):
        dig = next((c for c in challenges if c.lower().startswith("digest")), None)
        if not dig:
            return "Basic " + base64.b64encode(f"{self.user}:{self.pw}".encode()).decode()
        p = {k.lower(): (v1 or v2) for k, v1, v2 in re.findall(r'(\w+)=(?:"([^"]*)"|([^\s,]+))', dig)}
        qop = ""
        if "qop" in p:
            opts = [q.strip() for q in p["qop"].split(",")]
            qop = "auth" if "auth" in opts else opts[0]
        algo = p.get("algorithm", "MD5")
        cnonce = uuid.uuid4().hex[:16]
        resp = digest_response(self.user, self.pw, p.get("realm", ""), p.get("nonce", ""),
                               method, path, qop, nc, cnonce, algo)
        parts = [f'username="{self.user}"', f'realm="{p.get("realm", "")}"', f'nonce="{p.get("nonce", "")}"',
                 f'uri="{path}"', f'algorithm={algo}', f'response="{resp}"']
        if qop:
            parts += [f"qop={qop}", f"nc={nc}", f'cnonce="{cnonce}"']
        if "opaque" in p:
            parts.append(f'opaque="{p["opaque"]}"')
        return "Digest " + ", ".join(parts)

    def request(self, method, path, body=None, content_type="application/xml"):
        # Probe without payload first on 401-protected endpoints when body is large
        st, chal, resp = self._raw(method, path, body=body, auth=None, content_type=content_type)
        if st == 401:
            auth = self.build_auth_header(method, path, chal)
            st, _, resp = self._raw(method, path, body=body, auth=auth, content_type=content_type)
            if st == 401:
                lock = re.search(r"<lockStatus>(\w+)</lockStatus>", resp)
                unlock = re.search(r"<unlockTime>(\d+)</unlockTime>", resp)
                retry = re.search(r"<retryLoginTime>(\d+)</retryLoginTime>", resp)
                if lock and lock.group(1).lower() == "lock":
                    mins = max(1, int(unlock.group(1)) // 60) if unlock else 30
                    raise AuthError(f"Recorder is temporarily LOCKED after too many wrong passwords.\n"
                                    f"Wait about {mins} minute(s), then try again.")
                msg = "Wrong username or password."
                if retry:
                    msg += f"\nAttempts left before lock: {retry.group(1)}"
                raise AuthError(msg)
        return st, resp

    def get(self, path):
        return self.request("GET", path)

    def put(self, path, body=None, content_type="application/xml"):
        return self.request("PUT", path, body=body, content_type=content_type)

    def post(self, path, body=None, content_type="application/xml"):
        return self.request("POST", path, body=body, content_type=content_type)

    def device_info(self):
        st, body = self.get("/ISAPI/System/deviceInfo")
        if st != 200:
            raise ConnectionError(f"Recorder answered HTTP {st}")
        g = lambda k: (re.search(r"<%s>(.*?)</%s>" % (k, k), body, re.S) or [None, ""])[1].strip()
        return {"model": g("model"), "name": g("deviceName"), "serial": g("serialNumber")}

    def channels(self):
        """Return list of dicts: [{'id': 1, 'name': 'Camera 1', 'ip': '...', 'online': True}, ...]"""
        out = []
        try:
            st, body = self.get("/ISAPI/ContentMgmt/InputProxy/channels")
            if st == 200:
                for blk in re.findall(r"<InputProxyChannel[ >].*?</InputProxyChannel>", body, re.S):
                    cid = re.search(r"<id>(\d+)</id>", blk)
                    if not cid:
                        continue
                    i = int(cid.group(1))
                    name = re.search(r"<name>(.*?)</name>", blk, re.S)
                    cip = re.search(r"<ipAddress>(.*?)</ipAddress>", blk)
                    cport = re.search(r"<managePortNo>(\d+)</managePortNo>", blk)
                    out.append({
                        "id": i,
                        "name": (name.group(1).strip() if name else "") or f"Camera {i}",
                        "ip": cip.group(1).strip() if cip else "",
                        "port": int(cport.group(1)) if cport else 80,
                    })
        except Exception:
            pass
        if not out:
            try:
                st, body = self.get("/ISAPI/System/Video/inputs/channels")
                if st == 200:
                    for blk in re.findall(r"<VideoInputChannel[ >].*?</VideoInputChannel>", body, re.S):
                        cid = re.search(r"<id>(\d+)</id>", blk)
                        name = re.search(r"<name>(.*?)</name>", blk, re.S)
                        if cid:
                            i = int(cid.group(1))
                            out.append({"id": i, "name": (name.group(1).strip() if name else "") or f"Camera {i}",
                                        "ip": "", "port": 80})
            except Exception:
                pass
        return sorted(out, key=lambda d: d["id"])

    def system_time_info(self):
        """Return (nvr_wall_dt, iso_offset_sec)."""
        local_off = time.localtime().tm_gmtoff
        now_local = datetime.now()
        try:
            st, body = self.get("/ISAPI/System/time")
            if st == 200:
                m = re.search(r"<localTime>(.*?)</localTime>", body)
                if m:
                    raw = m.group(1).strip()
                    dt = parse_iso_naive(raw) or now_local
                    off = parse_iso_offset_sec(raw)
                    return dt, (local_off if off is None else off)
        except Exception:
            pass
        return now_local, local_off

    def search_recordings(self, cid: int, start_track_dt: datetime, end_track_dt: datetime, max_total=400):
        """Query /ISAPI/ContentMgmt/search for track {cid}01 and return list of segment dicts."""
        sid = str(uuid.uuid4()).upper()
        track_id = f"{cid}01"
        pos = 0
        page = 40
        segs = []
        while len(segs) < max_total:
            xml = (
                '<?xml version="1.0" encoding="utf-8"?>'
                '<CMSearchDescription>'
                f'<searchID>{sid}</searchID>'
                f'<trackList><trackID>{track_id}</trackID></trackList>'
                '<timeSpanList><timeSpan>'
                f'<startTime>{start_track_dt:%Y-%m-%dT%H:%M:%SZ}</startTime>'
                f'<endTime>{end_track_dt:%Y-%m-%dT%H:%M:%SZ}</endTime>'
                '</timeSpan></timeSpanList>'
                f'<maxResults>{min(page, max_total - len(segs))}</maxResults>'
                f'<searchResultPosition>{pos}</searchResultPosition>'
                '<metadataList><metadataDescriptor>//recordType.meta.std-cgi.com</metadataDescriptor></metadataList>'
                '</CMSearchDescription>'
            )
            st, body = self.post("/ISAPI/ContentMgmt/search", xml)
            if st != 200:
                # Some older firmwares expect <trackIDList> instead of <trackList>
                xml2 = xml.replace("<trackList>", "<trackIDList>").replace("</trackList>", "</trackIDList>")
                st, body = self.post("/ISAPI/ContentMgmt/search", xml2)
                if st != 200:
                    break
            items = re.findall(r"<searchMatchItem[ >].*?</searchMatchItem>", body, re.S)
            if not items:
                break
            for it in items:
                s_m = re.search(r"<startTime>(.*?)</startTime>", it)
                e_m = re.search(r"<endTime>(.*?)</endTime>", it)
                u_m = re.search(r"<playbackURI>(.*?)</playbackURI>", it, re.S)
                m_m = re.search(r"<metadataDescriptor>(.*?)</metadataDescriptor>", it, re.S)
                sdt = parse_iso_naive(s_m.group(1)) if s_m else None
                edt = parse_iso_naive(e_m.group(1)) if e_m else None
                uri = (u_m.group(1).strip().replace("&amp;", "&")) if u_m else ""
                meta = (m_m.group(1).strip().lower()) if m_m else ""
                if sdt and edt and edt > sdt:
                    segs.append({"start": sdt, "end": edt, "uri": uri,
                                 "event": ("motion" in meta or "alarm" in meta or "event" in meta)})
            more = re.search(r"<responseStatusStrg>(.*?)</responseStatusStrg>", body)
            if not more or more.group(1).strip().upper() != "MORE":
                break
            pos += len(items)
        return segs

    def ensure_virtual_host(self):
        """Try enabling NVR Virtual Host via ISAPI so PoE cameras accept two-way audio on 65001+."""
        for path in ("/ISAPI/Security/virtualHost", "/ISAPI/System/Network/virtualHost"):
            try:
                st, body = self.get(path)
                if st == 200 and "<enabled>" in body:
                    if "<enabled>true</enabled>" in body.lower():
                        return True
                    new_xml = re.sub(r"<enabled>\s*false\s*</enabled>", "<enabled>true</enabled>",
                                     body, flags=re.I)
                    st2, _ = self.put(path, new_xml)
                    if st2 == 200:
                        return True
            except Exception:
                continue
        return False


# --------------------------------------------------------------------------- #
# Audio Output Ring Buffer (Camera Speaker -> Laptop Headphones/Speakers)
# --------------------------------------------------------------------------- #
class AudioOutput:
    def __init__(self):
        self.enabled = False
        self.volume = 0.85
        self.buf = collections.deque()
        self.buf_samples = 0
        self.max_samples = AUDIO_OUT_RATE  # max 1s latency cap
        self.lock = threading.Lock()
        self.stream = None

    def set_enabled(self, on: bool):
        if on == self.enabled:
            return
        self.enabled = on
        if on:
            with self.lock:
                self.buf.clear()
                self.buf_samples = 0
            try:
                self.stream = sd.OutputStream(
                    samplerate=AUDIO_OUT_RATE, channels=1, dtype="int16",
                    blocksize=320, callback=self._cb
                )
                self.stream.start()
            except Exception:
                self.enabled = False
                self.stream = None
                raise
        else:
            st, self.stream = self.stream, None
            if st is not None:
                try:
                    st.stop()
                    st.close()
                except Exception:
                    pass
            with self.lock:
                self.buf.clear()
                self.buf_samples = 0

    def push(self, pcm_1d: np.ndarray):
        if not self.enabled or pcm_1d.size == 0:
            return
        with self.lock:
            self.buf.append(pcm_1d)
            self.buf_samples += pcm_1d.size
            while self.buf_samples > self.max_samples and self.buf:
                dropped = self.buf.popleft()
                self.buf_samples -= dropped.size

    def clear(self):
        with self.lock:
            self.buf.clear()
            self.buf_samples = 0

    def _cb(self, outdata, frames, time_info, status):
        out = np.zeros(frames, dtype=np.int16)
        filled = 0
        with self.lock:
            while filled < frames and self.buf:
                chunk = self.buf[0]
                need = frames - filled
                if chunk.size <= need:
                    out[filled:filled + chunk.size] = chunk
                    filled += chunk.size
                    self.buf.popleft()
                    self.buf_samples -= chunk.size
                else:
                    out[filled:] = chunk[:need]
                    self.buf[0] = chunk[need:]
                    self.buf_samples -= need
                    filled = frames
        vol = self.volume
        if vol != 1.0 and filled > 0:
            scaled = np.clip(out.astype(np.float32) * vol, -32768, 32767).astype(np.int16)
            outdata[:, 0] = scaled
        else:
            outdata[:, 0] = out

    def close(self):
        self.set_enabled(False)


# --------------------------------------------------------------------------- #
# Two-Way Audio Microphone Talker (Laptop Mic -> Camera Speaker / NVR Audio Out)
# --------------------------------------------------------------------------- #
class TwoWayTalker:
    def __init__(self, sess, on_state):
        self.sess = sess
        self.on_state = on_state  # callback(active: bool, level: float, msg: str)
        self.stop_evt = threading.Event()
        self.thread = None
        self.active = False

    def start(self, cam_idx: int):
        self.stop()
        if self.sess.demo:
            self._start_demo()
            return
        self.stop_evt.clear()
        self.active = True
        self.thread = threading.Thread(target=self._run, args=(cam_idx,), daemon=True)
        self.thread.start()

    def _start_demo(self):
        self.stop_evt.clear()
        self.active = True

        def demo_loop():
            self.on_state(True, 0.0, "Demo Mic active (simulated two-way talk)")
            t0 = time.time()
            while not self.stop_evt.is_set():
                lvl = 0.25 + 0.2 * math.sin((time.time() - t0) * 7.0)
                self.on_state(True, max(0.0, min(1.0, lvl)), "")
                self.stop_evt.wait(0.06)
            self.active = False
            self.on_state(False, 0.0, "Mic stopped.")

        self.thread = threading.Thread(target=demo_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_evt.set()
        t, self.thread = self.thread, None
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=1.5)
        self.active = False

    def _resolve_target(self, cam_idx: int):
        """Find (ISAPI_client, audio_channel_id, compression_type, sample_rate, label) for cam_idx."""
        ch = self.sess.channels[cam_idx]
        cid = ch["id"]
        candidates = []

        # 1) Direct camera LAN IP if on same Wi-Fi/LAN subnet
        cip = ch.get("ip", "")
        if cip and same_lan_24(self.sess.host, cip) and cip != self.sess.host:
            candidates.append((cip, ch.get("port", 80), None, f"{ch['name']} ({cip})"))

        # 2) NVR Virtual Host port 65000 + cid (standard Hikvision PoE camera talkback path)
        vh_port = 65000 + cid
        vh_open = False
        try:
            with socket.create_connection((self.sess.host, vh_port), timeout=0.6):
                vh_open = True
        except OSError:
            if self.sess.api.ensure_virtual_host():
                time.sleep(0.7)
                try:
                    with socket.create_connection((self.sess.host, vh_port), timeout=0.8):
                        vh_open = True
                except OSError:
                    pass
        if vh_open:
            candidates.append((self.sess.host, vh_port, None, f"{ch['name']} (VirtualHost :{vh_port})"))

        # 3) NVR direct TwoWayAudio endpoint (NVR Audio Out or NVR channel proxy)
        candidates.append((self.sess.host, self.sess.http_port, cid, f"Recorder Audio ({self.sess.host})"))

        last_err = ""
        for host, port, prefer_id, label in candidates:
            api = ISAPI(host, port, self.sess.user, self.sess.pw, timeout=4)
            try:
                st, body = api.get("/ISAPI/System/TwoWayAudio/channels")
            except Exception as e:
                last_err = str(e)
                continue
            if st != 200 or "<TwoWayAudioChannel" not in body:
                continue
            blks = re.findall(r"<TwoWayAudioChannel[ >].*?</TwoWayAudioChannel>", body, re.S)
            chosen = None
            for b in blks:
                aid_m = re.search(r"<id>(\d+)</id>", b)
                if not aid_m:
                    continue
                aid = int(aid_m.group(1))
                if prefer_id is not None and aid == prefer_id:
                    chosen = (aid, b)
                    break
                if chosen is None:
                    chosen = (aid, b)
            if chosen:
                aid, b = chosen
                comp_m = re.search(r"<audioCompressionType>(.*?)</audioCompressionType>", b)
                sr_m = re.search(r"<audioSamplingRate>(.*?)</audioSamplingRate>", b)
                comp = (comp_m.group(1).strip() if comp_m else "G.711ulaw")
                try:
                    sr_val = float(sr_m.group(1).strip()) if sr_m else 8000.0
                    sr = int(sr_val * 1000) if sr_val < 100 else int(sr_val)
                except Exception:
                    sr = 8000
                if sr not in (8000, 16000, 32000, 44100, 48000):
                    sr = 8000
                return api, aid, comp, sr, label

        hint = ("No two-way speaker endpoint responded on this camera/recorder. "
                "Check that the camera has a built-in speaker and Virtual Host is enabled on the NVR.")
        if last_err:
            hint += f" ({last_err})"
        raise RuntimeError(hint)

    def _open_audio_socket(self, api: ISAPI, path: str):
        # Step A: probe unauthenticated PUT to get a fresh Digest nonce
        st, chal, _ = api._raw("PUT", path, body=b"")
        auth_hdr = api.build_auth_header("PUT", path, chal) if st == 401 else None

        sock = socket.create_connection((api.host, api.port), timeout=5)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        lines = [
            f"PUT {path} HTTP/1.1",
            f"Host: {api.host}:{api.port}",
            "Content-Type: application/octet-stream",
            "Content-Length: 1073741824",
            "Connection: keep-alive",
        ]
        if auth_hdr:
            lines.append(f"Authorization: {auth_hdr}")
        raw_hdr = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        sock.sendall(raw_hdr)

        # Quick check if device immediately rejected the request
        r, _, _ = select.select([sock], [], [], 0.15)
        if r:
            peek = sock.recv(1024).decode("utf-8", "ignore")
            m = re.match(r"HTTP/\d\.\d\s+(\d+)", peek)
            if m and int(m.group(1)) >= 400:
                sock.close()
                raise RuntimeError(f"Camera rejected audio stream (HTTP {m.group(1)}). "
                                   "Make sure Hik-Connect two-way talk isn't open on your phone.")
        return sock

    def _make_encoder(self, comp: str, sr: int):
        cl = comp.lower()
        if "alaw" in cl:
            cname = "pcm_alaw"
        elif "ulaw" in cl or "mulaw" in cl or "g.711" in cl:
            cname = "pcm_mulaw"
        elif "pcm" in cl:
            return None  # raw s16le
        else:
            cname = "pcm_mulaw"
        ctx = av.CodecContext.create(cname, "w")
        ctx.sample_rate = sr
        ctx.format = "s16"
        ctx.layout = "mono"
        ctx.open()
        return ctx

    def _run(self, cam_idx: int):
        api = None
        aid = None
        sock = None
        mic = None
        try:
            self.on_state(True, 0.0, "Connecting microphone to camera speaker...")
            api, aid, comp, sr, label = self._resolve_target(cam_idx)

            # Clear any hung session first, then open
            try:
                api.put(f"/ISAPI/System/TwoWayAudio/channels/{aid}/close")
            except Exception:
                pass
            st, body = api.put(f"/ISAPI/System/TwoWayAudio/channels/{aid}/open")
            if st != 200:
                busy = "busy" in body.lower() or st == 403
                raise RuntimeError(
                    "Two-way audio channel is busy (close talk on phone app first)."
                    if busy else f"Could not open two-way audio on {label} (HTTP {st})."
                )

            sock = self._open_audio_socket(api, f"/ISAPI/System/TwoWayAudio/channels/{aid}/audioData")
            enc = self._make_encoder(comp, sr)
            block = max(160, sr // 50)  # 20ms chunks
            q = queue.Queue(maxsize=25)

            def mic_cb(indata, frames, tinfo, status):
                pcm = indata[:, 0].copy()
                try:
                    q.put_nowait(pcm)
                except queue.Full:
                    pass

            mic = sd.InputStream(samplerate=sr, channels=1, dtype="int16", blocksize=block, callback=mic_cb)
            mic.start()
            self.on_state(True, 0.05, f"LIVE MIC -> {label} ({comp} @ {sr}Hz)")

            while not self.stop_evt.is_set():
                try:
                    pcm = q.get(timeout=0.1)
                except queue.Empty:
                    continue
                rms = float(np.sqrt(np.mean(pcm.astype(np.float32) ** 2))) / 8000.0
                self.on_state(True, min(1.0, rms), "")
                if enc is None:
                    payload = pcm.tobytes()
                else:
                    af = av.AudioFrame.from_ndarray(pcm.reshape(1, -1), format="s16", layout="mono")
                    af.sample_rate = sr
                    payload = b"".join(bytes(p) for p in enc.encode(af))
                if payload:
                    sock.sendall(payload)
        except Exception as e:
            self.active = False
            self.on_state(False, 0.0, f"Mic: {e}")
            return
        finally:
            if mic is not None:
                try:
                    mic.stop()
                    mic.close()
                except Exception:
                    pass
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
            if api is not None and aid is not None:
                try:
                    api.put(f"/ISAPI/System/TwoWayAudio/channels/{aid}/close")
                except Exception:
                    pass
        self.active = False
        self.on_state(False, 0.0, "Mic off.")


# --------------------------------------------------------------------------- #
# Session & Timezone Calibration
# --------------------------------------------------------------------------- #
class Session:
    def __init__(self, host, http_port, rtsp_port, user, pw, channels, model, api=None, demo=None):
        self.host, self.http_port, self.rtsp_port = host, int(http_port), int(rtsp_port)
        self.user, self.pw = user, pw
        self.channels = channels  # [{'id': 1, 'name': '...', 'ip': '...', 'port': 80}, ...]
        self.model = model
        self.api = api
        self.demo = demo
        self.clock_skew_sec = 0.0    # nvr_wall_dt - laptop_local_dt
        self.track_offset_sec = 0.0  # nvr_wall_dt - track_query_dt (e.g. +10800 when NVR uses true UTC)
        self._calibrated = False

    def calibrate_time(self):
        if self._calibrated or self.demo or not self.api:
            self._calibrated = True
            return
        self._calibrated = True
        nvr_wall, iso_off = self.api.system_time_info()
        self.clock_skew_sec = (nvr_wall - datetime.now()).total_seconds()
        if iso_off == 0 or not self.channels:
            self.track_offset_sec = float(iso_off)
            return
        cid = self.channels[0]["id"]
        utc_now = nvr_wall - timedelta(seconds=iso_off)
        try:
            if iso_off > 0:
                # nvr_wall is ahead of utc_now: only a local-as-Z firmware can have recordings here
                probe = self.api.search_recordings(cid, nvr_wall - timedelta(minutes=20),
                                                   nvr_wall + timedelta(minutes=5), max_total=3)
                if any(s["end"] > utc_now + timedelta(minutes=25) for s in probe):
                    self.track_offset_sec = 0.0
                else:
                    self.track_offset_sec = float(iso_off)
            else:
                # utc_now is ahead of nvr_wall
                probe = self.api.search_recordings(cid, utc_now - timedelta(minutes=20),
                                                   utc_now + timedelta(minutes=5), max_total=3)
                if any(s["end"] > nvr_wall + timedelta(minutes=25) for s in probe):
                    self.track_offset_sec = float(iso_off)
                else:
                    self.track_offset_sec = 0.0
        except Exception:
            self.track_offset_sec = float(iso_off)

    def nvr_now(self) -> datetime:
        return datetime.now() + timedelta(seconds=self.clock_skew_sec)

    def wall_to_track(self, wall_dt: datetime) -> datetime:
        return wall_dt - timedelta(seconds=self.track_offset_sec)

    def track_to_wall(self, track_dt: datetime) -> datetime:
        return track_dt + timedelta(seconds=self.track_offset_sec)

    def live_url(self, idx: int, kind: str) -> str:
        if self.demo:
            return self.demo
        cid = self.channels[idx]["id"]
        sid = f"{cid}{'01' if kind == 'main' else '02'}"
        return (f"rtsp://{quote(self.user, safe='')}:{quote(self.pw, safe='')}@"
                f"{self.host}:{self.rtsp_port}/Streaming/Channels/{sid}")

    def auth_playback_uri(self, raw_uri: str, start_track: datetime = None, end_track: datetime = None) -> str:
        parts = urlsplit(raw_uri)
        path_q = parts.path
        if parts.query:
            q = parts.query
            if start_track is not None:
                q = re.sub(r"starttime=[^&]+", f"starttime={start_track:%Y%m%dT%H%M%SZ}", q, flags=re.I)
            if end_track is not None:
                q = re.sub(r"endtime=[^&]+", f"endtime={end_track:%Y%m%dT%H%M%SZ}", q, flags=re.I)
            path_q += "?" + q
        return (f"rtsp://{quote(self.user, safe='')}:{quote(self.pw, safe='')}@"
                f"{self.host}:{self.rtsp_port}{path_q}")

    def fallback_playback_url(self, cid: int, start_track: datetime, end_track: datetime) -> str:
        return (f"rtsp://{quote(self.user, safe='')}:{quote(self.pw, safe='')}@"
                f"{self.host}:{self.rtsp_port}/Streaming/tracks/{cid}01"
                f"?starttime={start_track:%Y%m%dT%H%M%SZ}&endtime={end_track:%Y%m%dT%H%M%SZ}")


# --------------------------------------------------------------------------- #
# Unified Video + Audio Stream Reader (Live RTSP & Recorded Playback RTSP)
# --------------------------------------------------------------------------- #
class MediaStream(threading.Thread):
    def __init__(self, urls, audio_sink=None, playback=False, start_wall: datetime = None,
                 pace_file=False, on_Segment_eof=None):
        super().__init__(daemon=True)
        self.urls = [urls] if isinstance(urls, str) else list(urls)
        self.audio_sink = audio_sink  # callable(np.ndarray int16) or None
        self.playback = playback
        self.pace_file = pace_file
        self.on_eof = on_Segment_eof
        self.stop_evt = threading.Event()
        self.lock = threading.Lock()

        self.frame = None
        self.ts = 0.0
        self.status = "connecting"
        self.width = 0
        self.height = 0
        self.fps = 0.0
        self.codec = ""

        # Playback controls
        self.paused = False
        self.speed = 1.0
        self._speed_dirty = False
        self.current_wall = start_wall

    def set_audio_sink(self, sink):
        self.audio_sink = sink

    def set_paused(self, p: bool):
        if self.paused != p:
            self.paused = p
            self._speed_dirty = True

    def set_speed(self, sp: float):
        sp = max(0.25, min(8.0, float(sp)))
        if self.speed != sp:
            self.speed = sp
            self._speed_dirty = True

    def latest(self):
        with self.lock:
            return self.frame, self.ts, self.width, self.height, self.fps, self.current_wall

    def stop(self):
        self.stop_evt.set()

    def run(self):
        backoff = 1.5
        url_idx = 0
        while not self.stop_evt.is_set():
            self.status = "connecting"
            url = self.urls[min(url_idx, len(self.urls) - 1)]
            is_rtsp = url.lower().startswith("rtsp://")
            opts = {}
            if is_rtsp:
                opts["rtsp_transport"] = "tcp"
                if not self.playback:
                    opts["fflags"] = "nobuffer"
                    opts["flags"] = "low_delay"

            container = None
            try:
                container = av.open(url, options=opts, timeout=(7.0, 7.0))
                if not container.streams.video:
                    raise RuntimeError("No video stream")
                vs = container.streams.video[0]
                vs.thread_type = "AUTO"
                aus = container.streams.audio[0] if container.streams.audio else None
                resampler = av.AudioResampler(format="s16", layout="mono", rate=AUDIO_OUT_RATE) if aus else None
                streams = [vs, aus] if aus is not None else [vs]

                avg_fps = float(vs.average_rate) if vs.average_rate else 25.0
                if avg_fps <= 0 or avg_fps > 120:
                    avg_fps = 25.0
                cname = vs.codec_context.name or ""

                got_any = False
                anchor_perf = None
                anchor_pts = None
                base_pts = None
                start_wall_anchor = self.current_wall
                fps_cnt, fps_t0 = 0, time.perf_counter()
                meas_fps = avg_fps

                for pkt in container.demux(streams):
                    if self.stop_evt.is_set():
                        break
                    while self.paused and self.playback and not self.stop_evt.is_set():
                        self.stop_evt.wait(0.05)
                        self._speed_dirty = True
                    if self.stop_evt.is_set():
                        break
                    if pkt.dts is None:
                        continue

                    if aus is not None and pkt.stream.index == aus.index:
                        sink = self.audio_sink
                        if sink is not None and (not self.playback or (not self.paused and abs(self.speed - 1.0) < 0.05)):
                            try:
                                for afr in pkt.decode():
                                    for rfr in resampler.resample(afr):
                                        arr = rfr.to_ndarray()
                                        sink(arr.reshape(-1).astype(np.int16, copy=False))
                            except Exception:
                                pass
                        continue

                    for fr in pkt.decode():
                        if self.stop_evt.is_set():
                            break
                        pts_sec = float(fr.pts * fr.time_base) if (fr.pts is not None and fr.time_base) else None

                        # Pace recorded playback or local demo file by PTS / FPS
                        if self.playback or self.pace_file:
                            now_p = time.perf_counter()
                            if pts_sec is not None:
                                if base_pts is None:
                                    base_pts = pts_sec
                                if anchor_perf is None or self._speed_dirty:
                                    anchor_perf = now_p
                                    anchor_pts = pts_sec
                                    self._speed_dirty = False
                                else:
                                    due = anchor_perf + (pts_sec - anchor_pts) / self.speed
                                    wait = due - now_p
                                    if 0.001 < wait < 0.6:
                                        self.stop_evt.wait(wait)
                                    elif wait <= -0.75 or wait >= 0.6:
                                        anchor_perf = time.perf_counter()
                                        anchor_pts = pts_sec
                            else:
                                self.stop_evt.wait(1.0 / max(1.0, avg_fps * self.speed))

                        bgr = fr.to_ndarray(format="bgr24")
                        got_any = True
                        backoff = 1.5
                        fps_cnt += 1
                        dt_fps = time.perf_counter() - fps_t0
                        if dt_fps >= 1.5:
                            meas_fps = round(fps_cnt / dt_fps, 1)
                            fps_cnt, fps_t0 = 0, time.perf_counter()

                        cur_wall = self.current_wall
                        if start_wall_anchor is not None and pts_sec is not None and base_pts is not None:
                            cur_wall = start_wall_anchor + timedelta(seconds=max(0.0, pts_sec - base_pts))

                        with self.lock:
                            self.frame = bgr
                            self.ts = time.time()
                            self.width = fr.width
                            self.height = fr.height
                            self.fps = meas_fps
                            self.codec = cname
                            self.current_wall = cur_wall
                        self.status = "live"

                # Clean EOF on recorded playback -> advance to next segment or loop demo
                if self.playback and not self.stop_evt.is_set() and got_any:
                    if self.pace_file:
                        continue  # loop demo file
                    if self.on_eof:
                        self.on_eof(self.current_wall)
                    break
                if self.pace_file and not self.stop_evt.is_set() and got_any:
                    continue
            except Exception:
                if not got_any and url_idx + 1 < len(self.urls):
                    url_idx += 1
                    if container is not None:
                        try:
                            container.close()
                        except Exception:
                            pass
                    continue
            finally:
                if container is not None:
                    try:
                        container.close()
                    except Exception:
                        pass

            if not self.stop_evt.is_set():
                self.status = "offline"
                self.stop_evt.wait(0.5 if got_any else backoff)
                backoff = min(backoff * 1.8, 20.0)


# --------------------------------------------------------------------------- #
# Recorder Stream Quality / Encoder Settings Dialog (/ISAPI/Streaming/channels)
# --------------------------------------------------------------------------- #
class QualityDialog(tk.Toplevel):
    def __init__(self, parent, sess: Session, cam_idx: int, on_saved):
        super().__init__(parent)
        self.sess = sess
        self.cam = sess.channels[cam_idx]
        self.on_saved = on_saved
        self.title(f"Stream Quality Settings — {self.cam['name']}")
        self.configure(bg=BG_BAR)
        self.resizable(False, False)
        self.transient(parent)
        self.xml_cache = {}

        frm = tk.Frame(self, bg=BG_BAR, padx=18, pady=16)
        frm.pack(fill="both", expand=True)

        tk.Label(frm, text=f"Recorder Encoder Quality — {self.cam['name']}",
                 bg=BG_BAR, fg=FG_MAIN, font=("Segoe UI", 12, "bold")).grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(frm, text="Adjust resolution, bitrate, and frame rate directly on the Hikvision NVR.",
                 bg=BG_BAR, fg=FG_MUTED, font=("Segoe UI", 9)).grid(row=1, column=0, columnspan=2, sticky="w", pady=(2, 12))

        tk.Label(frm, text="Stream Profile:", bg=BG_BAR, fg=FG_MAIN).grid(row=2, column=0, sticky="w", pady=5)
        self.stream_var = tk.StringVar(value="Main Stream (HD)")
        cb_stream = ttk.Combobox(frm, textvariable=self.stream_var, state="readonly",
                                 values=["Main Stream (HD)", "Sub Stream (SD)"], width=24)
        cb_stream.grid(row=2, column=1, sticky="ew", pady=5)
        cb_stream.bind("<<ComboboxSelected>>", lambda e: self.load_from_nvr())

        tk.Label(frm, text="Video Codec:", bg=BG_BAR, fg=FG_MAIN).grid(row=3, column=0, sticky="w", pady=5)
        self.codec_var = tk.StringVar(value="H.265")
        self.cb_codec = ttk.Combobox(frm, textvariable=self.codec_var, state="readonly",
                                     values=["H.264", "H.265"], width=24)
        self.cb_codec.grid(row=3, column=1, sticky="ew", pady=5)

        tk.Label(frm, text="Resolution:", bg=BG_BAR, fg=FG_MAIN).grid(row=4, column=0, sticky="w", pady=5)
        self.res_var = tk.StringVar(value="1920x1080")
        self.cb_res = ttk.Combobox(frm, textvariable=self.res_var, state="readonly",
                                   values=["3840x2160", "2560x1440", "1920x1080", "1280x720", "704x576", "640x480", "640x360"],
                                   width=24)
        self.cb_res.grid(row=4, column=1, sticky="ew", pady=5)

        tk.Label(frm, text="Max Bitrate (Kbps):", bg=BG_BAR, fg=FG_MAIN).grid(row=5, column=0, sticky="w", pady=5)
        self.br_var = tk.StringVar(value="4096")
        self.cb_br = ttk.Combobox(frm, textvariable=self.br_var,
                                  values=["256", "512", "768", "1024", "1536", "2048", "3072", "4096", "6144", "8192"],
                                  width=24)
        self.cb_br.grid(row=5, column=1, sticky="ew", pady=5)

        tk.Label(frm, text="Frame Rate (FPS):", bg=BG_BAR, fg=FG_MAIN).grid(row=6, column=0, sticky="w", pady=5)
        self.fps_var = tk.StringVar(value="25")
        self.cb_fps = ttk.Combobox(frm, textvariable=self.fps_var, state="readonly",
                                   values=["10", "12", "15", "20", "25", "30"], width=24)
        self.cb_fps.grid(row=6, column=1, sticky="ew", pady=5)

        self.status_lbl = tk.Label(frm, text="Loading current settings from recorder...",
                                   bg=BG_BAR, fg=FG_MUTED, wraplength=360, justify="left")
        self.status_lbl.grid(row=7, column=0, columnspan=2, sticky="w", pady=(10, 10))

        btns = tk.Frame(frm, bg=BG_BAR)
        btns.grid(row=8, column=0, columnspan=2, sticky="e")
        self.save_btn = tk.Button(btns, text="Apply to Recorder", bg=ACCENT, fg="white", relief="flat",
                                  padx=14, pady=5, command=self.apply_to_nvr)
        self.save_btn.pack(side="right", padx=(8, 0))
        tk.Button(btns, text="Close", bg=BG_BTN, fg=FG_MAIN, relief="flat",
                  padx=14, pady=5, command=self.destroy).pack(side="right")

        self.load_from_nvr()

    def _sid(self):
        suffix = "01" if "Main" in self.stream_var.get() else "02"
        return f"{self.cam['id']}{suffix}"

    def load_from_nvr(self):
        sid = self._sid()
        if self.sess.demo:
            is_main = sid.endswith("01")
            self.codec_var.set("H.265")
            self.res_var.set("2560x1440" if is_main else "640x360")
            self.br_var.set("4096" if is_main else "512")
            self.fps_var.set("25" if is_main else "15")
            self.status_lbl.configure(text="Demo mode: sample encoder settings loaded.", fg="#22c55e")
            return

        self.status_lbl.configure(text="Reading from recorder...", fg=FG_MUTED)

        def work():
            try:
                st, body = self.sess.api.get(f"/ISAPI/Streaming/channels/{sid}")
                st_c, caps = self.sess.api.get(f"/ISAPI/Streaming/channels/{sid}/capabilities")
                self.after(0, lambda: self._populate(sid, st, body, st_c, caps))
            except Exception as e:
                err = str(e)
                self.after(0, lambda: self.winfo_exists() and
                           self.status_lbl.configure(text=f"Error reading settings: {err}", fg="#ef4444"))

        threading.Thread(target=work, daemon=True).start()

    def _populate(self, sid, st, body, st_c, caps):
        if not self.winfo_exists():
            return
        if st != 200:
            self.status_lbl.configure(text=f"Recorder returned HTTP {st} for channel {sid}.", fg="#ef4444")
            return
        self.xml_cache[sid] = body
        g = lambda k: (re.search(r"<%s[^>]*>(.*?)</%s>" % (k, k), body, re.S) or [None, ""])[1].strip()
        w, h = g("videoResolutionWidth"), g("videoResolutionHeight")
        if w and h:
            self.res_var.set(f"{w}x{h}")
        codec = g("videoCodecType")
        if codec:
            self.codec_var.set(codec)
        br = g("vbrUpperCap") or g("constantBitRate")
        if br:
            self.br_var.set(br)
        fps_raw = g("maxFrameRate")
        if fps_raw.isdigit():
            v = int(fps_raw)
            self.fps_var.set(str(v // 100 if v >= 100 else v))

        if st_c == 200 and caps:
            ws = re.findall(r"<videoResolutionWidth[^>]*opt=\"([^\"]+)\"", caps)
            hs = re.findall(r"<videoResolutionHeight[^>]*opt=\"([^\"]+)\"", caps)
            if ws and hs:
                w_opts = ws[0].split(",")
                h_opts = hs[0].split(",")
                if len(w_opts) == len(h_opts):
                    self.cb_res.configure(values=[f"{a.strip()}x{b.strip()}" for a, b in zip(w_opts, h_opts)])
            cs = re.search(r"<videoCodecType[^>]*opt=\"([^\"]+)\"", caps)
            if cs:
                self.cb_codec.configure(values=[c.strip() for c in cs.group(1).split(",") if c.strip()])
        self.status_lbl.configure(text=f"Loaded current settings for channel {sid}.", fg="#22c55e")

    def apply_to_nvr(self):
        sid = self._sid()
        if self.sess.demo:
            self.status_lbl.configure(text="Demo mode: settings applied!", fg="#22c55e")
            if self.on_saved:
                self.on_saved()
            return
        xml = self.xml_cache.get(sid)
        if not xml:
            self.status_lbl.configure(text="Load current settings first.", fg="#ef4444")
            return
        try:
            rw, rh = [int(x) for x in self.res_var.get().lower().split("x")]
            br = int(self.br_var.get())
            fps_num = int(self.fps_var.get()) * 100
        except ValueError:
            self.status_lbl.configure(text="Invalid number in resolution/bitrate/FPS.", fg="#ef4444")
            return

        def rep(tag, val, text):
            return re.sub(r"(<%s[^>]*>).*?(</%s>)" % (tag, tag), rf"\g<1>{val}\g<2>", text, flags=re.S)

        new_xml = rep("videoResolutionWidth", rw, xml)
        new_xml = rep("videoResolutionHeight", rh, new_xml)
        new_xml = rep("videoCodecType", self.codec_var.get(), new_xml)
        new_xml = rep("maxFrameRate", fps_num, new_xml)
        if "<vbrUpperCap>" in new_xml:
            new_xml = rep("vbrUpperCap", br, new_xml)
        if "<constantBitRate>" in new_xml:
            new_xml = rep("constantBitRate", br, new_xml)

        self.save_btn.configure(state="disabled")
        self.status_lbl.configure(text="Saving to recorder...", fg=FG_MUTED)

        def work():
            try:
                st, resp = self.sess.api.put(f"/ISAPI/Streaming/channels/{sid}", new_xml)
                self.after(0, lambda: self._after_save(sid, st, resp, new_xml))
            except Exception as e:
                err = str(e)
                self.after(0, lambda: self._save_err(err))

        threading.Thread(target=work, daemon=True).start()

    def _save_err(self, msg):
        if self.winfo_exists():
            self.save_btn.configure(state="normal")
            self.status_lbl.configure(text=f"Failed: {msg}", fg="#ef4444")

    def _after_save(self, sid, st, resp, new_xml):
        if not self.winfo_exists():
            return
        self.save_btn.configure(state="normal")
        if st == 200:
            self.xml_cache[sid] = new_xml
            self.status_lbl.configure(text="Saved to recorder! Reconnecting stream...", fg="#22c55e")
            if self.on_saved:
                self.on_saved()
        else:
            msg = (re.search(r"<subStatusCode>(.*?)</subStatusCode>", resp) or [None, f"HTTP {st}"])[1]
            self.status_lbl.configure(text=f"Recorder rejected combination ({msg}). Try a lower resolution/bitrate.",
                                      fg="#ef4444")


# --------------------------------------------------------------------------- #
# Rendering geometry helpers
# --------------------------------------------------------------------------- #
def tile_rects(n, W, H, gap=2):
    cols = max(1, math.ceil(math.sqrt(n)))
    rows = max(1, math.ceil(n / cols))
    tw = (W - gap * (cols - 1)) // cols
    th = (H - gap * (rows - 1)) // rows
    rects = []
    for i in range(n):
        r, c = divmod(i, cols)
        rects.append((c * (tw + gap), r * (th + gap), tw, th))
    return rects


def fit_into(dst, frame, x, y, w, h, zoom=1.0, pan_x=0.5, pan_y=0.5):
    fh, fw = frame.shape[:2]
    if zoom > 1.001:
        cw, ch = max(16, int(fw / zoom)), max(16, int(fh / zoom))
        cx = int(max(0, min(fw - cw, pan_x * fw - cw / 2)))
        cy = int(max(0, min(fh - ch, pan_y * fh - ch / 2)))
        frame = frame[cy:cy + ch, cx:cx + cw]
        fh, fw = frame.shape[:2]
    s = min(w / fw, h / fh)
    nw, nh = max(1, int(fw * s)), max(1, int(fh * s))
    img = cv2.resize(frame, (nw, nh), interpolation=cv2.INTER_AREA if s < 1 else cv2.INTER_LINEAR)
    ox, oy = x + (w - nw) // 2, y + (h - nh) // 2
    dst[oy:oy + nh, ox:ox + nw] = img


# --------------------------------------------------------------------------- #
# Login Screen
# --------------------------------------------------------------------------- #
class LoginFrame(ttk.Frame):
    def __init__(self, app, auto=True):
        super().__init__(app, padding=24)
        self.app = app
        cfg = load_cfg()
        pw = saved_password(cfg)

        ttk.Label(self, text=APP, font=("Segoe UI", 18, "bold")).grid(row=0, column=0, columnspan=3, sticky="w")
        ttk.Label(self, text="Watch live cameras, rewind history, adjust quality & talk over local Wi-Fi.",
                  foreground="#666").grid(row=1, column=0, columnspan=3, sticky="w", pady=(0, 16))

        self.host = tk.StringVar(value=cfg.get("host", ""))
        self.user = tk.StringVar(value=cfg.get("user", "admin"))
        self.pw = tk.StringVar(value=pw or "")
        self.remember = tk.BooleanVar(value=bool(pw) or not cfg)
        self.show = tk.BooleanVar(value=False)
        self.http_port = tk.StringVar(value=str(cfg.get("http_port", 80)))
        self.rtsp_port = tk.StringVar(value=str(cfg.get("rtsp_port", 554)))

        ttk.Label(self, text="Recorder IP").grid(row=2, column=0, sticky="w", pady=4)
        ttk.Entry(self, textvariable=self.host, width=26).grid(row=2, column=1, sticky="ew", pady=4)
        self.find_btn = ttk.Button(self, text="Find", command=self.find, width=8)
        self.find_btn.grid(row=2, column=2, padx=(6, 0))

        ttk.Label(self, text="Username").grid(row=3, column=0, sticky="w", pady=4)
        ttk.Entry(self, textvariable=self.user, width=26).grid(row=3, column=1, sticky="ew", pady=4)

        ttk.Label(self, text="Password").grid(row=4, column=0, sticky="w", pady=4)
        self.pw_entry = ttk.Entry(self, textvariable=self.pw, width=26, show="\u2022")
        self.pw_entry.grid(row=4, column=1, sticky="ew", pady=4)
        ttk.Checkbutton(self, text="Show", variable=self.show,
                        command=lambda: self.pw_entry.configure(show="" if self.show.get() else "\u2022")
                        ).grid(row=4, column=2, padx=(6, 0), sticky="w")

        ttk.Checkbutton(self, text="Remember password on this laptop (encrypted)",
                        variable=self.remember).grid(row=5, column=1, columnspan=2, sticky="w", pady=(4, 0))

        adv = ttk.Frame(self)
        adv.grid(row=6, column=1, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(adv, text="HTTP port", foreground="#666").pack(side="left")
        ttk.Entry(adv, textvariable=self.http_port, width=6).pack(side="left", padx=(4, 12))
        ttk.Label(adv, text="RTSP port", foreground="#666").pack(side="left")
        ttk.Entry(adv, textvariable=self.rtsp_port, width=6).pack(side="left", padx=4)

        self.connect_btn = ttk.Button(self, text="Connect", command=self.connect)
        self.connect_btn.grid(row=7, column=1, sticky="ew", pady=(18, 6))
        self.msg = ttk.Label(self, text="", wraplength=390, justify="left")
        self.msg.grid(row=8, column=0, columnspan=3, sticky="w")
        ttk.Label(self, text="Password = your Hikvision recorder (NVR) password.",
                  foreground="#888").grid(row=9, column=0, columnspan=3, sticky="w", pady=(10, 0))
        self.columnconfigure(1, weight=1)

        app.bind("<Return>", lambda e: self.connect())
        if not self.host.get():
            self.find()
        elif auto and pw:
            self.after(150, self.connect)

    def say(self, text, color="#333"):
        self.msg.configure(text=text, foreground=color)

    def find(self):
        self.find_btn.state(["disabled"])
        self.say("Searching the Wi-Fi network for the recorder...")

        def work():
            res = discover()
            self.app.after(0, lambda: self._found(res))

        threading.Thread(target=work, daemon=True).start()

    def _found(self, res):
        if not self.winfo_exists():
            return
        self.find_btn.state(["!disabled"])
        if res:
            self.host.set(res[0]["ip"])
            self.http_port.set(str(res[0].get("http", 80)))
            self.say(f"Found {res[0]['model']} at {res[0]['ip']}. Enter password and press Connect.", "#0a7a2f")
            self.pw_entry.focus_set()
        else:
            self.say("No recorder found automatically. Type its IP address.", "#b45309")

    def connect(self):
        host, user, pw = self.host.get().strip(), self.user.get().strip(), self.pw.get()
        if not host or not user or not pw:
            self.say("Please fill in the IP, username and password.", "#b91c1c")
            return
        try:
            hp, rp = int(self.http_port.get()), int(self.rtsp_port.get())
        except ValueError:
            self.say("Ports must be numbers.", "#b91c1c")
            return
        self.connect_btn.state(["disabled"])
        self.say("Connecting to recorder...")
        remember = self.remember.get()

        def work():
            try:
                api = ISAPI(host, hp, user, pw)
                info = api.device_info()
                chans = api.channels() or [{"id": i, "name": f"Camera {i}", "ip": "", "port": 80} for i in range(1, 5)]
                custom = load_cfg().get("camera_names", {})
                for ch in chans:
                    if str(ch["id"]) in custom:
                        ch["name"] = custom[str(ch["id"])]
                sess = Session(host, hp, rp, user, pw, chans, info.get("model") or "Recorder", api=api)
                sess.calibrate_time()
                self.app.after(0, lambda: self._ok(sess, hp, remember))
            except AuthError as e:
                m = str(e)
                self.app.after(0, lambda: self._fail(m))
            except Exception as e:
                m = f"Can't reach recorder at {host}:{hp}.\nMake sure the laptop is on the same Wi-Fi.\n({e})"
                self.app.after(0, lambda: self._fail(m))

        threading.Thread(target=work, daemon=True).start()

    def _fail(self, m):
        if self.winfo_exists():
            self.connect_btn.state(["!disabled"])
            self.say(m, "#b91c1c")

    def _ok(self, sess, http_port, remember):
        cfg = {"host": sess.host, "user": sess.user, "http_port": http_port, "rtsp_port": sess.rtsp_port}
        if remember:
            cfg["password_dpapi"] = base64.b64encode(_dpapi(sess.pw.encode("utf-8"), True)).decode()
        else:
            cfg["_clear_pw"] = True
        save_cfg(cfg)
        self.app.show_viewer(sess)


# --------------------------------------------------------------------------- #
# Full Viewer Screen (Camera Tabs + Quality + Audio/Mic + History Playback)
# --------------------------------------------------------------------------- #
class ViewerFrame(tk.Frame):
    def __init__(self, app, sess: Session):
        super().__init__(app, bg=BG_DARK)
        self.app = app
        self.sess = sess
        self.n = len(sess.channels)
        cfg = load_cfg()

        # State
        self.single = None       # None = All cameras grid, 0..n-1 = single camera view
        self.selected = 0        # Active camera index (for Audio, Mic, Snapshot, Playback)
        self.quality = cfg.get("quality", "auto")  # "auto" | "hd" | "sd"
        if self.quality not in ("auto", "hd", "sd"):
            self.quality = "auto"

        self.mode = "live"       # "live" | "playback"
        self.pb_stream = None    # Active MediaStream in playback mode
        self.pb_wall = None      # Target/current wall-clock datetime in playback
        self.pb_speed = 1.0
        self.pb_paused = False
        self.pb_req_token = 0

        # Recorded timeline segments for (selected cam, selected date)
        self.tl_date = sess.nvr_now().date()
        self.tl_segments = []    # [{'start_wall': dt, 'end_wall': dt, 'start_track': dt, 'end_track': dt, 'uri': str, 'event': bool}]
        self.tl_loading = False
        self.tl_span_sec = 86400.0   # zoomable timeline window (86400 = 24h down to 1800 = 30m)
        self.tl_start_sec = 0.0
        self.tl_hover_sec = None
        self.tl_token = 0

        # Digital zoom & pan in single-camera view
        self.zoom = 1.0
        self.pan_x = 0.5
        self.pan_y = 0.5
        self._drag_origin = None

        # Clip recording (.mp4)
        self.clip_writer = None
        self.clip_path = None
        self.clip_cam = None

        # Audio & Two-way talk
        self.audio_out = AudioOutput()
        self.talker = TwoWayTalker(sess, lambda act, lvl, msg: self.after(0, lambda: self._on_talk_state(act, lvl, msg)))
        self.talk_level = 0.0

        self.streams = {}
        self.buf = self.photo = None
        self.ov_key, self.ov_status = None, []
        self.alive = True
        self.fullscreen = False

        self._build_top_bars()
        self._build_video_canvas()
        self._build_playback_panel()
        self._bind_keys()

        self._refresh_cam_tabs()
        self._refresh_quality_btns()
        self.apply_streams()
        self.load_timeline_segments()
        self.tick()

    # ------------------------------------------------------------------ #
    # UI Construction
    # ------------------------------------------------------------------ #
    def _mk_btn(self, parent, text, cmd, bg=BG_BTN, fg=FG_MAIN, padx=10, pady=4, bold=False):
        f = ("Segoe UI", 9, "bold") if bold else ("Segoe UI", 9)
        b = tk.Button(parent, text=text, command=cmd, bg=bg, fg=fg, activebackground=BG_BTN_HOVER,
                      activeforeground="white", relief="flat", bd=0, padx=padx, pady=pady,
                      font=f, cursor="hand2")
        return b

    def _build_top_bars(self):
        # Row 1: Camera Selector Tabs ("أختار كل كاميرا لحال")
        self.top1 = tk.Frame(self, bg=BG_BAR, padx=10, pady=6)
        self.top1.pack(side="top", fill="x")

        tk.Label(self.top1, text="CAMERAS:", bg=BG_BAR, fg=FG_MUTED,
                 font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 6))

        self.tab_btns = []
        b_all = self._mk_btn(self.top1, f"\u229e  All ({self.n})", self.to_grid, padx=12, pady=5, bold=True)
        b_all.pack(side="left", padx=(0, 5))
        self.tab_all_btn = b_all

        for i, ch in enumerate(self.sess.channels):
            b = self._mk_btn(self.top1, f"{i + 1} \u2022 {ch['name']}", lambda i=i: self.to_single(i),
                             padx=12, pady=5, bold=True)
            b.pack(side="left", padx=3)
            b.bind("<Button-3>", lambda e, i=i: self.rename_camera(i))
            self.tab_btns.append(b)

        # Right side of Row 1
        self._mk_btn(self.top1, "Sign out", self.sign_out, padx=10, pady=4).pack(side="right", padx=(6, 0))
        self._mk_btn(self.top1, "Fullscreen (F11)", self.toggle_fs, padx=10, pady=4).pack(side="right", padx=4)
        self.mode_badge = self._mk_btn(self.top1, "\u25cf LIVE", self.go_live, bg=ACCENT_LIVE, fg="white",
                                       padx=12, pady=4, bold=True)
        self.mode_badge.pack(side="right", padx=8)

        # Row 2: Quality + Audio (Listen + Mic Talk) + Snapshot/Clip + Status
        self.top2 = tk.Frame(self, bg=BG_BAR2, padx=10, pady=5)
        self.top2.pack(side="top", fill="x")

        # Quality section
        tk.Label(self.top2, text="QUALITY:", bg=BG_BAR2, fg=FG_MUTED,
                 font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 5))
        self.q_btns = {}
        for qkey, qlbl in (("auto", "Auto"), ("hd", "HD (Main)"), ("sd", "SD (Smooth)")):
            b = self._mk_btn(self.top2, qlbl, lambda q=qkey: self.set_quality(q), padx=9, pady=3)
            b.pack(side="left", padx=1)
            self.q_btns[qkey] = b
        self._mk_btn(self.top2, "\u2699 Encoder...", self.open_encoder_dialog, padx=8, pady=3).pack(side="left", padx=(4, 14))

        # Audio section (Speaker Listen + Two-Way Mic Talk)
        tk.Label(self.top2, text="AUDIO:", bg=BG_BAR2, fg=FG_MUTED,
                 font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 5))
        self.listen_btn = self._mk_btn(self.top2, "\U0001f50a Listen: OFF", self.toggle_listen, padx=10, pady=3, bold=True)
        self.listen_btn.pack(side="left", padx=2)

        self.vol_scale = tk.Scale(self.top2, from_=0, to=120, orient="horizontal", showvalue=False,
                                  length=64, sliderlength=12, bg=BG_BAR2, highlightthickness=0,
                                  troughcolor=BG_BTN, bd=0, command=self._on_vol)
        self.vol_scale.set(85)
        self.vol_scale.pack(side="left", padx=(2, 8))

        self.mic_btn = self._mk_btn(self.top2, "\U0001f399 Mic Talk: OFF", self.toggle_talk, padx=10, pady=3, bold=True)
        self.mic_btn.pack(side="left", padx=2)

        self.mic_meter = tk.Canvas(self.top2, width=46, height=14, bg="#111520", highlightthickness=1,
                                   highlightbackground="#2d3548")
        self.mic_meter.pack(side="left", padx=(3, 14))
        self.mic_bar_id = self.mic_meter.create_rectangle(0, 0, 0, 14, fill="#22c55e", width=0)

        # Capture section
        self._mk_btn(self.top2, "\U0001f4f7 Snapshot (S)", self.snapshot, padx=9, pady=3).pack(side="left", padx=2)
        self.clip_btn = self._mk_btn(self.top2, "\u23fa Record Clip", self.toggle_clip, padx=9, pady=3)
        self.clip_btn.pack(side="left", padx=2)

        # Status readout on right
        self.info_lbl = tk.Label(self.top2, text="", bg=BG_BAR2, fg=FG_MUTED, font=("Segoe UI", 9))
        self.info_lbl.pack(side="right", padx=6)

    def _build_video_canvas(self):
        self.canvas = tk.Canvas(self, bg="#080a0e", highlightthickness=0)
        self.canvas.pack(side="top", fill="both", expand=True)
        self.img_item = self.canvas.create_image(0, 0, anchor="nw")
        self.canvas.bind("<Button-1>", self.on_video_click)
        self.canvas.bind("<Double-Button-1>", self.on_video_dclick)
        self.canvas.bind("<MouseWheel>", self.on_video_wheel)
        self.canvas.bind("<B1-Motion>", self.on_video_drag)
        self.canvas.bind("<ButtonRelease-1>", lambda e: setattr(self, "_drag_origin", None))
        self.canvas.bind("<Button-3>", lambda e: self.reset_zoom())

    def _build_playback_panel(self):
        self.pb_panel = tk.Frame(self, bg=BG_BAR, padx=10, pady=6)
        self.pb_panel.pack(side="bottom", fill="x")

        # Controls row
        ctrl = tk.Frame(self.pb_panel, bg=BG_BAR)
        ctrl.pack(side="top", fill="x", pady=(0, 5))

        tk.Label(ctrl, text="HISTORY:", bg=BG_BAR, fg=FG_MUTED,
                 font=("Segoe UI", 8, "bold")).pack(side="left", padx=(0, 5))

        self._mk_btn(ctrl, "\u25c0", lambda: self.shift_date(-1), padx=7, pady=2).pack(side="left")
        today = self.sess.nvr_now().date()
        date_vals = [f"{(today - timedelta(days=d)):%Y-%m-%d}" for d in range(30)]
        self.date_var = tk.StringVar(value=f"{today:%Y-%m-%d}")
        self.date_cb = ttk.Combobox(ctrl, textvariable=self.date_var, values=date_vals, width=11)
        self.date_cb.pack(side="left", padx=3)
        self.date_cb.bind("<<ComboboxSelected>>", lambda e: self.on_date_picked())
        self.date_cb.bind("<Return>", lambda e: self.on_date_picked())
        self._mk_btn(ctrl, "\u25b6", lambda: self.shift_date(1), padx=7, pady=2).pack(side="left")
        self._mk_btn(ctrl, "\u21bb", self.load_timeline_segments, padx=7, pady=2).pack(side="left", padx=(3, 10))

        # Quick rewind / seek buttons
        for lbl, delta in (("-1h", -3600), ("-15m", -900), ("-5m", -300), ("-30s", -30)):
            self._mk_btn(ctrl, lbl, lambda d=delta: self.jump_relative(d), padx=8, pady=2).pack(side="left", padx=1)

        self.pause_btn = self._mk_btn(ctrl, "\u23f8 Pause", self.toggle_pause, padx=9, pady=2, bold=True)
        self.pause_btn.pack(side="left", padx=4)

        for lbl, delta in (("+30s", 30), ("+5m", 300)):
            self._mk_btn(ctrl, lbl, lambda d=delta: self.jump_relative(d), padx=8, pady=2).pack(side="left", padx=1)

        # Speed selector
        tk.Label(ctrl, text="Speed:", bg=BG_BAR, fg=FG_MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(10, 3))
        self.speed_btns = {}
        for sp in (0.5, 1.0, 2.0, 4.0):
            lbl = f"{sp:g}x"
            b = self._mk_btn(ctrl, lbl, lambda s=sp: self.set_pb_speed(s),
                             bg=ACCENT if sp == 1.0 else BG_BTN, padx=6, pady=2)
            b.pack(side="left", padx=1)
            self.speed_btns[sp] = b

        # Exact HH:MM:SS jump
        tk.Label(ctrl, text="At:", bg=BG_BAR, fg=FG_MUTED, font=("Segoe UI", 8)).pack(side="left", padx=(10, 3))
        self.hms_var = tk.StringVar(value="00:00:00")
        hms_ent = ttk.Entry(ctrl, textvariable=self.hms_var, width=9)
        hms_ent.pack(side="left")
        hms_ent.bind("<Return>", lambda e: self.jump_to_typed_time())
        self._mk_btn(ctrl, "Go", self.jump_to_typed_time, padx=8, pady=2).pack(side="left", padx=(3, 8))

        # Go Live button & timeline zoom reset on right
        self.go_live_btn = self._mk_btn(ctrl, "\u25cf Go Live (L)", self.go_live, bg=ACCENT_LIVE, fg="white",
                                        padx=11, pady=2, bold=True)
        self.go_live_btn.pack(side="right")
        self.tl_zoom_btn = self._mk_btn(ctrl, "24h View", self.reset_tl_zoom, padx=8, pady=2)
        self.tl_zoom_btn.pack(side="right", padx=6)
        self.tl_info_lbl = tk.Label(ctrl, text="", bg=BG_BAR, fg=FG_MUTED, font=("Segoe UI", 8))
        self.tl_info_lbl.pack(side="right", padx=6)

        # 24-hour visual timeline canvas
        self.tl_canvas = tk.Canvas(self.pb_panel, height=44, bg="#0b0e14", highlightthickness=1,
                                   highlightbackground="#283044", cursor="hand2")
        self.tl_canvas.pack(side="top", fill="x")
        self.tl_canvas.bind("<Button-1>", self.on_tl_click)
        self.tl_canvas.bind("<Motion>", self.on_tl_hover)
        self.tl_canvas.bind("<Leave>", self.on_tl_leave)
        self.tl_canvas.bind("<MouseWheel>", self.on_tl_wheel)
        self.tl_canvas.bind("<Configure>", lambda e: self.draw_timeline())

    def _bind_keys(self):
        self.app.bind("<Escape>", lambda e: self.on_escape())
        self.app.bind("<F11>", lambda e: self.toggle_fs())
        self.app.bind("<KeyPress-s>", lambda e: self._key_guard(self.snapshot))
        self.app.bind("<KeyPress-S>", lambda e: self._key_guard(self.snapshot))
        self.app.bind("<KeyPress-l>", lambda e: self._key_guard(self.go_live))
        self.app.bind("<KeyPress-L>", lambda e: self._key_guard(self.go_live))
        self.app.bind("<KeyPress-m>", lambda e: self._key_guard(self.toggle_talk))
        self.app.bind("<KeyPress-M>", lambda e: self._key_guard(self.toggle_talk))
        self.app.bind("<KeyPress-z>", lambda e: self._key_guard(self.reset_zoom))
        self.app.bind("<KeyPress-Z>", lambda e: self._key_guard(self.reset_zoom))
        self.app.bind("<space>", lambda e: self._key_guard(self.toggle_pause))
        self.app.bind("<KeyPress-0>", lambda e: self._key_guard(self.to_grid))
        for i in range(min(self.n, 9)):
            self.app.bind(f"<KeyPress-{i + 1}>", lambda e, i=i: self._key_guard(lambda: self.to_single(i)))

    def _key_guard(self, fn):
        w = self.app.focus_get()
        if isinstance(w, (tk.Entry, ttk.Entry, ttk.Combobox)):
            return
        fn()

    # ------------------------------------------------------------------ #
    # Camera Tabs, Quality, & Rename
    # ------------------------------------------------------------------ #
    def _refresh_cam_tabs(self):
        self.tab_all_btn.configure(bg=ACCENT if self.single is None else BG_BTN,
                                   fg="white" if self.single is None else FG_MAIN)
        for i, b in enumerate(self.tab_btns):
            ch = self.sess.channels[i]
            b.configure(text=f"{i + 1} \u2022 {ch['name']}")
            if self.single == i:
                b.configure(bg=ACCENT, fg="white")
            elif self.single is None and self.selected == i:
                b.configure(bg="#1e3a5f", fg="#93c5fd")
            else:
                b.configure(bg=BG_BTN, fg=FG_MAIN)

    def _refresh_quality_btns(self):
        for k, b in self.q_btns.items():
            b.configure(bg=ACCENT if k == self.quality else BG_BTN,
                        fg="white" if k == self.quality else FG_MAIN)

    def _refresh_mode_ui(self):
        if self.mode == "live":
            self.mode_badge.configure(text="\u25cf LIVE", bg=ACCENT_LIVE)
            self.go_live_btn.configure(bg=ACCENT_LIVE, text="\u25cf LIVE")
            self.pause_btn.configure(text="\u23f8 Pause")
        else:
            ts_txt = f"{self.pb_wall:%Y-%m-%d %H:%M:%S}" if self.pb_wall else "PLAYBACK"
            self.mode_badge.configure(text=f"\u23ea {ts_txt}  (Click for Live)", bg=ACCENT_PLAY)
            self.go_live_btn.configure(bg="#059669", text="\u25cf Go Live (L)")
            self.pause_btn.configure(text="\u25b6 Play" if self.pb_paused else "\u23f8 Pause")

    def rename_camera(self, idx: int):
        ch = self.sess.channels[idx]
        new_name = simpledialog.askstring("Rename Camera", f"Display name for Camera {idx + 1}:",
                                          initialvalue=ch["name"], parent=self.app)
        if new_name and new_name.strip():
            ch["name"] = new_name.strip()
            custom = load_cfg().get("camera_names", {})
            custom[str(ch["id"])] = ch["name"]
            save_cfg({"camera_names": custom})
            self.ov_key = None
            self._refresh_cam_tabs()

    def set_quality(self, q: str):
        if q == self.quality:
            return
        self.quality = q
        save_cfg({"quality": q})
        self._refresh_quality_btns()
        if self.mode == "live":
            self.apply_streams()
            self.flash(f"Quality switched to {q.upper()}.")

    def open_encoder_dialog(self):
        QualityDialog(self.app, self.sess, self.selected, on_saved=self._reload_live_streams)

    def _reload_live_streams(self):
        for s in self.streams.values():
            s.stop()
        self.streams.clear()
        self.apply_streams()

    def select_cam(self, idx: int):
        if not (0 <= idx < self.n):
            return
        changed = (self.selected != idx)
        self.selected = idx
        self._refresh_cam_tabs()
        self._rebind_audio_sink()
        if changed:
            if self.talker.active:
                self.talker.start(idx)
            self.load_timeline_segments()

    def to_single(self, idx: int):
        if not (0 <= idx < self.n):
            return
        prev_cam = self.selected
        self.single = idx
        self.selected = idx
        self.reset_zoom()
        self._refresh_cam_tabs()
        if self.mode == "playback":
            if prev_cam != idx:
                self.load_timeline_segments()
                if self.pb_wall:
                    self.seek_playback(self.pb_wall)
        else:
            self.apply_streams()
            if prev_cam != idx:
                if self.talker.active:
                    self.talker.start(idx)
                self.load_timeline_segments()

    def to_grid(self):
        if self.mode == "playback":
            self._stop_playback_only()
            self.mode = "live"
            self._refresh_mode_ui()
        self.single = None
        self.reset_zoom()
        self._refresh_cam_tabs()
        self.apply_streams()

    # ------------------------------------------------------------------ #
    # Stream Management (Live & Recorded Playback)
    # ------------------------------------------------------------------ #
    def _wanted_live_streams(self):
        if self.mode == "playback":
            return set()
        if self.single is None:
            kind = "main" if self.quality == "hd" else "sub"
            return {(i, kind) for i in range(self.n)}
        if self.quality == "sd":
            return {(self.single, "sub")}
        if self.quality == "hd":
            return {(self.single, "main")}
        # Auto: keep sub for instant display while main connects smoothly
        return {(self.single, "sub"), (self.single, "main")}

    def apply_streams(self):
        want = self._wanted_live_streams()
        for k in list(self.streams):
            if k not in want:
                self.streams.pop(k).stop()
        for k in want:
            if k not in self.streams:
                s = MediaStream(self.sess.live_url(*k), pace_file=bool(self.sess.demo))
                s.start()
                self.streams[k] = s
        self._rebind_audio_sink()

    def _rebind_audio_sink(self):
        for s in self.streams.values():
            s.set_audio_sink(None)
        if self.pb_stream is not None:
            self.pb_stream.set_audio_sink(self.audio_out.push if self.audio_out.enabled else None)
            return
        if not self.audio_out.enabled:
            return
        idx = self.single if self.single is not None else self.selected
        target = self.streams.get((idx, "main")) or self.streams.get((idx, "sub"))
        if target is not None:
            target.set_audio_sink(self.audio_out.push)

    def frame_for(self, idx: int):
        if self.mode == "playback" and idx == self.selected and self.pb_stream is not None:
            f, ts, w, h, fps, cur_wall = self.pb_stream.latest()
            if cur_wall is not None:
                self.pb_wall = cur_wall
            if f is not None:
                return f, "", w, h, fps
            st = self.pb_stream.status
            return None, ("Loading recording..." if st == "connecting" else "No recording stream — retrying..."), 0, 0, 0.0

        order = ("sub",) if self.quality == "sd" else ("main", "sub")
        cands = [self.streams[(idx, k)] for k in order if (idx, k) in self.streams]
        now = time.time()
        last = None
        last_meta = (0, 0, 0.0)
        for s in cands:
            f, ts, w, h, fps, _ = s.latest()
            if f is not None:
                if now - ts < STALE_SEC:
                    return f, "", w, h, fps
                if last is None:
                    last, last_meta = f, (w, h, fps)
        st = cands[0].status if cands else "offline"
        msg = "Connecting..." if st == "connecting" and last is None else "No video — retrying..."
        return last, msg, *last_meta

    # ------------------------------------------------------------------ #
    # Audio & Two-Way Mic Controls
    # ------------------------------------------------------------------ #
    def toggle_listen(self):
        want = not self.audio_out.enabled
        try:
            self.audio_out.set_enabled(want)
        except Exception as e:
            self.flash(f"Audio output error: {e}", error=True)
            return
        self.listen_btn.configure(
            text=f"\U0001f50a Listen: {'ON' if want else 'OFF'}",
            bg=ACCENT if want else BG_BTN,
            fg="white" if want else FG_MAIN,
        )
        self._rebind_audio_sink()
        if want:
            ch = self.sess.channels[self.selected]["name"]
            self.flash(f"Listening to {ch} audio.")

    def _on_vol(self, val):
        self.audio_out.volume = float(val) / 100.0

    def toggle_talk(self):
        if self.talker.active:
            self.talker.stop()
            self._on_talk_state(False, 0.0, "Mic off.")
        else:
            self.talker.start(self.selected)

    def _on_talk_state(self, active: bool, level: float, msg: str):
        if not self.winfo_exists():
            return
        self.talk_level = level if active else 0.0
        self.mic_btn.configure(
            text="\U0001f399 TALKING (Mic ON)" if active else "\U0001f399 Mic Talk: OFF",
            bg=ACCENT_TALK if active else BG_BTN,
            fg="white" if active else FG_MAIN,
        )
        w = int(46 * max(0.0, min(1.0, self.talk_level)))
        self.mic_meter.coords(self.mic_bar_id, 0, 0, w, 14)
        if msg:
            self.flash(msg, error=(not active and msg.startswith("Mic:")))

    # ------------------------------------------------------------------ #
    # Recorded History / Timeline & Playback ("أرجع بالسجل اللي ورا")
    # ------------------------------------------------------------------ #
    def shift_date(self, delta_days: int):
        new_d = self.tl_date + timedelta(days=delta_days)
        if new_d > self.sess.nvr_now().date():
            return
        self.tl_date = new_d
        self.date_var.set(f"{new_d:%Y-%m-%d}")
        self.load_timeline_segments()

    def on_date_picked(self):
        txt = self.date_var.get().strip()
        try:
            d = datetime.strptime(txt[:10], "%Y-%m-%d").date()
        except ValueError:
            self.flash("Enter date as YYYY-MM-DD.", error=True)
            return
        self.tl_date = d
        self.load_timeline_segments()

    def load_timeline_segments(self):
        self.tl_token += 1
        tok = self.tl_token
        d = self.tl_date
        cam_idx = self.selected
        cid = self.sess.channels[cam_idx]["id"]
        self.tl_loading = True
        self.tl_info_lbl.configure(text=f"Loading {self.sess.channels[cam_idx]['name']} history...")
        self.draw_timeline()

        if self.sess.demo:
            day_s = datetime.combine(d, dtime(0, 0, 0))
            now_w = self.sess.nvr_now()
            end_cap = min(day_s + timedelta(days=1), now_w) if d == now_w.date() else day_s + timedelta(days=1)
            segs = []
            cur = day_s + timedelta(minutes=20)
            while cur + timedelta(minutes=45) < end_cap:
                e = min(end_cap, cur + timedelta(hours=2, minutes=10))
                segs.append({"start_wall": cur, "end_wall": e, "start_track": cur, "end_track": e,
                             "uri": self.sess.demo, "event": (cur.hour in (9, 18, 22))})
                cur = e + timedelta(minutes=12)
            if d == now_w.date() and end_cap > day_s:
                s0 = max(day_s, end_cap - timedelta(hours=3))
                segs.append({"start_wall": s0, "end_wall": end_cap, "start_track": s0, "end_track": end_cap,
                             "uri": self.sess.demo, "event": False})
            self.tl_segments = segs
            self.tl_loading = False
            self.tl_info_lbl.configure(text=f"{len(segs)} segment(s) (Demo)")
            self.draw_timeline()
            return

        def work():
            day_start_wall = datetime.combine(d, dtime(0, 0, 0))
            day_end_wall = day_start_wall + timedelta(days=1) - timedelta(seconds=1)
            s_trk = self.sess.wall_to_track(day_start_wall)
            e_trk = self.sess.wall_to_track(day_end_wall)
            try:
                raw = self.sess.api.search_recordings(cid, s_trk, e_trk, max_total=500)
                segs = [{
                    "start_track": r["start"],
                    "end_track": r["end"],
                    "start_wall": self.sess.track_to_wall(r["start"]),
                    "end_wall": self.sess.track_to_wall(r["end"]),
                    "uri": r["uri"],
                    "event": r["event"],
                } for r in raw]
                err = ""
            except Exception as ex:
                segs, err = [], str(ex)
            self.after(0, lambda: self._on_timeline_loaded(tok, segs, err))

        threading.Thread(target=work, daemon=True).start()

    def _on_timeline_loaded(self, tok, segs, err):
        if not self.winfo_exists() or tok != self.tl_token:
            return
        self.tl_loading = False
        self.tl_segments = segs
        cname = self.sess.channels[self.selected]["name"]
        if err:
            self.tl_info_lbl.configure(text=f"{cname}: search unavailable")
        elif not segs:
            self.tl_info_lbl.configure(text=f"{cname}: no recordings on {self.tl_date:%Y-%m-%d}")
        else:
            total_h = sum((s["end_wall"] - s["start_wall"]).total_seconds() for s in segs) / 3600.0
            self.tl_info_lbl.configure(text=f"{cname}: {len(segs)} block(s) ({total_h:.1f}h recorded)")
        self.draw_timeline()

    def jump_relative(self, delta_sec: int):
        base = self.pb_wall if (self.mode == "playback" and self.pb_wall) else self.sess.nvr_now()
        target = base + timedelta(seconds=delta_sec)
        now_w = self.sess.nvr_now()
        if target >= now_w - timedelta(seconds=3):
            self.go_live()
            return
        self.seek_playback(target)

    def jump_to_typed_time(self):
        raw = self.hms_var.get().strip()
        parts = raw.split(":")
        try:
            hh = int(parts[0])
            mm = int(parts[1]) if len(parts) > 1 else 0
            ss = int(parts[2]) if len(parts) > 2 else 0
            target = datetime.combine(self.tl_date, dtime(hh, mm, ss))
        except Exception:
            self.flash("Enter time as HH:MM:SS (e.g. 22:30:00).", error=True)
            return
        self.seek_playback(target)

    def seek_playback(self, target_wall: datetime):
        # Ensure single-camera view for clean full-screen playback + timeline sync
        if self.single is None:
            self.single = self.selected
            self._refresh_cam_tabs()

        if target_wall.date() != self.tl_date:
            self.tl_date = target_wall.date()
            self.date_var.set(f"{self.tl_date:%Y-%m-%d}")
            self.load_timeline_segments()

        self.hms_var.set(f"{target_wall:%H:%M:%S}")
        self.mode = "playback"
        self.pb_paused = False
        self.pb_wall = target_wall
        self._refresh_mode_ui()
        self.apply_streams()  # stop live streams while watching playback
        self.audio_out.clear()

        self._stop_playback_only()
        self.pb_req_token += 1
        tok = self.pb_req_token
        cam_idx = self.selected
        cid = self.sess.channels[cam_idx]["id"]

        if self.sess.demo:
            self.pb_stream = MediaStream(
                [self.sess.demo],
                audio_sink=self.audio_out.push if self.audio_out.enabled else None,
                playback=True, start_wall=target_wall, pace_file=True,
            )
            self.pb_stream.set_speed(self.pb_speed)
            self.pb_stream.start()
            self.draw_timeline()
            return

        def resolve_and_start():
            t_trk = self.sess.wall_to_track(target_wall)
            end_trk = t_trk + timedelta(hours=6)
            urls = []
            actual_wall = target_wall
            try:
                matches = self.sess.api.search_recordings(cid, t_trk, end_trk, max_total=5)
            except Exception:
                matches = []
            if matches:
                m0 = matches[0]
                eff_start = max(t_trk, m0["start"])
                actual_wall = self.sess.track_to_wall(eff_start)
                if m0["uri"]:
                    # Try clipped starttime keeping NVR's file block name= & size=, then exact URI fallback
                    urls.append(self.sess.auth_playback_uri(m0["uri"], start_track=eff_start))
                    urls.append(self.sess.auth_playback_uri(m0["uri"]))
                urls.append(self.sess.fallback_playback_url(cid, eff_start, m0["end"]))
            else:
                urls.append(self.sess.fallback_playback_url(cid, t_trk, t_trk + timedelta(hours=2)))
            self.after(0, lambda: self._launch_pb_stream(tok, urls, actual_wall, target_wall, bool(matches)))

        threading.Thread(target=resolve_and_start, daemon=True).start()

    def _launch_pb_stream(self, tok, urls, actual_wall, requested_wall, had_match):
        if not self.winfo_exists() or tok != self.pb_req_token or self.mode != "playback":
            return
        self._stop_playback_only()
        self.pb_wall = actual_wall
        if not had_match:
            self.flash(f"No indexed block found at {requested_wall:%H:%M:%S}; trying direct stream...", error=True)
        elif abs((actual_wall - requested_wall).total_seconds()) > 10:
            self.flash(f"Jumped to nearest recording at {actual_wall:%H:%M:%S}.")

        def on_seg_eof(last_wall):
            nxt = (last_wall or actual_wall) + timedelta(seconds=2)
            self.after(0, lambda: self.winfo_exists() and self.mode == "playback" and self.seek_playback(nxt))

        self.pb_stream = MediaStream(
            urls,
            audio_sink=self.audio_out.push if self.audio_out.enabled else None,
            playback=True, start_wall=actual_wall, on_Segment_eof=on_seg_eof,
        )
        self.pb_stream.set_speed(self.pb_speed)
        self.pb_stream.start()
        self._refresh_mode_ui()
        self.draw_timeline()

    def _stop_playback_only(self):
        s, self.pb_stream = self.pb_stream, None
        if s is not None:
            s.stop()

    def toggle_pause(self):
        if self.mode != "playback" or self.pb_stream is None:
            return
        self.pb_paused = not self.pb_paused
        self.pb_stream.set_paused(self.pb_paused)
        self._refresh_mode_ui()

    def set_pb_speed(self, sp: float):
        self.pb_speed = sp
        for k, b in self.speed_btns.items():
            b.configure(bg=ACCENT if abs(k - sp) < 0.01 else BG_BTN,
                        fg="white" if abs(k - sp) < 0.01 else FG_MAIN)
        if self.pb_stream is not None:
            self.pb_stream.set_speed(sp)

    def go_live(self):
        if self.mode == "live":
            return
        self.pb_req_token += 1
        self._stop_playback_only()
        self.mode = "live"
        self.pb_paused = False
        self.audio_out.clear()
        self._refresh_mode_ui()
        self.apply_streams()
        self.draw_timeline()
        self.flash("Back to LIVE view.")

    # ------------------------------------------------------------------ #
    # Interactive 24-Hour Timeline Drawing & Mouse Events
    # ------------------------------------------------------------------ #
    def _tl_x_to_sec(self, x: float, W: int) -> float:
        pad = 16
        usable = max(1, W - 2 * pad)
        frac = max(0.0, min(1.0, (x - pad) / usable))
        return self.tl_start_sec + frac * self.tl_span_sec

    def _tl_sec_to_x(self, sec: float, W: int) -> float:
        pad = 16
        usable = max(1, W - 2 * pad)
        return pad + ((sec - self.tl_start_sec) / self.tl_span_sec) * usable

    def reset_tl_zoom(self):
        self.tl_span_sec = 86400.0
        self.tl_start_sec = 0.0
        self.tl_zoom_btn.configure(text="24h View")
        self.draw_timeline()

    def on_tl_wheel(self, e):
        W = self.tl_canvas.winfo_width()
        center_sec = self._tl_x_to_sec(e.x, W)
        factor = 0.65 if e.delta > 0 else 1.55
        new_span = max(1800.0, min(86400.0, self.tl_span_sec * factor))
        frac = (center_sec - self.tl_start_sec) / self.tl_span_sec
        new_start = max(0.0, min(86400.0 - new_span, center_sec - frac * new_span))
        self.tl_span_sec, self.tl_start_sec = new_span, new_start
        hrs = new_span / 3600.0
        self.tl_zoom_btn.configure(text=f"{hrs:.0f}h View" if hrs >= 1.5 else f"{int(new_span // 60)}m View")
        self.draw_timeline()

    def on_tl_hover(self, e):
        W = self.tl_canvas.winfo_width()
        self.tl_hover_sec = self._tl_x_to_sec(e.x, W)
        self.draw_timeline()

    def on_tl_leave(self, e):
        self.tl_hover_sec = None
        self.draw_timeline()

    def on_tl_click(self, e):
        W = self.tl_canvas.winfo_width()
        sec = int(max(0, min(86399, round(self._tl_x_to_sec(e.x, W)))))
        target = datetime.combine(self.tl_date, dtime(0, 0, 0)) + timedelta(seconds=sec)
        if target > self.sess.nvr_now():
            self.go_live()
            return
        self.seek_playback(target)

    def draw_timeline(self):
        c = self.tl_canvas
        W, H = c.winfo_width(), c.winfo_height()
        if W < 40:
            return
        c.delete("all")
        pad = 16
        y0, y1 = 18, H - 6
        c.create_rectangle(pad, y0, W - pad, y1, fill="#161b26", outline="#283044")

        day_start = datetime.combine(self.tl_date, dtime(0, 0, 0))
        vis_end = self.tl_start_sec + self.tl_span_sec

        # Recorded blocks
        for seg in self.tl_segments:
            s_sec = (seg["start_wall"] - day_start).total_seconds()
            e_sec = (seg["end_wall"] - day_start).total_seconds()
            if e_sec <= self.tl_start_sec or s_sec >= vis_end:
                continue
            x0 = self._tl_sec_to_x(max(self.tl_start_sec, s_sec), W)
            x1 = max(x0 + 2, self._tl_sec_to_x(min(vis_end, e_sec), W))
            col = "#f59e0b" if seg.get("event") else "#10b981"
            c.create_rectangle(x0, y0 + 1, x1, y1 - 1, fill=col, width=0)

        # Hour / minute ticks
        if self.tl_span_sec > 21600:
            step = 7200  # 2h labels
            minor = 3600
        elif self.tl_span_sec > 5400:
            step = 1800  # 30m labels
            minor = 900
        else:
            step = 600   # 10m labels
            minor = 300

        first_tick = int(self.tl_start_sec // minor) * minor
        t = first_tick
        while t <= int(vis_end) + 1:
            if t >= self.tl_start_sec and t <= 86400:
                x = self._tl_sec_to_x(t, W)
                is_major = (t % step == 0)
                c.create_line(x, y0 - (4 if is_major else 2), x, y0, fill="#64748b" if is_major else "#334155")
                if is_major:
                    hh, rem = divmod(int(t), 3600)
                    mm = rem // 60
                    c.create_text(x, 8, text=f"{hh:02d}:{mm:02d}", fill="#94a3b8", font=("Segoe UI", 8))
            t += minor

        # "Now" marker on today
        now_w = self.sess.nvr_now()
        if now_w.date() == self.tl_date:
            now_sec = (now_w - day_start).total_seconds()
            if self.tl_start_sec <= now_sec <= vis_end:
                nx = self._tl_sec_to_x(now_sec, W)
                c.create_line(nx, y0 - 2, nx, y1 + 2, fill="#22c55e", width=2)

        # Active Playback playhead
        if self.mode == "playback" and self.pb_wall and self.pb_wall.date() == self.tl_date:
            p_sec = (self.pb_wall - day_start).total_seconds()
            if self.tl_start_sec <= p_sec <= vis_end:
                px = self._tl_sec_to_x(p_sec, W)
                c.create_line(px, 2, px, H - 1, fill="#ef4444", width=2)
                c.create_polygon(px - 5, 2, px + 5, 2, px, 9, fill="#ef4444", outline="")

        # Hover time tooltip
        if self.tl_hover_sec is not None:
            hs = int(max(0, min(86399, self.tl_hover_sec)))
            hx = self._tl_sec_to_x(hs, W)
            c.create_line(hx, y0, hx, y1, fill="#e2e8f0", dash=(2, 2))
            hh, rem = divmod(hs, 3600)
            mm, ss = divmod(rem, 60)
            has_rec = any((s["start_wall"] - day_start).total_seconds() <= hs <=
                          (s["end_wall"] - day_start).total_seconds() for s in self.tl_segments)
            lbl = f" {hh:02d}:{mm:02d}:{ss:02d} {'\u25cf REC' if has_rec else ''} "
            tx = max(55, min(W - 55, hx))
            c.create_rectangle(tx - 46, y0 + 3, tx + 46, y1 - 3, fill="#0f172a", outline="#475569")
            c.create_text(tx, (y0 + y1) // 2, text=lbl, fill="#f8fafc", font=("Segoe UI", 8, "bold"))

    # ------------------------------------------------------------------ #
    # Video Rendering Loop & Digital Zoom/Pan
    # ------------------------------------------------------------------ #
    def tick(self):
        if not self.alive:
            return
        try:
            self.render()
            if self.mode == "playback":
                self._refresh_mode_ui()
                self.draw_timeline()
        except tk.TclError:
            return
        self.after(40, self.tick)

    def layout(self, W, H):
        if self.single is None:
            return list(range(self.n)), tile_rects(self.n, W, H)
        return [self.single], [(0, 0, W, H)]

    def render(self):
        W, H = self.canvas.winfo_width(), self.canvas.winfo_height()
        if W < 20 or H < 20:
            return
        idxs, rects = self.layout(W, H)
        if self.buf is None or self.buf.shape[:2] != (H, W):
            self.buf = np.zeros((H, W, 3), np.uint8)
        self.buf[:] = 10
        states = []
        active_meta = None

        for idx, (x, y, w, h) in zip(idxs, rects):
            self.buf[y:y + h, x:x + w] = 22
            frame, state, fw, fh, fps = self.frame_for(idx)
            if idx == self.selected:
                active_meta = (fw, fh, fps)
            if frame is not None:
                z = self.zoom if self.single is not None else 1.0
                fit_into(self.buf, frame, x, y, w, h, zoom=z, pan_x=self.pan_x, pan_y=self.pan_y)
                if state:
                    self.buf[y:y + h, x:x + w] //= 3
                if self.clip_writer is not None and self.clip_cam_idx == idx:
                    self._write_clip_frame(frame)
            if self.single is None and self.n > 1 and idx == self.selected:
                cv2.rectangle(self.buf, (x, y), (x + w - 1, y + h - 1), (235, 99, 37), 2)
            states.append(state)

        im = Image.fromarray(cv2.cvtColor(self.buf, cv2.COLOR_BGR2RGB))
        if self.photo is None or self.photo.width() != W or self.photo.height() != H:
            self.photo = ImageTk.PhotoImage(im)
            self.canvas.itemconfigure(self.img_item, image=self.photo)
        else:
            self.photo.paste(im)

        self.overlays(idxs, rects, states, W, H)
        if active_meta and not getattr(self, "_flash_active", False):
            fw, fh, fps = active_meta
            cname = self.sess.channels[self.selected]["name"]
            res = f"{fw}\u00d7{fh} \u2022 {fps:.0f}fps" if fw else "connecting"
            ztxt = f" \u2022 Zoom {self.zoom:.1f}x" if (self.single is not None and self.zoom > 1.05) else ""
            self.info_lbl.configure(text=f"{cname}  \u2022  {res}{ztxt}  \u2022  {self.sess.host}", fg=FG_MUTED)

    def overlays(self, idxs, rects, states, W, H):
        key = (W, H, self.single, self.selected, round(self.zoom, 1))
        if key != self.ov_key:
            self.ov_key = key
            self.canvas.delete("ov")
            self.ov_status = []
            for idx, (x, y, w, h) in zip(idxs, rects):
                ch = self.sess.channels[idx]
                zbadge = f"  [{self.zoom:.1f}x]" if (self.single is not None and self.zoom > 1.05) else ""
                name = f"{idx + 1}   {ch['name']}{zbadge}"
                for dx, col in ((1, "black"), (0, "white")):
                    self.canvas.create_text(x + 12 + dx, y + 10 + dx, text=name, anchor="nw", fill=col,
                                            font=("Segoe UI", 11, "bold"), tags="ov")
                sh = self.canvas.create_text(x + w // 2 + 1, y + h // 2 + 1, text="", fill="black",
                                             font=("Segoe UI", 13), tags="ov")
                tx = self.canvas.create_text(x + w // 2, y + h // 2, text="", fill="#e5e5e5",
                                             font=("Segoe UI", 13), tags="ov")
                self.ov_status.append([sh, tx, None])
        for item, st in zip(self.ov_status, states):
            if item[2] != st:
                item[2] = st
                self.canvas.itemconfigure(item[0], text=st)
                self.canvas.itemconfigure(item[1], text=st)

    # ------------------------------------------------------------------ #
    # Video Mouse Events (Select, Enlarge, Digital Zoom & Pan)
    # ------------------------------------------------------------------ #
    def tile_at(self, x, y):
        if self.single is not None:
            return self.single
        W, H = self.canvas.winfo_width(), self.canvas.winfo_height()
        for i, (rx, ry, rw, rh) in enumerate(tile_rects(self.n, W, H)):
            if rx <= x < rx + rw and ry <= y < ry + rh:
                return i
        return None

    def on_video_click(self, e):
        if self.single is not None and self.zoom > 1.01:
            self._drag_origin = (e.x, e.y, self.pan_x, self.pan_y)
            return
        i = self.tile_at(e.x, e.y)
        if i is not None:
            self.select_cam(i)

    def on_video_dclick(self, e):
        if self.single is not None:
            self.to_grid()
        else:
            i = self.tile_at(e.x, e.y)
            if i is not None:
                self.to_single(i)

    def on_video_wheel(self, e):
        if self.single is None:
            return
        factor = 1.2 if e.delta > 0 else (1.0 / 1.2)
        self.zoom = max(1.0, min(8.0, self.zoom * factor))
        if self.zoom <= 1.02:
            self.reset_zoom()

    def on_video_drag(self, e):
        if self.single is None or self.zoom <= 1.01 or not self._drag_origin:
            return
        ox, oy, px0, py0 = self._drag_origin
        W = max(1, self.canvas.winfo_width())
        H = max(1, self.canvas.winfo_height())
        self.pan_x = max(0.0, min(1.0, px0 - (e.x - ox) / (W * self.zoom)))
        self.pan_y = max(0.0, min(1.0, py0 - (e.y - oy) / (H * self.zoom)))

    def reset_zoom(self):
        self.zoom, self.pan_x, self.pan_y = 1.0, 0.5, 0.5

    # ------------------------------------------------------------------ #
    # Snapshot (.jpg), Clip Recording (.mp4), Fullscreen, & Cleanup
    # ------------------------------------------------------------------ #
    def snapshot(self):
        idx = self.single if self.single is not None else self.selected
        frame, _, _, _, _ = self.frame_for(idx)
        if frame is None:
            self.flash("No picture to save yet.", error=True)
            return
        os.makedirs(SNAP_DIR, exist_ok=True)
        tag = f"pb_{self.pb_wall:%Y%m%d_%H%M%S}" if (self.mode == "playback" and self.pb_wall) \
            else f"{datetime.now():%Y%m%d_%H%M%S}"
        path = os.path.join(SNAP_DIR, f"cam{idx + 1}_{tag}.jpg")
        ok, enc = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, 95])
        if ok:
            with open(path, "wb") as f:
                f.write(enc.tobytes())
            self.flash(f"Snapshot saved: {path}")

    def toggle_clip(self):
        if self.clip_writer is not None:
            w, p = self.clip_writer, self.clip_path
            self.clip_writer = self.clip_path = self.clip_cam = None
            try:
                w.release()
            except Exception:
                pass
            self.clip_btn.configure(text="\u23fa Record Clip", bg=BG_BTN, fg=FG_MAIN)
            self.flash(f"Video clip saved: {p}")
            return

        idx = self.single if self.single is not None else self.selected
        frame, _, _, _, fps = self.frame_for(idx)
        if frame is None:
            self.flash("Wait for video before recording a clip.", error=True)
            return
        os.makedirs(CLIP_DIR, exist_ok=True)
        path = os.path.join(CLIP_DIR, f"cam{idx + 1}_{datetime.now():%Y%m%d_%H%M%S}.mp4")
        fh, fw = frame.shape[:2]
        writer = cv2.VideoWriter(path, cv2.VideoWriter_fourcc(*"mp4v"), max(10.0, min(fps or 25.0, 30.0)), (fw, fh))
        if not writer.isOpened():
            self.flash("Could not start MP4 recorder.", error=True)
            return
        self.clip_writer, self.clip_path, self.clip_cam = writer, path, ( idx, fw, fh )
        self.clip_btn.configure(text="\u23f9 Stop Clip", bg=ACCENT_TALK, fg="white")
        self.flash(f"Recording clip for {self.sess.channels[idx]['name']}...")

    def _write_clip_frame(self, frame):
        if self.clip_writer is None or not self.clip_cam:
            return
        _, fw, fh = self.clip_cam
        if frame.shape[1] != fw or frame.shape[0] != fh:
            frame = cv2.resize(frame, (fw, fh))
        self.clip_writer.write(frame)

    @property
    def clip_cam_idx(self):
        return self.clip_cam[0] if self.clip_cam else None

    def flash(self, text, error=False):
        self._flash_active = True
        self.info_lbl.configure(text=text, fg="#f87171" if error else "#4ade80")
        tok = time.time()
        self._flash_tok = tok

        def clr():
            if self.winfo_exists() and getattr(self, "_flash_tok", 0) == tok:
                self._flash_active = False

        self.after(4500, clr)

    def on_escape(self):
        if self.single is not None and self.zoom > 1.05:
            self.reset_zoom()
        elif self.single is not None:
            self.to_grid()
        elif self.fullscreen:
            self.toggle_fs()

    def toggle_fs(self):
        self.fullscreen = not self.fullscreen
        self.app.attributes("-fullscreen", self.fullscreen)
        if self.fullscreen:
            self.top1.pack_forget()
            self.top2.pack_forget()
        else:
            self.top1.pack(side="top", fill="x", before=self.canvas)
            self.top2.pack(side="top", fill="x", before=self.canvas)

    def sign_out(self):
        self.app.show_login(auto=False)

    def close(self):
        self.alive = False
        if self.clip_writer is not None:
            try:
                self.clip_writer.release()
            except Exception:
                pass
            self.clip_writer = None
        self.talker.stop()
        self.audio_out.close()
        self._stop_playback_only()
        for s in self.streams.values():
            s.stop()
        self.streams.clear()
        for seq in ["<Escape>", "<F11>", "<KeyPress-s>", "<KeyPress-S>", "<KeyPress-l>", "<KeyPress-L>",
                    "<KeyPress-m>", "<KeyPress-M>", "<KeyPress-z>", "<KeyPress-Z>", "<space>", "<KeyPress-0>"] + \
                   [f"<KeyPress-{i + 1}>" for i in range(min(self.n, 9))]:
            self.app.unbind(seq)
        if self.fullscreen:
            self.app.attributes("-fullscreen", False)


# --------------------------------------------------------------------------- #
# Root Application Window
# --------------------------------------------------------------------------- #
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP)
        ico = os.path.join(os.path.dirname(os.path.abspath(__file__)), "hik_viewer.ico")
        if os.path.exists(ico):
            try:
                self.iconbitmap(ico)
            except Exception:
                pass
        self.configure(bg="#f3f3f3")
        try:
            ttk.Style(self).theme_use("vista")
        except tk.TclError:
            pass
        self.view = None
        self.protocol("WM_DELETE_WINDOW", self.quit_app)

    def _swap(self, frame):
        if self.view is not None:
            if isinstance(self.view, ViewerFrame):
                self.view.close()
            self.unbind("<Return>")
            self.view.destroy()
        self.view = frame
        frame.pack(fill="both", expand=True)

    def show_login(self, auto=True):
        self.configure(bg="#f3f3f3")
        self._swap(LoginFrame(self, auto=auto))
        self.geometry("")
        self.minsize(0, 0)
        self.resizable(False, False)

    def show_viewer(self, sess):
        self.configure(bg=BG_DARK)
        self.resizable(True, True)
        self._swap(ViewerFrame(self, sess))
        self.minsize(920, 560)
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w, h = min(1460, int(sw * 0.88)), min(900, int(sh * 0.88))
        self.geometry(f"{w}x{h}+{(sw - w) // 2}+{max(0, (sh - h) // 3)}")

    def quit_app(self):
        if isinstance(self.view, ViewerFrame):
            self.view.close()
        self.destroy()
        os._exit(0)


def main():
    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass
    app = App()
    if len(sys.argv) >= 3 and sys.argv[1] == "--demo":
        chans = [{"id": i, "name": f"Camera {i}", "ip": "", "port": 80} for i in range(1, 5)]
        app.show_viewer(Session("192.168.1.100", 80, 554, "", "", chans, "DEMO-NVR", demo=sys.argv[2]))
    else:
        app.show_login()
    app.mainloop()


if __name__ == "__main__":
    try:
        main()
    except Exception as _exc:
        import traceback
        try:
            os.makedirs(CFG_DIR, exist_ok=True)
            with open(os.path.join(CFG_DIR, "error.log"), "a", encoding="utf-8") as _ef:
                _ef.write(f"\n--- {datetime.now():%Y-%m-%d %H:%M:%S} ---\n{traceback.format_exc()}")
            messagebox.showerror(APP, f"Startup error:\n{_exc}")
        except Exception:
            pass
        raise
