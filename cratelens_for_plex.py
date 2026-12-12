#!/usr/bin/env python3
"""CrateLens for Plex: window + local web interface (statistics, library, playlists).
Requires only Python 3 (no pip install). Double-click or run:  python cratelens_for_plex.py

An unofficial, community-made tool. Not affiliated with, endorsed by or sponsored by Plex Inc.
"Plex" and "Plexamp" are trademarks of Plex Inc.

SPDX-License-Identifier: MIT
Copyright (c) 2026 VibeCoder - licensed under the MIT License (see LICENSE)
"""
import base64, bisect, hashlib, marshal, types, ipaddress, heapq, itertools, json, os, queue, random, re, shutil, subprocess, unicodedata, secrets, sys, threading, time, webbrowser, urllib.request, urllib.parse, urllib.error
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox

HOME = Path.home()
DEFAULT_EXCL = []


def _app_dir():
    return Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent


DATA_DIRNAME = "Music_Manager_Data"


def _data_dir():
    app = _app_dir()
    if getattr(sys, "frozen", False) and (app / "_internal").is_dir():      # Exe als Ordner (PyInstaller --onedir): ein vorhandener Datenordner im uebergeordneten Ordner (frueher neben der einzelnen Exe) wird weiterverwendet
        d0 = app.parent / DATA_DIRNAME
        if d0.is_dir() and not (app / DATA_DIRNAME).is_dir():
            try:
                probe = d0 / ".schreibtest"; probe.write_text("x"); probe.unlink()
                return d0
            except Exception:
                pass
    for base in (app, HOME):          # bevorzugt: Ordner neben der Exe/dem Skript
        d = base / DATA_DIRNAME
        try:
            d.mkdir(exist_ok=True)
            probe = d / ".schreibtest"; probe.write_text("x"); probe.unlink()
            return d
        except Exception:
            continue
    raise RuntimeError("No writable folder found.")


DATA = _data_dir()
CFG = DATA / "einstellungen.json"
OUT_JSON = DATA / "historie.json"
OUT_LIB = DATA / "bibliothek.json"
SETTINGS = DATA / "ausblendungen.json"
PREFS = DATA / "ansicht.json"        # Ansichts-Einstellungen (z. B. Sortierung der Bibliothek); der Browser-Speicher haelt wegen des wechselnden Ports nicht ueber einen Neustart
PL_ORDER = DATA / "playlist_reihenfolge.json"
RAT_FILE = DATA / "bewertungen.json"
DEL_FILE = DATA / "geloeschte_wiedergaben.json"
BACKUP_DIR = DATA / "Sicherungen"
YIR_DIR = DATA / "Rueckblick"        # Jahr im Rueckblick: je Kalenderjahr eine dauerhaft gespeicherte Datei (Archivdaten, bleibt bei "Alles komplett neu laden" erhalten)
CID_FILE = DATA / "geraete_id.txt"


def yir_now():
    """Heutiges Datum (YYYY-MM-DD); fuer Tests per Umgebungsvariable CRATELENS_FAKE_NOW verstellbar."""
    v = os.environ.get("CRATELENS_FAKE_NOW", "").strip()
    if re.match(r"^\d{4}-\d{2}-\d{2}$", v):
        return v
    return datetime.now().date().isoformat()


def yir_index():
    out = {}
    try:
        for f in sorted(YIR_DIR.glob("*.json")):
            if not f.stem.isdigit():
                continue
            try:
                d = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                continue
            if isinstance(d, dict):
                out[f.stem] = {"none": bool(d.get("none")), "final": bool(d.get("final")), "stand": d.get("stand"), "plays": int((d.get("kpi") or {}).get("plays") or 0)}
    except Exception:
        pass
    return out


def yir_get(year):
    try:
        return json.loads((YIR_DIR / f"{int(year)}.json").read_text(encoding="utf-8"))
    except Exception:
        return None


def yir_save(year, data):
    year = int(year)
    if not 1900 <= year <= 2200 or not isinstance(data, dict):
        raise ValueError("Ungueltiges Jahr oder Daten")
    YIR_DIR.mkdir(parents=True, exist_ok=True)
    data["year"] = year
    tmp = YIR_DIR / f"{year}.json.tmp"
    tmp.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, YIR_DIR / f"{year}.json")


def _migrate_old():
    """Alte Dateien aus dem Benutzerordner einmalig in den neuen Datenordner kopieren."""
    import shutil
    for old, new in [(HOME / ".plex_musik_gui.json", CFG), (HOME / "Plex_Musik_Historie.json", OUT_JSON),
                     (HOME / "Plex_Musik_Bibliothek.json", OUT_LIB), (HOME / ".plex_musik_settings.json", SETTINGS)]:
        try:
            if old.exists() and not new.exists():
                shutil.copy2(old, new)
        except Exception:
            pass
    try:
        ob = HOME / "Plex_Musik_Backups"
        if ob.exists() and not BACKUP_DIR.exists():
            shutil.copytree(ob, BACKUP_DIR)
    except Exception:
        pass


_migrate_old()


def _client_id():
    try:
        v = CID_FILE.read_text().strip()
        if v:
            return v
    except Exception:
        pass
    v = "cratelens-" + secrets.token_hex(8)
    try:
        CID_FILE.write_text(v)
    except Exception:
        pass
    return v


CLIENT_ID = _client_id()


# ---------------- Token-Verschluesselung (Windows DPAPI) ----------------
def _dpapi(data, encrypt):
    import ctypes
    from ctypes import wintypes

    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

    crypt32, kernel32 = ctypes.windll.crypt32, ctypes.windll.kernel32
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    buf = ctypes.create_string_buffer(data, len(data))
    inb = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_char)))
    out = BLOB()
    if encrypt:
        ok = crypt32.CryptProtectData(ctypes.byref(inb), "CrateLens Token", None, None, None, 0, ctypes.byref(out))
    else:
        ok = crypt32.CryptUnprotectData(ctypes.byref(inb), None, None, None, None, 0, ctypes.byref(out))
    if not ok:
        raise ctypes.WinError()
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        kernel32.LocalFree(ctypes.cast(out.pbData, ctypes.c_void_p))


def dpapi_encrypt(data):
    return _dpapi(data, True)


def dpapi_decrypt(data):
    return _dpapi(data, False)


def cfg_to_disk(url, token, remember, library):
    """Gibt (Dict fuer die Einstellungsdatei, Warnhinweis oder None) zurueck."""
    cfg = {"url": url, "remember": True, "library": library}
    warn = None
    if token:
        if sys.platform == "win32":
            try:
                cfg["token_enc"] = base64.b64encode(dpapi_encrypt(token.encode("utf-8"))).decode("ascii")
            except Exception:
                warn = "The token could not be encrypted and is therefore not saved."
        else:
            cfg["token"] = token      # ausserhalb von Windows: Klartext
    return cfg, warn


def cfg_from_disk(cfg):
    """Gibt (Token, Warnhinweis oder None) zurueck."""
    if cfg.get("token_enc"):
        try:
            return dpapi_decrypt(base64.b64decode(cfg["token_enc"])).decode("utf-8"), None
        except Exception:
            return "", "The saved token cannot be decrypted here (different Windows user or computer?). Please sign in again."
    return cfg.get("token", ""), None


TV_BASE = "https://plex.tv"
AUTH_BASE = "https://app.plex.tv"
PAGE = 500

TEMPLATE = r'''<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CrateLens for Plex</title>
<link rel="icon" type="image/svg+xml" href="data:image/svg+xml,%3Csvg xmlns=%22http://www.w3.org/2000/svg%22 viewBox=%220 0 64 64%22%3E%3Crect width=%2264%22 height=%2264%22 rx=%2214%22 fill=%22%231f2328%22/%3E%3Ccircle cx=%2232%22 cy=%2232%22 r=%2222%22 fill=%22%232f3540%22/%3E%3Ccircle cx=%2232%22 cy=%2232%22 r=%227%22 fill=%22%23c9648d%22/%3E%3Ccircle cx=%2232%22 cy=%2232%22 r=%222%22 fill=%22%231f2328%22/%3E%3Cpath d=%22M32 14a18 18 0 0 1 18 18%22 fill=%22none%22 stroke=%22%23c9648d%22 stroke-width=%224%22 stroke-linecap=%22round%22/%3E%3C/svg%3E">
<style>
  :root{--bg:#161615;--card:#201c1f;--ink:#ece9e2;--mute:#9a968c;--line:#38303a;--acc:#c0638a;--bar:#4a2c3a;--danger:#f87171;color-scheme:dark}
  :root[data-theme=light]{--bg:#f6f5f2;--card:#fff;--ink:#1d1d1b;--mute:#76736c;--line:#e4dde1;--acc:#a63d68;--bar:#ecd3df;--danger:#b91c1c;color-scheme:light}
  *{box-sizing:border-box}
  body{margin:0;background-color:#070508;background-image:radial-gradient(900px 700px at 4% 1%,rgba(236,64,140,.42),transparent 62%),radial-gradient(800px 900px at 100% 6%,rgba(110,30,150,.40),transparent 62%),radial-gradient(900px 800px at 104% 38%,rgba(190,30,110,.34),transparent 62%),radial-gradient(800px 900px at -4% 55%,rgba(130,16,60,.42),transparent 62%),radial-gradient(1100px 800px at 60% 102%,rgba(236,64,140,.34),transparent 62%),linear-gradient(170deg,#040304 0%,#1a0914 35%,#07050a 62%,#1d0a1a 100%);background-attachment:fixed;min-height:100vh;color:var(--ink);font:14px/1.4 system-ui,-apple-system,Segoe UI,sans-serif}
  :root[data-theme=light] body{background-color:#fff;background-image:radial-gradient(900px 700px at 4% 1%,rgba(244,130,176,.50),transparent 62%),radial-gradient(800px 900px at 100% 6%,rgba(214,186,245,.50),transparent 62%),radial-gradient(900px 800px at 104% 38%,rgba(248,160,196,.45),transparent 62%),radial-gradient(800px 900px at -4% 55%,rgba(255,200,180,.45),transparent 62%),radial-gradient(1100px 800px at 60% 102%,rgba(244,130,176,.42),transparent 62%),linear-gradient(170deg,#fff 0%,#fdeef4 35%,#fff 62%,#fbe6f0 100%)}
  :root{--ttl:linear-gradient(90deg,#fff,#f3b3cf 55%,#e57aa6)}   /* Verlauf des Namens: dieselben Farben wie im JPG-Export (YIR_THEME.title) */
  :root[data-theme=light]{--ttl:linear-gradient(90deg,#7d1f4a,#c0306f)}
  h1 .bn{background-image:var(--ttl);-webkit-background-clip:text;background-clip:text;color:transparent;font-weight:700;letter-spacing:.3px}
  #themebtn,#procbtn{font-size:12px;padding:2px 8px;margin:0;line-height:1.3}
  #procbtn{position:relative;opacity:.55;padding:2px 7px}
  #procbtn.on{opacity:1;border-color:var(--acc)}
  #procbtn.on .pico{display:inline-block;animation:pspin 1.6s linear infinite}
  #procbtn .pcnt{margin-left:4px;font-size:11px;color:var(--acc);font-weight:700}
  @keyframes pspin{to{transform:rotate(360deg)}}
  .yirgrid{display:flex;flex-wrap:wrap;gap:12px;justify-content:center}
  #yirsec>h3{text-align:center}
  .yirt{width:112px;height:112px;border-radius:14px;display:flex;align-items:center;justify-content:center;text-decoration:none;color:#fff;font-size:26px;font-weight:700;font-style:italic;letter-spacing:.5px;background:linear-gradient(135deg,#7d1f4a,#c0306f 55%,#2a0d1c);border:1px solid rgba(192,99,138,.5);box-shadow:0 2px 10px rgba(0,0,0,.25)}
  .yirt:hover{filter:brightness(1.12);border-color:var(--acc)}
  #yir{padding:12px 24px 32px}
  header{padding:18px 24px 6px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:8px}
  h1{font-size:20px;margin:0;display:flex;align-items:center;gap:10px}
  h1 .logo{flex:none;border-radius:7px;box-shadow:0 0 0 1px var(--line,#3a4049)}
  .tabs{display:flex;gap:6px}
  .hbtns{display:flex;gap:6px;align-items:center;flex-wrap:wrap}
  .hbgrid{display:flex;flex-direction:column;gap:3px;align-items:flex-start}
  .hbrow{display:flex;gap:6px;align-items:center;flex-wrap:nowrap}
  .hbgrid button{margin:0;font-size:12px;padding:2px 8px}
  .hbgrid #procbtn{padding:2px 7px}
  .hbgrid label{justify-self:start;margin:0;line-height:1.2}
  .hbgrid input{margin:0 3px 0 0;vertical-align:middle}
  h1.home{cursor:pointer;user-select:none}
  h1 .ver{font-size:12px;font-weight:500;color:var(--mute);align-self:flex-end;margin-bottom:3px;margin-left:-4px}
  details.colhelp{margin-top:14px;border:1px solid var(--line);border-radius:10px;padding:8px 14px;background:var(--card)}
  details.colhelp summary{cursor:pointer;font-weight:600;font-size:13px}
  details.colhelp ul ul{margin:2px 0 2px 18px;list-style:circle}
  button.cpy{padding:1px 6px;margin-left:4px;vertical-align:middle;line-height:1}
  button.cpy svg{width:14px;height:14px;display:block}
  .hcact{padding:0 8px 4px}
  a.yfix{display:inline-block;margin-left:10px;padding:2px 8px;border-radius:5px;background:#e91e8c;color:#fff;font-size:11px;font-weight:700;letter-spacing:.4px;text-transform:uppercase;vertical-align:middle;text-decoration:none}
  a.yfix:hover{background:#ff3da6;color:#fff}
  #homebody:not(.showytip) a.yfix{display:none}
  details.colhelp h4{margin:12px 0 4px;font-size:13px}
  details.colhelp p,details.colhelp li{font-size:13px;line-height:1.5;color:var(--ink)} details.colhelp ol,details.colhelp ul{margin:4px 0 4px 20px;padding:0;display:block} details.colhelp ol{list-style:decimal} details.colhelp ul{list-style:disc} details.colhelp li{display:list-item!important;overflow:visible;list-style:inherit;margin:3px 0;padding:0;border:0;gap:0}
  .tabs button{padding:6px 14px;cursor:pointer}
  .tabs button.on{background:var(--acc);border-color:var(--acc);color:#fff}
  main{display:grid;grid-template-columns:290px 1fr;gap:16px;padding:12px 24px 32px}
  @media(max-width:900px){main{grid-template-columns:1fr}}
  .card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
  aside .card{margin-bottom:12px}
  label{display:block;font-size:12px;color:var(--mute);margin:12px 0 4px}
  input,select,button{font:inherit;color:inherit;background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:5px 8px}
  input[type=date],input[type=number],input[type=text],select,input[type=search]{width:100%}
  /* Dunkles Design: die beiden grossen Suchfelder (Startseite, Bibliothek) heben sich mit einem Verlauf von tiefem Schwarz zu mattem Pink staerker ab */
  :root:not([data-theme=light]) #hsearch,:root:not([data-theme=light]) #lq{background:linear-gradient(100deg,#070607 0%,#1f1018 40%,#5c2742 78%,#8a3d62 100%);border:1px solid #9a4a70;color:#f6ecf1;box-shadow:0 0 0 1px rgba(192,99,138,.22),0 3px 14px rgba(192,99,138,.20)}
  :root:not([data-theme=light]) #lib .plbar select,:root:not([data-theme=light]) #lib .plbar input[type=number],:root:not([data-theme=light]) #lrev{background:linear-gradient(100deg,#070607 0%,#26121b 50%,#6a2d4b 100%);border:1px solid #8a3d62;color:#f6ecf1;box-shadow:0 0 0 1px rgba(192,99,138,.18)}
  :root:not([data-theme=light]) #lib .plbar select option{background:#1d1a1c;color:#f6ecf1}
  :root:not([data-theme=light]) #lib .plbar input[type=number]::placeholder{color:#d9b7c7;opacity:.8}
  :root:not([data-theme=light]) #lib .plbar select:focus,:root:not([data-theme=light]) #lib .plbar input[type=number]:focus,:root:not([data-theme=light]) #lrev:focus-visible{outline:none;border-color:#e07aa6;box-shadow:0 0 0 2px rgba(224,122,166,.30)}
  :root:not([data-theme=light]) #lrev.on{background:linear-gradient(100deg,#2a1420,#8a3d62);border-color:#e07aa6}
  :root:not([data-theme=light]) #hsearch::placeholder,:root:not([data-theme=light]) #lq::placeholder{color:#d9b7c7;opacity:.85}
  :root:not([data-theme=light]) #hsearch:focus,:root:not([data-theme=light]) #lq:focus{outline:none;border-color:#e07aa6;box-shadow:0 0 0 2px rgba(224,122,166,.35),0 3px 16px rgba(192,99,138,.30)}
  button{cursor:pointer}
  button:hover{border-color:var(--acc)}
  button.danger{color:var(--danger)}
  button.primary{background:var(--acc);border-color:var(--acc);color:#fff}
  button:disabled{opacity:.4;cursor:default}
  .row{display:flex;gap:8px}
  .presets{display:flex;flex-wrap:wrap;gap:4px;margin-top:6px}
  .presets button{padding:3px 8px;font-size:12px}
  #genres{max-height:230px;overflow-y:scroll;overscroll-behavior:contain;border:1px solid var(--line);border-radius:6px;margin-top:6px;padding:4px;scrollbar-width:thin;scrollbar-color:var(--accent,#c9648d) var(--line)}
  #genres::-webkit-scrollbar{width:10px}
  #genres::-webkit-scrollbar-track{background:var(--line);border-radius:5px}
  #genres::-webkit-scrollbar-thumb{background:var(--accent,#c9648d);border-radius:5px}
  #genres label{display:flex;gap:6px;margin:0;padding:2px 4px;color:var(--ink);font-size:13px;align-items:center}
  #genres label span.n{margin-left:auto;color:var(--mute);font-size:12px}
  .kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin-bottom:16px}
  .kpi b{display:block;font-size:22px}
  .kpi span{color:var(--mute);font-size:12px}
  .lists{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px}
  h2{font-size:14px;margin:0 0 10px}
  ol{list-style:none;margin:0;padding:0}
  li{position:relative;display:flex;gap:8px;padding:5px 6px;border-radius:4px;overflow:hidden;align-items:baseline}
  li .fill{position:absolute;left:0;top:0;bottom:0;background:var(--bar);z-index:0;opacity:.7}
  li>*{position:relative;z-index:1}
  li img.cov{margin:0 8px 0 4px;position:relative;z-index:1}
  li .rk{color:var(--mute);width:22px;text-align:right;flex:none;font-variant-numeric:tabular-nums}
  li .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  li .nm small{color:var(--mute);margin-left:6px}
  li .ct{font-weight:600;font-variant-numeric:tabular-nums;white-space:nowrap}
  .charts{display:grid;grid-template-columns:repeat(auto-fit,minmax(300px,1fr));gap:16px;margin-top:16px}
  .tl{display:flex;align-items:flex-end;gap:2px;height:120px}
  .tl div{flex:1;background:var(--acc);min-width:2px;border-radius:2px 2px 0 0;opacity:.85}
  .tl div:hover{opacity:1}
  .axis{display:flex;justify-content:space-between;color:var(--mute);font-size:11px;margin-top:4px}
  .heat{display:grid;grid-template-columns:28px repeat(24,1fr);gap:2px;font-size:10px;color:var(--mute)}
  .heat .c{height:18px;border-radius:2px;background:var(--acc)}
  .heat .h{text-align:center}
  #drop{margin:40px auto;max-width:520px;text-align:center;padding:40px;border:2px dashed var(--line);border-radius:12px;color:var(--mute)}
  .hint{color:var(--mute);font-size:12px}
  .empty{color:var(--mute);padding:8px}
  .plbar{display:flex;gap:6px;margin:0 0 10px;flex-wrap:wrap;align-items:center}
  .abtns{display:flex;flex-direction:column;gap:6px;align-items:flex-start;width:max-content;max-width:100%}
  .abrow{display:flex;gap:6px;flex-wrap:wrap;align-items:center}
  .ahd{align-items:flex-start;gap:26px}
  .ainf{flex:1 1 240px;min-width:0;display:flex;flex-direction:column;align-items:flex-start;gap:2px}
  .ainf h2{margin:2px 0 0;font-size:22px;line-height:1.2}
  .ainf .aimg{margin:0 0 8px}
  .aright{flex:0 0 auto;display:flex;flex-direction:column;align-items:flex-end;min-height:300px;min-width:0;max-width:100%}
  .aright.two{min-height:470px}
  .aright .abtns{margin-top:auto;margin-bottom:30px;align-items:flex-end}
  .aright.two .abtns{margin-bottom:0}
  .aright .abrow{justify-content:flex-end}
  .apwrap{align-self:flex-start}
  .aphead{font-size:15px;font-weight:600;text-transform:uppercase;letter-spacing:.05em;color:var(--mute);margin:0 0 8px}
  .apart{display:flex;flex-wrap:wrap;gap:6px}
  .apart[hidden],.apwrap[hidden]{display:none}
  .aptl,.aptl:hover{border-bottom:0!important;background:none!important}
  .aptl{display:flex;flex-direction:column;align-items:center;text-align:center;text-decoration:none;flex:none}
  .aptl .apim,.ainf .aimg{display:block;line-height:0;overflow:hidden;border-radius:50%}
  .aptl .apn{font-size:13px;margin-top:6px;line-height:1.25;max-height:2.5em;overflow:hidden;overflow-wrap:anywhere}
  .apart .apmore{padding:0;border-radius:50%;line-height:1.2;font-size:30px;box-sizing:border-box;flex:none}
  @media(min-width:1300px){.aright{width:618px}}
  @media(max-width:1299px){.aright{flex:0 0 100%;align-items:flex-start;min-height:0}.aright.two{min-height:0}.aright .abtns,.aright.two .abtns{margin:0;align-items:flex-start}.aright .abrow{justify-content:flex-start}.apwrap{order:-1;margin-bottom:14px}}
  .plbar input[type=text]{flex:1;min-width:120px;width:auto}
  .plbar input[type=number]{width:70px}
  /* Playlists */
  #pl,#col{display:grid;grid-template-columns:420px 1fr;gap:16px;padding:12px 24px 32px;align-items:start}
  /* Auswahlliste links: volle Bildschirmhoehe (Abstand zum oberen Rand setzt fitLists() als --plt; der Player unten wird beruecksichtigt) */
  #pl > .card:first-child,#col > .card:first-child{position:sticky;top:12px;display:flex;flex-direction:column;height:calc(100vh - var(--plt,100px) - 16px - var(--ph,0px))}
  body:has(#player:not([hidden])){--ph:64px}
  @media(max-width:900px){#pl,#col{grid-template-columns:1fr} #pl > .card:first-child,#col > .card:first-child{position:static;height:auto} .pllist{max-height:50vh}}
  .pllist{flex:1;min-height:0;overflow:auto}
  .colh{font-size:11px;text-transform:uppercase;letter-spacing:.05em;color:var(--mute);padding:12px 10px 4px;font-weight:600}
  .pli{padding:8px 10px;border-radius:6px;cursor:pointer;display:flex;gap:8px;justify-content:space-between;align-items:baseline}
  .pli:hover{background:var(--bg)}
  .pli.on{background:var(--bar)}
  .pli.dtop{box-shadow:inset 0 2px 0 var(--acc)}
  .pli.dbot{box-shadow:inset 0 -2px 0 var(--acc)}
  .pli.dragging{opacity:.4}
  .pli small{color:var(--mute);white-space:nowrap}
  table{width:100%;border-collapse:collapse}
  td,th{padding:5px 6px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
  th{font-size:12px;color:var(--mute);font-weight:500}
  td.act{white-space:nowrap;text-align:right}
  td.act button{padding:1px 7px}
  button.kbtn{min-width:28px;text-align:center;padding:1px 6px;font-size:12px;line-height:1.3;opacity:.85}
  .hsec .xr{display:none}
  .hsec.exp .xr{display:table-row}
  a.smore,a.smore2{display:inline-block;margin-top:6px;cursor:pointer;color:var(--acc);font-size:12.5px;padding:4px 2px}
  .res{max-height:220px;overflow:auto;border:1px solid var(--line);border-radius:6px;margin-top:6px}
  .res div{display:flex;justify-content:space-between;gap:8px;padding:4px 8px;border-bottom:1px solid var(--line)}
  .chips{display:flex;flex-wrap:wrap;gap:6px;margin:8px 0}
  table.altab th:nth-child(n+3),table.altab td:nth-child(n+3){width:1%;white-space:nowrap;text-align:right}
  table.altab td.act{white-space:nowrap}
  table.altab th:first-child,table.altab td:first-child{width:1%;white-space:nowrap;padding-right:18px}
  #exchips .exh{margin-top:10px;padding:3px 8px;border-radius:6px;background:rgba(128,128,128,.18);font-size:12px;font-weight:600;color:var(--ink)}
  #exchips .chips{margin:6px 0 4px 2px}
  #exchips .chip{background:var(--card);border:1px solid var(--line)}
  .chip{background:var(--bar);border-radius:12px;padding:2px 10px;font-size:12px;cursor:pointer}
  #note{position:fixed;right:14px;bottom:14px;background:color-mix(in srgb,var(--ink) 80%,transparent);color:var(--bg);padding:5px 10px;border-radius:6px;font-size:12px;opacity:0;transition:opacity .25s;pointer-events:none;max-width:300px;z-index:9}
  #note.show{opacity:1}
  button.hide{padding:0 6px;border:none;background:transparent;opacity:.25;font-size:12px;line-height:1.4}
  li:hover button.hide{opacity:1;color:var(--danger)}
  button.play{padding:0 6px;border:none;background:transparent;opacity:.55;font-size:12px}
  button.play:hover,li:hover button.play{opacity:1;color:var(--acc)}
  button.hist{padding:0 6px;border:none;background:transparent;opacity:.55;font-size:13px}
  button.hist:hover,li:hover button.hist,tr:hover button.hist{opacity:1;color:var(--acc)}
  #player{--card:#000;--bg:#000;--ink:#f2f0ea;--mute:#a39f95;--line:#2c2c2a;color-scheme:dark;color:var(--ink);position:fixed;left:0;right:0;bottom:0;background:#000;border-top:1px solid var(--line);padding:8px 16px;display:flex;gap:10px;align-items:center;z-index:8}
  #player .pinfo{min-width:140px;max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  #player audio{flex:1;min-width:200px;height:34px}
  body.hasplayer{padding-bottom:64px}
  body.hasplayer #note{bottom:72px}
  #qpanel{position:fixed;right:14px;bottom:58px;width:min(680px,94vw);max-height:55vh;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 24px rgba(0,0,0,.25);padding:8px;z-index:10;font-size:13px}
  #qpanel .qh{display:flex;justify-content:space-between;align-items:center;padding:2px 4px 6px;font-weight:600}
  #qpanel .qr{display:flex;align-items:center;gap:6px;padding:4px;border-radius:6px}
  #qpanel .qr:hover{background:var(--bar)}
  #qpanel .qr.cur{background:color-mix(in srgb,var(--acc) 12%,transparent)}
  #qpanel .qr .qt{flex:1;min-width:0;display:flex;gap:8px;align-items:baseline;white-space:nowrap}
  #qpanel .qr .qt .qn{flex:1 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis}
  #qpanel .qr .qt .qa{flex:0 1 auto;max-width:45%;min-width:6em;overflow:hidden;text-overflow:ellipsis}
  #qpanel .qr .stars{font-size:13px;flex:0 0 auto}
  #p-stars .stars{font-size:14px}
  #qpanel .qr button{padding:0 6px;border:0;background:none;cursor:pointer;color:var(--mute)}
  #qpanel .qr button:hover{color:var(--acc)}
  #qpanel .qr.dragover{box-shadow:0 -2px 0 var(--acc)}
  img.cov[data-src*="/img/album/"],img.cov[data-src*="/img/artist/"],img.cov[data-src*="/img/q/"]{cursor:pointer}
  .cov{object-fit:cover;border-radius:4px;background:var(--bar);flex:none;display:block}
  .cov.round{border-radius:50%}
  .spin{display:inline-block;width:11px;height:11px;border:2px solid currentColor;border-right-color:transparent;border-radius:50%;animation:spin .7s linear infinite;vertical-align:-1px}
  @keyframes spin{to{transform:rotate(360deg)}}
  .imgspin{position:absolute;z-index:70;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.5);pointer-events:none}
  .imgspin i{width:min(50%,34px);aspect-ratio:1;border:3px solid rgba(255,255,255,.4);border-top-color:#fff;border-radius:50%;animation:spin .7s linear infinite}
  #vl{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:50}
  #vl[hidden]{display:none}
  #vl .box{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:16px 18px;width:min(1100px,96vw);max-height:88vh;overflow:auto;box-shadow:0 8px 30px rgba(0,0,0,.3)}
  #aimgw img.cov{border-radius:50%;object-fit:cover;box-shadow:0 0 0 2px var(--card),0 0 0 5px #000,0 6px 18px rgba(0,0,0,.28);transition:transform .15s,box-shadow .15s}
  #aimgw.fb img.cov{box-shadow:0 0 0 2px var(--card),0 0 0 5px #8b0000,0 6px 18px rgba(0,0,0,.28)}
  #aimgw:hover img.cov{transform:scale(1.04);box-shadow:0 0 0 3px var(--card),0 0 0 5px var(--accent,#c9648d),0 8px 22px rgba(0,0,0,.35)}
  #aimgw{margin:8px 14px 8px 8px}
  .aback{margin:0 0 8px}
  .ahead{display:flex;flex-wrap:wrap;align-items:center;gap:18px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 22px}
  .ahead .ainfo{flex:1 1 320px;min-width:0}
  .ameta{display:flex;flex-wrap:wrap;gap:6px 18px;margin-top:8px;font-size:13px}
  .alat{flex:0 1 440px;min-width:300px;border:1px solid var(--line);border-radius:10px;padding:10px 12px}
  .alatb{display:flex;gap:12px;align-items:center;text-decoration:none;color:inherit}
  .alatb:hover b{text-decoration:underline}
  .alatb span{display:flex;flex-direction:column;gap:2px;font-size:14px}
  .alatb small{font-size:12px;opacity:.7}
  #aid{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:60}
  #aid .box{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:16px 18px;width:min(640px,94vw);max-height:84vh;overflow:auto;box-shadow:0 8px 30px rgba(0,0,0,.3)}
  #aid .grid{display:grid;grid-template-columns:repeat(auto-fill,110px);gap:10px;margin:6px 0 12px}
  #aid .grid button.cand{padding:0;border:2px solid transparent;border-radius:8px;background:none;cursor:pointer}
  #aid .grid button.cand img{width:106px;height:106px;object-fit:cover;border-radius:6px;display:block}
  #aid .grid button.cand.sel{border-color:var(--accent,#c9648d)}
  #aid h4{margin:8px 0 2px;font-size:13px}
  #pcm:not([data-nodrag]) .box h3,#histdlg .box h3,#aliasdlg .box h3,#appdlg .box h3,#grpdlg .box h3,#partdlg .box h3,#mrgdlg .box h3,#rpdlg .box h3,#procdlg .box h3,#cdlg .box h3,#mixdlg .box h3,#xdlg .box h3,#discdlg .box h3,#pmdlg .box h3{cursor:move;touch-action:none;user-select:none}
  #pcm{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:61}
  #pcm .box{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:16px 18px;width:min(620px,94vw);max-height:88vh;overflow:auto;box-shadow:0 8px 30px rgba(0,0,0,.3)}
  #pcm h4{margin:12px 0 4px;font-size:13px}
  #pcm input[type=text],#pcm textarea{width:100%;box-sizing:border-box;font:inherit;font-size:14px;padding:6px 10px}
  #discdlg table{width:100%;border-collapse:collapse;font-size:13px}
  #discdlg td,#discdlg th{padding:5px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle}
  #discdlg th{font-weight:600}
  #discdlg .dtd{color:#e0a000}
  #pmdlg table{width:100%;border-collapse:collapse;font-size:13px}
  #pmdlg td,#pmdlg th{padding:5px 8px;text-align:left;border-bottom:1px solid var(--line);vertical-align:middle}
  #pmdlg th{font-weight:600}
  #discdlg .dnew{background:#e91e8c;color:#fff;border-radius:5px;padding:1px 6px;font-size:11px;font-weight:700;margin-left:6px}
  #discdlg .dbar{height:8px;border-radius:5px;background:rgba(128,128,128,.25);overflow:hidden}
  #discdlg .dbar i{display:block;height:100%;background:var(--acc)}
  #discdlg .chips button.on,#pcm .chips button.on{background:color-mix(in srgb,var(--acc) 35%,transparent);border-color:var(--acc)}
  #pcm table.imt{width:100%;border-collapse:collapse;font-size:13px}
  #pcm table.imt th{text-align:left;font-weight:600;padding:4px 6px;border-bottom:1px solid var(--line)}
  #pcm table.imt td{padding:4px 6px;border-bottom:1px solid var(--line);max-width:280px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  #pcm pre.imraw{margin:0;font:12px Consolas,monospace;background:rgba(0,0,0,.25);padding:8px 10px;border-radius:6px;line-height:1.5;overflow:auto;max-height:130px}
  #pcm .imok{color:#7ccf8e}#pcm .immb{color:#e8c25a}#pcm .imno{color:#f07a7a}
  #pcm .imf button.on{border-color:var(--accent,#c8608f)}
  #pcm textarea{min-height:64px;resize:vertical;background:var(--bg);color:inherit;border:1px solid var(--line);border-radius:6px}
  #pcm .row{display:flex;gap:10px;align-items:center;flex-wrap:wrap}
  #pcm img.pcov{width:96px;height:96px;object-fit:cover;border-radius:8px;background:var(--bar)}
  #pcm .grid{display:grid;grid-template-columns:repeat(auto-fill,86px);gap:8px;margin:6px 0}
  #pcm .grid button.cand{padding:0;border:2px solid transparent;border-radius:8px;background:none}
  #pcm .grid button.cand img{width:82px;height:82px;object-fit:cover;border-radius:6px;display:block}
  #pcm .grid button.cand.sel{border-color:var(--acc)}
  #pcm .rules{margin:4px 0;padding:8px 10px;border:1px solid var(--line);border-radius:8px;font-size:13px;line-height:1.6}
  #pcm .rules .in{padding-left:18px}
  #pcm .warn{margin-top:10px;padding:10px 12px;border:1px solid var(--danger,#c0392b);border-radius:8px;font-size:13px}
  a.btn{display:inline-block;padding:5px 12px;border:1px solid var(--line);border-radius:8px;background:var(--card);color:var(--ink);text-decoration:none;font-size:14px;cursor:pointer}
  a.btn:hover{background:var(--bar)}
  #cdlg .box{width:min(640px,94vw)}
  #xdlg label.xo{display:flex;gap:10px;align-items:flex-start;padding:10px;margin:8px 0;border:1px solid var(--line);border-radius:8px;cursor:pointer}
  #xdlg label.xo:has(input:checked){border-color:#ff6fae}
  #mixdlg .gl{max-height:42vh;overflow:auto;border:1px solid var(--line);border-radius:8px;padding:4px 8px;margin:6px 0}
  #mixdlg .gl label{display:flex;gap:8px;align-items:center;padding:3px 0;cursor:pointer}
  .mixt{position:relative;display:flex;flex-direction:column;justify-content:flex-end;aspect-ratio:1/1;border-radius:10px;padding:10px;cursor:pointer;color:#fff;overflow:hidden;box-shadow:0 2px 10px rgba(0,0,0,.28);transition:transform .15s,box-shadow .15s;user-select:none}
  .mixt:hover{transform:translateY(-2px);box-shadow:0 6px 16px rgba(0,0,0,.35)}
  .mixt .mi{position:absolute;top:8px;left:11px;font-size:clamp(22px,3.2vw,40px);line-height:1;text-shadow:0 2px 6px rgba(0,0,0,.3)}
  .mixt .mn{font-weight:800;font-size:clamp(11px,1.35vw,17px);line-height:1.12;text-shadow:0 1px 4px rgba(0,0,0,.35)}
  .mixt .mp{position:absolute;right:9px;top:9px;font-size:clamp(11px,1.4vw,16px);opacity:.95;text-shadow:0 1px 3px rgba(0,0,0,.45)}
  .mixt{--hl:rgba(236,64,140,.62);--sp:#fff;--bg1:#07040a;--bg2:#3d0f27;--bg3:#c0306f;--tx:#fff;background:radial-gradient(circle at 80% 0%,var(--hl) 0,transparent 46%),linear-gradient(160deg,var(--bg1),var(--bg2) 58%,var(--bg3))}
  :root[data-theme=light] .mixt{--hl:rgba(255,255,255,.78);--bg1:#fbc3da;--bg2:#ec6fa3;--bg3:#b3235f;box-shadow:0 2px 10px rgba(179,35,95,.28)}
  .mixt.m-Morgen{background-image:radial-gradient(circle at 82% 0%,var(--hl) 0,transparent 46%),linear-gradient(160deg,var(--bg1),var(--bg2) 58%,var(--bg3))}
  .mixt.m-Mittag{background-image:radial-gradient(circle at 50% -8%,var(--hl) 0,transparent 52%),linear-gradient(170deg,var(--bg1),var(--bg2) 62%,var(--bg3))}
  .mixt.m-Nachmittag{background-image:radial-gradient(circle at 12% 104%,var(--hl) 0,transparent 56%),linear-gradient(150deg,var(--bg1),var(--bg2) 58%,var(--bg3))}
  .mixt.m-Abend{background-image:radial-gradient(circle at 50% 112%,var(--hl) 0,transparent 58%),linear-gradient(180deg,var(--bg1),var(--bg2) 55%,var(--bg3))}
  .mixt.m-Nacht{background-image:radial-gradient(circle at 82% 14%,var(--sp) 0,var(--sp) 3%,transparent 4%),radial-gradient(circle at 30% 30%,var(--sp) 0,transparent 1.5%),radial-gradient(circle at 60% 55%,var(--sp) 0,transparent 1.2%),linear-gradient(160deg,var(--bg1),var(--bg2) 62%,var(--bg3))}
  .mixt.m-sp{background-image:radial-gradient(circle at 88% 10%,var(--hl) 0,transparent 42%),radial-gradient(circle at 12% 92%,var(--hl) 0,transparent 30%),linear-gradient(155deg,var(--bg1),var(--bg2) 58%,var(--bg3))}
  .mixt.m-su{background-image:radial-gradient(circle at 78% 6%,var(--sp) 0,var(--hl) 12%,transparent 42%),linear-gradient(160deg,var(--bg1),var(--bg2) 55%,var(--bg3))}
  .mixt.m-au{background-image:radial-gradient(circle at 15% 100%,var(--hl) 0,transparent 52%),radial-gradient(circle at 90% 20%,var(--hl) 0,transparent 26%),linear-gradient(150deg,var(--bg1),var(--bg2) 58%,var(--bg3))}
  .mixt.m-wi{background-image:radial-gradient(circle at 20% 20%,var(--sp) 0,transparent 1.6%),radial-gradient(circle at 70% 35%,var(--sp) 0,transparent 1.4%),radial-gradient(circle at 45% 70%,var(--sp) 0,transparent 1.8%),radial-gradient(circle at 80% 85%,var(--hl) 0,transparent 40%),linear-gradient(160deg,var(--bg1),var(--bg2) 62%,var(--bg3))}
  #homebody .hsec h3 .shuf{font-size:13px;font-style:normal;margin-left:8px;padding:1px 7px;vertical-align:middle;opacity:.7;cursor:pointer}
  #homebody .hsec h3 .shuf:hover{opacity:1}
  #mixdlg .nums{display:flex;gap:14px;flex-wrap:wrap;margin:10px 0 2px}
  #mixdlg .nums label{display:flex;flex-direction:column;gap:3px;font-size:13px}
  #mixdlg .nums input{width:110px}
  #p-sleep{margin-left:auto}
  #p-sleep.on{color:#ff6fae;border-color:#ff6fae}
  #sleeppanel{position:fixed;right:14px;bottom:58px;width:250px;background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;box-shadow:0 6px 24px rgba(0,0,0,.35);padding:10px;z-index:11;font-size:13px}
  #sleeppanel .sg{display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin:8px 0}
  #sleeppanel button{cursor:pointer}
  #sleeppanel button.sel{border-color:#ff6fae;color:#ff6fae}
  #sleeppanel label{display:flex;gap:8px;align-items:center;margin-top:8px;cursor:pointer}
  /* Now Playing: Vollbild fuer den laufenden Titel (Klick auf das Cover in der Playerleiste) */
  #np{--card:#201c1f;--ink:#ece9e2;--mute:#9a968c;--line:#38303a;--bar:#2a2128;color-scheme:dark;color:var(--ink);position:fixed;left:0;right:0;top:0;bottom:64px;z-index:7;overflow:auto;padding:44px 48px 18px;display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1fr);gap:40px;background:radial-gradient(900px 700px at 4% 1%,color-mix(in srgb,var(--acc) 30%,transparent),transparent 62%),radial-gradient(900px 800px at 100% 100%,color-mix(in srgb,var(--acc) 22%,transparent),transparent 62%),#131012;font-size:15px}
  #np[hidden]{display:none}
  #np #np-x{position:absolute;right:22px;top:6px;background:rgba(0,0,0,.35);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 12px;cursor:pointer}
  #np #np-mini{position:absolute;right:150px;top:6px;border-color:#9a4a70;background:rgba(192,99,138,.25)}
  #np .npl{display:flex;flex-direction:column;min-width:0;min-height:0}
  #np .nptop{display:flex;gap:24px;align-items:flex-start;--s:min(400px,38vh)}
  #np .npcv{flex:0 0 var(--s);width:var(--s);height:var(--s);position:relative}
  #np .npcv img.cov{width:100%!important;height:100%!important;object-fit:cover;display:block}
  #np .npcv .npsq{width:100%;height:100%;border-radius:10px;overflow:hidden;box-shadow:0 18px 50px rgba(0,0,0,.55)}
  #np .npd{width:100%;height:100%;border-radius:50%;position:relative;background:radial-gradient(circle at 28% 22%,color-mix(in srgb,var(--acc) 34%,transparent),transparent 58%),radial-gradient(circle,#2a1322 0,#200d19 100%);box-shadow:0 18px 50px rgba(0,0,0,.6),0 0 46px color-mix(in srgb,var(--acc) 28%,transparent)}
  #np .npd:before{content:"";position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 20deg,transparent 0 10%,rgba(255,160,205,.26) 17%,transparent 27% 58%,rgba(255,160,205,.18) 68%,transparent 78%)}
  #np .npd .npl2{position:absolute;left:25%;top:25%;width:50%;height:50%;border-radius:50%;overflow:hidden;border:3px solid #0a0a0a}
  #np .npd .nph{position:absolute;left:50%;top:50%;width:14px;height:14px;margin:-7px 0 0 -7px;border-radius:50%;background:#0b0b0b;z-index:2}
  #np .npd.vspin{animation:npspin 8s linear infinite}
  #np .npd.paused{animation-play-state:paused}
  @keyframes npspin{to{transform:rotate(360deg)}}
  #np .npar{flex:1;min-width:0}
  #np .nplb{font-size:13px;letter-spacing:.06em;text-transform:uppercase;color:var(--mute);margin:0 0 8px}
  #np .npp{display:flex;flex-direction:column;gap:10px}
  #np .npp a{display:flex;align-items:center;gap:12px;text-decoration:none;color:inherit;cursor:pointer}
  #np .npp img.cov{width:52px!important;height:52px!important;flex:0 0 52px}
  #np .npp b{font-weight:600;display:block}
  #np .npp small{color:var(--mute);font-size:12px}
  #np .npinfo{padding-top:18px}
  #np h1{margin:0;font-size:34px;letter-spacing:.2px;overflow-wrap:anywhere}
  #np .npinfo a{color:var(--ink);cursor:pointer}
  #np .npinfo .npa{font-size:19px;text-decoration:underline;display:inline-block;margin-top:6px}
  #np #np-st .stars{font-size:24px;letter-spacing:3px;margin-top:8px}
  #np .npinfo .npm{color:var(--mute);margin-top:4px}
  #np button,#np .npbtn{background:rgba(20,14,18,.7);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:7px 13px;font-size:14px;cursor:pointer}
  #np button.on{background:var(--acc);border-color:var(--acc);color:#fff}
  #np .npsw{display:flex;align-items:center;gap:8px;color:var(--mute);font-size:14px;margin-top:10px;cursor:pointer}
  #np .npsl{margin-top:auto;padding-top:14px}
  #np .npsl .row{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:6px}
  #np .npsl .st{display:flex;flex-wrap:wrap;gap:6px 16px;align-items:center;margin-top:4px;color:var(--mute)}
  #np .npsl .st .act{color:#f3b3cf}
  #np .npsl label{display:flex;gap:6px;align-items:center;cursor:pointer}
  #np .npq{background:rgba(24,18,22,.82);border:1px solid var(--line);border-radius:12px;padding:16px;display:flex;flex-direction:column;min-height:0;min-width:0;height:min(750px,100%)}
  #np .npq .qhd{display:flex;justify-content:space-between}
  #np .npq .sr{display:flex;gap:8px;align-items:center;margin-bottom:6px}
  #np .npq input[type=search]{flex:1;min-width:0;background:linear-gradient(100deg,#070607 0%,#1f1018 40%,#5c2742 78%,#8a3d62 100%);border:1px solid #9a4a70;border-radius:8px;padding:9px 12px;color:#f6ecf1}
  #np .seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden;font-size:13px}
  #np .seg button{border:0;border-radius:0;padding:8px 11px}
  #np .npres{background:#1a1318;border:1px solid #9a4a70;border-radius:8px;margin:0 0 8px;overflow:auto;max-height:42%;flex:0 0 auto}
  #np .npres[hidden]{display:none}
  #np .nplist{overflow:auto;flex:1;min-height:0}
  #np .qrow{display:flex;align-items:center;gap:10px;padding:7px 4px;border-bottom:1px solid #2a2128}
  #np .qrow.cur{background:color-mix(in srgb,var(--acc) 18%,transparent);border-radius:6px;color:#f3b3cf}
  #np .qrow.dragover{box-shadow:0 -2px 0 var(--acc)}
  #np .qrow .qc{width:46px;height:46px;flex:0 0 46px;border-radius:5px;overflow:hidden;background:#2a2128}
  #np .qrow .qc img.cov{width:46px!important;height:46px!important}
  #np .qrow .qt{flex:1;min-width:0;cursor:pointer}
  #np .qrow .qt b{font-weight:500;display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #np .qrow .qt small{color:var(--mute);display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
  #np .qrow .qd{color:var(--mute);font-size:13px;width:38px;text-align:right}
  #np .qrow .g{color:#6c6068;cursor:grab}
  #np .qrow .qx{padding:0 6px;border:0;background:none;color:var(--mute)}
  #np .npq .ft{display:flex;justify-content:space-between;align-items:center;margin-top:8px}
  @media(max-width:1000px){#np{grid-template-columns:1fr;padding:44px 16px 18px}#np .nptop{--s:min(300px,34vh)}#np .npq{height:auto;min-height:420px}}
  @keyframes crshake{0%,100%{margin-left:0}25%{margin-left:-6px}75%{margin-left:6px}}
  .box.shake{animation:crshake .25s 1}
  #histdlg,#aliasdlg,#appdlg,#grpdlg,#partdlg,#mrgdlg,#rpdlg,#procdlg,#cdlg,#mixdlg,#xdlg,#discdlg,#pmdlg{position:fixed;inset:0;background:rgba(0,0,0,.45);display:flex;align-items:center;justify-content:center;z-index:50}
  #aliasdlg .box,#histdlg .box,#appdlg .box,#grpdlg .box,#partdlg .box,#mrgdlg .box,#rpdlg .box,#procdlg .box,#cdlg .box,#mixdlg .box,#xdlg .box,#discdlg .box,#pmdlg .box{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:10px;padding:16px 18px;width:min(520px,92vw);max-height:80vh;overflow:auto;box-shadow:0 8px 30px rgba(0,0,0,.3)}
  #aliasdlg .hrow,#histdlg .hrow,#appdlg .hrow,#grpdlg .hrow,#mrgdlg .hrow,#cdlg .hrow,#mixdlg .hrow{display:flex;gap:10px;align-items:center;padding:5px 0;border-bottom:1px solid var(--line)}
  #aliasdlg .hrow span,#histdlg .hrow span,#appdlg .hrow span,#grpdlg .hrow span,#mrgdlg .hrow span,#cdlg .hrow span{flex:1}
  #appdlg .hrow.hid .t{opacity:.5;text-decoration:line-through}
  #appdlg b.t,#grpdlg b.t{font-weight:400}
  #appdlg .hrow input[type=checkbox],#grpdlg .hrow input[type=checkbox]{width:auto}
  #vl-body tr.vl-dup td{background:rgba(166,61,104,.16)}
  #vl-body.vl-only tr:not(.vl-dup){display:none}
  #vl-dupf.on{background:var(--accent,#c9648d);color:#fff}
  a.np,a.lnk.np,#homebody a.np{color:#e91e8c !important}
  .gtog{display:inline-flex;gap:6px;align-items:center;margin:0 0 0 14px;font-size:12px;color:var(--ink);cursor:pointer;vertical-align:middle}
  .gtog input{width:auto}
  #grpdlg .grp{border:1px solid var(--line);border-radius:8px;padding:6px 10px;margin:8px 0}
  #grpdlg .grp .gh{display:flex;gap:10px;align-items:center}
  .yrb{padding:0 8px;font-size:11px;font-weight:600;margin-left:8px;vertical-align:middle;cursor:pointer}
  .yrb.on{background:var(--acc);border-color:var(--acc);color:#fff}
  .stars{display:inline-block;font-size:15px;line-height:1;cursor:pointer;white-space:nowrap;user-select:none;color:transparent;
         background:linear-gradient(90deg,#c9648d var(--p,0%),var(--bar,#555) var(--p,0%));-webkit-background-clip:text;background-clip:text}
  table.reltab{table-layout:fixed;width:100%}
  table.reltab td,table.reltab th{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .hplgrid{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:12px}
  .hpl{display:flex;gap:10px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:8px 10px;cursor:pointer;min-width:0}
  .hpl:hover{border-color:var(--acc)}
  .hpl b{font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;display:block}
  .hpl small{opacity:.7}
  input.pos{width:62px;padding:2px 4px;text-align:right}
  #homebody.hideempty .hsec.isempty{display:none}
  .hsec{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px 16px 14px;margin:0 0 16px;box-shadow:0 1px 3px rgba(0,0,0,.06)}
  #lib:has(#lartist:not([hidden])) > .card > .plbar{display:none}
  #lib:has(#lartist:not([hidden])) > .card{background:none;border:0;box-shadow:none;padding:0}
  .hsec>h3{margin:2px 0 10px;font-size:15px}
  #homebody .hsec h3,#lartist .hsec h3{font-size:19px;font-weight:700;font-style:italic;letter-spacing:.2px}
  #homebody .hsec h3 a,#lartist .hsec h3 a{font:inherit}
  #lartist .relhead{font-size:15px;font-weight:700;font-style:italic}
  button.sc{padding:2px 6px}
  .hsec .topbox h3{margin:2px 0 6px}
  .hgrid{display:grid;grid-template-columns:repeat(8,minmax(0,1fr));gap:14px}
  .hgrid .simc{min-width:0}
  .hgrid.hg10{grid-template-columns:repeat(10,minmax(0,1fr));gap:10px}
  #partdlg .pg{display:flex;flex-wrap:wrap;gap:16px 8px;margin-top:14px}
  #partdlg .pg a{width:130px;display:flex;flex-direction:column;align-items:center;text-align:center;text-decoration:none;color:inherit}
  #partdlg .pg .apim{display:block;line-height:0;overflow:hidden;border-radius:50%}
  #partdlg .pg .apn{font-size:13px;margin-top:6px;line-height:1.25;overflow-wrap:anywhere}
  .hrow2{display:flex;gap:12px;overflow-x:auto;padding-bottom:6px}
  .hrow2 .simc{flex:0 0 130px;width:130px}
  @media(max-width:900px){.hplgrid{grid-template-columns:repeat(2,minmax(0,1fr))}}
  .simgrid{display:grid;grid-template-columns:repeat(10,minmax(0,1fr));gap:10px}
  @media(max-width:1000px){.simgrid{grid-template-columns:repeat(5,minmax(0,1fr))}}
  #busy{position:fixed;inset:0;z-index:80;display:flex;align-items:center;justify-content:center;background:rgba(0,0,0,.14);-webkit-backdrop-filter:blur(5px);backdrop-filter:blur(5px);animation:bfade .12s ease-out}
  #busy[hidden]{display:none}
  #busy .bbox{background:var(--card);color:var(--ink);border:1px solid var(--line);border-radius:14px;padding:14px 22px;box-shadow:0 8px 28px rgba(0,0,0,.3);display:flex;gap:12px;align-items:center;max-width:min(440px,90vw);font-size:14px;opacity:0;animation:bfade .25s ease-out .45s forwards}
  #busy .bbox i{flex:none;width:18px;height:18px;border:3px solid var(--line);border-top-color:var(--accent,#c9648d);border-radius:50%;animation:spin .8s linear infinite}
  #busy .bbox small{display:block;margin-top:3px;font-size:12px;opacity:.75}
  @keyframes bfade{from{opacity:0}to{opacity:1}}
  #ltable{transition:filter .12s,opacity .12s}
  #ltable.ldg{filter:blur(2px);opacity:.75}
  .simc .cov{width:100%!important;height:auto!important;aspect-ratio:1/1}
  .simc{position:relative}
  .simc .tplay{position:absolute;top:6px;right:6px;width:30px;height:30px;padding:0;border-radius:50%;border:0;background:rgba(0,0,0,.62);color:#fff;font-size:13px;line-height:30px;cursor:pointer;opacity:0;transition:opacity .15s}
  .simc:hover .tplay,.simc .tplay:focus{opacity:1}
  .simc .tplay:hover{background:var(--acc,#c9648d)}
  .pli button.play,.hpl button.play{flex:none}
  .simt{margin-top:6px;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  .sims{font-size:12px;opacity:.7;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
  a.lnk{color:var(--ink);text-decoration:none;border-bottom:1px dotted var(--mute)}
  a.lnk:hover{color:var(--acc)}
  #menu,#simmenu{position:fixed;z-index:90;background:var(--card);border:1px solid var(--line);border-radius:8px;box-shadow:0 6px 20px rgba(0,0,0,.25);min-width:230px;max-height:60vh;overflow:auto;padding:4px}
  #simmenu{z-index:89}
  #menu div,#simmenu div{padding:6px 10px;cursor:pointer;border-radius:4px;display:flex;justify-content:space-between;gap:12px}
  #menu div:hover,#simmenu div:hover{background:var(--bar)}
  .topbox{display:grid;grid-template-columns:1fr 1fr;gap:16px;background:color-mix(in srgb,var(--acc) 8%,transparent);border:1px solid color-mix(in srgb,var(--acc) 25%,transparent);border-radius:10px;padding:4px 14px 12px;margin:12px 0 4px}
  .topbox>div{min-width:0;overflow-x:auto}
  @media(max-width:1100px){.topbox{grid-template-columns:1fr}}
  .relhead{margin:22px 0 2px;padding-top:10px;border-top:2px solid var(--line);font-size:13px;color:var(--mute);text-transform:uppercase;letter-spacing:.06em}
  #lartist .relhead{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
  .vtog{display:inline-flex;font-style:normal;font-weight:400;letter-spacing:0;text-transform:none}
  .vtog button{padding:2px 12px;font-size:12px;border-radius:0}
  .vtog button:first-child{border-radius:6px 0 0 6px}
  .vtog button:last-child{border-radius:0 6px 6px 0;margin-left:-1px}
  .vtog button.on{background:var(--acc);border-color:var(--acc);color:#fff}
  button.pen,button.pen:hover{background:none;border:0;color:var(--mute);padding:0 4px;margin-left:4px;vertical-align:-2px;line-height:1}
  button.pen svg{display:block}
  button.fsing{font-size:11px;font-weight:400;padding:1px 8px;margin-left:8px;vertical-align:2px}
  #lartist .hsec.slim{padding:5px 16px;box-shadow:none;background:none}
  #lartist .hsec.slim h3{margin:0;font-size:14px;font-weight:500;font-style:normal;color:var(--mute);letter-spacing:0}
  .arel2{display:grid;grid-template-columns:1fr 1fr;gap:16px;align-items:start;margin-top:16px}
  .arel2>.hsec{margin:0;min-width:0}
  .arel2>.hsec.simart{grid-column:1}
  .arel2>.hsec.collab{grid-column:2}
  @media(max-width:1000px){.arel2{grid-template-columns:1fr}.arel2>.hsec.simart,.arel2>.hsec.collab{grid-column:1}}
  .rg5{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}
  .rg5 .simc{min-width:0}
  .rg5 .simt,.rg5 .sims{text-align:center}
  tr.dragover td{border-top:2px solid var(--acc)}
  tr[draggable=true]{cursor:grab}
  button.on{border-color:var(--acc);color:var(--acc)}
  [hidden]{display:none!important}
</style>
</head>
<body>
<header>
  <h1 id="brand" class="home" title="Go to home page"><svg class="logo" viewBox="0 0 64 64" width="30" height="30" aria-hidden="true"><rect width="64" height="64" rx="14" fill="#1f2328"/><circle cx="32" cy="32" r="22" fill="#2f3540"/><circle cx="32" cy="32" r="7" fill="#c9648d"/><circle cx="32" cy="32" r="2" fill="#1f2328"/><path d="M32 14a18 18 0 0 1 18 18" fill="none" stroke="#c9648d" stroke-width="4" stroke-linecap="round"/></svg><span class="bn">CrateLens for Plex</span><small class="ver" title="Version">v2.0.0</small></h1>
  <div class="tabs" id="tabs" hidden>
    <button id="tab-home">Home</button>
    <button id="tab-lib">Library</button>
    <button id="tab-ana" class="on">Statistics</button>
    <button id="tab-pl">Playlists</button>
    <button id="tab-col">Collections</button>
  </div>
  <div class="hbtns"><span class="hint" id="lupmsg"></span><div class="hbgrid">
    <div class="hbrow"><button id="themebtn" title="Switch theme"><span id="themeico">☀</span> Light/Dark</button><label class="hint" id="cwlbl" hidden title="If music is still playing or a task is running in the background (e.g. an update or transfer), closing or reloading this window has to be confirmed" style="font-size:12px;cursor:pointer;white-space:nowrap"><input type="checkbox" id="closewarn"> Warn before closing</label><button id="procbtn" title="Show running background processes" aria-label="Running background processes"><span class="pico">⚙</span><span class="pcnt" id="proccnt" hidden>0</span></button></div>
    <div class="hbrow"><button id="lupd" hidden title="Starts a scan of the music library in Plex, then reads new tracks, albums and artists into this app">↻ Update</button><button id="syncchk" title="Re-reads the current artist images and covers from Plex and checks the last 60 days of the Plex history for missing plays">↻ Images/history</button><button id="relpush" hidden title="Transfers the album types assigned by hand that are not yet in Plex to Plex (the album's format and subformat; the music files stay untouched). This takes a while: to avoid overloading the Plex server, only one album is transferred every 120 seconds (the pause can be set after the click).">⇪ Album types (0)</button></div>
  </div></div>
</header>

<div id="drop" hidden>
  <p><b>Load plex_history.json</b></p>
  <p>Drag a file here or select it (export with <code>plex_export.py</code>).</p>
  <input type="file" id="file" accept=".json">
</div>
<div id="nodata" class="card" style="margin:24px" hidden>No plays saved yet. In the program window, click “Load new plays and tracks” or “Reload everything”.</div>

<main id="app" hidden>
<aside>
  <div class="card" id="toolcard">
    <h2>History &amp; maintenance</h2>
    <div class="presets" style="margin-top:0"><button id="vlbtn" title="View, filter and delete all individual plays">History …</button> <button id="featbtn" title="“A &amp; B – Title” and “A – Title (feat. B)”: transfer the plays of the older entry to the newer one">Transfer plays …</button> <button id="aliasbtn" title="Transfer the plays of an old (deleted/renamed) track to the new track">Assign tracks …</button> <button id="dupbtn" title="Artists in Plex whose name matches exactly in the artist tag: ignore or merge in Plex">Artist duplicates …</button></div>
    <div class="hint" id="xferst" hidden style="margin-top:8px"></div>
  </div>
  <div class="card">
    <label style="margin-top:0">Analyze by</label>
    <select id="metric"><option value="n">Number of plays</option><option value="ms">Listening time</option></select>

    <label>Period</label>
    <div class="row"><input type="date" id="from"><input type="date" id="to"></div>
    <div class="presets" id="presets"></div>

    <label>Release year of the album</label>
    <div class="row"><input type="number" id="yfrom" placeholder="from"><input type="number" id="yto" placeholder="to"></div>
    <div class="presets" id="decades"></div>
    <label style="display:flex;gap:6px;align-items:center;margin-top:8px"><input type="checkbox" id="noyear" style="width:auto"> Include albums without a year</label>
    <div class="hint" id="ynote"></div>
    <label style="display:flex;gap:6px;align-items:center;margin-top:8px" title="Hides plays of tracks that are no longer in your Plex library (deleted or replaced)"><input type="checkbox" id="hidemiss" style="width:auto" checked> Hide tracks no longer in the library</label>
    <div class="hint" id="missnote"></div>

    <label>Genre (multiple allowed)</label>
    <input type="search" id="gsearch" placeholder="Search genre …">
    <div id="genres"></div>
    <div class="presets"><button id="gclear">Clear selection</button></div>

    <label id="userlabel">User</label>
    <select id="user"></select>

    <label>Length of the rankings</label>
    <select id="topn"><option>10</option><option selected>25</option><option>50</option><option>100</option></select>
  </div>
  <div class="card">
    <h2>Hidden</h2>
    <div id="exchips"></div>
    <div class="row" style="margin-top:8px"><input type="text" id="exin" list="artistlist" placeholder="Add artists …"><button id="exadd">+</button></div>
    <select id="exmode" style="margin-top:6px"><option value="list">only from the artist ranking</option><option value="all">hide all plays</option></select>
    <datalist id="artistlist"></datalist>
    <div class="hint" style="margin-top:6px">The ✕ in the artist list hides the entry there only (plays are still counted in tracks, albums, genres and key figures). Album, track and “all plays” hide all plays from every analysis and export. Library and playlists still show everything.</div>
  </div>
  <div class="card">
    <h2>Export (CSV for Excel/R/SPSS)</h2>
    <select id="exp"><option value="art">Artists</option><option value="trk">Tracks</option><option value="alb">Albums</option><option value="raw">Individual plays</option></select>
    <div class="presets"><button id="expgo">Save as CSV</button></div>
    <div class="hint" style="margin-top:6px">Exports the complete filtered list (not just the top selection).</div>
  </div>
</aside>

<section>
  <div class="kpis" id="kpis"></div>
  <div class="hint" id="dnote" style="margin:-6px 0 10px" hidden></div>
  <div class="lists">
    <div class="card"><h2>Artists</h2><ol id="l-artist"></ol></div>
    <div class="card"><h2>Albums <label class="gtog" id="sgrpw" hidden title="Combine releases with the same title that differ only by additions such as Deluxe Edition or Re-Issue into one entry (not for singles)"><input type="checkbox" id="sgrp"> Group albums</label></h2><ol id="l-album"></ol></div>
    <div class="card"><h2>Tracks</h2>
      <div class="plbar" id="plsave" hidden>
        <input type="text" id="plName" placeholder="Playlist name">
        <input type="number" id="plN" min="1" max="500" value="25" title="Number of tracks">
        <button id="plgo" title="Creates a playlist in Plex from the top tracks shown">As Plex playlist</button>
      </div>
      <ol id="l-track"></ol></div>
  </div>
  <div class="charts">
    <div class="card"><h2 id="tl-title">Over time</h2><div class="tl" id="tl"></div><div class="axis" id="tl-axis"></div></div>
    <div class="card"><h2>Genres</h2><ol id="l-genre"></ol></div>
    <div class="card"><h2>Release decades</h2><ol id="l-decade"></ol></div>
    <div class="card" style="grid-column:1/-1"><h2>When do you listen? (weekday × time of day)</h2><div class="heat" id="heat"></div></div>
  </div>
</section>
</main>

<div id="home" hidden style="padding:12px 24px 32px"><div style="display:flex;flex-wrap:wrap;gap:8px 18px;align-items:center;margin-bottom:14px"><input type="search" id="hsearch" placeholder="Search the library: track, artist, album …" style="flex:1 1 320px;max-width:640px;font-size:15px;padding:8px 12px"><label class="hint" style="display:flex;gap:4px;align-items:center"><input type="checkbox" id="homehide"> Hide empty sections</label><label class="hint" id="ytipwrap" style="display:none;gap:4px;align-items:center"><input type="checkbox" id="ytiphide"> Hide edit tip</label><button id="hdisc" title="Checks your most played artists for releases missing from your library">🔎 New releases</button></div><div id="homebody"></div></div>
<div id="yir" hidden></div>
<div id="lib" hidden style="padding:12px 24px 32px">
  <div class="card">
    <div class="plbar">
      <div class="tabs" id="lviews"><button data-v="art">Artists</button><button data-v="alb">Albums</button><button data-v="trk" class="on">Tracks</button></div>
      <input type="search" id="lq" placeholder="Search in track, artist, album …">
      <select id="lgenre" style="width:auto"><option value="">All genres</option></select>
      <input type="number" id="lyf" placeholder="Year from" style="width:100px"><input type="number" id="lyt" placeholder="to" style="width:80px">
      <select id="lsort" style="width:auto"></select>
      <select id="lstar" style="width:auto" title="Only entries with at least this star rating"><option value="">All ratings</option><option value="1">from 0.5 ★</option><option value="2">from 1.0 ★</option><option value="3">from 1.5 ★</option><option value="4">from 2.0 ★</option><option value="5">from 2.5 ★</option><option value="6">from 3.0 ★</option><option value="7">from 3.5 ★</option><option value="8">from 4.0 ★</option><option value="9">from 4.5 ★</option><option value="10">from 5.0 ★</option></select>
      <label class="gtog" id="lgrpw" hidden title="Combine releases with the same title that differ only by additions such as Deluxe Edition or Re-Issue into one entry (not for singles)"><input type="checkbox" id="lgrp"> Group albums</label><button id="lsing" hidden title="Show or hide singles (album type “Single” from Plex, estimated or set manually) in the album view">Show singles</button>
      <button id="lrev" title="Reverse sort order">⇅</button>
      <button id="lpmiss" hidden title="Artists who appear on several releases but have no entry of their own in your library">Participants without entry</button>
      <label class="hint" title="Hides in the library whatever is hidden in the statistics" style="display:flex;gap:4px;align-items:center"><input type="checkbox" id="lhide"> Apply “statistics filter”</label>
    </div>
    <div class="plbar"><span class="hint" id="lcount"></span><span style="flex:1"></span>
      <button id="lsel" data-menu="1" hidden title="Add selected entries"></button><button id="lselclr" hidden title="Clear selection">✕</button>
      <button id="lall" data-menu="1" title="Adds all results shown to a playlist">Add all shown to playlist …</button>
    </div>
    <div id="lartist" hidden></div>
    <table id="ltable"><thead id="lthead"></thead><tbody id="ltbody"></tbody></table>
  </div>
</div>
<div id="menu" hidden></div>
<div id="busy" role="status"><div class="bbox"><i></i><div><b>Loading …</b><small>Loading can take a moment, especially at program start and with large libraries.</small></div></div></div>
<div id="vl" hidden>
  <div class="box">
    <div style="display:flex;gap:10px;align-items:center;margin-bottom:10px"><h3 style="margin:0;font-size:15px">History <small class="hint" id="vl-n"></small></h3><span style="flex:1"></span><button id="vl-x">✕</button></div>
    <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:10px"><input type="search" id="vl-q" placeholder="Filter: track, artist, album, user …" style="flex:1;min-width:220px;font-size:14px;padding:6px 10px"><label style="margin:0">of <input type="date" id="vl-from"></label><label style="margin:0">bis <input type="date" id="vl-to"></label></div>
    <div style="display:flex;gap:10px;align-items:center;margin-bottom:8px"><button id="vl-del" disabled>Delete selected</button><button id="vl-dupf" title="Hides all entries that are not highlighted in pink – this makes it easy to check duplicate plays">Duplicates only</button><span class="hint">Multiple selection: click the checkboxes, hold Shift to select a range.</span></div>
    <table><thead><tr><th style="width:26px"><input type="checkbox" id="vl-all" title="Select all loaded rows"></th><th>Time</th><th></th><th>Tracks</th><th>Artist</th><th>Album</th><th title="Which play of this track this is (counted as in the statistics)">Play no.</th><th>User</th><th></th></tr></thead><tbody id="vl-body"></tbody></table>
    <div style="margin-top:12px"><button id="vl-more" hidden>Load more</button></div>
  </div>
</div>
<div id="pl" hidden>
  <div class="card">
    <div class="plbar"><button id="plnew" class="primary">Create playlist</button><a id="plsmart" class="btn" target="_blank" rel="noopener noreferrer" href="#" title="Opens the Plex Web App – set the rules there">Create smart playlist ↗</a><button id="plimp" title="Read a playlist file (m3u, m3u8, pls, xspf, wpl, txt, csv) and create it as a playlist in Plex">Import playlist …</button></div>
    <div class="plbar"><input type="search" id="plfilter" placeholder="Filter playlists …"></div>
    <div class="pllist" id="pllist"></div>
  </div>
  <div class="card" id="pldetail"></div>
</div>
<div id="col" hidden>
  <div class="card">
    <div class="plbar"><button id="colnew" class="primary">Create collection</button><a id="colsmart" class="btn" target="_blank" rel="noopener noreferrer" href="#" title="Opens the Plex Web App – set the rules there">Create smart collection ↗</a></div>
    <div class="plbar"><input type="search" id="colfilter" placeholder="Filter collections …"></div>
    <div class="pllist" id="collist"></div>
  </div>
  <div class="card" id="coldetail"><div class="empty">Select a collection on the left.</div></div>
</div>
<div id="player" hidden>
  <div id="p-cov"></div>
  <div class="pinfo"><b id="p-title"></b><br><span id="p-artist" class="hint"></span> <span id="p-stars"></span></div>
  <button id="p-prev" title="Back">⏮</button><audio id="aud" controls></audio><button id="p-next" title="Next">⏭</button><button id="p-mode" title=""></button><button id="p-queue" title="Show and edit the queue">☰ <span id="p-qn">0</span><span id="p-qt"></span></button><button id="p-close" title="Close player">✕</button><button id="p-sleep" title="Sleep timer">🕐</button>
</div>
<div id="qpanel" hidden></div>
<div id="sleeppanel" hidden></div>
<div id="np" hidden>
  <button id="np-x" title="Close full-screen view">✕ Close</button>
  <button id="np-mini" title="Open miniplayer">⧉ Miniplayer</button>
  <div class="npl">
    <div class="nptop"><div class="npcv" id="np-cv"></div><div class="npar"><div class="nplb">Artists</div><div class="npp" id="np-ppl"></div></div></div>
    <div class="npinfo"><h1 id="np-t"></h1><a class="npa" id="np-a"></a><div id="np-st"></div><div class="npm" id="np-m"></div><label class="npsw" id="np-vl"><input type="checkbox" id="np-v"> Cover as vinyl record</label></div>
    <div class="npsl" id="np-sl"></div>
  </div>
  <div class="npq">
    <div class="qhd nplb"><span id="np-qn">Queue</span><span id="np-qr"></span></div>
    <div class="sr"><input type="search" id="np-s" placeholder="Search tracks to add …" autocomplete="off"><div class="seg"><button id="np-m1" data-m="next">Queue next</button><button id="np-m2" data-m="end">Queue last</button></div></div>
    <div class="npres" id="np-res" hidden></div>
    <div class="nplist" id="np-ql"></div>
    <div class="ft"><button id="np-clr">Clear queue</button><span class="hint">Drag to reorder</span></div>
  </div>
</div>
<div id="note"></div>

<div class="hint" style="padding:6px 24px 16px;font-size:11px">Unofficial community tool &ndash; not affiliated with, endorsed by or sponsored by Plex Inc. &ldquo;Plex&rdquo; and &ldquo;Plexamp&rdquo; are trademarks of Plex Inc.</div>
<script>
const SESSION = /*__SESSION__*/null;
const EMBEDDED = /*__DATA__*/null;
const $ = id => document.getElementById(id);
const fmt = n => Math.round(n).toLocaleString('en-GB');
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const fmtTime = ms => { const m = Math.round(ms/60000); if(m < 60) return m + ' min'; return Math.floor(m/60) + ' h ' + String(m%60).padStart(2,'0') + ' min'; };

let DATA = [], CUR = {}, METRIC = 'n', nameEdited = false;
const state = { genres: new Set() };
const val = it => METRIC === 'ms' ? it.ms : it.n;
const HBT = (attr, i) => `<button class="hist" ${attr}="${i}" title="Show play history">🕘</button>`;
const TRLNK = (attr, i, txt, rk) => `<a href="#" class="lnk" ${attr}="${i}"${rk != null ? ` data-sim="${rk}"` : ''} title="${rk != null ? 'Play · right-click: similar tracks' : 'Play'}">${esc(txt)}</a>`;
const show = v => METRIC === 'ms' ? fmtTime(v.ms) : fmt(v.n);

function note(msg, ms=3000){ const n=$('note'); n.textContent=msg; n.classList.add('show'); clearTimeout(note.t); note.t=setTimeout(()=>n.classList.remove('show'), Math.min(ms, 5000)); }
const MENUC = {pl: null, coll: null, recent: null};      // Auswahllisten der „+“-Menues (siehe unten)
async function call(method, path, body){
  const r = await fetch(path, {method, headers:{'X-Key':SESSION,'Content-Type':'application/json'}, body: body ? JSON.stringify(body) : undefined});
  let j = {}; try { j = await r.json(); } catch(e){}
  if(!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
  if(j.backup) note('Playlist backup created', 3500);
  if(method !== 'GET'){ if(/^\/api\/playlists\/(create|\d+\/(rename|delete))/.test(path)) MENUC.pl = null; else if(path === '/api/collections/create') MENUC.coll = null; else if(path.startsWith('/api/pc/')){ MENUC.pl = null; MENUC.coll = null; } }
  return j;
}

/* ---------- Auswertung ---------- */
/* Ausblendlisten (Artists, Alben, Tracks) */
let ALL = [], EXA = [], EXL = [], EXB = [], EXT = [];   // EXA: Artists (alle Plays), EXL: Artists (nur Rangliste)
let SA = new Set(), SL = new Set(), SB = new Set(), STK = new Set(), STN = new Set(), SHOWN = {};
const DEFAULT_EXCL = [];
const maxOf = (a, d = -Infinity) => { let m = d; for(const x of a) if(x > m) m = x; return m; };   // kein Math.max(...a): bricht bei >100.000 Werten ab
const minOf = (a, d = Infinity) => { let m = d; for(const x of a) if(x < m) m = x; return m; };
let SINGLES = new Set(), SINGLES_P = Promise.resolve();   // Singles: Albumtyp (Format) in Plex ist „Single“
const isSingleAlb = (al, ar) => SINGLES.has(lc(al) + '\u0001' + lc(ar));
const lc = s => String(s ?? '').trim().toLowerCase();
const kAlb = (al, ar) => lc(al) + '\u0001' + lc(ar);
const kTrk = (t, ar) => lc(t) + '\u0001' + lc(ar);
function rebuildExcl(){
  SA = new Set(EXA.map(lc)); SL = new Set(EXL.map(lc)); SB = new Set(EXB.map(x => kAlb(x.album, x.artist)));
  STK = new Set(EXT.filter(x => x.rk).map(x => String(x.rk))); STN = new Set(EXT.filter(x => !x.rk).map(x => kTrk(x.track, x.artist)));
}
function setExcl(s){
  s = s || {};
  const VI = 'Various Artists', isVI = x => lc(x) === lc(VI);
  EXA = [...(Array.isArray(s.excluded) ? s.excluded : DEFAULT_EXCL)];
  const hadVI = EXA.some(isVI); EXA = EXA.filter(x => !isVI(x));
  EXL = Array.isArray(s.excluded_artist_list) ? [...s.excluded_artist_list] : (Array.isArray(s.excluded) ? (hadVI ? [VI] : []) : []);
  EXB = [...(s.excluded_albums || [])]; EXT = [...(s.excluded_tracks || [])]; rebuildExcl();
}
const isEx = r => SA.has(lc(r.artist)) || SB.has(kAlb(r.album, r.artist)) || (r.rk && STK.has(String(r.rk))) || STN.has(kTrk(r.track, r.artist));
async function saveExcl(){
  const s = {excluded: EXA, excluded_artist_list: EXL, excluded_albums: EXB, excluded_tracks: EXT};
  if(SESSION){ try { await call('POST', '/api/settings', s); } catch(e){ alert('Could not save setting: ' + e.message); } }
  else { try { localStorage.setItem('plexExcl', JSON.stringify(s)); } catch(e){} }
}
function renderExcl(){
  const grp = (title, arr, g, f) => `<div class="exh">${title}</div><div class="chips">` +
    (arr.map((x,i) => `<span class="chip" data-g="${g}" data-i="${i}" title="Click to show again">${esc(f(x))} ✕</span>`).join('') || '<span class="hint">None</span>') + '</div>';
  $('exchips').innerHTML = grp('Artists – only from the artist list', EXL, 'l', x => x) + grp('Artists – all plays hidden', EXA, 'a', x => x) + grp('Album', EXB, 'b', x => x.album + ' – ' + x.artist) + grp('Tracks', EXT, 't', x => x.track + ' – ' + x.artist);
  $('exchips').querySelectorAll('.chip').forEach(c => c.onclick = () => {
    ({a: EXA, l: EXL, b: EXB, t: EXT})[c.dataset.g].splice(+c.dataset.i, 1); rebuildExcl(); saveExcl(); applyExcl(); });
}
function applyExcl(){ DATA = ALL.filter(r => !isEx(r)); buildGenres(); renderExcl(); render(); }
function hideItem(kind, e){
  if(kind === 'artist') EXL.push(e.name);
  else if(kind === 'album') EXB.push({album: e.name, artist: e.sub});
  else EXT.push({track: e.name, artist: e.sub, rk: e.rk || null});
  rebuildExcl(); saveExcl(); applyExcl();
  note(kind === 'artist' ? `„${e.name}” hidden from the artist list only (plays are kept).` : `„${e.name}” hidden – undo in the “Hidden” box on the left.`);
}
$('exadd').onclick = () => {
  const v = $('exin').value.trim(); if(!v) return;
  const L = $('exmode').value === 'list' ? EXL : EXA;
  if(!L.some(x => lc(x) === lc(v))){ L.push(v); rebuildExcl(); saveExcl(); }
  $('exin').value = ''; applyExcl();
};
$('exin').onkeydown = e => { if(e.key === 'Enter') $('exadd').click(); };

function buildGenres(){
  const gc = {};
  DATA.forEach(r => (r.genres||[]).forEach(g => gc[g]=(gc[g]||0)+1));
  for(const g of [...state.genres]) if(!gc[g]) state.genres.delete(g);
  $('genres').innerHTML = Object.entries(gc).sort((a,b)=>b[1]-a[1]).map(([g,n]) =>
    `<label data-g="${esc(g.toLowerCase())}"><input type="checkbox" value="${esc(g)}" ${state.genres.has(g)?'checked':''}> ${esc(g)} <span class="n">${fmt(n)}</span></label>`).join('')
    || '<div class="empty">No genre data available</div>';
  const q = $('gsearch').value.toLowerCase();
  $('genres').querySelectorAll('label').forEach(l => l.style.display = l.dataset.g.includes(q) ? '' : 'none');
}

function init(rows){
  ALL = rows.map(r => ({...r, t: new Date(r.ts), day: r.ts.slice(0,10)})).filter(r => !isNaN(r.t));
  DATA = ALL.filter(r => !isEx(r));
  if(!ALL.length){ $('nodata').hidden = false; $('app').hidden = true; return; }
  $('artistlist').innerHTML = [...new Set(ALL.map(r => r.artist))].sort().map(a => `<option value="${esc(a)}">`).join('');
  renderExcl();
  $('nodata').hidden = true; $('drop').hidden = true; $('app').hidden = false;

  const days = ALL.map(r=>r.day).sort();
  $('from').value = days[0]; $('to').value = days[days.length-1];
  $('from').min = $('to').min = days[0]; $('from').max = $('to').max = days[days.length-1];

  $('presets').innerHTML = '';
  setRangeDays = d => {
    const end = new Date($('to').max + 'T00:00:00'), s = new Date(end); s.setDate(s.getDate() - d + 1);
    const v = s.toISOString().slice(0, 10); $('from').value = v < $('from').min ? $('from').min : v; $('to').value = $('to').max; render();
  };
  [['7 days',7],['30 days',30],['90 days',90],['12 months',365],['All time',0]].forEach(([l,d])=>{
    const b = document.createElement('button'); b.textContent = l;
    b.onclick = () => {
      const end = new Date($('to').max + 'T00:00:00');
      if(d===0) $('from').value = $('from').min;
      else { const s = new Date(end); s.setDate(s.getDate()-d+1); const v = s.toISOString().slice(0,10); $('from').value = v < $('from').min ? $('from').min : v; }
      $('to').value = $('to').max; render();
    };
    $('presets').appendChild(b);
  });
  [...new Set([new Date().getFullYear(), ...ALL.map(r=>r.t.getFullYear())])].sort((a,b)=>b-a).forEach(y=>{      // aktuelles Kalenderjahr immer aus der Systemuhr, auch ohne Wiedergaben
    const b = document.createElement('button'); b.textContent = y;
    b.onclick = () => { const a = `${y}-01-01`, z = `${y}-12-31`;
      $('from').value = a < $('from').min ? $('from').min : a; $('to').value = z > $('to').max ? $('to').max : z; render(); };
    $('presets').appendChild(b);
  });

  const ys = ALL.map(r=>r.year).filter(Boolean);
  $('yfrom').value = $('yto').value = ''; $('decades').innerHTML = '';
  if(ys.length){
    const d0 = Math.floor(minOf(ys)/10)*10, d1 = Math.floor(maxOf(ys)/10)*10;
    const all = document.createElement('button'); all.textContent='All';
    all.onclick = () => { $('yfrom').value=''; $('yto').value=''; render(); }; $('decades').appendChild(all);
    const cy = new Date().getFullYear(), cb = document.createElement('button'); cb.textContent = String(cy);      // aktuelles Kalenderjahr direkt nach „Alle“
    cb.onclick = () => { $('yfrom').value = cy; $('yto').value = cy; render(); }; $('decades').appendChild(cb);
    for(let d=d1; d>=d0; d-=10){      // Jahrzehnte von neu nach alt
      const b = document.createElement('button'); b.textContent = d+'s';
      b.onclick = () => { $('yfrom').value=d; $('yto').value=d+9; render(); }; $('decades').appendChild(b);
    }
  }

  state.genres.clear(); buildGenres();
  $('genres').onchange = e => { e.target.checked ? state.genres.add(e.target.value) : state.genres.delete(e.target.value); render(); };
  $('gsearch').oninput = e => { const q = e.target.value.toLowerCase();
    $('genres').querySelectorAll('label').forEach(l => l.style.display = l.dataset.g.includes(q) ? '' : 'none'); };
  $('gclear').onclick = () => { state.genres.clear(); $('genres').querySelectorAll('input').forEach(i=>i.checked=false); render(); };

  const users = [...new Set(DATA.map(r=>r.user))].sort();
  $('user').innerHTML = '<option value="">All</option>' + users.map(u=>`<option>${esc(u)}</option>`).join('');
  $('user').style.display = $('userlabel').style.display = users.length>1 ? '' : 'none';

  ['from','to','yfrom','yto','noyear','user','topn','metric','hidemiss'].forEach(id => $(id).onchange = $(id).oninput = render);
  statsRefresh();
}
/* Statistik erst berechnen, wenn die Seite sichtbar ist (beim Start ist die Startseite offen); sonst nur vormerken, showTab('ana') holt es nach */
function statsRefresh(){ if(SESSION && !$('tab-ana').classList.contains('on')){ STATS_DIRTY = true; } else { STATS_DIRTY = false; render(); } }

function filtered(){
  const from = $('from').value, to = $('to').value;
  const yf = $('yfrom').value ? +$('yfrom').value : null, yt = $('yto').value ? +$('yto').value : null;
  const noyear = $('noyear').checked, user = $('user').value, G = state.genres;
  return DATA.filter(r => {
    if(from && r.day < from) return false;
    if(to && r.day > to) return false;
    if(user && r.user !== user) return false;
    if(r.rk && MISSING.size && $('hidemiss').checked && MISSING.has(r.rk)) return false;
    if(yf!==null || yt!==null){
      if(!r.year){ if(!noyear) return false; }
      else { if(yf!==null && r.year<yf) return false; if(yt!==null && r.year>yt) return false; }
    }
    if(G.size && !(r.genres||[]).some(g=>G.has(g))) return false;
    return true;
  });
}

function tally(rows, keyFn, mk){
  const m = new Map();
  for(const r of rows){ const k = keyFn(r); let e = m.get(k); if(!e){ e = mk(r); e.n = 0; e.ms = 0; m.set(k,e); } e.n++; e.ms += r.dur || 0; }
  return [...m.values()];
}
/* Artist-Wertung: jede Wiedergabe zaehlt fuer alle Beteiligten (Track-Artist aufgeteilt, feat. im Titel); die Summe kann dadurch die Gesamtzahl der Plays uebersteigen */
function tallyArt(rows, namesFn){
  const m = new Map();
  for(const r of rows){ for(const nm of namesFn(r)){ const k = lc(nm); let e = m.get(k); if(!e){ e = {name: nm, sub: '', n: 0, ms: 0}; m.set(k, e); } e.n++; e.ms += r.dur || 0; } }
  return [...m.values()];
}
const sortM = a => a.sort((x,y) => val(y)-val(x) || y.n-x.n);

function list(id, items, limit, kind){
  const el = $(id); SHOWN[id] = items.slice(0, limit);
  if(!items.length){ el.innerHTML = '<div class="empty">No data in the selected filter</div>'; return; }
  const max = maxOf(items.map(val), 1);
  el.innerHTML = items.slice(0, limit).map((e,i) =>
    `<li><div class="fill" style="width:${(val(e)/max*100).toFixed(1)}%"></div><span class="rk">${i+1}</span>` +
    (kind === 'artist' ? covq('artist', {n: e.name}, 32, true) : kind === 'album' ? covq('album', {n: e.vers ? e.vers[0].name : e.name, s: e.sub}, 32) : kind === 'track' ? covq('track', {rk: e.rk}, 32) : '') +
    `<span class="nm" title="${esc(e.name)}${e.sub?' – '+esc(e.sub):''}">${SESSION&&(kind==='artist'||kind==='album')?`<a href="#" class="lnk" data-go="${i}">${esc(e.name)}</a>${e.vers?` <small class="hint">· ${e.vers.length} versions</small>`:''}`:SESSION&&kind==='track'&&e.rk?TRLNK('data-pl', i, e.name, e.rk):esc(e.name)}${e.sub?`<small>${SESSION&&(kind==='album'||kind==='track')?aLnk(e.sub):esc(e.sub)}</small>`:''}</span>` +
    `<span class="ct">${show(e)}</span>${kind==='track'&&SESSION&&e.rk?HBT('data-th', i):''}${SESSION&&kind==='album'?`<button class="play" data-lpa="${i}" title="Play album">▶</button>`:''}${kind?`<button class="hide" data-i="${i}" title="${kind==='artist'?'Hide from the artist ranking only':'Hide'}">✕</button>`:''}</li>`).join('');
  if(kind === 'album') el.querySelectorAll('button[data-lpa]').forEach(b => b.onclick = () => { const e = SHOWN[id][+b.dataset.lpa]; playAlbumBy({view: 'alb', album: e.vers ? e.vers[0].name : e.name, artist: e.sub}); });
  el.querySelectorAll('a[data-go]').forEach(a => a.onclick = ev => { ev.preventDefault(); const e = SHOWN[id][+a.dataset.go];
    if(e.vers){ ev.stopPropagation(); return openVersions(a, e, v => goLib(() => showAlbumBy(v.name, v.sub), a.closest('li').querySelector('img.cov'))); }
    goLib(() => kind === 'artist' ? showArtistByName(e.name) : showAlbumBy(e.name, e.sub), a.closest('li').querySelector('img.cov')); });
  el.querySelectorAll('button[data-th]').forEach(b => b.onclick = () => trackHistory(SHOWN[id][+b.dataset.th]));
  if(kind) el.querySelectorAll('.hide').forEach(b => b.onclick = () => { const e = SHOWN[id][+b.dataset.i]; hideItem(kind, kind === 'album' && e.vers ? {...e, name: e.vers[0].name} : e); });
  if(kind==='track') el.querySelectorAll('a[data-pl]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(SHOWN[id].map(x => ({rk:x.rk, title:x.name, artist:x.sub, dur:x.n ? x.ms/x.n : 0, r: undefined})), +a.dataset.pl); });
}

/* Gemeinsame Zaehlung (Statistikseite und Jahr im Rueckblick) */
function statCore(rows){
  if(!TRKC || TRKC.n !== DATA.length){ const info = new Map(); DATA.forEach(r => { if(r.rk && !info.has(r.rk)) info.set(r.rk, r); }); TRKC = {n: DATA.length, info}; }
  const canon = {get: rk => TRKMAP[rk] ?? rk}, seenTs = new Set();     // Haupttitel je Gruppe gleicher Titel kommt vom Programm (zuerst hinzugefuegt)
  const trows = rows.filter(r => { const k = r.rk ? canon.get(r.rk) : null; if(!k) return true; const s = k + '|' + r.ts; if(seenTs.has(s)) return false; seenTs.add(s); return true; });   // gleicher Titel zum exakt gleichen Zeitpunkt = Dublette
  const art = sortM(tallyArt(trows, r => [TRKART[r.rk] || r.artist].filter(n => !SL.has(lc(n)))));   // Artist-Plays ohne Doppelzaehlung gleicher Titel, nach Track-Artist (ungeteilt)
  const trk = sortM(tally(trows, r=>r.rk ? 'k' + canon.get(r.rk) : r.track+'\u0001'+r.artist+'\u0001'+r.album, r=>{ const c = (r.rk && TRKC.info.get(canon.get(r.rk))) || r; return {name:c.track,sub:TRKART[c.rk] || c.artist,album:c.album,rk:c.rk}; }));
  let alb = tally(rows.filter(r => !isSingleAlb(r.album, r.artist)), r=>r.album+'\u0001'+r.artist, r=>({name:r.album,sub:r.artist}));
  if(ARTGROUP){      /* Versionen eines Albums (Deluxe, Remaster ...) beim gleichen Artist zu einem Eintrag zusammenfassen */
    const gm = new Map(), out = [];
    for(const e of sortM(alb)){ const gk = grpKey(e.name); if(!gk){ out.push(e); continue; } const k = lc(e.sub) + '\u0001' + gk, g = gm.get(k); if(g) g.push(e); else { gm.set(k, [e]); out.push(k); } }
    alb = out.map(x => { if(typeof x !== 'string') return x; const g = gm.get(x); return g.length < 2 ? g[0] : {name: grpCore(g[0].name), sub: g[0].sub, n: g.reduce((n, e) => n + e.n, 0), ms: g.reduce((n, e) => n + e.ms, 0), vers: g.map(e => ({name: e.name, sub: e.sub, plays: e.n}))}; });
  }
  alb = sortM(alb);
  return {trows, art, trk, alb};
}

function render(){
  if(SESSION && !ARTVIEW_LOADED) loadArtView().then(() => render());
  METRIC = $('metric').value;
  { const sg = $('sgrp'); if(sg){ sg.checked = ARTGROUP; $('sgrpw').hidden = false; if(!sg._b){ sg._b = 1; sg.onchange = () => { ARTGROUP = sg.checked; saveArtGroup(); render(); }; } } }
  const rows = filtered(), topn = +$('topn').value;
  const {trows, art, trk, alb} = statCore(rows);
  CUR = {rows, art, trk, alb};
  const totMs = rows.reduce((s,r)=>s+(r.dur||0),0);
  const days = Math.max(1, (new Date($('to').value) - new Date($('from').value))/864e5 + 1);
  $('kpis').innerHTML = [
    ['Plays', fmt(rows.length)], ['Listening time', totMs ? fmtTime(totMs) : '–'], ['Artists', fmt(art.length)],
    ['Tracks', fmt(trk.length)], ['Albums', fmt(alb.length)], ['Ø plays/day', (rows.length/days).toFixed(1)],
  ].map(([l,v]) => `<div class="card kpi"><b>${v}</b><span>${l}</span></div>`).join('');
  const noDur = DATA.length && !DATA.some(r=>r.dur);
  $('dnote').hidden = !(noDur || (SESSION && DATA.length && !DATA.some(r=>r.rk)));
  $('dnote').textContent = 'Note: this saved data contains no track durations/track IDs. For listening time and “As playlist”, run “Reload everything” once.';
  list('l-artist', art, topn, 'artist'); list('l-track', trk, topn, 'track'); list('l-album', alb, topn, 'album');

  const gm = {}; rows.forEach(r => (r.genres||[]).forEach(g => { const e = gm[g] || (gm[g]={name:g,sub:'',n:0,ms:0}); e.n++; e.ms += r.dur||0; }));
  list('l-genre', sortM(Object.values(gm)), 15);
  const dm = {}; rows.forEach(r => { const k = r.year ? Math.floor(r.year/10)*10+'s' : 'unknown'; const e = dm[k] || (dm[k]={name:k,sub:'',n:0,ms:0}); e.n++; e.ms += r.dur||0; });
  list('l-decade', Object.values(dm).sort((a,b)=>a.name.localeCompare(b.name)), 20);

  const span = (new Date($('to').value) - new Date($('from').value))/864e5;
  const byMonth = span > 120, tl = {};
  rows.forEach(r => { const k = byMonth ? r.day.slice(0,7) : r.day; tl[k]=(tl[k]||0)+(METRIC==='ms'?(r.dur||0):1); });
  const keys = Object.keys(tl).sort(), mx = maxOf(Object.values(tl), 1);
  $('tl-title').textContent = (METRIC==='ms'?'Listening time':'Plays') + ' per ' + (byMonth ? 'month' : 'day');
  $('tl').innerHTML = keys.map(k => `<div style="height:${tl[k]/mx*100}%" title="${k}: ${METRIC==='ms'?fmtTime(tl[k]):tl[k]}"></div>`).join('');
  $('tl-axis').innerHTML = keys.length ? `<span>${keys[0]}</span><span>${keys[keys.length-1]}</span>` : '';

  // Heatmap
  const H = Array.from({length:7}, () => Array(24).fill(0));
  rows.forEach(r => { H[(r.t.getDay()+6)%7][r.t.getHours()] += METRIC==='ms' ? (r.dur||0) : 1; });
  const hm = maxOf(H.flat(), 1);
  let h = '<div></div>' + Array.from({length:24},(_,i)=>`<div class="h">${i%3===0?i:''}</div>`).join('');
  ['Mon','Tue','Wed','Thu','Fri','Sat','Sun'].forEach((d,i) => {
    h += `<div>${d}</div>` + H[i].map((v,hr) => `<div class="c" style="opacity:${v?Math.max(.08,v/hm).toFixed(2):.04}" title="${d} ${hr}:00 – ${METRIC==='ms'?fmtTime(v):v+' Plays'}"></div>`).join('');
  });
  $('heat').innerHTML = h;

  if(!nameEdited) $('plName').value = `Top ${$('plN').value} ${$('from').value} to ${$('to').value}` + (state.genres.size ? ' – ' + [...state.genres].join('/') : '');
  const noY = DATA.filter(r=>!r.year).length;
  $('ynote').textContent = DATA.length ? `${fmt(noY)} of ${fmt(DATA.length)} Plays (${(noY/DATA.length*100).toFixed(1)} %) have no release year in Plex.` + (noY ? ' They are missing when a year filter is active unless the checkbox above is ticked.' : '') : '';
}

/* ---------- CSV-Export ---------- */
function csv(rows){ return '﻿' + rows.map(r => r.map(c => { c = String(c ?? ''); return /[;"\n\r]/.test(c) ? '"'+c.replace(/"/g,'""')+'"' : c; }).join(';')).join('\r\n'); }
const min1 = ms => (ms/60000).toFixed(1);
function download(name, text){ const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([text], {type:'text/csv;charset=utf-8'})); a.download = name; document.body.appendChild(a); a.click(); a.remove(); }
$('expgo').onclick = () => {
  const k = $('exp').value, stamp = new Date().toISOString().slice(0,10); let rows;
  if(k==='art') rows = [['Rank','Artists','Plays','Listening_time_minutes'], ...CUR.art.map((e,i)=>[i+1,e.name,e.n,min1(e.ms)])];
  else if(k==='trk') rows = [['Rank','Tracks','Artists','Album','Plays','Listening_time_minutes'], ...CUR.trk.map((e,i)=>[i+1,e.name,e.sub,e.album,e.n,min1(e.ms)])];
  else if(k==='alb') rows = [['Rank','Album','Artists','Plays','Listening_time_minutes'], ...CUR.alb.map((e,i)=>[i+1,e.name,e.sub,e.n,min1(e.ms)])];
  else rows = [['Time','Artists','Album','Tracks','Release year','Genres','User','Minutes'], ...CUR.rows.map(r=>[r.ts,r.artist,r.album,r.track,r.year||'',(r.genres||[]).join(', '),r.user,min1(r.dur||0)])];
  download(`plex_${k}_${stamp}.csv`, csv(rows));
};

/* ---------- Playlist aus Auswertung ---------- */
$('plName').oninput = () => nameEdited = true;
$('plN').oninput = () => { nameEdited = false; render(); };
$('plgo').onclick = async () => {
  const n = Math.max(1, +$('plN').value || 25), title = $('plName').value.trim();
  const items = CUR.trk.filter(t => t.rk).slice(0, n);
  if(!items.length) return alert('The current filter contains no tracks with a Plex ID. Please run “Reload everything” once in the program window.');
  if(!title) return alert('Please enter a name.');
  if(!confirm(`Create playlist “${title}” with ${items.length} tracks in Plex?`)) return;
  try { await call('POST', '/api/playlists/create', {title, rks: items.map(t=>t.rk)}); note(`Playlist “${title}” with ${items.length} tracks created.`); }
  catch(e){ alert('Error: ' + e.message); }
};

/* ---------- Playlists ---------- */
const PL = {list:[], cur:null, items:[], staged:[], creating:false, drag:null};
async function loadPlaylists(keep, swr){
  plexWebInit();
  /* swr (beim Oeffnen des Reiters): vorhandenen Stand sofort zeigen und im Hintergrund auffrischen; Aenderungsaktionen warten weiter auf frische Daten */
  const warm = !!swr && PL.list.length > 0;
  if(warm){ smartApply(); renderPlList(); }
  try { const fresh = (await call('GET','/api/playlists')).playlists; PL.list = fresh; }
  catch(e){ if(!warm) $('pllist').innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
  await smartLoad(); smartApply(); renderPlList();
  if(keep && PL.cur){ if(warm){ const id = PL.cur.id, cur = PL.list.find(p => p.id === id); if(cur){ const prev = PL.cur; PL.cur = cur; try { const it = (await call('GET', '/api/playlists/' + id)).items; if(PL.cur && PL.cur.id === id && !PL.creating && !($('pl').hidden) && !(document.activeElement && document.activeElement.closest && document.activeElement.closest('#pldetail'))){ PL.items = it; smartStat(PL.cur); renderPlList(); renderDetail(); } } catch(e){} } }
    else openPlaylist(PL.cur.id); }
}
function renderPlList(){
  const q = $('plfilter').value.toLowerCase();
  $('pllist').innerHTML = PL.list.filter(p=>p.title.toLowerCase().includes(q)).map(p =>
    `<div class="pli ${PL.cur&&PL.cur.id===p.id?'on':''}" data-id="${p.id}"><span style="display:flex;gap:8px;align-items:center">${cov('playlist',p.id,36)}<span data-pc="playlist:${p.id}" title="Right-click: name, description, image …">${p.smart?'🔒 ':''}${esc(p.title)}</span>${SESSION ? `<button class="play" data-ppl="${p.id}" title="Play playlist">▶</button>` : ''}</span><small>${p.count} tracks · ${fmtTime(p.duration)}</small></div>`).join('')
    || '<div class="empty">No playlists</div>';
  $('pllist').querySelectorAll('.pli').forEach(el => el.onclick = () => { PL.creating = false; openPlaylist(el.dataset.id); });
  $('pllist').querySelectorAll('button[data-ppl]').forEach(b => b.onclick = ev => { ev.stopPropagation(); playPlaylistById(b.dataset.ppl); });
  /* Reihenfolge per Drag & Drop (nur lokal im Manager gespeichert, nicht in Plex; bei aktivem Filter aus) */
  const list = $('pllist'), clr = () => list.querySelectorAll('.dtop,.dbot,.dragging').forEach(x => x.classList.remove('dtop', 'dbot', 'dragging'));
  list.querySelectorAll('.pli').forEach(el => {
    el.draggable = !q; el.title = q ? 'Clear the filter first to reorder' : 'Drag to reorder';
    el.ondragstart = ev => { PL.ord = el.dataset.id; ev.dataTransfer.effectAllowed = 'move'; try { ev.dataTransfer.setData('text/plain', 'pl'); } catch(e){} el.classList.add('dragging'); };
    el.ondragend = () => { PL.ord = null; clr(); };
    el.ondragover = ev => { if(!PL.ord || PL.ord === el.dataset.id) return; ev.preventDefault();
      const r = el.getBoundingClientRect(), top = ev.clientY < r.top + r.height / 2; el.classList.toggle('dtop', top); el.classList.toggle('dbot', !top); };
    el.ondragleave = () => el.classList.remove('dtop', 'dbot');
    el.ondrop = async ev => { if(!PL.ord || PL.ord === el.dataset.id) return; ev.preventDefault();
      const top = el.classList.contains('dtop'), from = PL.list.findIndex(x => x.id === PL.ord); clr();
      const [m] = PL.list.splice(from, 1); let to = PL.list.findIndex(x => x.id === el.dataset.id); PL.list.splice(top ? to : to + 1, 0, m); PL.ord = null;
      renderPlList();
      try { await call('POST', '/api/playlist-order', {order: PL.list.map(x => x.id)}); } catch(e){ note('Could not save the order: ' + e.message, 6000); } };
  });
}
/* Smart-Playlists: Plex meldet in der Liste veraltete Titelzahl/Dauer. Die echten Werte stehen erst nach dem Abruf der Titel fest und werden beim Oeffnen
   gemerkt; beim Verlassen der Smart-Playlist (andere Playlist oder anderer Reiter) wird die Liste damit aktualisiert - ohne zusaetzliche Abfragen. */
const SMARTSTAT = {};
function smartStat(p){ if(p && p.smart && PL.items){ SMARTSTAT[p.id] = {count: PL.items.length, duration: PL.items.reduce((a, x) => a + (x.duration || 0), 0)}; } }
function smartApply(){ PL.list.forEach(p => { const s = SMARTSTAT[p.id]; if(p.smart && s){ p.count = s.count; p.duration = s.duration; } }); }
function smartLeave(){ if(PL.cur && PL.cur.smart){ smartStat(PL.cur); smartApply(); renderPlList();
  if(SESSION){ const s = SMARTSTAT[PL.cur.id]; call('POST', '/api/prefs', {smartstat: {[PL.cur.id]: s}}).catch(() => {}); } } }      /* dauerhaft merken (ansicht.json) */
let SMARTLOADED = false;
async function smartLoad(){ if(SMARTLOADED || !SESSION) return; SMARTLOADED = true;
  try { const pr = await call('GET', '/api/prefs'); Object.entries(pr.smartstat || {}).forEach(([k, v]) => { if(!(k in SMARTSTAT)) SMARTSTAT[k] = v; }); } catch(e){ SMARTLOADED = false; } }
async function openPlaylist(id){
  if(PL.cur && PL.cur.id !== id) smartLeave();
  const prev = PL.cur && PL.cur.id; PL.cur = PL.list.find(p=>p.id===id); if(!PL.cur) return; if(prev !== id) PL.q = '';
  try { PL.items = (await call('GET','/api/playlists/'+id)).items; } catch(e){ return alert('Error: ' + e.message); }
  smartStat(PL.cur);
  renderPlList(); renderDetail();
}
function searchBox(host, onPick){
  host.innerHTML = '<input type="search" placeholder="Search for tracks in your library …"><div class="res" hidden></div>';
  const inp = host.querySelector('input'), res = host.querySelector('.res'); let t;
  inp.oninput = () => { clearTimeout(t); t = setTimeout(async () => {
    const q = inp.value.trim(); if(q.length < 2){ res.hidden = true; return; }
    try { const r = (await call('GET','/api/search?q='+encodeURIComponent(q))).tracks;
      res.hidden = false;
      res.innerHTML = r.map((x,i)=>`<div><span>${esc(x.title)} <small class="hint">${esc(x.artist)} – ${esc(x.album)}</small></span><button data-i="${i}">+</button></div>`).join('') || '<div class="empty">Nothing found</div>';
      res.querySelectorAll('button').forEach(b => b.onclick = () => onPick(r[+b.dataset.i]));
    } catch(e){ res.hidden = false; res.innerHTML = `<div class="empty">${esc(e.message)}</div>`; } }, 350); };
}
function renderDetail(){
  const p = PL.cur, d = $('pldetail'), ro = p.smart;
  d.innerHTML = `
    <div class="plbar">${cov('playlist',p.id,64)}<h2 style="margin:0;flex:1;font-size:16px" data-pc="playlist:${p.id}" title="Right-click: name, description, image …">${p.smart?'🔒 ':''}${esc(p.title)}</h2>
      <button id="d-play" class="primary" ${SESSION && PL.items.length ? '' : 'disabled'}>▶ Play playlist</button><button id="d-rnd" title="Plays the tracks of this playlist in random order" ${SESSION && PL.items.length ? '' : 'disabled'}>🔀 Play shuffled</button><button id="d-ren" ${ro?'disabled':''}>Rename</button></div>
    ${ro?'<div class="hint" style="margin-bottom:8px">Smart playlist – maintained by Plex according to rules; its entries are read-only here. Name, description, image and rules: right-click the name.</div>':''}
    <div class="plbar"><input type="search" id="d-q" placeholder="Search this playlist (track, artist, album) …" style="flex:1;max-width:520px" value="${esc(PL.q || '')}"><span class="hint" id="d-qn"></span></div>
    <table><thead><tr><th>#</th><th></th><th>Tracks</th><th>Artists</th><th>Album</th><th>Duration</th><th>Rating</th><th></th></tr></thead><tbody>
    ${PL.items.map((it,i)=>`<tr data-i="${i}"><td>${ro ? i+1 : `<input type="number" class="pos" min="1" max="${PL.items.length}" value="${i+1}" data-i="${i}" title="Enter a position and press Enter to move the track there">`}</td><td>${cov('album',it.alb,32)}</td><td>${it.rk ? TRLNK('data-pl', i, it.title, it.rk) : esc(it.title)}</td><td>${aLnk(it.artist)}</td><td>${bLnk(it.album, null, it.aartist || it.artist)}</td><td>${fmtTime(it.duration)}</td><td>${stars('t', it.rk, it.r)}</td>
      <td class="act">${it.rk ? HBT('data-th', i) : ''} ${scBtn(it.rk, it.title, it.duration)}${ro?'':`<button data-a="up" data-i="${i}" ${i===0?'disabled':''}>↑</button> <button data-a="down" data-i="${i}" ${i===PL.items.length-1?'disabled':''}>↓</button> <button class="danger" data-a="rm" data-i="${i}">✕</button>`}</td></tr>`).join('')
      || '<tr><td colspan="7" class="empty">Empty</td></tr>'}</tbody></table>
    ${ro?'':'<div class="hint" style="margin-top:8px">Tip: rows can be reordered by drag &amp; drop.</div><h2 style="margin-top:16px">Add tracks</h2><div id="d-search"></div>'}${plHelp(false)}`;
  d.querySelectorAll('a[data-pl]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(PL.items.map(it => ({rk:it.rk, title:it.title, artist:it.artist, dur:it.duration, alb:it.alb, r:it.r})), +a.dataset.pl); });
  d.querySelectorAll('button[data-th]').forEach(b => b.onclick = () => { const it = PL.items[+b.dataset.th]; trackHistory({rk: it.rk, name: it.title, sub: it.artist}); });
  const applyQ = () => {      /* Suche in der Playlist: Zeilen nur ausblenden, damit die Positionen (und Verschieben) unveraendert bleiben */
    const q = ($('d-q').value || '').trim().toLowerCase(); PL.q = $('d-q').value; let n = 0;
    d.querySelectorAll('tbody tr[data-i]').forEach(tr => { const it = PL.items[+tr.dataset.i];
      const ok = !q || `${it.title} ${it.artist} ${it.album}`.toLowerCase().includes(q); tr.style.display = ok ? '' : 'none'; if(ok) n++; });
    $('d-qn').textContent = q ? `${n} of ${PL.items.length} tracks` : '';
  };
  $('d-q').oninput = applyQ; applyQ();
  $('d-play').onclick = () => playQueue(PL.items.map(it => ({rk: it.rk, title: it.title, artist: it.artist, dur: it.duration, alb: it.alb, r: it.r})), 0);
  $('d-rnd').onclick = () => { const q = PL.items.map(it => ({rk: it.rk, title: it.title, artist: it.artist, dur: it.duration, alb: it.alb, r: it.r})); for(let i = q.length - 1; i > 0; i--){ const j = Math.floor(Math.random() * (i + 1)); [q[i], q[j]] = [q[j], q[i]]; } playQueue(q, 0); };
  if(ro) return;
  d.querySelectorAll('tbody tr[data-i]').forEach(tr => {
    tr.draggable = true;
    tr.ondragstart = e => { PL.drag = +tr.dataset.i; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', tr.dataset.i); tr.style.opacity = .5; };
    tr.ondragend = () => { tr.style.opacity = ''; PL.drag = null; d.querySelectorAll('.dragover').forEach(x => x.classList.remove('dragover')); };
    tr.ondragover = e => { if(PL.drag == null) return; e.preventDefault(); tr.classList.add('dragover'); };
    tr.ondragleave = () => tr.classList.remove('dragover');
    tr.ondrop = async e => {
      e.preventDefault(); const from = PL.drag, to = +tr.dataset.i; PL.drag = null;
      if(from == null || from === to) return;
      const after = from < to ? PL.items[to].item : (to > 0 ? PL.items[to-1].item : null);
      try { await call('POST', `/api/playlists/${p.id}/move`, {item: PL.items[from].item, after}); await loadPlaylists(true); }
      catch(err){ alert('Error: ' + err.message); }
    };
  });
  d.querySelectorAll('input.pos').forEach(inp => {
    const tr = inp.closest('tr');
    inp.onfocus = () => { tr.draggable = false; inp.select(); }; inp.onblur = () => { tr.draggable = true; };
    inp.onkeydown = ev => { if(ev.key === 'Enter'){ ev.preventDefault(); inp.blur(); } else if(ev.key === 'Escape'){ inp.value = +inp.dataset.i + 1; inp.blur(); } };
    inp.onchange = async () => {
      const from = +inp.dataset.i, n = PL.items.length; let to = Math.round(+inp.value) - 1;
      if(!isFinite(to)) { inp.value = from + 1; return; }
      to = Math.max(0, Math.min(n - 1, to)); if(to === from){ inp.value = from + 1; return; }
      const after = from < to ? PL.items[to].item : (to > 0 ? PL.items[to-1].item : null);
      try { await call('POST', `/api/playlists/${p.id}/move`, {item: PL.items[from].item, after}); await loadPlaylists(true); note(`“${PL.items[from].title}” moved to position ${to + 1}.`, 2500); }
      catch(err){ alert('Error: ' + err.message); inp.value = from + 1; }
    };
  });
  $('d-ren').onclick = async () => { const t = prompt('New name:', p.title); if(!t || !t.trim() || t === p.title) return;
    try { await call('POST', `/api/playlists/${p.id}/rename`, {title:t.trim()}); await loadPlaylists(true); } catch(e){ alert('Error: ' + e.message); } };
  d.querySelectorAll('td.act button:not(.hist)').forEach(b => b.onclick = async () => {
    const i = +b.dataset.i, it = PL.items[i], a = b.dataset.a;
    try {
      if(a==='rm'){ if(!confirm(`Remove “${it.title}” from “${p.title}”?\n(The track stays in your library.)`)) return;
        await call('POST', `/api/playlists/${p.id}/remove`, {item: it.item}); }
      else if(a==='up') await call('POST', `/api/playlists/${p.id}/move`, {item: it.item, after: i>=2 ? PL.items[i-2].item : null});
      else await call('POST', `/api/playlists/${p.id}/move`, {item: it.item, after: PL.items[i+1].item});
      await loadPlaylists(true);
    } catch(e){ alert('Error: ' + e.message); } });
  searchBox($('d-search'), async tr => { try { await call('POST', `/api/playlists/${p.id}/add`, {rks:[tr.rk]}); note(`Added “${tr.title}”.`); await loadPlaylists(true); } catch(e){ alert('Error: ' + e.message); } });
}
/* ---------- Playlists/Collections: Erstellen-Fenster, Bearbeiten-Popup (Rechtsklick auf den Namen), Smart-Anleitung ---------- */
const reloadPC = async kind => { if(kind === 'playlist') await loadPlaylists(true); else await loadCollections(true); HOME_SEQ++; };
let PLEXWEB = null;
async function plexWebInit(){
  if(!SESSION) return;
  try { if(!PLEXWEB) PLEXWEB = (await call('GET', '/api/plexweb')).url; ['plsmart', 'colsmart'].forEach(i => { $(i).href = PLEXWEB; }); } catch(e){}
}
['plsmart', 'colsmart'].forEach(i => { $(i).onclick = ev => { if($(i).getAttribute('href') === '#'){ ev.preventDefault(); note('The Plex Web App address could not be determined.', 4000); } }; });
function plHelp(open){
  return `<details class="colhelp"${open ? ' open' : ''}><summary>How do I create a smart playlist? – Guide</summary>
    <h4>Creating a smart playlist in the Plex Web App</h4>
    <p>Plex fills a smart playlist itself according to rules, for example “all tracks rated at least 4 stars in the genre Rock”, and keeps it up to date. You set the rules in the Plex Web App. The button “Create smart playlist” above the list is the way in.</p>
    <ol><li>Open your music library in the Plex Web App and switch to the track view (“Tracks”).</li>
      <li>Set filters at the top, for example genre, rating or release year.</li>
      <li>If needed, choose the sort order, for example <b>Randomly</b> (Random).</li>
      <li>In the filter bar menu choose “Save as Smart Playlist” and give it a name.</li>
      <li>Here in the dashboard click “Update” or reopen the tab.</li></ol>
    <p class="hint">The exact menu labels can differ slightly depending on your Plex version. The playlist then appears in the list on the left (with 🔒, because smart playlists are read-only here). You can see its rules with a right-click on the name; they are changed in Plex.</p>
  </details>`;
}
const fileB64 = f => new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result).split(',')[1]); fr.onerror = () => rej(new Error('File could not be read.')); fr.readAsDataURL(f); });
function itemSearchBox(host, onPick, only){
  host.innerHTML = '<input type="search" placeholder="Search album or artist in your library …"><div class="res" hidden></div>';
  const inp = host.querySelector('input'), res = host.querySelector('.res'); let t;
  inp.oninput = () => { clearTimeout(t); t = setTimeout(async () => {
    const q = inp.value.trim(); if(q.length < 2){ res.hidden = true; return; }
    try { const r = await call('GET', '/api/search-items?q=' + encodeURIComponent(q)), o = only(), rows = [];
      if(o !== 'artist') r.albums.forEach(x => rows.push({type: 'album', id: x.id, title: x.title, artist: x.artist}));
      if(o !== 'album') r.artists.forEach(x => rows.push({type: 'artist', id: x.id, title: x.title, artist: ''}));
      res.hidden = false;
      res.innerHTML = rows.map((x, i) => `<div><span>${esc(x.title)} <small class="hint">${x.type === 'album' ? 'Album' + (x.artist ? ' · ' + esc(x.artist) : '') : 'Artist'}</small></span><button data-i="${i}">+</button></div>`).join('') || '<div class="empty">Nothing found</div>';
      res.querySelectorAll('button').forEach(b => b.onclick = () => onPick(rows[+b.dataset.i]));
    } catch(e){ res.hidden = false; res.innerHTML = `<div class="empty">${esc(e.message)}</div>`; } }, 350); };
}
function openCreate(kind){
  const isP = kind === 'playlist';
  document.getElementById('pcm')?.remove();
  const d = document.createElement('div'); d.id = 'pcm';
  d.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:center;margin-bottom:8px"><h3 style="margin:0;font-size:15px;flex:1">${isP ? 'Create playlist' : 'Create collection'}</h3><button id="cr-x">✕</button></div>
    <input type="text" id="cr-t" placeholder="${isP ? 'Playlist name' : 'Name of the collection'}">
    <h4>Description (optional)</h4><textarea id="cr-s"></textarea>
    <h4>Image (optional)</h4><div class="row"><input type="file" id="cr-f" accept="image/*"><a class="lnk" id="cr-g" target="_blank" rel="noopener noreferrer" href="https://www.google.com/search?tbm=isch">Open Google image search ↗</a></div>
    <div class="hint" style="margin-top:4px">Without your own image Plex shows its default grid. Save an image from Google first, then select it here.</div>
    <h4>${isP ? 'Select at least one track' : 'Choose at least one album or artist'}</h4><div id="cr-search"></div>
    <div class="chips" id="cr-chips"></div>
    <div class="row" style="margin-top:10px"><button id="cr-go" class="primary">${isP ? 'Create playlist' : 'Create the collection'}</button><button id="cr-no">Cancel</button></div></div>`;
  document.body.appendChild(d);
  const close = () => d.remove(); d.onclick = ev => { if(ev.target === d) close(); }; $('cr-x').onclick = close; $('cr-no').onclick = close;
  $('cr-g').onclick = () => { $('cr-g').href = 'https://www.google.com/search?tbm=isch&q=' + encodeURIComponent($('cr-t').value.trim()); };
  const staged = [];
  const chips = () => { $('cr-chips').innerHTML = staged.map((t, i) => `<span class="chip" data-i="${i}" title="Click to remove">${esc(t.title)}${t.artist ? ' – ' + esc(t.artist) : ''} ✕</span>`).join('');
    $('cr-chips').querySelectorAll('.chip').forEach(c => c.onclick = () => { staged.splice(+c.dataset.i, 1); chips(); }); };
  const sid = x => isP ? x.rk : x.id;
  const pick = x => { if(!isP && staged.length && staged[0].type !== x.type) return note('A collection contains only albums or only artists.', 4000);
    if(!staged.some(y => sid(y) === sid(x))) staged.push(x); chips(); };
  if(isP) searchBox($('cr-search'), pick); else itemSearchBox($('cr-search'), pick, () => staged.length ? staged[0].type : '');
  $('cr-go').onclick = async () => { const title = $('cr-t').value.trim();
    if(!title) return alert('Please enter a name.');
    if(!staged.length) return alert(isP ? 'Please select at least one track.' : 'Please choose at least one album or artist.');
    $('cr-go').disabled = true;
    try {
      const f = $('cr-f').files[0], img = f ? await fileB64(f) : null, summary = $('cr-s').value.trim();
      const r = isP ? await call('POST', '/api/playlists/create', {title, summary, rks: staged.map(sid)})
                    : await call('POST', '/api/collections/create', {kind: staged[0].type, title, summary, rks: staged.map(sid)});
      if(img){ try { await call('POST', `/api/pc/${kind}/${r.id}/image`, {data: img}); } catch(e){ note('Could not set the image: ' + e.message, 6000); } }
      close(); HOME_SEQ++;
      if(isP){ PL.creating = false; await loadPlaylists(); openPlaylist(r.id); }
      else { const k = staged[0].type; await loadCollections(); openCollection(r.id, k); }
    } catch(e){ $('cr-go').disabled = false; alert('Error: ' + e.message); } };
}
$('plnew').onclick = () => openCreate('playlist');
$('colnew').onclick = () => openCreate('collection');
/* Playlist-Import (ab 1.5.9): m3u, m3u8, pls, xspf, wpl, txt, csv. Zeilen nach einem Muster zerlegen, in der Bibliothek suchen, als Playlist in Plex anlegen. */
function openImport(){
  document.getElementById('pcm')?.remove();
  const d = document.createElement('div'); d.id = 'pcm';
  d.innerHTML = `<div class="box" style="width:min(1000px,96vw)"><div style="display:flex;gap:10px;align-items:center;margin-bottom:8px"><h3 style="margin:0;font-size:15px;flex:1">Import playlist</h3><button id="im-x">✕</button></div>
    <div class="row"><input type="file" id="im-f" accept=".m3u,.m3u8,.pls,.xspf,.wpl,.txt,.csv,text/plain"><span class="hint" id="im-i"></span></div>
    <div class="hint" id="im-h" style="margin-top:6px">Supported: m3u, m3u8, pls, xspf, wpl and text lists (txt, csv) with one track per line.</div>
    <div id="im-b" hidden>
      <h4>Contents of the file (first lines)</h4><pre class="imraw" id="im-raw"></pre>
      <div id="im-pw"><h4>How a line is built (pattern)</h4><input type="text" id="im-p" spellcheck="false" style="font-family:Consolas,monospace" placeholder="e.g. {artist} - {title}">
        <div class="chips" id="im-c"></div>
        <div class="row" style="margin-top:8px"><label><input type="checkbox" id="im-e" checked> Read #EXTINF lines</label><span class="hint" id="im-sw">Saved patterns:</span><select id="im-s"></select><label><input type="checkbox" id="im-m" checked> Remember pattern</label></div></div>
      <h4>Preview</h4><div id="im-err" class="hint"></div><div style="overflow:auto;max-height:300px"><table class="imt" id="im-t"></table></div><div id="im-sp" hidden style="margin-top:8px"></div>
      <div class="row imf" id="im-f2" style="margin-top:10px"></div><div class="hint" id="im-n2" style="margin-top:4px"></div>
      <div class="row" style="margin-top:12px"><input type="text" id="im-n" style="width:320px;flex:0 0 auto" placeholder="Name of the playlist"><span style="flex:1"></span><button id="im-go" class="primary" disabled>Create playlist</button><button id="im-no">Cancel</button></div>
    </div></div>`;
  document.body.appendChild(d);
  const close = () => d.remove(); d.onclick = ev => { if(ev.target === d) close(); }; $('im-x').onclick = close;
  let text = '', fname = '', rows = [], sel = {}, touched = new Set(), flt = 'all', seq = 0, tm = null, pats = [];
  const CH = ['{artist}', '{albumartist}', '{title}', '{album}', '{track}', '{duration}', '{path}', '{*}'];
  const CL = {'{*}': ' ignore', '{track}': ' #', '{title}': ' Name', '{artist}': ' Track artist', '{albumartist}': ' Album artist'};
  $('im-c').innerHTML = CH.map(c => `<span class="chip" data-c="${c}" style="font-family:Consolas,monospace" title="${c === '{*}' ? 'Ignores this part of the line' : 'Insert into the pattern'}">${c}${CL[c] || ''}</span>`).join('');
  $('im-c').querySelectorAll('.chip').forEach(c => c.onclick = () => { const i = $('im-p'), a = i.selectionStart ?? i.value.length, z = i.selectionEnd ?? a;
    i.value = i.value.slice(0, a) + c.dataset.c + i.value.slice(z); i.focus(); i.selectionStart = i.selectionEnd = a + c.dataset.c.length; ask(); });
  const loadPats = async () => { try { pats = SESSION ? ((await call('GET', '/api/prefs')).m3upat || []) : JSON.parse(localStorage.getItem('m3upat') || '[]'); } catch(e){ pats = []; }
    $('im-s').innerHTML = '<option value="">–</option>' + pats.map(x => `<option>${esc(x)}</option>`).join(''); $('im-sw').hidden = $('im-s').hidden = !pats.length; };
  $('im-s').onchange = () => { if($('im-s').value){ $('im-p').value = $('im-s').value; ask(); } };
  const reread = (f, enc) => new Promise((res, rej) => { const fr = new FileReader(); fr.onload = () => res(String(fr.result)); fr.onerror = () => rej(new Error('File could not be read.')); fr.readAsText(f, enc); });
  let srch = -1, maps = {};
  const st = r => r.man ? '<span class="imok">✓ assigned</span> <button data-un="1" title="Remove link">✕</button>' : r.st === 'ok' ? '<span class="imok">✓ found</span>' : r.st === 'mb' ? '<span class="immb">? ambiguous</span>' : r.st === 'bad' ? '<span class="imno">✗ does not match the pattern</span>' : '<span class="imno">✗ not found</span>';
  const draw = () => {
    const c = {ok: 0, mb: 0, no: 0, bad: 0}; rows.forEach(r => c[r.st]++);
    const bt = (k, t, n) => `<button data-f="${k}" class="${flt === k ? 'on' : ''}">${t} ${n}</button>`;
    $('im-f2').innerHTML = bt('all', 'All', rows.length) + bt('ok', '✓ found', c.ok) + bt('mb', '? ambiguous', c.mb) + bt('no', '✗ not found', c.no + c.bad);
    $('im-f2').querySelectorAll('button').forEach(b => b.onclick = () => { flt = b.dataset.f; draw(); });
    const list = rows.map((r, i) => [r, i]).filter(([r]) => flt === 'all' || (flt === 'no' ? (r.st === 'no' || r.st === 'bad') : r.st === flt));
    $('im-t').innerHTML = '<tr><th>Line</th><th>Artist</th><th>Tracks</th><th>Album</th><th>Library</th></tr>' + list.slice(0, 500).map(([r, i]) => {
      const m = r.cands[0] || {}, al = r.st === 'mb' ? '' : esc(m.album || r.album || '');
      const sc = r.st === 'mb' ? `<select data-i="${i}"><option value="-1"${sel[i] === -1 ? ' selected' : ''}>skip</option>${r.cands.map((x, k) => `<option value="${k}"${(sel[i] || 0) === k ? ' selected' : ''}>${esc(x.album)}${x.year ? ' (' + esc(x.year) + ')' : ''}</option>`).join('')}</select>` : '';
      return `<tr><td title="${esc(r.raw)}" style="font-family:Consolas,monospace;font-size:12px">${esc(r.raw)}</td><td>${esc(m.artist || r.artist)}</td><td>${esc(m.title || r.title)}</td><td>${al}</td><td>${st(r).replace('data-un="1"', 'data-un="' + i + '"')} ${sc}${r.st === 'no' && r.title ? `<button data-se="${i}">Search</button>` : ''}</td></tr>`; }).join('');
    $('im-t').querySelectorAll('button[data-se]').forEach(b => b.onclick = () => { srch = +b.dataset.se; drawSearch(true); });
    $('im-t').querySelectorAll('button[data-un]').forEach(b => b.onclick = () => { const i = +b.dataset.un, r = rows[i]; delete maps[r.mkey]; rows[i] = {...r.orig}; draw(); });
    $('im-t').querySelectorAll('select').forEach(s => s.onchange = () => { sel[+s.dataset.i] = +s.value; touched.add(+s.dataset.i); draw(); });
    $('im-n2').textContent = list.length > 500 ? `Showing the first 500 of ${list.length} Zeilen.` : (c.mb ? 'Ambiguous tracks: choose the version in the selection field (remembered for later imports), otherwise the first one is used. Tracks that are not found are skipped.' : 'Tracks that are not found are skipped.');
    const n = c.ok + rows.filter((r, i) => r.st === 'mb' && sel[i] !== -1).length; $('im-go').disabled = !n; $('im-go').textContent = `Create playlist (${n} tracks)`;
  };
  const drawSearch = focus => { const sp = $('im-sp'), r = rows[srch];
    if(!r || r.st !== 'no'){ sp.hidden = true; return; }
    sp.hidden = false; sp.innerHTML = `<h4>Search the library for this track</h4><div class="row"><input type="text" id="im-q" spellcheck="false" style="flex:1"><button id="im-qx">Close</button></div><div class="res" id="im-qr"></div>`;
    const q = $('im-q'); q.value = [r.artist, r.title].filter(Boolean).join(' ');
    let tq = 0;
    const run = async () => { const v = q.value.trim(), res = $('im-qr'); if(v.length < 2){ res.innerHTML = ''; return; }
      try { const t = (await call('GET', '/api/search?q=' + encodeURIComponent(v))).tracks;
        res.innerHTML = t.map((x, k) => `<div class="hrow"><span><b class="t">${esc(x.title)}</b> <small class="hint">${esc(x.artist)} – ${esc(x.album)}</small></span><button data-k="${k}">Choose</button></div>`).join('') || '<div class="empty">Nothing found</div>';
        res.querySelectorAll('button').forEach(b => b.onclick = () => { const x = t[+b.dataset.k], row = rows[srch];
          rows[srch] = {...row, st: 'ok', man: true, orig: row, cands: [{rk: x.rk, title: x.title, artist: x.artist, album: x.album, year: null}]};
          if(row.mkey) maps[row.mkey] = x.rk; srch = -1; sp.hidden = true; draw(); });
      } catch(e){ res.innerHTML = `<div class="empty">${esc(e.message)}</div>`; } };
    q.oninput = () => { clearTimeout(tq); tq = setTimeout(run, 350); }; $('im-qx').onclick = () => { srch = -1; sp.hidden = true; };
    run(); if(focus) q.focus(); };
  const preview = async () => { const my = ++seq; $('im-err').textContent = '';
    try { const r = await call('POST', '/api/m3u/preview', {text, name: fname, pattern: $('im-p').value, extinf: $('im-e').checked});
      if(my !== seq) return; touched = new Set(); rows = r.rows; sel = {}; srch = -1; maps = {}; $('im-sp').hidden = true; rows.forEach((x, i) => { if(x.pick !== undefined) sel[i] = x.pick; }); $('im-pw').hidden = !!r.direct;
      const bad = rows.filter(x => x.st === 'bad').length;
      if(rows.length && bad === rows.length && !r.direct) $('im-err').innerHTML = '<span class="imno">The pattern matches none of the ' + rows.length + ' lines. Check the separators and the order.</span>';
      else if(!rows.length) $('im-err').textContent = 'No tracks were found in the file.';
      draw();
    } catch(e){ if(my !== seq) return; rows = []; draw(); $('im-err').innerHTML = '<span class="imno">' + esc(e.message) + '</span>'; } };
  const ask = () => { clearTimeout(tm); tm = setTimeout(preview, 300); };
  $('im-p').oninput = ask; $('im-e').onchange = ask;
  $('im-no').onclick = close;
  $('im-f').onchange = async () => { const f = $('im-f').files[0]; if(!f) return;
    try { text = await reread(f, 'utf-8'); if(text.includes('�')) text = await reread(f, 'windows-1252'); } catch(e){ return alert(e.message); }
    fname = f.name; const lines = text.split(/\r?\n/).filter(x => x.trim()), ents = lines.filter(x => !x.trim().startsWith('#'));
    $('im-i').innerHTML = `<b>${esc(f.name)}</b> · ${lines.length} lines`; $('im-h').hidden = true; $('im-b').hidden = false;
    $('im-raw').textContent = lines.slice(0, 8).join('\n'); $('im-n').value = f.name.replace(/\.[^.]*$/, '').replace(/_+/g, ' ').trim();
    await loadPats(); const first = ents[0] || '';
    $('im-p').value = pats[0] || (/ - /.test(first) && !/[\\/]/.test(first) ? '{artist} - {title}' : '');
    $('im-s').value = ''; preview(); };
  $('im-go').onclick = async () => { const name = $('im-n').value.trim(); if(!name) return alert('Please enter a name.');
    const rks = [], miss = []; rows.forEach((r, i) => { if(r.st === 'mb' && sel[i] === -1) return; if(r.st === 'ok' || r.st === 'mb') rks.push(r.cands[sel[i] || 0].rk); else miss.push(r.artist && r.title ? r.artist + ' – ' + r.title : (r.title || r.raw)); });
    if(!rks.length) return;
    const picks = {}; touched.forEach(i => { const r = rows[i]; if(r && r.st === 'mb' && r.pkey) picks[r.pkey] = sel[i] === -1 ? '-' : (r.cands[sel[i]] || {}).album || ''; });
    const patV = $('im-p').value.trim(), keepP = $('im-m').checked, usedP = !$('im-pw').hidden;
    const box = d.querySelector('.box'); const prog = t => { box.innerHTML = `<h3 style="margin:0 0 8px;font-size:15px">Creating playlist …</h3><div>${t}</div><div class="hint" style="margin-top:8px">The window can stay open; the playlist appears in Plex as soon as everything has been transferred.</div>`; };
    prog(`Tracks are being added in Plex (0 of ${rks.length})`);
    try {
      const r = await call('POST', '/api/playlists/create', {title: name, rks: rks.slice(0, 50)});
      for(let i = 50; i < rks.length; i += 50){ prog(`Tracks are being added in Plex (${i} of ${rks.length})`); await call('POST', `/api/playlists/${r.id}/add`, {rks: rks.slice(i, i + 50)}); }
      const pb = {}; if(SESSION && Object.keys(picks).length) pb.m3upick = picks; if(SESSION && Object.keys(maps).length) pb.m3umap = maps;
      if(keepP && patV && usedP){ const np = [patV, ...pats.filter(x => x !== patV)].slice(0, 20); if(SESSION) pb.m3upat = np; else { try { localStorage.setItem('m3upat', JSON.stringify(np)); } catch(e){} } }
      if(Object.keys(pb).length) try { await call('POST', '/api/prefs', pb); } catch(e){}      /* ein gemeinsamer Aufruf, damit sich zwei Speichervorgaenge nicht ueberschreiben */
      HOME_SEQ++; PL.creating = false; await loadPlaylists();
      const mb = rows.filter(x => x.st === 'mb').length;
      box.innerHTML = `<div style="display:flex;gap:10px;align-items:center;margin-bottom:8px"><h3 style="margin:0;font-size:15px;flex:1">Playlist “${esc(name)}“ angelegt</h3><button id="im-x2">✕</button></div>
        <div class="row"><span class="imok">✓ ${rks.length} tracks added</span>${mb ? `<span class="immb">? ${mb} ambiguous: chosen or first version</span>` : ''}${miss.length ? `<span class="imno">✗ ${miss.length} not found</span>` : ''}</div>
        ${miss.length ? `<h4>Not found</h4><pre class="imraw" id="im-miss" style="max-height:200px">${esc(miss.join('\n'))}</pre><div class="row" style="margin-top:8px"><button id="im-cp">Copy list</button><button id="im-sv">Save as text file</button></div>` : ''}
        <div class="row" style="margin-top:12px"><span style="flex:1"></span><button id="im-op" class="primary">Open playlist</button><button id="im-cl">Close</button></div>`;
      $('im-x2').onclick = $('im-cl').onclick = close; $('im-op').onclick = () => { close(); openPlaylist(r.id); };
      if(miss.length){ $('im-cp').onclick = async () => { try { await navigator.clipboard.writeText(miss.join('\n')); note('List copied.', 2500); } catch(e){ note('Copying is not possible.', 3500); } };
        $('im-sv').onclick = () => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([miss.join('\n')], {type: 'text/plain;charset=utf-8'})); a.download = name.replace(/[\\/:*?"<>|]/g, '_') + ' - not found.txt'; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 4000); }; }
    } catch(e){ alert('Error: ' + e.message); close(); loadPlaylists().catch(() => {}); }
  };
}
$('plimp').onclick = openImport;


/* Neue Releases (Discovery): Veroeffentlichungen eines Artists bei MusicBrainz, Deezer und iTunes, die nicht in der Bibliothek stehen */
const dDate = s => !s ? '' : (s.length >= 10 ? new Date(s.slice(0, 10) + 'T00:00:00').toLocaleDateString('en-GB') : (s.length === 7 ? s.slice(5) + '/' + s.slice(0, 4) : s));
const dKind = k => ({Album: 'Album', EP: 'EP', Single: 'Single'}[k] || k);
let DISC_ASC = false, DISC_NOTD = false;      /* Sortierung (neueste zuerst oder aelteste zuerst) und Schalter "Abweichende Titelzahl ausblenden" gelten fuer beide Fenster */
const dSort = l => { const d = l.filter(x => x.date), u = l.filter(x => !x.date); d.sort((a, b) => a.date < b.date ? -1 : a.date > b.date ? 1 : 0); if(!DISC_ASC) d.reverse(); return d.concat(u); };
const dFilter = l => l.filter(x => !(DISC_NOTD && x.tdiff));
const dCtl = () => `<label class="hint"><input type="checkbox" class="dnt"${DISC_NOTD ? ' checked' : ''}> Hide differing track count</label><button class="dso" title="Reverse the order by release date">${DISC_ASC ? '↑ Oldest first' : '↓ Newest first'}</button>`;
const dOpen = ls => { for(const n of ['iTunes', 'Deezer', 'MusicBrainz']){ const l = ls.find(y => y.src === n); if(l) return l; } return ls[0]; };      /* Öffnen: iTunes, sonst Deezer, sonst MusicBrainz */
const dRow = (x, artist) => `<tr data-k="${esc(x.key)}"><td><b>${esc(x.title)}</b>${x.new ? '<span class="dnew">NEW</span>' : ''}<div class="hint">${artist ? esc(artist) + ' · ' : ''}${dKind(x.kind)}${x.sec && x.sec.length ? ' · ' + esc(x.sec.join(', ')) : ''}${x.date ? ' · ' + dDate(x.date) : ''}${x.tdiff ? ` · <span class="dtd" title="Your library has an album with this title, but with a different track count (for example a deluxe version)">differing track count: library ${x.tdiff.lib}, ${esc(x.tdiff.src)} ${x.tdiff.n}</span>` : ''}</div></td>
  <td class="hint">${x.links.map(l => `<a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.src)}</a>`).join(', ')}</td>
  <td style="text-align:right;white-space:nowrap">${x.links.length ? `<a class="btn" href="${esc(dOpen(x.links).url)}" target="_blank" rel="noopener noreferrer">↗ Open</a> ` : ''}<button data-ign="${esc(x.key)}" title="Do not show this release again">Ignore</button></td></tr>`;
async function openDisc(name){
  document.getElementById('discdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'discdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box" style="width:min(860px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:16px">New releases <small class="hint">· ${esc(name)}</small></h3><button id="ds-x">✕</button></div>
    <div class="hint" id="ds-h" style="margin:6px 0 8px"></div><div class="row chips" id="ds-c"></div><div id="ds-b"></div><div class="hint" id="ds-f" style="margin-top:10px"></div></div>`;
  document.body.appendChild(dlg); dlg.querySelector('#ds-x').onclick = () => dlg.remove();
  let data = null, flt = 'all', ign = 0;
  const draw = () => {
    const items = dFilter(data.items), cnt = k => items.filter(x => k === 'all' || x.kind === k).length;
    dlg.querySelector('#ds-c').innerHTML = [['all', 'All'], ['Album', 'Albums'], ['EP', 'EPs'], ['Single', 'Singles']].map(([k, t]) => `<button data-f="${k}" class="${flt === k ? 'on' : ''}">${t} ${cnt(k)}</button>`).join('') + '<span style="flex:1"></span>' + dCtl() + '<button id="ds-re">↻ Check again</button>';
    dlg.querySelectorAll('#ds-c button[data-f]').forEach(b => b.onclick = () => { flt = b.dataset.f; draw(); });
    dlg.querySelector('#ds-c .dnt').onchange = ev => { DISC_NOTD = ev.target.checked; draw(); };
    dlg.querySelector('#ds-c .dso').onclick = () => { DISC_ASC = !DISC_ASC; draw(); };
    dlg.querySelector('#ds-re').onclick = () => run(true);
    const list = dSort(items.filter(x => flt === 'all' || x.kind === flt));
    dlg.querySelector('#ds-b').innerHTML = list.length ? `<table>${list.map(x => dRow(x)).join('')}</table>` : '<div class="empty">No missing releases found.</div>';
    dlg.querySelectorAll('button[data-ign]').forEach(b => b.onclick = async () => { try { await call('POST', '/api/disc/ignore', {key: b.dataset.ign}); } catch(e){ return note('Failed: ' + e.message, 4000); }
      data.items = data.items.filter(x => x.key !== b.dataset.ign); ign++; draw(); });
    dlg.querySelector('#ds-h').innerHTML = `${items.length} releases not in your library${data.err && data.err.length ? '<br><span class="imno">' + esc(data.err.join(' · ')) + '</span>' : ''}`;
    dlg.querySelector('#ds-f').innerHTML = `Compared with MusicBrainz, Deezer and iTunes (artist and album title; additions such as Deluxe, Single or EP are ignored if the track count is the same; for singles the track count is not checked). “NEW”: released in the last 12 months. Nothing is changed in Plex.${data.ignored + ign ? ` <a href="#" id="ds-rs">Reset ignored (${data.ignored + ign})</a>` : ''}`;
    const rs = dlg.querySelector('#ds-rs'); if(rs) rs.onclick = async ev => { ev.preventDefault(); try { await call('POST', '/api/disc/ignore', {reset: true}); } catch(e){} ign = -data.ignored; run(false); };
  };
  const run = async force => { dlg.querySelector('#ds-h').textContent = 'Searching … (this can take a few seconds)'; dlg.querySelector('#ds-b').innerHTML = '<div class="hint"><span class="spin"></span></div>';
    try { data = await call('POST', '/api/disc/artist', {name, force: !!force}); ign = 0; draw(); } catch(e){ dlg.querySelector('#ds-h').innerHTML = '<span class="imno">' + esc(e.message) + '</span>'; dlg.querySelector('#ds-b').innerHTML = ''; } };
  run(false);
}
function openDiscScan(o){
  o = o || {}; const fixed = Array.isArray(o.names) && o.names.length;
  document.getElementById('discdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'discdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box" style="width:min(900px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:16px">${fixed ? 'New releases from the selected artists' : 'New releases from your artists'}</h3><button id="dc-x">✕</button></div>
    <div class="hint" style="margin:6px 0 10px">${fixed ? 'Checks the selected artists for releases.' : 'Checks your most played artists for releases missing from your library.'} Up to three requests are made per artist (one per source). The services are throttled, so 50 artists take a few minutes.</div>
    <div class="row chips" id="dc-o">${fixed ? '' : '<span>Check:</span><button data-t="50" class="on">Top 50 artists</button><button data-t="200">Top 200</button><button data-t="r20" title="Artists with at least 20 plays in the last two months">≥ 20 plays in the last 2 months</button>'}<span style="flex:1"></span><label class="hint"><input type="checkbox" id="dc-a" checked> Albums and EPs only</label><button id="dc-go" class="primary">Start check</button><button id="dc-st" hidden>Cancel</button></div>
    <div class="row" style="margin:8px 0 0;justify-content:flex-end">${dCtl()}</div>
    <div class="row" id="dc-p" style="margin:12px 0" hidden><div class="dbar" style="flex:1"><i id="dc-bar" style="width:0"></i></div><span class="hint" id="dc-t"></span></div>
    <div id="dc-b" style="overflow:auto;max-height:50vh"></div><div class="hint" id="dc-e"></div></div>`;
  document.body.appendChild(dlg); let top = '50', tm = null, last = null;
  const close = () => { clearTimeout(tm); dlg.remove(); }; dlg.querySelector('#dc-x').onclick = close; dlg.onclick = ev => { if(ev.target === dlg) close(); };
  dlg.querySelectorAll('#dc-o button[data-t]').forEach(b => b.onclick = () => { top = b.dataset.t; dlg.querySelectorAll('#dc-o button[data-t]').forEach(x => x.classList.toggle('on', x === b)); });
  const show = s => { last = s; dlg.querySelector('#dc-p').hidden = !s.total; dlg.querySelector('#dc-bar').style.width = s.total ? Math.round(100 * s.done / s.total) + '%' : '0';
    dlg.querySelector('#dc-t').textContent = `${s.done} of ${s.total} artists checked`; dlg.querySelector('#dc-go').hidden = s.busy; dlg.querySelector('#dc-st').hidden = !s.busy;
    const items = dSort(dFilter(s.items));
    dlg.querySelector('#dc-b').innerHTML = items.length ? `<table><tr><th>Release</th><th>Source</th><th></th></tr>${items.map(x => dRow(x, x.artist)).join('')}</table>` : (s.total && !s.busy ? '<div class="empty">No missing releases found.</div>' : '');
    dlg.querySelectorAll('#dc-b button[data-ign]').forEach(b => b.onclick = async () => { try { await call('POST', '/api/disc/ignore', {key: b.dataset.ign}); } catch(e){ return; } b.closest('tr').remove(); s.items = s.items.filter(x => x.key !== b.dataset.ign); });
    const inc = s.incomplete && s.incomplete.length && !s.busy;
    dlg.querySelector('#dc-e').innerHTML = (inc ? `<div class="imno" style="margin-bottom:6px">${s.incomplete.length} artists incomplete (${esc((s.inc_src || []).join(', '))} not reachable) <button id="dc-rt">Re-check only these</button></div>` : '')
      + (s.err && s.err.length ? '<span class="imno">' + esc(s.err.join(' · ')) + '</span>' : (s.total && !s.busy && !inc ? 'Results are cached, so checking again within 7 days is faster.' : ''));
    const rt = dlg.querySelector('#dc-rt'); if(rt) rt.onclick = async () => { try { show(await call('POST', '/api/disc/scan', {names: s.incomplete, retry: true})); tm = setTimeout(poll, 1200); } catch(e){ dlg.querySelector('#dc-e').innerHTML = '<span class="imno">' + esc(e.message) + '</span>'; } }; };
  const poll = async () => { try { const s = await call('GET', '/api/disc/scan'); if(!document.body.contains(dlg)) return; show(s); if(s.busy) tm = setTimeout(poll, 1500); } catch(e){} };
  dlg.querySelector('.dnt').onchange = ev => { DISC_NOTD = ev.target.checked; if(last) show(last); };
  dlg.querySelector('.dso').onclick = ev => { DISC_ASC = !DISC_ASC; ev.target.textContent = DISC_ASC ? '↑ Oldest first' : '↓ Newest first'; if(last) show(last); };
  const start = async () => { try { show(await call('POST', '/api/disc/scan', fixed ? {names: o.names, albums_only: dlg.querySelector('#dc-a').checked} : {top, albums_only: dlg.querySelector('#dc-a').checked})); tm = setTimeout(poll, 1200); } catch(e){ dlg.querySelector('#dc-e').innerHTML = '<span class="imno">' + esc(e.message) + '</span>'; } };
  dlg.querySelector('#dc-go').onclick = start;
  dlg.querySelector('#dc-st').onclick = async () => { try { await call('POST', '/api/disc/stop', {}); } catch(e){} };
  if(fixed) start(); else poll();
}
/* Beteiligte ohne Eintrag in der Bibliothek: Artists, die auf mehreren Releases beteiligt sind, aber keinen eigenen Eintrag haben; suchen (Mehrfachauswahl) oder ignorieren */
async function openPartMiss(){
  document.getElementById('pmdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'pmdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box" style="width:min(720px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:16px">Participants without an entry in the library</h3><button id="pm-x">✕</button></div>
    <div class="hint" style="margin:6px 0 8px">Artists who appear on several releases as track artist or through a feat. credit in the title but have no entry of their own in your library. Merged artists and aliases do not count as missing.</div>
    <div class="row" style="gap:12px;align-items:center;margin-bottom:8px"><label>More than <select id="pm-n" style="width:auto"><option>1</option><option>2</option><option selected>3</option><option>5</option><option>10</option></select> releases</label><span style="flex:1"></span><label class="hint"><input type="checkbox" id="pm-i"> Show ignored</label></div>
    <div id="pm-b" style="overflow:auto;max-height:52vh"></div>
    <div class="row" style="margin-top:10px;gap:10px;align-items:center"><span class="hint" id="pm-c" style="flex:1"></span><button id="pm-go" class="primary" disabled>Search selected</button></div></div>`;
  document.body.appendChild(dlg); dlg.querySelector('#pm-x').onclick = () => dlg.remove();
  const B = dlg.querySelector('#pm-b'), N = dlg.querySelector('#pm-n'), I = dlg.querySelector('#pm-i'), GO = dlg.querySelector('#pm-go');
  let items = null, sel = new Set();
  const upd = () => { GO.disabled = !sel.size; GO.textContent = sel.size ? `Search selected (${sel.size})` : 'Search selected'; };
  const draw = () => {
    if(!items){ B.innerHTML = '<div class="hint"><span class="spin"></span></div>'; return; }
    const min = +N.value, list = items.filter(x => x.n > min && (I.checked || !x.ign));
    dlg.querySelector('#pm-c').textContent = `${list.length} artists`;
    B.innerHTML = list.length ? `<table><tr><th><input type="checkbox" id="pm-all" title="Select all"> search</th><th>Artist</th><th>Releases</th><th>ignore</th></tr>${list.map((x, i) => `<tr data-i="${i}"><td><input type="checkbox" class="pm-s"${sel.has(x.name) ? ' checked' : ''}></td><td><a href="#" class="lnk pm-o" title="Search new releases of this artist">${esc(x.name)}</a></td><td>${x.n}</td><td><input type="checkbox" class="pm-g"${x.ign ? ' checked' : ''}></td></tr>`).join('')}</table>` : '<div class="empty">No artists with this threshold.</div>';
    const all = B.querySelector('#pm-all'); if(all){ all.checked = list.every(x => sel.has(x.name)); all.onchange = () => { list.forEach(x => all.checked ? sel.add(x.name) : sel.delete(x.name)); draw(); }; }
    B.querySelectorAll('tr[data-i]').forEach(tr => { const x = list[+tr.dataset.i];
      tr.querySelector('.pm-s').onchange = ev => { ev.target.checked ? sel.add(x.name) : sel.delete(x.name); upd(); };
      tr.querySelector('.pm-o').onclick = ev => { ev.preventDefault(); openDisc(x.name); };
      tr.querySelector('.pm-g').onchange = async ev => { const on = ev.target.checked; try { await call('POST', '/api/pmiss/ignore', {names: [x.name], on}); } catch(e){ ev.target.checked = !on; return note('Failed: ' + e.message, 4000); } x.ign = on; if(on) sel.delete(x.name); draw(); upd(); }; });
    upd();
  };
  N.onchange = I.onchange = draw;
  GO.onclick = () => openDiscScan({names: [...sel]});
  draw();
  try { items = (await call('POST', '/api/pmiss', {})).items || []; } catch(e){ B.innerHTML = '<span class="imno">' + esc(e.message) + '</span>'; return; }
  draw();
}
$('lpmiss').onclick = openPartMiss;
$('hdisc').onclick = () => openDiscScan();

/* Lesbare Anzeige der Filterregeln einer Smart Playlist/Collection (Uebersetzung der Plex-Filteradresse; Unbekanntes bleibt als Rohwert stehen) */
const PCF = {genre: 'Genre', style: 'Style', mood: 'Mood', year: 'Year', title: 'Name', userRating: 'Rating', addedAt: 'Added', lastViewedAt: 'Recently played',
  viewCount: 'Plays', skipCount: 'Skipped', country: 'Country', label: 'Label', collection: 'Collection', originallyAvailableAt: 'Release date', duration: 'Duration', lastRatedAt: 'Last rated'};
const PCL = {artist: 'Artist', album: 'Album', track: 'Tracks'};
const PCO = {eq: 'is', ne: 'is not', gte: 'at least', lte: 'at most', contains: 'contains', ncontains: 'does not contain', is: 'is exactly'};
const PCU = {d: 'days', w: 'weeks', m: 'months', y: 'years'};
function pcRulesHtml(f){
  let depth = 0, h = '';
  const line = t => `<div class="${depth ? 'in' : ''}">${t}</div>`;
  for(const r of f.rules){
    if(r.t === 'open'){ h += line('('); depth++; }
    else if(r.t === 'close'){ depth = Math.max(0, depth - 1); h += line(')'); }
    else if(r.t === 'or') h += line('<b>OR</b>');
    else if(r.t === 'and') h += line('<b>AND</b>');
    else {
      const m = /^-(\d+)([dwmy])$/.exec(r.v || ''), rel = m && r.op === 'gte';
      const lbl = (PCF[r.f] || r.f) + (r.level ? ` (${PCL[r.level] || r.level})` : '');
      h += line(`${esc(lbl)} <b>${rel ? 'in the last' : esc(PCO[r.op] || r.op)}</b> ${rel ? esc(m[1]) + ' ' + esc(PCU[m[2]]) : esc(r.v)}`);
    }
  }
  if(!h) h = '<div class="hint">No rules recognised.</div>';
  const so = f.sort ? (f.sort === 'random' ? 'Randomly' : (() => { const [a, b] = f.sort.split(':'); return (PCF[a] || a) + (b === 'desc' ? ' descending' : ' ascending'); })()) : '';
  const ty = {artist: 'Artists', album: 'Albums', track: 'Tracks'}[f.type];
  return `<div class="rules">${h}</div><div class="hint">${ty ? 'Filtered: ' + ty : ''}${so ? (ty ? ' · ' : '') + 'Sort order: ' + esc(so) : ''}${f.limit ? ' · Limit: ' + esc(f.limit) : ''}</div>`
    + `<details style="margin-top:4px"><summary class="hint" style="cursor:pointer">Raw value of the filter address</summary><code style="font-size:11px;word-break:break-all">${esc(f.raw)}</code></details>`;
}
async function openPcMenu(kind, id){
  document.getElementById('pcm')?.remove();
  const d = document.createElement('div'); d.id = 'pcm'; d.innerHTML = '<div class="box"><div class="hint">Loading …</div></div>'; d.dataset.nodrag = '1';
  document.body.appendChild(d);
  const close = () => d.remove(); d.onclick = ev => { if(ev.target === d) close(); };
  const box = d.firstChild, isP = kind === 'playlist', k = encodeURIComponent(SESSION);
  let info;
  try { info = await call('GET', `/api/pc/${kind}/${id}`); } catch(e){ box.innerHTML = `<div class="empty">${esc(e.message)}</div><button id="pc-x">✕</button>`; $('pc-x').onclick = close; return; }
  const head = isP ? (info.smart ? 'Edit smart playlist' : 'Edit playlist') : (info.smart ? 'Edit smart collection' : 'Edit collection');
  box.innerHTML = `<div style="display:flex;gap:10px;align-items:center;margin-bottom:8px"><h3 style="margin:0;font-size:15px;flex:1">${head}</h3><button id="pc-x">✕</button></div>
    <div class="row" style="align-items:flex-start"><img class="pcov" id="pc-cov" src="/img/${kind}/${id}?k=${k}&w=256&v=${Date.now()}" alt="">
      <div style="flex:1;min-width:220px"><h4 style="margin-top:0">Name</h4><input type="text" id="pc-t" value="${esc(info.title)}"><h4>Description</h4><textarea id="pc-s">${esc(info.summary)}</textarea></div></div>
    <div class="row" style="margin-top:10px"><button id="pc-save" class="primary">Save</button><button id="pc-img">Change image …</button></div>
    <div id="pc-imgbox" hidden></div>
    ${info.smart ? `<h4>Rules</h4>${pcRulesHtml(info.filter)}<div class="row" style="margin-top:8px"><a class="btn" target="_blank" rel="noopener noreferrer" href="${esc(info.web)}">Edit in Plex ↗</a></div>
      <div class="hint" style="margin-top:4px">Opens the page in the Plex Web App; change the rules there via the “…” menu → “Edit”. The exact labels can differ depending on the Plex version.</div>` : ''}
    <div style="margin-top:14px;border-top:1px solid var(--line);padding-top:10px"><button id="pc-del" class="danger">Delete …</button><div id="pc-warn"></div></div>`;
  $('pc-x').onclick = close;
  $('pc-save').onclick = async () => { const title = $('pc-t').value.trim(); if(!title) return alert('Please enter a name.');
    try { await call('POST', `/api/pc/${kind}/${id}/save`, {title, summary: $('pc-s').value}); close(); await reloadPC(kind); note('Saved.'); }
    catch(e){ alert('Error: ' + e.message); } };
  $('pc-del').onclick = () => {
    $('pc-warn').innerHTML = `<div class="warn"><b>Really delete “${esc(info.title)}”?</b><br>${isP ? 'The tracks stay in your library.' : 'The albums or artists stay in your library.'} Only the ${isP ? 'Playlist' : 'Collection'} itself is removed. This cannot be undone.
      <div class="row" style="margin-top:8px"><button id="pc-del2" class="danger">Delete permanently</button><button id="pc-no">Cancel</button></div></div>`;
    $('pc-no').onclick = () => { $('pc-warn').innerHTML = ''; };
    $('pc-del2').onclick = async () => { $('pc-del2').disabled = true;
      try { await call('POST', `/api/pc/${kind}/${id}/delete`, {}); close();
        if(isP && PL.cur && PL.cur.id === id){ PL.cur = null; $('pldetail').innerHTML = '<div class="empty">Select a playlist on the left.</div>' + plHelp(true); }
        await reloadPC(kind); note('Deleted.'); }
      catch(e){ $('pc-del2').disabled = false; alert('Error: ' + e.message); } }; };
  $('pc-img').onclick = async () => {
    const ib = $('pc-imgbox'); if(!ib.hidden){ ib.hidden = true; return; } ib.hidden = false; ib.innerHTML = '<div class="hint">Loading suggestions …</div>';
    const apply = async payload => { ib.innerHTML = '<div class="hint">Applying image …</div>';
      try { await call('POST', `/api/pc/${kind}/${id}/image`, payload); note('Image changed.'); await reloadPC(kind); $('pc-cov').src = `/img/${kind}/${id}?k=${k}&w=256&v=${Date.now()}`; ib.hidden = true; }
      catch(e){ ib.innerHTML = ''; note('Could not set the image: ' + e.message, 6000); ib.hidden = true; } };
    let r; try { r = await call('GET', `/api/pc/${kind}/${id}/images`); } catch(e){ r = {plex: [], plex_err: e.message}; }
    ib.innerHTML = '<h4>Images from Plex</h4>' + (r.plex && r.plex.length ? '<div class="grid">' + r.plex.map((x, i) => x.thumb ? `<button class="cand${x.selected ? ' sel' : ''}" data-pk="${i}" title="${x.std ? 'Plex default grid' : 'Use this image'}"><img src="/imgp?k=${k}&p=${encodeURIComponent(x.thumb)}" alt=""></button>` : '').join('') + '</div>'
        : '<div class="hint">' + (r.plex_err ? 'Not available: ' + esc(r.plex_err) : 'No suggestions available.') + '</div>')
      + '<h4>Your own image</h4><div class="row"><input type="file" id="pc-file" accept="image/*"><a class="lnk" target="_blank" rel="noopener noreferrer" href="https://www.google.com/search?tbm=isch&q=' + encodeURIComponent(info.title) + '">Open Google image search ↗</a></div>'
      + '<div class="row" style="margin-top:6px"><input type="text" id="pc-url" placeholder="Paste image address (https://…)" style="flex:1;min-width:200px"><button id="pc-go">Use address</button></div>'
      + '<div class="hint" style="margin-top:4px">On Google, right-click the image you want → “Copy image address” and paste it here – or save the image and select it above. You choose the default grid from Plex in the list above.</div>';
    ib.querySelectorAll('button[data-pk]').forEach(b => b.onclick = () => apply({key: r.plex[+b.dataset.pk].key}));
    $('pc-file').onchange = async ev => { const f = ev.target.files[0]; if(f) apply({data: await fileB64(f)}); };
    $('pc-go').onclick = () => { const u = $('pc-url').value.trim(); if(u) apply({url: u}); };
  };
}
document.addEventListener('keydown', ev => { if(ev.key === 'Escape') document.getElementById('pcm')?.remove(); });
document.addEventListener('contextmenu', ev => { const e = ev.target.closest && ev.target.closest('[data-pc]'); if(!e || !SESSION) return;
  ev.preventDefault(); const [k, id] = e.dataset.pc.split(':'); openPcMenu(k, id); });
$('plfilter').oninput = renderPlList;
$('pldetail').innerHTML = '<div class="empty">Select a playlist on the left.</div>' + plHelp(true);

/* ---------- Collections (Album und Artist; intelligente nur lesbar) ---------- */
const COL = {list: {album: [], artist: []}, cur: null, items: [], sel: new Set(), q: '', last: -1};
const COLKIND = {album: 'Album collections', artist: 'Artist collections'};
function colHelp(open){
  return `<details class="colhelp"${open ? ' open' : ''}><summary>Which collections does the home page need? – Guide to smart collections</summary>
    <h4>Collections shown on the home page</h4>
    <p>The home page looks for three <b>album collections</b> in your music library. The collection name only has to contain the search term (upper/lower case does not matter):</p>
    <ul><li><b>New releases</b> – name contains “new release”</li><li><b>Favorite albums</b> – name contains “favorite album”</li><li><b>Anniversaries</b> – name contains “anniversar”</li></ul>
    <p>If one is missing, the home page shows a hint in its place. Regular and smart collections both work. Smart collections sorted randomly change their entries every time they are loaded – this keeps the home page varied.</p>
    <h4>Creating a smart collection with random sorting in the Plex Web App</h4>
    <ol><li>Open your music library in the Plex Web App and switch to the album view (“Albums”).</li>
      <li>Set filters at the top, for example for <i>New releases</i>: release date/year within the last year; for <i>Favorite albums</i>: rating at least 4 stars; for <i>Anniversaries</i>: release year matching round anniversaries (e.g. year is 2016 or 2006).</li>
      <li>Set the sort order to <b>Randomly</b> (Random).</li>
      <li>In the filter bar menu choose “Save as Smart Collection” and give it a name that contains the search term above (e.g. “New releases”).</li>
      <li>Here in the dashboard click “Update” or reload the home page.</li></ol>
    <p>The button “Create smart collection” above the list is the way in.</p>
    <p class="hint">The exact menu labels can differ slightly depending on your Plex version. The collection then also appears in the list on the left (with 🔒, because smart collections are read-only here). You maintain their rules in Plex.</p>
  </details>`;
}
const COPYICON = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h9"/></svg>';
function colTips(k, title){      /* Anleitung unter einer fehlenden Startseiten-Collection: eine Regel je Zeile, in Klammern UND/ODER */
  const y = new Date().getFullYear();
  const yn = '<div class="hint">Plex does not update the years by itself: edit the Smart Collection in Plex at the turn of each year.</div>';
  const rules = k === 'neu' ? `<li>Year is <b>${y}</b> (AND)${yn}</li><li>Added: in the last <b>2 months</b> (AND)</li>`
    : k === 'fav' ? `<li>Rating: at least <b>4 stars</b> (AND)</li>`
    : `<li>Select years:<ul>${[0, 1, 2, 3, 4, 5].map(i => `<li>Year is <b>${y - 5 * i}</b> (OR)</li>`).join('')}<li>Year is <b>(any other year you consider an anniversary)</b> (OR)</li></ul>${yn}</li>`;
  return `<details class="colhelp" open><summary>Tips for creating it</summary><ul>
    <li>Collection title: <b>${esc(title)}</b> <button class="cpy" data-copy="${esc(title)}" title="Copy title to clipboard">${COPYICON}</button></li>
    ${rules}
    <li>Hide singles (optional):<ul><li>Album type (called “Format” in some Plex versions) is not “Single” (OR)</li><li>if your albums are tagged that way: Title does not contain “(Single)” (OR)</li><li>Title does not contain “- Single” (OR)</li></ul>
    <div class="hint">You can also change album types by hand here in the app. That applies to CrateLens only until you start the transfer to Plex with the “Albumtype” button at the top. This can take a while.</div></li>
    <li>Sort order: <b>Random</b>, so the home page stays varied.</li></ul></details>`;
}
document.addEventListener('click', async ev => {
  const b = ev.target.closest && ev.target.closest('button[data-copy]'); if(!b) return;
  const t = b.dataset.copy;
  try { await navigator.clipboard.writeText(t); }
  catch(e){ const ta = document.createElement('textarea'); ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0'; document.body.appendChild(ta); ta.select(); try { document.execCommand('copy'); } catch(e2){} ta.remove(); }
  note('Title copied: ' + t, 2500);
});
async function homeSmartLinks(el){
  await plexWebInit();
  el.querySelectorAll('a.hcsmart').forEach(a => { if(PLEXWEB) a.href = PLEXWEB; a.onclick = ev => { if(a.getAttribute('href') === '#'){ ev.preventDefault(); note('The Plex Web App address could not be determined.', 4000); } }; });
}
async function loadCollections(keep, swr){
  plexWebInit();
  const warm = !!swr && (COL.list.album.length + COL.list.artist.length) > 0;
  if(warm) renderColList();      /* Oeffnen des Reiters: alten Stand sofort zeigen, danach auffrischen */
  try { COL.list = await call('GET', '/api/collections-all'); }
  catch(e){ if(!warm) $('collist').innerHTML = `<div class="empty">${esc(e.message)}</div>`; return; }
  if(COL.cur){ const all = [...COL.list.album, ...COL.list.artist]; const c = all.find(x => x.id === COL.cur.id); if(c){ c.kind = COL.cur.kind; COL.cur = c; } else { COL.cur = null; $('coldetail').innerHTML = '<div class="empty">Select a collection on the left.</div>' + colHelp(true); } }
  renderColList();
  if(keep && COL.cur){ if(!warm) openCollection(COL.cur.id, COL.cur.kind);
    else { const id = COL.cur.id, kind = COL.cur.kind; try { const it = (await call('GET', '/api/collection/' + id)).items; if(COL.cur && COL.cur.id === id && !$('col').hidden && !(document.activeElement && document.activeElement.closest && document.activeElement.closest('#coldetail'))){ COL.items = it; if(COL.cur.smart) COL.cur.count = it.length; renderColList(); renderColDetail(); } } catch(e){} } }
}
function renderColList(){
  const q = $('colfilter').value.toLowerCase();
  let h = '';
  for(const k of ['album', 'artist']){
    const l = COL.list[k].filter(c => c.title.toLowerCase().includes(q));
    h += `<div class="colh">${COLKIND[k]} (${l.length})</div>`
      + (l.map(c => `<div class="pli ${COL.cur && COL.cur.id === c.id ? 'on' : ''}" data-id="${c.id}" data-k="${k}"><span data-pc="collection:${c.id}" title="Right-click: name, description, image …">${c.smart ? '🔒 ' : ''}${esc(c.title)}</span><small>${c.count} ${k === 'album' ? 'albums' : 'artists'}</small></div>`).join('')
        || '<div class="empty">No collections</div>');
  }
  $('collist').innerHTML = h;
  $('collist').querySelectorAll('.pli').forEach(el => el.onclick = () => openCollection(el.dataset.id, el.dataset.k));
}
async function openCollection(id, kind){
  const c = COL.list[kind].find(x => x.id === id); if(!c) return;
  if(!COL.cur || COL.cur.id !== id){ COL.q = ''; COL.last = -1; }
  c.kind = kind; COL.cur = c; COL.sel.clear();
  try { COL.items = (await call('GET', '/api/collection/' + id)).items; } catch(e){ return alert('Error: ' + e.message); }
  if(c.smart) c.count = COL.items.length;
  renderColList(); renderColDetail();
}
function colRowsOk(it, q){ return !q || `${it.title} ${it.artist || ''}`.toLowerCase().includes(q); }
function renderColDetail(){
  const c = COL.cur, d = $('coldetail'), ro = c.smart, isA = c.kind === 'album';
  d.innerHTML = `
    <div class="plbar"><h2 style="margin:0;flex:1;font-size:16px" data-pc="collection:${c.id}" title="Right-click: name, description, image …">${ro ? '🔒 ' : ''}${esc(c.title)} <small class="hint">${COL.items.length} ${isA ? 'albums' : 'artists'}</small></h2></div>
    ${ro ? '<div class="hint" style="margin-bottom:8px">Smart collection – maintained by Plex according to rules; its entries are read-only here. Name, description, image and rules: right-click the name.</div>' : ''}
    <div class="plbar"><input type="search" id="c-q" placeholder="In dieser Collection suchen …" style="flex:1;max-width:520px" value="${esc(COL.q || '')}"><span class="hint" id="c-qn"></span>
      ${ro ? '' : '<span style="flex:1"></span><button id="c-del" class="danger" disabled>Remove selected</button>'}</div>
    <table><thead><tr>${ro ? '' : '<th style="width:28px"><input type="checkbox" id="c-all" title="Select all shown"></th>'}<th></th><th>${isA ? 'Album' : 'Artist'}</th>${isA ? '<th>Artists</th><th>Year</th><th>Tracks</th>' : '<th>Albums</th>'}<th></th></tr></thead><tbody>
    ${COL.items.map((it, i) => `<tr data-i="${i}">${ro ? '' : `<td><input type="checkbox" class="cc" data-i="${i}"></td>`}<td>${cov(isA ? 'album' : 'artist', it.id, 40, !isA)}</td>`
      + (isA ? `<td><a href="#" class="lnk" data-album="${esc(it.title)}" data-albid="${it.id}"${it.artist ? ` data-aa="${esc(it.artist)}"` : ''} title="Open album page">${esc(it.title)}</a></td><td>${aLnk(it.artist)}</td><td>${it.year || ''}</td><td>${it.n != null ? it.n : ''}</td>`
                : `<td>${aLnk(it.title)}</td><td>${it.n != null ? it.n : ''}</td>`)
      + `<td class="act">${isA ? `<button class="play" data-cpl="${i}" title="Play album">▶</button> ` : ''}${ro ? '' : `<button class="danger" data-rm="${i}" title="Remove from collection">✕</button>`}</td></tr>`).join('')
      || `<tr><td colspan="7" class="empty">Empty</td></tr>`}</tbody></table>` + colHelp(false);
  d.querySelectorAll('button[data-cpl]').forEach(b => b.onclick = () => { const it = COL.items[+b.dataset.cpl]; playAlbumBy({view: 'alb', album: it.title, artist: it.artist}); });
  const rows = () => [...d.querySelectorAll('tbody tr[data-i]')].filter(tr => tr.style.display !== 'none');
  const upd = () => { const n = COL.sel.size, b = $('c-del'); if(b){ b.disabled = !n; b.textContent = n ? `Remove ${n} ${n === 1 ? 'entry' : 'entries'}` : 'Remove selected'; }
    const a = $('c-all'); if(a){ const r = rows(); a.checked = !!r.length && r.every(tr => COL.sel.has(COL.items[+tr.dataset.i].id)); } };
  const applyQ = () => {      /* Filter: Zeilen nur ausblenden; ausgeblendete Eintraege werden abgewaehlt, damit nichts Unsichtbares entfernt wird */
    const q = ($('c-q').value || '').trim().toLowerCase(); COL.q = $('c-q').value; let n = 0;
    d.querySelectorAll('tbody tr[data-i]').forEach(tr => { const it = COL.items[+tr.dataset.i], ok = colRowsOk(it, q); tr.style.display = ok ? '' : 'none'; if(ok) n++;
      else { COL.sel.delete(it.id); const cb = tr.querySelector('.cc'); if(cb) cb.checked = false; } });
    $('c-qn').textContent = q ? `${n} of ${COL.items.length} ${isA ? 'albums' : 'artists'}` : ''; upd();
  };
  $('c-q').oninput = applyQ; applyQ();
  if(ro) return;
  d.querySelector('tbody').addEventListener('click', ev => {
    const cb = ev.target.closest('.cc'); if(!cb) return;
    const r = rows(), tr = cb.closest('tr'), i = r.indexOf(tr);
    const set = (t, on) => { const it = COL.items[+t.dataset.i]; t.querySelector('.cc').checked = on; on ? COL.sel.add(it.id) : COL.sel.delete(it.id); };
    if(ev.shiftKey && COL.last >= 0 && COL.last < r.length){ const [a, z] = [Math.min(i, COL.last), Math.max(i, COL.last)]; for(let k = a; k <= z; k++) set(r[k], cb.checked); }
    else set(tr, cb.checked);
    COL.last = i; upd(); });
  $('c-all').onchange = ev => { rows().forEach(tr => { const it = COL.items[+tr.dataset.i]; tr.querySelector('.cc').checked = ev.target.checked; ev.target.checked ? COL.sel.add(it.id) : COL.sel.delete(it.id); }); upd(); };
  $('c-del').onclick = () => colRemove([...COL.sel]);
  d.querySelectorAll('button[data-rm]').forEach(b => b.onclick = () => colRemove([COL.items[+b.dataset.rm].id]));
}
async function colRemove(ids){
  const c = COL.cur; if(!c || c.smart || !ids.length) return;
  const names = ids.map(id => (COL.items.find(x => x.id === id) || {}).title).filter(Boolean);
  const what = ids.length === 1 ? `“${names[0]}”` : `${ids.length} entries`;
  if(!confirm(`Remove ${what} from “${c.title}”?\n(${c.kind === 'album' ? 'The albums stay' : 'The artists stay'} in your library.)`)) return;
  try {
    const r = await call('POST', `/api/collection/${c.id}/remove`, {ids});
    note(r.failed ? `${r.removed} removed, ${r.failed} failed.` : (r.removed === 1 ? '1 entry removed.' : `${r.removed} entries removed.`), 4000);
  } catch(e){ alert('Error: ' + e.message); }
  await loadCollections(true); HOME_SEQ++;
}
$('colfilter').oninput = renderColList;
$('coldetail').innerHTML = '<div class="empty">Select a collection on the left.</div>' + colHelp(true);
/* Hoehe der Auswahlliste an den Bildschirm anpassen (Abstand der Karte zum oberen Seitenrand) */
function fitLists(){
  document.querySelectorAll('#pl > .card:first-child, #col > .card:first-child').forEach(c => {
    if(!c.offsetParent) return; const pr = c.parentElement, top = pr.getBoundingClientRect().top + window.scrollY + parseFloat(getComputedStyle(pr).paddingTop || 0);
    c.style.setProperty('--plt', Math.round(top) + 'px'); });
}
window.addEventListener('resize', fitLists);

/* ---------- Bilder ---------- */
const cov = (kind, id, size, round) => (SESSION && id)
  ? `<img class="cov${round?' round':''}" width="${size}" height="${size}" style="width:${size}px;height:${size}px" data-src="/img/${kind}/${id}?k=${encodeURIComponent(SESSION)}&w=${size*2}" alt="">` : '';
const covq = (kind, o, size, round) => SESSION
  ? `<img class="cov${round?' round':''}" width="${size}" height="${size}" style="width:${size}px;height:${size}px" data-src="/img/q/${kind}?k=${encodeURIComponent(SESSION)}&w=${size*2}${o.n != null ? '&n=' + encodeURIComponent(o.n) : ''}${o.s ? '&s=' + encodeURIComponent(o.s) : ''}${o.rk ? '&rk=' + o.rk : ''}" alt="">` : '';
/* Fehlt ein Bild ganz (Plex hat keins, bei Artists auch kein Cover eines Releases als Ersatz), erscheint als allerletzte Rueckfallebene ein Symbolbild. Es bleibt dasselbe img-Element mit data-src: Linksklick oeffnet die Seite, Rechtsklick die Bildauswahl. */
const PH_SVG = {
  artist: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#8a8f98" fill-opacity=".18"/><circle cx="50" cy="38" r="17" fill="#8a8f98" fill-opacity=".75"/><path d="M16 92c0-20 15-33 34-33s34 13 34 33z" fill="#8a8f98" fill-opacity=".75"/></svg>',
  album: '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><rect width="100" height="100" fill="#8a8f98" fill-opacity=".18"/><circle cx="50" cy="50" r="36" fill="#8a8f98" fill-opacity=".75"/><circle cx="50" cy="50" r="24" fill="none" stroke="#fff" stroke-opacity=".35" stroke-width="2"/><circle cx="50" cy="50" r="11" fill="#fff" fill-opacity=".55"/><circle cx="50" cy="50" r="3" fill="#8a8f98"/></svg>'};
function phCover(im){
  im.onerror = null; const k = /\/img\/(?:q\/)?artist\b/.test(im.dataset.src || '') ? 'artist' : 'album';
  im.style.visibility = ''; im.classList.add('ph');
  if(/\/img\/(?:q\/)?(?:artist|album|track)\b/.test(im.dataset.src || '')) im.title = 'No picture – click: open page, right-click: choose picture';
  im.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(PH_SVG[k]);
}
function reloadCov(im){ im.classList.remove('ph'); im.removeAttribute('title'); im.style.visibility = ''; im.onerror = () => phCover(im); im.src = im.dataset.src + '&v=' + Date.now(); }
/* Bilder werden nur bei Sichtbarkeit und hoechstens 4 gleichzeitig geladen, damit die Seite nie blockiert */
const IMGQ = []; let imgActive = 0;
function pumpImg(){
  while(imgActive < 6 && IMGQ.length){
    const im = IMGQ.shift(); if(!im.isConnected || im.getAttribute('src') || (im.dataset.pre && $('yir').hidden)) continue; imgActive++;
    const done = () => { imgActive--; pumpImg(); };
    im.onload = done; im.onerror = () => { im.onload = null; phCover(im); done(); };
    im.src = im.dataset.src; }
}
const imgIO = new IntersectionObserver(es => es.forEach(e => { if(e.isIntersecting){ imgIO.unobserve(e.target); IMGQ.push(e.target); pumpImg(); } }), {rootMargin: '150px'});
new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => { if(n.nodeType !== 1) return;
  (n.matches('img[data-src]') ? [n] : [...n.querySelectorAll('img[data-src]')]).forEach(i => imgIO.observe(i)); })))
  .observe(document.body, {childList: true, subtree: true});


/* ---------- Artist-Bild aendern (Rechtsklick auf das Artist-Bild) ---------- */
/* Einzelnes Bild sofort neu aus Plex lesen (Rechtsklick auf Artist-Bild/Cover) und die sichtbaren Bilder dieses Eintrags auffrischen */
function refreshImgNow(kind, id){
  if(!SESSION || id == null) return;
  call('POST', '/api/image/refresh', {kind, id}).then(() => {
    document.querySelectorAll(`img.cov[data-src*="/img/${kind}/${id}?"]`).forEach(im => reloadCov(im));
  }).catch(() => {});
}
async function openArtistImg(e, kind = 'artist'){
  const AL = kind === 'album';
  document.getElementById('aid')?.remove();
  const d = document.createElement('div'); d.id = 'aid';
  d.innerHTML = '<div class="box"><div style="display:flex;gap:10px;align-items:center;margin-bottom:6px"><h3 style="margin:0;font-size:15px;flex:1">' + (AL ? 'Cover: ' : 'Artist image: ') + esc(e.name) + '</h3><button id="aid-x">✕</button></div><div id="aid-b" class="hint">Loading suggestions …</div></div>';
  document.body.appendChild(d);
  const close = () => d.remove(); d.onclick = ev => { if(ev.target === d) close(); }; d.querySelector('#aid-x').onclick = close;
  const b = d.querySelector('#aid-b');
  const apply = async (payload, label) => {
    b.className = 'hint'; b.textContent = 'Applying image …';
    try{
      await call('POST', AL ? '/api/album/image' : '/api/artist/image', Object.assign({id: e.art}, payload));
      document.querySelectorAll(`img.cov[data-src*="/img/${kind}/${e.art}?"]`).forEach(im => reloadCov(im));
      if(!AL) document.getElementById('aimgw')?.classList.remove('fb'); note(AL ? 'Cover changed.' : 'Artist image changed.'); close();
    }catch(err){ b.className = ''; note('Could not set the image: ' + err.message, 5000); openArtistImg(e); }
  };
  let r;
  try{ r = await call('GET', (AL ? '/api/album/images/' : '/api/artist/images/') + e.art); }catch(err){ b.textContent = 'Error: ' + err.message; return; }
  const k = encodeURIComponent(SESSION);
  let h = '';
  if(r.plex && r.plex.length){
    h += '<h4>Images from Plex</h4><div class="grid">' + r.plex.map((x, i) => x.thumb ? `<button class="cand${x.selected ? ' sel' : ''}" data-pk="${i}" title="${x.selected ? 'currently selected' : 'Use this image'}"><img src="/imgp?k=${k}&p=${encodeURIComponent(x.thumb)}" alt=""></button>` : '').join('') + '</div>';
  } else h += '<h4>Images from Plex</h4><div class="hint">' + (r.plex_err ? 'Not available: ' + esc(r.plex_err) : 'No suggestions available.') + '</div>';
  h += '<h4>Suggestions from Deezer search <a class="lnk" href="https://www.deezer.com" target="_blank" rel="noopener noreferrer" style="font-weight:400">deezer.com</a></h4>';
  h += r.deezer && r.deezer.length ? '<div class="grid">' + r.deezer.map((x, i) => `<button class="cand" data-dz="${i}" title="${esc(x.name)}"><img src="${esc(x.thumb)}" alt="" referrerpolicy="no-referrer"></button>`).join('') + '</div>' : '<div class="hint">' + (r.deezer_err ? 'Deezer not reachable: ' + esc(r.deezer_err) : 'No results.') + '</div>';
  h += '<h4>Suggestions from TheAudioDB <a class="lnk" href="https://www.theaudiodb.com" target="_blank" rel="noopener noreferrer" style="font-weight:400">theaudiodb.com</a></h4>';
  h += r.audiodb && r.audiodb.length ? '<div class="grid">' + r.audiodb.map((x, i) => `<button class="cand" data-ad="${i}" title="${esc(x.name)}"><img src="${esc(x.thumb)}" alt="" loading="lazy" referrerpolicy="no-referrer"></button>`).join('') + '</div>' : '<div class="hint">' + (r.audiodb_err ? 'TheAudioDB not reachable: ' + esc(r.audiodb_err) : 'No results.') + '</div>';
  
  if(r.newest && !AL) h += `<h4>Last resort</h4><div style="display:flex;gap:10px;align-items:center"><button class="cand" data-nw="1" title="Upload cover as artist image to Plex" style="padding:0;border:2px solid transparent;border-radius:8px;background:none;cursor:pointer"><img src="/img/album/${r.newest.id}?k=${k}&w=256" alt="" style="width:80px;height:80px;object-fit:cover;border-radius:6px;display:block"></button><span>Cover of the latest release${r.newest.name ? ' („' + esc(r.newest.name) + '“)' : ''} use as artist image in Plex</span></div>`;
  const gq = encodeURIComponent(AL ? (r.query || r.name || e.name) : (r.name || e.name));
  h += '<h4>Your own image</h4><div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center"><input type="text" id="aid-url" placeholder="Paste image address (https://…)" style="flex:1;min-width:240px;font-size:14px;padding:6px 10px"><button id="aid-go">Use address</button></div>'
     + '<div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin-top:8px"><input type="file" id="aid-file" accept="image/*"><a class="lnk" target="_blank" rel="noopener" href="https://www.google.com/search?tbm=isch&q=' + gq + '">Open Google image search ↗</a></div>'
     + '<div class="hint" style="margin-top:6px">Google offers no freely usable interface. On Google, right-click the image you want → “Copy image address” and paste it here – or save the image and select it above.</div>';
  b.className = ''; b.innerHTML = h;
  b.querySelectorAll('button[data-pk]').forEach(x => x.onclick = () => apply({key: r.plex[+x.dataset.pk].key}));
  b.querySelectorAll('button[data-nw]').forEach(x => x.onclick = () => apply({alb: r.newest.id}));
  b.querySelectorAll('button[data-dz]').forEach(x => x.onclick = () => apply({url: r.deezer[+x.dataset.dz].url}));
  b.querySelectorAll('button[data-ad]').forEach(x => x.onclick = () => apply({url: r.audiodb[+x.dataset.ad].url}));
  
  b.querySelector('#aid-go').onclick = () => { const u = b.querySelector('#aid-url').value.trim(); if(u) apply({url: u}); };
  b.querySelector('#aid-file').onchange = ev => { const f = ev.target.files[0]; if(!f) return; const fr = new FileReader(); fr.onload = () => apply({data: String(fr.result).split(',')[1]}); fr.readAsDataURL(f); };
}

/* ---------- Playlist-Menü (+) ---------- */
/* Titel scrobblen: einen Titel einmal in Plex als gespielt zaehlen (gleiche Regeln wie beim Vinyl-Scrobbeln: 60-s-Sperre, verknuepfte Releases werden nicht doppelt gezaehlt) */
const scBtn = (rk, title, dur) => SESSION && rk != null ? `<button class="sc" data-scrk="${rk}" data-sct="${esc(title || '')}" data-scd="${dur || 0}" title="Scrobble track (count once as played)">💿</button> ` : '';
document.addEventListener('click', async ev => {
  const b = ev.target.closest && ev.target.closest('button.sc'); if(!b || b.disabled) return; ev.preventDefault(); ev.stopPropagation();
  const title = b.dataset.sct; if(!confirm(`Count “${title}” once as played in Plex now?\n\nThe play gets the current time and can only be deleted again in the History window.`)) return;
  b.disabled = true; const old = b.innerHTML; b.innerHTML = '<span class="spin"></span>';
  try { const r = await call('POST', '/api/scrobble', {rk: +b.dataset.scrk, dur: +b.dataset.scd || 0});
    if(r.skipped) note(`“${title}” was only just counted – no second count within 60 seconds.`, 5000);
    else { if(r.play) liveCounted(r.play); note(`Counted: ${title}`, 3000); } }
  catch(e){ note('Counting failed: ' + e.message, 6000); }
  finally { b.disabled = false; b.innerHTML = old; } });
/* Zuletzt gewaehlte Playlist/Collection steht beim naechsten Mal oben im Menue (wird im Datenordner gespeichert) */
const RECENT = {};
async function recentLoad(){ try { Object.assign(RECENT, await call('GET', '/api/recent')); } catch(e){} }
const recentSort = (list, kind) => { const r = RECENT[kind] || []; const pos = x => { const k = r.indexOf(String(x.id)); return k < 0 ? 1e9 : k; };
  return list.map((x, i) => [x, i]).sort((a, b) => pos(a[0]) - pos(b[0]) || a[1] - b[1]).map(a => a[0]); };
async function recentMark(kind, id){ if(id == null) return; try { Object.assign(RECENT, await call('POST', '/api/recent', {kind, id: String(id)})); } catch(e){} }
/* Auswahllisten der „+“-Menues: beim ersten Klick auf ein passendes „+“ einmal von Plex geholt und dann fuer den Rest der Sitzung im Speicher gehalten (nicht im Snapshot,
   nicht auf der Platte). Playlists und Collections werden getrennt geladen. Eigene Neuanlagen werden direkt eingetragen, Aenderungen an anderer Stelle (Playlist-Reiter) verwerfen den Stand. */
const menuPlaylists = () => MENUC.pl || (MENUC.pl = call('GET', '/api/playlists?menu=1').then(r => r.playlists.filter(p => !p.smart).map(p => ({id: p.id, title: p.title}))).catch(e => { MENUC.pl = null; throw e; }));
const menuCollections = () => MENUC.coll || (MENUC.coll = call('GET', '/api/collections-all').then(r => { const f = k => (r[k] || []).filter(c => !c.smart).map(c => ({id: c.id, title: c.title}));
  return {album: f('album'), artist: f('artist')}; }).catch(e => { MENUC.coll = null; throw e; }));
const menuRecent = () => MENUC.recent || (MENUC.recent = recentLoad().then(() => 1));
/* Das Menue haengt am Eintrag, von dem es geoeffnet wurde: beim Scrollen wandert es mit; ist der Eintrag nicht mehr sichtbar (oder neu gezeichnet), schliesst es. */
let MENU_ANCHOR = null, MENU_TOK = 0;
const anchorVisible = a => { if(!a || !a.isConnected) return false; const r = a.getBoundingClientRect(); if(!(r.width || r.height)) return false;
  let bx = {t: 0, b: innerHeight, l: 0, r: innerWidth};
  for(let p = a.parentElement; p && p !== document.body; p = p.parentElement){ const o = getComputedStyle(p); if(/(auto|scroll|hidden|clip)/.test(o.overflowY + o.overflowX)){ const q = p.getBoundingClientRect(); bx = {t: Math.max(bx.t, q.top), b: Math.min(bx.b, q.bottom), l: Math.max(bx.l, q.left), r: Math.min(bx.r, q.right)}; } }
  return r.bottom > bx.t + 2 && r.top < bx.b - 2 && r.right > bx.l && r.left < bx.r; };
function placeAt(m, a){
  const r = a.getBoundingClientRect(), h = m.offsetHeight;
  m.style.left = Math.max(8, Math.min(r.left, innerWidth - m.offsetWidth - 8)) + 'px';
  let top = r.bottom + 4; if(top + h > innerHeight - 8) top = (r.top - 4 - h >= 8) ? r.top - 4 - h : Math.max(8, innerHeight - h - 8);
  m.style.top = top + 'px'; }
function placeMenu(){ const m = $('menu'), a = MENU_ANCHOR; if(m.hidden || !a) return;
  if(!anchorVisible(a)){ closeMenu(); return; }
  placeAt(m, a); }
let SIMA = null;      /* Anker der Liste „Ähnliche Titel“ (eigenes Popup #simmenu, bleibt stehen, wenn daraus ein Playlist-Menue geoeffnet wird) */
function removeSim(){ const s = $('simmenu'); if(s) s.remove(); SIMA = null; }
function placeSim(){ const s = $('simmenu'); if(!s) return; if(!anchorVisible(SIMA)){ closeMenu(); return; } placeAt(s, SIMA); }
function closeMenu(){ MENU_TOK++; MENU_ANCHOR = null; $('menu').hidden = true; removeSim(); }
function showMenu(anchor, html){ if(!(anchor && anchor.closest && anchor.closest('#simmenu'))) removeSim(); const m = $('menu'); m.innerHTML = html; MENU_ANCHOR = anchor; m.hidden = false; placeMenu(); return m; }
document.addEventListener('scroll', () => { placeSim(); if(MENU_ANCHOR) placeMenu(); }, true);
window.addEventListener('resize', () => { placeSim(); if(MENU_ANCHOR) placeMenu(); });
/* Alben-/Artist-Ansicht der Bibliothek: Plus-Symbol fuegt zu einer Album- bzw. Artist-Collection hinzu */
async function openCollMenu(anchor, kind, rk, label){
  const ids = (Array.isArray(rk) ? rk : [rk]).filter(x => x != null); if(!ids.length) return note('This entry has no Plex ID.', 4000);
  const tok = ++MENU_TOK, what = kind === 'artist' ? 'artist collection' : 'album collection';
  const first = !MENUC.coll; if(first) showMenu(anchor, '<div class="empty">Loading collections …</div>');
  let list; try { const [, r] = await Promise.all([menuRecent(), menuCollections()]); list = recentSort(r[kind] || [], kind); } catch(e){ if(tok === MENU_TOK) closeMenu(); return alert('Error: ' + e.message); }
  if(tok !== MENU_TOK) return;      // inzwischen geschlossen oder ein anderes Menue geoeffnet
  const draw = q => { m.querySelectorAll('[data-id]').forEach(el => el.style.display = el.dataset.t.includes(q) ? '' : 'none'); };
  const m = showMenu(anchor, `<div data-new="1"><b>+ New ${what} …</b></div>` +
    (list.length > 8 ? `<input type="search" id="mfilter" placeholder="Filter collections …" style="width:calc(100% - 8px);margin:4px">` : '') +
    list.map(c => `<div data-id="${c.id}" data-t="${esc(c.title.toLowerCase())}"><span>${esc(c.title)}</span></div>`).join('') +
    (list.length ? '' : `<div class="empty">No editable ${kind === 'artist' ? 'Artist' : 'Album'} collections yet</div>`));
  if($('mfilter')) $('mfilter').oninput = e => draw(e.target.value.toLowerCase());
  m.querySelectorAll('[data-id]').forEach(el => el.onclick = async () => {
    closeMenu(); const c = list.find(x => x.id === el.dataset.id);
    if(ids.length > 1 && !confirm(`Add ${ids.length} ${kind === 'artist' ? 'artists' : 'albums'} to “${c.title}”?`)) return;
    try { await call('POST', '/api/collections/add', {id: c.id, rks: ids}); recentMark(kind, c.id); note(ids.length > 1 ? `Added ${ids.length} entries to “${c.title}”.` : `Added “${label}” to “${c.title}”.`); }
    catch(e){ alert('Error: ' + e.message); } });
  m.querySelector('[data-new]').onclick = async () => {
    closeMenu(); const title = prompt(`Name of the new ${what} (contains ${ids.length > 1 ? ids.length + ' entries' : '“' + label + '”'}):`); if(!title || !title.trim()) return;
    const had = MENUC.coll;
    try { const nr = await call('POST', '/api/collections/create', {kind, title: title.trim(), rks: ids}); recentMark(kind, nr.id); note(`${what} “${title.trim()}” created.`);
      if(had){ try { const cur = await had; (cur[kind] = cur[kind] || []).push({id: String(nr.id), title: title.trim()}); MENUC.coll = Promise.resolve(cur); } catch(e){} } }
    catch(e){ alert('Error: ' + e.message); } };
}
async function openMenu(anchor, src){
  const getTracks = async () => typeof src === 'function' ? await src() : src;
  if(Array.isArray(src) && !src.length) return;
  const tok = ++MENU_TOK;
  const first = !MENUC.pl; if(first) showMenu(anchor, '<div class="empty">Loading playlists …</div>');
  let opts; try { const [, r] = await Promise.all([menuRecent(), menuPlaylists()]); opts = recentSort(r, 'playlist'); } catch(e){ if(tok === MENU_TOK) closeMenu(); return alert('Error: ' + e.message); }
  if(tok !== MENU_TOK) return;
  const draw = q => { m.querySelectorAll('[data-id]').forEach(el => el.style.display = el.dataset.t.includes(q) ? '' : 'none'); };
  const m = showMenu(anchor, `<div data-new="1"><b>+ New playlist …</b></div>` +
    (opts.length > 8 ? '<input type="search" id="mfilter" placeholder="Filter playlists …" style="width:calc(100% - 8px);margin:4px">' : '') +
    opts.map(p => `<div data-id="${p.id}" data-t="${esc(p.title.toLowerCase())}"><span>${esc(p.title)}</span></div>`).join('') +
    (opts.length ? '' : '<div class="empty">No editable playlists yet</div>'));
  if($('mfilter')) $('mfilter').oninput = e => draw(e.target.value.toLowerCase());
  m.querySelectorAll('[data-id]').forEach(el => el.onclick = async () => {
    closeMenu(); const name = opts.find(p => p.id === el.dataset.id).title;
    let rks; try { rks = (await getTracks()).map(x => x.rk); } catch(e){ return alert('Error: ' + e.message); }
    if(!rks.length) return; if(rks.length > 1 && !confirm(`Add ${rks.length} tracks to “${name}”?`)) return;
    try { await call('POST', `/api/playlists/${el.dataset.id}/add`, {rks}); recentMark('playlist', el.dataset.id); note(`Added ${rks.length} tracks to “${name}”.`); }
    catch(e){ alert('Error: ' + e.message); } });
  m.querySelector('[data-new]').onclick = async () => {
    closeMenu(); let rks; try { rks = (await getTracks()).map(x => x.rk); } catch(e){ return alert('Error: ' + e.message); }
    if(!rks.length) return; const title = prompt(`Name of the new playlist (${rks.length} tracks):`); if(!title || !title.trim()) return;
    const had = MENUC.pl;
    try { const nr = await call('POST', '/api/playlists/create', {title: title.trim(), rks}); recentMark('playlist', nr.id); note(`Playlist “${title.trim()}” with ${rks.length} tracks created.`);
      if(had){ try { const cur = await had; MENUC.pl = Promise.resolve(cur.concat([{id: String(nr.id), title: title.trim()}])); } catch(e){} } }
    catch(e){ alert('Error: ' + e.message); } };
}
document.addEventListener('click', e => { const m = $('menu'), sm = $('simmenu');
  if((sm && sm.contains(e.target)) || (!m.hidden && m.contains(e.target)) || (!sm && m.hidden) || e.target.closest('[data-menu]') || (MENU_ANCHOR && MENU_ANCHOR.contains(e.target))) return;
  closeMenu(); });
document.addEventListener('keydown', e => { if(e.key === 'Escape') closeMenu(); });
/* Aehnliche Titel (Plex-Klangdistanz): Rechtsklick auf einen Titelnamen; erst beim Klick berechnet, Plex-Antwort je Titel nur im Arbeitsspeicher des Servers */
const simRow = (x, i) => `<div data-si="${i}" title="Play (like a click on a track)"><span>${esc(x.title)}<br><small class="hint">${esc(x.artist)}${x.album ? ' · ' + esc(x.album) : ''}${x.year ? ' · ' + x.year : ''}</small></span><button data-sm="${i}" data-menu="1" title="Add to playlist …">+</button></div>`;
async function openSimTracks(anchor, rk, name){
  closeMenu(); const tok = ++MENU_TOK;
  const put = html => { let s = $('simmenu'); if(!s){ s = document.createElement('div'); s.id = 'simmenu'; document.body.appendChild(s); } s.innerHTML = html; SIMA = anchor; placeAt(s, anchor); return s; };
  put('<div class="empty">Loading similar tracks …</div>');
  let items; try { items = (await call('POST', '/api/library/similar-tracks', {rk, hide: hidePayload()})).items || []; } catch(e){ if(tok === MENU_TOK) closeMenu(); return note('Similar tracks not available: ' + e.message, 6000); }
  if(tok !== MENU_TOK) return;
  const m = put(`<div style="cursor:default"><b>${name ? 'Similar tracks to ' + esc(name) : 'Similar tracks'}</b></div>` + (items.length ? items.map(simRow).join('') : '<div class="empty">No similar tracks found (Plex may not have analyzed this track yet).</div>'));
  m.querySelectorAll('[data-si]').forEach(el => el.onclick = ev => { if(ev.target.closest('button[data-sm]')) return; closeMenu(); clickTrack(toItems([items[+el.dataset.si]]), 0); });
  m.querySelectorAll('button[data-sm]').forEach(b => b.onclick = ev => { ev.stopPropagation(); openMenu(b, toItems([items[+b.dataset.sm]])); });      /* Playlist-Auswahl wie bei allen anderen „+“ direkt am „+“; die Liste bleibt stehen, bis ein Eintrag gewaehlt wird oder man woanders hinklickt */
}
/* Rechtsklick auf ein Artist-Bild oder Albumcover in jeder Ansicht: Auswahl der Bildvorschlaege (Plex, Deezer, TheAudioDB ...) wie auf der Artist- bzw. Albumseite. Stellen mit eigenem Rechtsklick-Verhalten (Albumseite, Artistseite) rufen preventDefault und werden hier uebersprungen. */
document.addEventListener('contextmenu', async ev => {
  if(ev.defaultPrevented || !SESSION) return;
  const im = ev.target.closest && ev.target.closest('img.cov'); if(!im) return;
  const src = im.dataset.src || '', m1 = src.match(/\/img\/(artist|album)\/(\d+)\?/), m2 = src.match(/\/img\/q\/(artist|album|track)\?(.*)$/);
  if(!m1 && !m2) return;      // z. B. Playlist-Cover
  ev.preventDefault();
  let body; if(m1) body = {kind: m1[1], id: +m1[2]}; else { const q = new URLSearchParams(m2[2]); body = {kind: m2[1], n: q.get('n'), s: q.get('s'), rk: q.get('rk')}; }
  try { const r = await call('POST', '/api/image/resolve', body); if(!r.id) return note('This image cannot be changed.', 4000); refreshImgNow(r.kind, r.id); openArtistImg({name: r.name, art: r.id}, r.kind); }
  catch(e){ note('Image not available: ' + e.message, 5000); }
});
/* Aehnliche Alben bzw. Kuenstler*innen: Rechtsklick auf einen Albumnamen oder Artistnamen (Plex-Aehnlichkeit wie auf der Album- und Artistseite).
   Rechtsklick auf Bilder bleibt die Bildsuche (img.cov wird hier uebersprungen). */
async function openSimLinks(anchor, kind, req, name){
  closeMenu(); const tok = ++MENU_TOK; const isA = kind === 'album';
  const put = html => { let s = $('simmenu'); if(!s){ s = document.createElement('div'); s.id = 'simmenu'; document.body.appendChild(s); } s.innerHTML = html; SIMA = anchor; placeAt(s, anchor); return s; };
  put(`<div class="empty">${isA ? 'Loading similar albums …' : 'Loading similar artists …'}</div>`);
  let items; try { items = (await call('POST', isA ? '/api/library/similar' : '/api/library/similar-artists', {...req, hide: hidePayload()})).items || []; } catch(e){ if(tok === MENU_TOK) closeMenu(); return note((isA ? 'Similar albums' : 'Similar artists') + ' nicht abrufbar: ' + e.message, 6000); }
  if(tok !== MENU_TOK) return;
  const row = x => isA
    ? `<div style="gap:8px;justify-content:flex-start;align-items:center">${cov('album', x.alb, 32)}<span><a href="#" class="lnk" data-album="${esc(x.album)}" data-bid="${x.bid}" data-aa="${esc(x.artist)}">${esc(x.album)}</a><br><small class="hint">${esc(x.artist)}${x.year ? ' · ' + x.year : ''}</small></span></div>`
    : `<div style="gap:8px;justify-content:flex-start;align-items:center">${cov('artist', x.art, 32, true)}<span>${aLnk(x.name)}</span></div>`;
  const m = put(`<div style="cursor:default"><b>${isA ? 'Similar albums' : 'Similar artists'}${name ? ' · ' + esc(name) : ''}</b></div>` + (items.length ? items.map(row).join('') : `<div class="empty">${isA ? 'No similar albums found (Plex may not have analyzed the album yet).' : 'No similar artists found.'}</div>`));
  m.querySelectorAll('div > span > a.lnk, div > a.lnk').forEach(a => { const d = a.closest('div'); d.onclick = ev => { if(ev.target !== a) a.click(); }; });
}
document.addEventListener('contextmenu', ev => {
  if(ev.defaultPrevented || !SESSION) return;
  if(ev.target.closest && ev.target.closest('img.cov')) return;
  const a = ev.target.closest && ev.target.closest('a.lnk[data-album], a.lnk[data-artist], a.lnk[data-g][data-alb]'); if(!a) return;
  ev.preventDefault();
  if(a.dataset.alb != null) openSimLinks(a, 'album', {alb: a.dataset.alb}, a.textContent.trim());
  else if(a.dataset.album != null && a.dataset.album !== '') openSimLinks(a, 'album', {bid: a.dataset.bid, album: a.dataset.album, artist: a.dataset.aa}, a.dataset.album);
  else openSimLinks(a, 'artist', {name: a.dataset.artist}, a.dataset.artist);
});
document.addEventListener('contextmenu', ev => {
  const a = ev.target.closest && ev.target.closest('[data-sim]'); if(!a || !SESSION) return;
  ev.preventDefault(); openSimTracks(a, +a.dataset.sim, a.textContent.trim());
});

/* Sterne-Bewertung (Plex: 0-10 = 0-5 Sterne in halben Schritten); lokale Aenderungen in RATO, damit alle Anzeigen aktuell bleiben */
const RATO = {};
const rv = (k, id, r10) => (k + id) in RATO ? RATO[k + id] : (r10 == null ? 0 : r10 / 2);
const stars = (k, id, r10) => id == null ? '' : `<span class="stars" data-sk="${k}" data-sid="${id}" style="--p:${rv(k, id, r10) * 20}%" title="Rating: click the left/right half of a star; clicking the same value again removes it">★★★★★</span>`;
const starVal = (el, ev) => { const r = el.getBoundingClientRect(); return Math.min(5, Math.max(0.5, Math.ceil(((ev.clientX - r.left) / r.width) * 10) / 2)); };
document.addEventListener('mousemove', ev => { const el = ev.target.closest && ev.target.closest('.stars'); if(!el) return;
  if(el.dataset.o == null) el.dataset.o = el.style.getPropertyValue('--p'); el.style.setProperty('--p', starVal(el, ev) * 20 + '%'); });
document.addEventListener('mouseout', ev => { const el = ev.target.closest && ev.target.closest('.stars');
  if(el && el.dataset.o != null && !el.contains(ev.relatedTarget)){ el.style.setProperty('--p', el.dataset.o); delete el.dataset.o; } });
async function rateStars(el, ev){
  const k = el.dataset.sk, id = el.dataset.sid, cur = parseFloat(el.dataset.o != null ? el.dataset.o : el.style.getPropertyValue('--p')) / 20;
  let v = starVal(el, ev); if(v === cur) v = 0;
  try { await call('POST', '/api/rate', {kind: k, id: +id, rating: v || null}); } catch(e){ return note('Rating failed: ' + e.message, 6000); }
  RATO[k + id] = v;
  const sel = `.stars[data-sk="${k}"][data-sid="${id}"]`;
  [...document.querySelectorAll(sel), ...(MP.el ? MP.el.querySelectorAll(sel) : [])].forEach(s => { s.style.setProperty('--p', v * 20 + '%'); if(s.dataset.o != null) s.dataset.o = v * 20 + '%'; });
  note(v ? `Rating: ${v.toString()} stars` : 'Rating removed', 1800);
}
document.addEventListener('click', ev => {
  const el = ev.target.closest && ev.target.closest('.stars'); if(!el) return; ev.preventDefault(); ev.stopPropagation(); rateStars(el, ev);
}, true);
/* Künstler*innen- und Album-Links (ueberall gleich): fuehren zur jeweiligen Seite in der Bibliothek */
const aLnk = name => name ? `<a href="#" class="lnk" data-artist="${esc(name)}" title="Open artist page">${esc(name)}</a>` : '';
const bLnk = (album, bid, artist) => album ? `<a href="#" class="lnk" data-album="${esc(album)}"${bid != null ? ` data-bid="${bid}"` : ''}${artist ? ` data-aa="${esc(artist)}"` : ''} title="Open album page">${esc(album)}</a>` : '';
document.addEventListener('click', ev => {
  const a = ev.target.closest && ev.target.closest('a.lnk[data-artist], a.lnk[data-album]'); if(!a) return;
  ev.preventDefault();
  const sim = linkImg(a, a.dataset.artist != null ? 'artist' : 'album');
  if(a.dataset.artist != null) return goLib(() => showArtist({name: a.dataset.artist}), sim);
  goLib(() => a.dataset.albid != null ? libTracks({view: 'alb', albid: +a.dataset.albid}).then(r => r.length ? showAlbum(r) : null).catch(e => note('Error: ' + e.message, 5000))
    : a.dataset.bid != null ? libTracks({view: 'alb', key: +a.dataset.bid}).then(r => r.length ? showAlbum(r) : null).catch(e => note('Error: ' + e.message, 5000))
                                    : showAlbumBy(a.dataset.album, a.dataset.aa), sim);
});
/* Zum angeklickten Text gehoeriges Bild (Artist-Thumbnail bzw. Albumcover) in der Naehe suchen, damit dort die Ladeanzeige erscheint; bei Mehrdeutigkeit keine */
function linkImg(a, kind){
  const sel = `img.cov[data-src*="/img/${kind}/"], img.cov[data-src*="/img/q/${kind}"]`;
  for(let n = a.parentElement, i = 0; n && n !== document.body && i < 6; n = n.parentElement, i++){
    const l = n.querySelectorAll(sel);
    if(l.length === 1) return l[0];
    if(l.length > 1) return null;
  }
  return null;
}
/* Klick auf ein Artist-Bild oeffnet die Artist-Seite, Klick auf ein Album-Cover die Release-Seite (auf allen Seiten) */
document.addEventListener('click', ev => {
  const im = ev.target.closest && ev.target.closest('img.cov[data-src]'); if(!im || ev.defaultPrevented) return;
  if(im.closest('a, button, input, select, #aimgw, #p-cov, #aid, .alatb, #lartist .plbar')) return;
  const q = /\/img\/q\/(artist|album|track)\?(.*)$/.exec(im.dataset.src || '');
  if(q){ ev.preventDefault(); const pr = new URLSearchParams(q[2]);
    if(q[1] === 'artist') return goLib(() => showArtistByName(pr.get('n')), im);
    if(q[1] === 'album') return goLib(() => showAlbumBy(pr.get('n'), pr.get('s') || undefined), im);
    return goLib(() => libTracks({view: 'alb', rk: +pr.get('rk')}).then(r => r.length ? showAlbum(r) : null).catch(e => note('Error: ' + e.message, 5000)), im); }
  const m = /\/img\/(album|artist)\/(\d+)\?/.exec(im.dataset.src || ''); if(!m) return;
  ev.preventDefault(); const id = +m[2];
  if(m[1] === 'artist') goLib(() => showArtist({artid: id}), im);
  else goLib(() => libTracks({view: 'alb', albid: id}).then(r => r.length ? showAlbum(r) : null).catch(e => note('Error: ' + e.message, 5000)), im);
});
/* ---------- Bibliothek (Titel / Alben / Artists) ----------
   Die Abfragen laufen im Programm (auch bei Hunderttausenden Titeln); die Seite bekommt nur die sichtbaren Treffer. */
/* Sortierung je Ansicht (Titel / Alben / Artists) getrennt merken, auch nach dem Schliessen */
const LSORT = {trk: {k: null, rev: false}, alb: {k: null, rev: false}, art: {k: null, rev: false}};
function applyLSort(o){ ['trk', 'alb', 'art'].forEach(v => { const x = (o && o[v]) || {}; LSORT[v] = {k: x.k ? String(x.k) : null, rev: !!x.rev}; }); }
async function loadLSort(){      /* im Programm gespeichert (Datei), ausserhalb im Browser */
  try { if(SESSION) { const pr = await call('GET', '/api/prefs'); applyLSort(pr.libsort); } else applyLSort(JSON.parse(localStorage.getItem('libsort'))); } catch(e){}
}
let HOMEHIDE = false;
async function loadHomePref(){ try { if(SESSION){ const pf = await call('GET', '/api/prefs'); HOMEHIDE = !!pf.homehide; YTIPHIDE = +pf.ytiphide || 0; } else { HOMEHIDE = localStorage.getItem('homehide') === '1'; YTIPHIDE = +localStorage.getItem('ytiphide') || 0; } } catch(e){} applyYTip(); $('homehide').checked = HOMEHIDE; $('homebody').classList.toggle('hideempty', HOMEHIDE); }
let YTIPHIDE = 0;
const yTipWindow = () => { const d = new Date(); return d.getMonth() === 0 && d.getDate() >= 7; };      /* 7.–31. Januar: Jahresfilter der Smart Collections in Plex anpassen */
function applyYTip(){ const w = yTipWindow(); $('ytipwrap').style.display = w ? 'flex' : 'none'; $('ytiphide').checked = YTIPHIDE === new Date().getFullYear(); $('homebody').classList.toggle('showytip', w && !$('ytiphide').checked); }
$('ytiphide').onchange = () => { YTIPHIDE = $('ytiphide').checked ? new Date().getFullYear() : 0; applyYTip(); try { if(SESSION) call('POST', '/api/prefs', {ytiphide: YTIPHIDE}).catch(() => {}); else localStorage.setItem('ytiphide', String(YTIPHIDE)); } catch(e){} };
$('homehide').onchange = () => { HOMEHIDE = $('homehide').checked; $('homebody').classList.toggle('hideempty', HOMEHIDE); try { if(SESSION) call('POST', '/api/prefs', {homehide: HOMEHIDE}).catch(() => {}); else localStorage.setItem('homehide', HOMEHIDE ? '1' : '0'); } catch(e){} };
const saveLSort = () => { try { if(SESSION) call('POST', '/api/prefs', {libsort: LSORT}).catch(() => {}); else localStorage.setItem('libsort', JSON.stringify(LSORT)); } catch(e){} };
const libHide = () => { try { return localStorage.getItem('libhide') === '1'; } catch(e){ return false; } };
const hidePayload = () => ({on: libHide(), sa: [...SA], sb: [...SB], stk: [...STK], stn: [...STN], sl: [...SL]});
const libTracks = body => call('POST', '/api/library/tracks', {...body, hide: hidePayload()}).then(r => { r.tracks.top = r.top; r.tracks.plays = r.plays; r.tracks.feat = r.feat; r.tracks.collab = r.collab; r.tracks.part = r.part || []; r.tracks.main = r.main; r.tracks.links = r.links; r.tracks.aliases = r.aliases || []; r.tracks.nosplit = r.nosplit || []; return r.tracks; });
const LIB = {meta: null, p: null, view: 'trk', rev: false, seq: 0, tload: 0, singles: false};
const SORTS = {
  trk: [['plays','Most played'],['last','Recently played'],['added','Recently added'],['artist','Artists A–Z'],['title','Tracks A–Z'],['year','Release year']],
  alb: [['plays','Most played'],['last','Recently played'],['added','Recently added'],['artist','Artists A–Z'],['title','Album A–Z'],['year','Release year']],
  art: [['alpha','Alphabetical (A–Z)'],['plays','Most played'],['last','Recently played'],['added','Recently added']]
};
const cmpStr = (a, b) => String(a ?? '').localeCompare(String(b ?? ''), 'en', {sensitivity: 'base'});
const cmpTrack = (a, b) => (a.year || 0) - (b.year || 0) || cmpStr(a.album, b.album) || (a.disc || 1) - (b.disc || 1) || (a.ix || 0) - (b.ix || 0) || cmpStr(a.title, b.title);
const dstr = s => s ? String(s).slice(0, 10) : '–';
const astr = e => e ? new Date(e * 1000).toISOString().slice(0, 10) : '–';
const toItems = tracks => tracks.map(x => ({rk: x.rk, title: x.title, artist: x.artist, dur: x.dur, alb: x.alb, r: x.r, album: x.album, bid: x.bid}));
let LSHOWN = [];
const relKind = sub => { const s = (sub || '').trim().toLowerCase(); return s === 'single' ? 'Single' : s === 'ep' ? 'EP' : s.includes('mixtape') ? 'Mixtape' : s.replace(/[\s_-]+/g, '') === 'djmix' || s.replace(/[\s_-]+/g, '') === 'djmixes' ? 'DJ Mix' : s.includes('remix') ? 'Remix' : s === 'demo' || s === 'demos' ? 'Demo' : s.includes('soundtrack') ? 'Soundtrack' : s === 'compilation' ? 'Compilation' : s === 'live' ? 'Live' : 'Album'; };   // Albumtyp, vom Server bestimmt (manuell, Plex-Format oder Titelanzahl)
const KIND_NAME = {Album: 'Album', EP: 'EP', Single: 'Single', Mixtape: 'Mixtape', 'DJ Mix': 'DJ mix', Remix: 'Remix album', Compilation: 'Compilation', Demo: 'Demo', Live: 'Live album', Soundtrack: 'Soundtrack'};
const KIND_PL = {Album: 'Albums', EP: 'EPs', Single: 'Singles', Mixtape: 'Mixtapes', 'DJ Mix': 'DJ mixes', Remix: 'Remix albums', Compilation: 'Compilations', Demo: 'Demos', Live: 'Live albums', Soundtrack: 'Soundtracks'};
const KIND_ORDER = ['Album', 'EP', 'Single', 'Mixtape', 'DJ Mix', 'Remix', 'Compilation', 'Demo', 'Live', 'Soundtrack'];
const SINGLE_MAX = 10;
/* Symbol vor dem +-Button: woher der Typ stammt (Tag = Plex-Format, ≈ = per Titelanzahl geschätzt, Hand = manuell) */
function kindBtn(a, attr){
  const src = a.src || 'est', n = a.tracks ? a.tracks.length : 0, kn = KIND_NAME[a.kind];
  const sym = src === 'man' ? '<svg viewBox="0 0 24 24" width="13" height="13" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="vertical-align:-2px"><path d="M18 11V6a2 2 0 0 0-4 0"/><path d="M14 10V4a2 2 0 0 0-4 0v2"/><path d="M10 10.5V6a2 2 0 0 0-4 0v8"/><path d="M18 8a2 2 0 1 1 4 0v6a8 8 0 0 1-8 8h-2c-2.8 0-4.5-.86-5.99-2.34l-3.6-3.6a2 2 0 0 1 2.83-2.82L7 15"/></svg>' : src === 'tag' ? '🏷' : '≈';
  const tip = src === 'man' ? `Manually set to “${kn}”${a.auto ? ` (automatic would be: ${KIND_NAME[a.auto]})` : ''} – click to change`
    : src === 'tag' ? `Type “${kn}” from the Plex format – click to change`
    : `Type “${kn}” estimated from the track count (${n} ${n === 1 ? 'track' : 'tracks'}) – click to change`;
  return `<button class="kbtn ${src}" data-menu="1" ${attr} title="${esc(tip)}">${sym}</button>`;
}
function openKindMenu(anchor, a, artist, onDone){
  const m = $('menu');
  m.innerHTML = `<div class="empty" style="padding:4px 10px;font-size:11px">Release type for “${esc(a.name)}”</div>` +
    KIND_ORDER.map(k => `<div data-kind="${k}"><span>${a.kind === k ? '✓ ' : ''}${KIND_NAME[k]}</span></div>`).join('') +
    (a.src === 'man' ? `<div data-kind=""><span>↺ Automatic assignment</span></div>` : '');
  const r = anchor.getBoundingClientRect();
  m.style.left = Math.max(8, Math.min(r.left, innerWidth - 250)) + 'px';
  m.style.top = Math.max(8, Math.min(r.bottom + 4, innerHeight - 320)) + 'px';
  m.hidden = false;
  m.querySelectorAll('[data-kind]').forEach(el => el.onclick = async () => {
    m.hidden = true; const t = el.dataset.kind;
    let rr; try { rr = await call('POST', '/api/reltype', {alb: a.alb, album: a.name, artist, year: a.year, t}); }
    catch(e){ return alert('Error: ' + e.message); }
    call('GET', '/api/library/singles').then(x => { SINGLES = new Set(x.keys); if(DATA.length) statsRefresh(); }).catch(() => {});
    note(t ? `“${a.name}” is now set to ${KIND_NAME[t]}.` : `“${a.name}” is assigned automatically again` + (rr && rr.reread ? ` (metadata re-read from Plex; Plex reports: ${(rr.reread.seen || []).join(' + ') || 'no format'}).` : rr && rr.reread_err ? ' (metadata could not be re-read).' : '.'), t ? 4500 : 5000);
    relPushRefresh();
    onDone();
  });
}

/* Zurueck-Navigation: Seiten (Album/Artist) merken, von wo man gekommen ist (Startseite, Statistik, Playlist, Liste oder andere Album-/Artist-Seite) */
const NAV = {stack: [], origin: null, back: false};
let LASTPAGE = null;
/* Scrollstand nach Aktualisierung/Zuordnung halten: die Seite wird asynchron neu aufgebaut, daher nach dem Aufbau (und kurz danach) zurueckscrollen, solange der Nutzer nicht selbst scrollt */
let KEEPY = null;
['wheel', 'touchstart', 'keydown', 'mousedown'].forEach(ev => window.addEventListener(ev, () => { KEEPY = null; }, {passive: true}));
function keepY(y){
  KEEPY = y;
  [100, 300, 700, 1500].forEach(ms => setTimeout(() => { if(KEEPY === y && window.scrollY < y - 4) window.scrollTo(0, y); }, ms));
  setTimeout(() => { if(KEEPY === y) KEEPY = null; }, 1600);
}
function curState(){
  const y = window.scrollY;
  if(!$('yir').hidden && LASTPAGE) return {fn: LASTPAGE, y, page: true};
  if(!$('home').hidden) return {fn: () => showTab('home'), y};
  if(!$('app').hidden) return {fn: () => showTab('ana'), y};
  if(!$('pl').hidden) return {fn: () => showTab('pl'), y};
  if(!$('col').hidden) return {fn: () => showTab('col'), y};
  if(!$('lib').hidden && !$('lartist').hidden && LASTPAGE) return {fn: LASTPAGE, y, page: true};
  return {fn: () => showTab('lib'), y};
}
/* Browser-Verlauf: jede neue Ansicht (Reiter, Album-/Artist-/Rückblick-Seite) wird als Verlaufseintrag abgelegt; dadurch funktionieren die seitlichen Maustasten
   (Zurück/Vor), Alt+Pfeil und die Pfeiltasten des Browsers wie auf jeder Webseite, und „← Zurück“ in der App geht denselben Weg */
const HIST = {list: [], i: -1, quiet: false};
try { history.scrollRestoration = 'manual'; } catch(e){}
function histPush(key, fn, page){
  if(HIST.quiet) return;
  const cur = HIST.list[HIST.i];
  if(cur) cur.y = window.scrollY;
  if(cur && cur.key === key && !page) return;      /* derselbe Reiter noch einmal: kein neuer Eintrag */
  const first = HIST.i < 0;
  HIST.list.length = HIST.i + 1; HIST.list.push({key, fn, page: !!page, y: 0}); HIST.i = HIST.list.length - 1;
  try { first ? history.replaceState({h: HIST.i}, '') : history.pushState({h: HIST.i}, ''); } catch(e){}
}
window.addEventListener('popstate', ev => {
  const n = ev.state && ev.state.h; if(n == null || !HIST.list[n]) return;
  const cur = HIST.list[HIST.i]; if(cur) cur.y = window.scrollY;
  HIST.i = n; const o = HIST.list[n];
  if(o.page) NAV.back = true;
  HIST.quiet = true; try { o.fn(); } finally { HIST.quiet = false; }
  [150, 600].forEach(ms => setTimeout(() => window.scrollTo(0, o.y), ms));
});
function navEnter(){
  const o = NAV.origin; NAV.origin = null;
  if(NAV.back){ NAV.back = false; return false; }
  NAV.stack.push(o || curState()); if(NAV.stack.length > 30) NAV.stack.shift();
  return true;
}
function navBack(){
  if(HIST.i > 0){ history.back(); return; }
  const o = NAV.stack.pop(); if(!o) return renderLib();
  if(o.page) NAV.back = true;
  o.fn(); [150, 600].forEach(ms => setTimeout(() => window.scrollTo(0, o.y), ms));
}
/* Ladeanzeige: die aktuelle Seite bleibt stehen, bis die Zielseite fertig geladen ist */
let BUSYN = 0, BUSYT = null;
function busy(on){
  const el = $('busy'); BUSYN = Math.max(0, BUSYN + (on ? 1 : -1));
  clearTimeout(BUSYT);
  if(BUSYN){ if(el.hidden){ el.hidden = false; } BUSYT = setTimeout(() => { if(BUSYN > 0) BUSYN = 0, el.hidden = true; }, 180000); }      // Sicherung: haengt ein Ladevorgang, wird die Unschaerfe nach 3 Minuten aufgehoben
  else el.hidden = true;
}
/* Alle Ladevorgaenge, die eine Seite aufbauen, laufen hinter einem leicht unscharfen Fenster mit Hinweis (Text erscheint erst bei laengerer Dauer); Hintergrundabfragen (Verlauf, Bilder, Scrobble ...) nicht */
/* Waehrend des Tippens in einem Suchfeld (Startseite, Bibliothek: Suche, Jahr) wird nicht das ganze Fenster unscharf, sondern nur die Ergebnisliste */
const typingNow = () => ['hsearch', 'lq', 'lyf', 'lyt'].includes((document.activeElement || {}).id);
function withBusy(fn){ return function(){
  const typing = typingNow(), box = typing ? $('ltable') : null;
  if(typing){ box.classList.add('ldg'); box._ldg = (box._ldg || 0) + 1; } else busy(true);
  const done = () => { if(typing){ if(--box._ldg <= 0) box.classList.remove('ldg'); } else busy(false); };
  let r; try { r = fn.apply(this, arguments); } catch(e){ done(); throw e; }
  return Promise.resolve(r).finally(done); }; }
function libShell(){      /* Bibliotheks-Reiter anzeigen, ohne die Liste neu aufzubauen */
  if(!$('lib').hidden) return;
  $('app').hidden = true; $('pl').hidden = true; $('col').hidden = true; $('home').hidden = true; $('yir').hidden = true; $('lib').hidden = false;
  ['home','ana','lib','pl','col'].forEach(x => $('tab-'+x).classList.toggle('on', x === 'lib'));
}
/* Ladesymbol direkt im angeklickten Cover bzw. Artist-Bild */
function imgSpin(im){
  if(!im || !im.getBoundingClientRect) return null;
  const r = im.getBoundingClientRect(); if(!r.width || !r.height) return null;
  const o = document.createElement('div'); o.className = 'imgspin'; o.innerHTML = '<i></i>';
  o.style.cssText = `left:${r.left + window.scrollX}px;top:${r.top + window.scrollY}px;width:${r.width}px;height:${r.height}px;border-radius:${getComputedStyle(im).borderRadius}`;
  document.body.appendChild(o); return () => o.remove();
}
async function goLib(fn, srcEl){
  NAV.origin = curState(); busy(true); const stop = imgSpin(srcEl);
  try{ await loadLib(); if(LIB.meta && LIB.meta.n) await fn(); }
  finally{ busy(false); if(stop) stop(); }
}
function showArtistByName(name){ return showArtist({name}); }
async function showAlbumBy(album, artist){
  let all; try { all = await libTracks({view: 'alb', album, artist}); } catch(e){ return note('Error: ' + e.message, 6000); }
  if(!all.length) return note(`“${album}” is not contained in the saved library data.`, 6000);
  showAlbum(all);
}
function showAlbum(all){
  const fresh = navEnter(); LASTPAGE = () => showAlbum(all); if(fresh) histPush('page', LASTPAGE, true);
  const tr = all.slice().sort(cmpTrack), t0 = tr[0], plays = tr.reduce((s, t) => s + t.plays, 0);
  const kind = relKind(t0.sub), dur = tr.reduce((s, t) => s + (t.dur || 0), 0);
  const ainfo = {name: t0.album, alb: t0.alb, year: t0.year, kind, src: t0.src, auto: t0.auto ? relKind(t0.auto) : '', tracks: tr};
  const mmss = ms => ms ? Math.floor(ms / 60000) + ':' + String(Math.floor(ms / 1000) % 60).padStart(2, '0') : '';
  const multi = new Set(tr.map(t => t.disc || 1)).size > 1;
  const aname = t0.aartist ?? t0.artist;
  let h = `<div class="aback"><button id="aback">← Back</button></div><div class="plbar ahd">${cov('album', t0.alb, 300)}<div class="ainf"><div class="aphead">Artist</div><a href="#" class="lnk aimg" id="aartimg" style="width:150px;height:150px" title="${esc(aname)}">${covq('artist', {n: aname}, 150, true)}</a><a href="#" class="lnk" id="aart" style="font-size:16px">${esc(aname)}</a><h2>${esc(t0.album)}</h2><small class="hint">${KIND_NAME[kind]} · ${t0.year || '–'} · ${tr.length} tracks · ${plays} Plays${dur ? ' · ' + fmtTime(dur) : ''}</small><span>${stars('a', t0.alb, t0.ra)}</span></div><div class="aright" id="aright"><div class="apwrap" id="apwrap" hidden><div class="aphead">Featured artists</div><div class="apart" id="apart"></div></div><div class="abtns"><div class="abrow"><button id="aplay">▶ Play album</button><button id="avinyl" title="Counts every track once as played in Plex (time: now) without playing any audio">💿 Scrobble vinyl</button><button id="arefresh" title="Read metadata in Plex and update it in CrateLens">🔄 Refresh release</button>${t0.src && t0.alb != null ? kindBtn(ainfo, 'id="akind"') : ''}<button data-menu="1" id="aadd">+</button></div></div></div></div>`;
  h += `<table class="altab"><thead><tr><th>#</th><th>Tracks</th><th>Duration</th><th>Rating</th><th>Plays</th><th>Recently played</th><th></th></tr></thead><tbody>${tr.map((t, i) =>
    `<tr><td>${multi ? (t.disc || 1) + '-' : ''}${t.ix || i + 1}</td><td>${t.rk ? TRLNK('data-p', i, t.title, t.rk) : esc(t.title)}</td><td>${mmss(t.dur)}</td><td>${stars('t', t.rk, t.r)}</td><td>${t.plays}</td><td>${dstr(t.last)}</td><td class="act">${t.rk ? HBT('data-th', i) : ''} ${scBtn(t.rk, t.title, t.dur)}<button data-m="${i}" data-menu="1">+</button></td></tr>`).join('')}</tbody></table>`;
  libShell(); const box = $('lartist'); box.innerHTML = h; box.hidden = false; $('ltable').hidden = true; window.scrollTo(0, KEEPY ?? 0);
  $('aback').onclick = navBack;
  const ci = box.querySelector('.plbar img.cov'); if(ci && SESSION && t0.alb != null){ ci.title = 'Right-click: change cover'; ci.style.cursor = 'context-menu'; ci.oncontextmenu = ev => { ev.preventDefault(); refreshImgNow('album', t0.alb); openArtistImg({name: t0.album, art: t0.alb}, 'album'); }; }
  $('aart').onclick = $('aartimg').onclick = ev => { ev.preventDefault(); showArtist({name: aname}); };
  $('aplay').onclick = () => playQueue(toItems(tr), 0);
  /* Beteiligte Artists: 150 px grosse Bilder mit Namen, hoechstens 4 pro Reihe und 2 Reihen (das letzte Feld wird bei Bedarf zu „+N“ mit Liste); breit rechts neben dem Infoblock, schmal ueber der Knopfreihe */
  const ap = $('apart'), apw = $('apwrap'), arg = $('aright');
  const partP = !SESSION ? Promise.resolve([]) : (tr.part || all.part) ? Promise.resolve(tr.part || all.part) : libTracks(t0.alb != null ? {view: 'alb', albid: t0.alb} : {view: 'alb', rk: t0.rk}).then(r => r.part || []).catch(() => []);
  partP.then(part => { if(!ap || !part.length || !ap.isConnected) return;
    const GAP = 6, IMG = 150, wide = () => window.matchMedia('(min-width:1300px)').matches, fit = () => {
      const avail = wide() ? 4 * IMG + 3 * GAP : arg.clientWidth; if(avail < 40) return;
      const cols = Math.max(1, Math.min(4, Math.floor((avail + GAP) / (IMG + GAP)))), s = Math.min(IMG, Math.floor((avail - (cols - 1) * GAP) / cols)), cap = cols * 2;
      const over = part.length > cap, shown = over ? part.slice(0, cap - 1) : part, w = Math.min(cols, shown.length + (over ? 1 : 0)) * (s + GAP) - GAP;
      const sig = s + '|' + cols + '|' + shown.length + '|' + wide(); if(ap.dataset.sig === sig) return; ap.dataset.sig = sig;
      arg.classList.toggle('two', part.length > 4 && wide());
      ap.style.width = w + 'px';
      ap.innerHTML = shown.map((e, i) => `<a href="#" class="lnk aptl" data-pi="${i}" style="width:${s}px" title="${esc(e.name)}${e.inlib === false ? ' · not in your library (click: search new releases)' : e.plays ? ' · ' + e.plays + ' Plays' : ''}"><span class="apim" style="width:${s}px;height:${s}px">${e.art != null ? cov('artist', e.art, s, true) : covq('artist', {n: e.name}, s, true)}</span><span class="apn">${esc(e.name)}</span></a>`).join('')
        + (over ? `<div class="aptl" style="width:${s}px"><button class="apmore" style="height:${s}px;width:${s}px" title="Show all featured artists">+${part.length - shown.length}</button><span class="apn">more</span></div>` : '');
      ap.querySelectorAll('a[data-pi]').forEach(a => a.onclick = ev => { ev.preventDefault(); ev.stopPropagation(); const e = part[+a.dataset.pi]; e.inlib === false ? openDisc(e.name) : showArtist({name: e.name}); });
      const mb = ap.querySelector('.apmore'); if(mb) mb.onclick = ev => { ev.stopPropagation(); openPartList(mb, part); };
    };
    apw.hidden = false; fit(); new ResizeObserver(fit).observe(arg);
  });
  $('aadd').title = 'Add to album collection …'; $('aadd').onclick = () => openCollMenu($('aadd'), 'album', t0.alb, t0.album);
  $('avinyl').onclick = () => vinylScrobble(tr); vinylBtn();
  $('arefresh').onclick = () => refreshRelease(t0); refreshBtn();
  if($('akind')) $('akind').onclick = () => openKindMenu($('akind'), ainfo, t0.aartist ?? t0.artist, () => { keepY(window.scrollY); NAV.back = true; showAlbumBy(t0.album, t0.aartist ?? t0.artist); });
  box.querySelectorAll('a[data-p]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(toItems(tr), +a.dataset.p); });
  box.querySelectorAll('button[data-th]').forEach(b => b.onclick = () => { const t = tr[+b.dataset.th]; trackHistory({rk: t.rk, name: t.title, sub: t.artist}); });
  box.querySelectorAll('button[data-m]').forEach(b => b.onclick = () => openMenu(b, [tr[+b.dataset.m]]));
  loadAlbumLinks(t0, box);
  loadSimilar(t0, box, tr);
}
/* Release aktualisieren: Plex liest dieses eine Release neu ein, danach liest CrateLens nur dieses Release neu (die Bibliothek wird nicht komplett neu aufgebaut) */
const RREF = {run: false};
const refreshBtn = () => { const b = $('arefresh'); if(!b) return; b.disabled = RREF.run;
  b.innerHTML = RREF.run ? '<span class="spin"></span> Refreshing …' : '🔄 Refresh release'; };
async function refreshRelease(t0){
  if(!SESSION || t0.alb == null) return;
  if(RREF.run) return note('A refresh is already in progress – please wait a moment.', 4000);
  RREF.run = true; refreshBtn();
  let rr; try { rr = await call('POST', '/api/album/refresh', {alb: t0.alb}); }
  catch(e){ RREF.run = false; refreshBtn(); return alert('Error: ' + e.message); }
  RREF.run = false;
  call('GET', '/api/library/singles').then(x => { SINGLES = new Set(x.keys); if(DATA.length) statsRefresh(); }).catch(() => {});
  note(`“${t0.album}” refreshed: ${rr.tracks} tracks${rr.added ? `, ${rr.added} new` : ''}${rr.removed ? `, ${rr.removed} removed` : ''} (Plex reports: ${(rr.seen || []).join(' + ') || 'no format'}).`, 5000);
  keepY(window.scrollY); NAV.back = true;
  try { const all = await libTracks({view: 'alb', albid: t0.alb}); if(all.length) showAlbum(all); } catch(e){ note('Error: ' + e.message, 6000); }
}
/* Vinyl: jeden Titel des Albums einmal in Plex als gespielt melden (Zeitpunkt = jetzt) */
const VINYL = {run: false, i: 0, n: 0};
const vinylBtn = () => { const b = $('avinyl'); if(!b) return; b.disabled = VINYL.run;
  b.innerHTML = VINYL.run ? `<span class="spin"></span> ${VINYL.i}/${VINYL.n} …` : '💿 Scrobble vinyl'; };
async function vinylScrobble(tr){
  if(!SESSION) return;
  if(VINYL.run) return note('A vinyl run is already in progress – please wait a moment.', 4000);
  if(!confirm(`Count all ${tr.length} tracks of “${tr[0].album}” once as played in Plex now?\n\nThe plays get the current time and cannot be undone.\nPlease do not interrupt the process (approx. ${Math.ceil(tr.length * 1.2)} seconds).`)) return;
  VINYL.run = true; VINYL.n = tr.length; VINYL.i = 0; let ok = 0; vinylBtn();
  for(let i = 0; i < tr.length; i++){
    VINYL.i = i + 1; vinylBtn();
    try { const r = await call('POST', '/api/scrobble', {rk: tr[i].rk, dur: tr[i].dur || 0}); ok++; if(r.play) liveCounted(r.play); }
    catch(e){ note(`Aborted at “${tr[i].title}”: ${e.message}`, 7000); break; }
    if(i < tr.length - 1) await new Promise(r => setTimeout(r, 1100));   /* verschiedene Zeitstempel, damit nichts als Dublette gilt */
  }
  VINYL.run = false; vinylBtn();
  note(ok === tr.length ? `Vinyl counted: ${ok} Tracks` : `${ok} of ${tr.length} tracks counted`, 5000);
}
/* Unter der Tracklist: bei Alben u. a. die Singles mit einem Titel des Albums, bei Singles die Releases, auf denen der Titel Nr. 1 der Single ebenfalls erscheint */
async function loadAlbumLinks(t0, box){
  if(!SESSION || t0.alb == null) return;
  let r; try { r = await call('POST', '/api/library/album-links', {alb: t0.alb, hide: hidePayload()}); } catch(e){ return; }
  const tab = box.querySelector('table.altab'), h2 = box.querySelector('h2');
  if(box.hidden || !tab || !h2 || !h2.textContent.includes(t0.album) || box.querySelector('#alinks, #arelated')) return;
  const tile = (a, extra) => `<div class="simc">${cov('album', a.alb, 120)}<div class="simt"><a href="#" class="lnk" data-bid="${a.bid}" data-album="${esc(a.album)}" title="Open album page">${esc(a.album)}</a></div><div class="sims">${aLnk(a.artist)}${a.year ? ' · ' + a.year : ''}</div>${extra}</div>`;
  const vis = (r.items || []).filter(x => !x.hidden), single = r.mode === 'single';
  const head = single ? 'Also included on' : 'Singles with tracks from this album';
  const pen = `<button class="pen" id="alken" title="Edit assignment">${PENSVG}</button>`;
  const redo = () => { keepY(window.scrollY); NAV.back = true; showAlbumBy(t0.album, t0.aartist ?? t0.artist); };
  let after = tab;
  const d1 = document.createElement('div'); d1.id = 'alinks'; d1.style.marginTop = '22px';
  d1.innerHTML = vis.length ? `<h3 style="margin:0 0 10px;font-size:14px">${head} ${pen}</h3><div class="simgrid">${vis.map(a => tile(a, a.track ? `<div class="sims">Track: ${esc(a.track)}</div>` : '<div class="sims">assigned by hand</div>')).join('')}</div>`
    : `<div class="hint" style="padding:6px 10px;border:1px solid var(--line);border-radius:8px">${head} (0) ${pen}</div>`;
  after.insertAdjacentElement('afterend', d1); after = d1;
  d1.querySelector('#alken').onclick = () => openAlinks(t0, r, redo, 's');
  const relV = (r.related || []).filter(x => !x.hidden);
  if(r.rel_ok || (r.related && r.related.length)){
    const d = document.createElement('div'); d.id = 'arelated'; d.style.marginTop = '22px';
    const pen2 = `<button class="pen" id="arlen" title="Edit assignment">${PENSVG}</button>`;
    d.innerHTML = relV.length ? `<h3 style="margin:0 0 10px;font-size:14px">Related releases ${pen2}</h3><div class="simgrid">${relV.map(a => tile(a, `<div class="sims">${esc(KIND_NAME[a.sub] || a.sub)}${a.man ? ' · assigned by hand' : ''}</div>`)).join('')}</div>`
      : `<div class="hint" style="padding:6px 10px;border:1px solid var(--line);border-radius:8px">Related releases (0) ${pen2}</div>`;
    after.insertAdjacentElement('afterend', d);
    d.querySelector('#arlen').onclick = () => openAlinks(t0, r, redo, 'r');
  }
}
/* Zuordnung Single <-> Album von Hand korrigieren (analog zu „Erscheint auf“): Eintraege ausblenden/einblenden, Releases per Suche (Album oder Artist, naechstes Erscheinungsjahr zuerst) hinzufuegen oder wieder entfernen */
function openAlinks(t0, r0, onChange, which){
  document.getElementById('appdlg')?.remove();
  const rel = which === 'r', single = r0.mode === 'single';
  const dlg = document.createElement('div'); dlg.id = 'appdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  let items = ((rel ? r0.related : r0.items) || []).slice(), last = -1, hits = [], seq = 0, qt; const sel = new Set();
  dlg.innerHTML = `<div class="box" style="width:min(720px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">${rel ? 'Related releases' : single ? 'Also included on' : 'Singles with tracks from this album'} <small class="hint" id="ap-n"></small></h3><button id="ap-x">✕</button></div>
    <div class="hint" style="margin:6px 0 10px">Here you can correct the automatic assignment: hide entries and add ${rel ? 'releases of all types except singles' : single ? 'releases of other types' : 'singles'} by hand. This only applies to “${esc(t0.album)}”; nothing is changed in Plex.</div>
    <div class="hrow" style="position:sticky;top:-16px;background:var(--card);z-index:1"><label style="flex:1;display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="ap-all" style="width:auto"> Select all</label><button id="ap-hide" disabled>Hide</button><button id="ap-show" disabled>Show</button><button id="ap-rm" disabled title="Remove entries added by hand">Remove</button></div>
    <div id="ap-list"></div>
    <h4 style="margin:16px 0 4px;font-size:13px">Add release</h4>
    <input type="search" id="ap-q" placeholder="Search album or artist …">
    <div id="ap-res" class="hint" style="margin-top:6px"></div></div>`;
  document.body.appendChild(dlg);
  const L = dlg.querySelector('#ap-list'), R = dlg.querySelector('#ap-res');
  const kindOf = x => KIND_NAME[relKind(x.sub)];
  const upd = () => {
    const s = items.filter(x => sel.has(x.alb));
    dlg.querySelector('#ap-hide').disabled = !s.some(x => !x.hidden && !x.man);
    dlg.querySelector('#ap-show').disabled = !s.some(x => x.hidden);
    dlg.querySelector('#ap-rm').disabled = !s.some(x => x.man);
    const sc = items.filter(x => x.alb != null); dlg.querySelector('#ap-all').checked = !!sc.length && sc.every(x => sel.has(x.alb));
  };
  const drawList = () => {
    dlg.querySelector('#ap-n').textContent = `· ${items.filter(x => !x.hidden).length} visible` + (items.some(x => x.hidden) ? `, ${items.filter(x => x.hidden).length} hidden` : '');
    L.innerHTML = items.length ? items.map((x, i) => `<div class="hrow${x.hidden ? ' hid' : ''}"><input type="checkbox" data-i="${i}"${sel.has(x.alb) ? ' checked' : ''}${x.alb == null ? ' disabled' : ''}>${cov('album', x.alb, 32)}<span><b class="t">${esc(x.album)}</b> <small class="hint">${esc(x.artist)}${x.year ? ' · ' + x.year : ''} · ${esc(kindOf(x))}${x.man ? ' · added by hand' : ''}${x.hidden ? ' · hidden' : ''}</small></span></div>`).join('')
      : '<div class="empty">No entries yet.</div>';
    upd();
  };
  const drawHits = () => {
    R.innerHTML = hits.length ? hits.map((x, i) => `<div class="hrow">${cov('album', x.alb, 32)}<span><b class="t">${esc(x.album)}</b> <small class="hint">${esc(x.artist)}${x.year ? ' · ' + x.year : ''} · ${esc(kindOf(x))}${x.dist != null ? ' · ' + (x.dist === 0 ? 'same year' : x.dist + (x.dist === 1 ? ' year apart' : ' years apart')) : ''}</small></span><button data-add="${i}" title="Add assignment">+</button></div>`).join('')
      : (dlg.querySelector('#ap-q').value.trim() ? 'No results.' : '');
  };
  const reload = async () => { try { r0 = await call('POST', '/api/library/album-links', {alb: t0.alb, hide: hidePayload()}); items = (rel ? r0.related : r0.items) || []; } catch(err){} drawList(); };
  const act = async (key, ids, msg) => {
    try { await call('POST', '/api/alinks/set', {alb: t0.alb, kind: which, [key]: ids}); } catch(err){ return note('Failed: ' + err.message, 6000); }
    ids.forEach(id => sel.delete(id)); await reload(); if(key === 'add') runSearch(); onChange.dirty = true; if(msg) note(msg, 2500);
  };
  const runSearch = async () => {
    const q = dlg.querySelector('#ap-q').value.trim(), my = ++seq;
    if(!q){ hits = []; drawHits(); return; }
    let r; try { r = await call('POST', '/api/alinks/search', {alb: t0.alb, kind: which, q}); } catch(err){ R.textContent = 'Search failed: ' + err.message; return; }
    if(my !== seq) return; hits = r.items || []; drawHits();
  };
  const close = () => { dlg.remove(); if(onChange.dirty){ onChange.dirty = false; onChange(); } };
  dlg.onclick = ev => { if(ev.target === dlg) close(); };
  dlg.querySelector('#ap-x').onclick = close;
  dlg.querySelector('#ap-q').oninput = () => { clearTimeout(qt); qt = setTimeout(runSearch, 300); };
  dlg.querySelector('#ap-all').onchange = ev => { items.forEach(x => { if(x.alb == null) return; ev.target.checked ? sel.add(x.alb) : sel.delete(x.alb); }); drawList(); };
  L.addEventListener('click', ev => {
    const c = ev.target.closest('input[data-i]'); if(!c) return; const i = +c.dataset.i;
    if(ev.shiftKey && last >= 0){ const [a, z] = [Math.min(i, last), Math.max(i, last)]; for(let k = a; k <= z; k++){ const x = items[k]; if(x.alb == null) continue; c.checked ? sel.add(x.alb) : sel.delete(x.alb); } drawList(); }
    else { const x = items[i]; c.checked ? sel.add(x.alb) : sel.delete(x.alb); upd(); }
    last = i; });
  R.addEventListener('click', ev => { const b = ev.target.closest('button[data-add]'); if(!b) return; const x = hits[+b.dataset.add]; act('add', [x.alb], `“${x.album}” added`); });
  dlg.querySelector('#ap-hide').onclick = () => act('hide', items.filter(x => sel.has(x.alb) && !x.hidden && !x.man).map(x => x.alb), 'Hidden');
  dlg.querySelector('#ap-show').onclick = () => act('unhide', items.filter(x => sel.has(x.alb) && x.hidden).map(x => x.alb), 'Shown');
  dlg.querySelector('#ap-rm').onclick = () => act('remove', items.filter(x => sel.has(x.alb) && x.man).map(x => x.alb), 'Removed');
  drawList();
}
/* Aehnliche Veroeffentlichungen (Plex-Schallanalyse); bleibt unsichtbar, wenn Plex keine Daten liefert */
async function loadSimilar(t0, box, tr){
  if(!SESSION || t0.alb == null) return;
  if(relKind(t0.sub) === 'Single' && tr && tr[0] && tr[0].rk != null){       /* Single: statt aehnlicher Veroeffentlichungen aehnliche Titel (zum Titel Nr. 1) */
    let its; try { its = (await call('POST', '/api/library/similar-tracks', {rk: tr[0].rk, hide: hidePayload()})).items; } catch(e){ return; }
    const h2s = box.querySelector('h2');
    if(!its || !its.length || box.hidden || !h2s || !h2s.textContent.includes(t0.album) || box.querySelector('#asim')) return;
    const ds = document.createElement('div'); ds.id = 'asim'; ds.style.marginTop = '22px';
    const dur = ms => ms ? Math.floor(ms / 60000) + ':' + String(Math.floor(ms / 1000) % 60).padStart(2, '0') : '';
    ds.innerHTML = `<h3 style="margin:0 0 10px;font-size:14px">Similar tracks</h3><div style="overflow-x:auto"><table><thead><tr><th></th><th>Tracks</th><th>Artists</th><th>Album</th><th>Duration</th><th>Rating</th><th>Plays</th><th>Genre</th><th>Year</th><th>Recently played</th><th>Added</th><th></th></tr></thead><tbody>${its.map((x, i) =>
      `<tr><td style="width:48px">${cov('album', x.alb, 40)}</td><td>${x.rk ? TRLNK('data-sp', i, x.title, x.rk) : esc(x.title)}</td><td>${aLnk(x.artist)}</td><td>${bLnk(x.album, x.bid)}</td><td>${dur(x.dur)}</td><td>${stars('t', x.rk, x.r)}</td><td>${x.plays}</td><td>${esc((x.genres || []).join(', '))}</td><td>${x.year || ''}</td><td>${dstr(x.last)}</td><td>${astr(x.added)}</td><td class="act">${x.rk ? HBT('data-sh', i) : ''} ${scBtn(x.rk, x.title, x.dur)}<button data-sm2="${i}" data-menu="1" title="Add to playlist …">+</button></td></tr>`).join('')}</tbody></table></div>`;
    box.appendChild(ds);
    ds.querySelectorAll('a[data-sp]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(toItems([its[+a.dataset.sp]]), 0, true); });      // wie in der Titelansicht der Bibliothek: nur dieser Titel
    ds.querySelectorAll('button[data-sh]').forEach(b => b.onclick = () => { const e = its[+b.dataset.sh]; trackHistory({rk: e.rk, name: e.title, sub: e.artist}); });
    ds.querySelectorAll('button[data-sm2]').forEach(b => b.onclick = () => openMenu(b, [its[+b.dataset.sm2]]));
    return;
  }
  let items; try { items = (await call('POST', '/api/library/similar', {alb: t0.alb, hide: hidePayload()})).items; } catch(e){ return; }
  const h2 = box.querySelector('h2');
  if(!items || !items.length || box.hidden || !h2 || !h2.textContent.includes(t0.album) || box.querySelector('#asim')) return;
  const d = document.createElement('div'); d.id = 'asim'; d.style.marginTop = '22px';
  d.innerHTML = `<h3 style="margin:0 0 10px;font-size:14px">Similar releases</h3><div class="simgrid">${items.map(a =>
    `<div class="simc">${cov('album', a.alb, 120)}<div class="simt"><a href="#" class="lnk" data-bid="${a.bid}" data-album="${esc(a.album)}" title="Open album page">${esc(a.album)}</a></div><div class="sims">${aLnk(a.artist)}${a.year ? ' · ' + a.year : ''}</div></div>`).join('')}</div>`;
  box.appendChild(d);
}
/* ---------- Artistseite: Ansicht (Liste/Reihe), Erscheint auf, Aehnliche Kuenstler*innen, Kollaborationen ---------- */
let ARTVIEW = 'list', ARTVIEW_LOADED = false;
/* ---------- Releasegruppen auf der Artistseite: Releases gleichen Titels, die sich nur durch Zusaetze unterscheiden (Deluxe Edition, Re-Issue ...), und von Hand gebildete Gruppen ---------- */
const GRP_TERMS = ["Re-Release", "Re-Issue", "Reissue", "Rerelease", "Re-Edition", "Remaster", "Remastered", "Remastered Edition", "Remastered Version", "Digitally Remastered", "Re-Mastered", "Re-Recorded", "Rerecorded", "Redux", "Revisited", "Reloaded", "Deluxe", "Deluxe Edition", "Deluxe Version", "Deluxe Expanded Edition", "Super Deluxe", "Super Deluxe Edition", "Ultra Deluxe", "Expanded", "Expanded Edition", "Expanded Version", "Extended", "Extended Edition", "Extended Version", "Special Edition", "Special Version", "Special Deluxe Edition", "Collector's Edition", "Collectors Edition", "Collector's Version", "Anniversary Edition", "Anniversary Version", "Anniversary Deluxe Edition", "10th Anniversary Edition", "20th Anniversary Edition", "25th Anniversary Edition", "Platinum Edition", "Gold Edition", "Silver Edition", "Diamond Edition", "Limited Edition", "Limited Version", "Limited Deluxe Edition", "Bonus Edition", "Bonus Version", "Bonus Track Version", "Bonus Track Edition", "With Bonus Tracks", "Legacy Edition", "Definitive Edition", "Complete Edition", "Ultimate Edition", "Tour Edition", "Fan Edition", "Fan Club Edition", "Standard Edition", "Standard Version", "Regular Edition", "New Edition", "Revised Edition", "Updated Edition", "Original Edition", "Original Version", "Original Release", "Reprise Edition", "Reimagined", "Reimagined Edition", "Remixed Edition", "Remix Edition", "Digital Edition", "Digital Deluxe", "Digital Deluxe Edition", "Digipak Edition", "Japanese Edition", "Japan Edition", "Japan Version", "US Edition", "UK Edition", "European Edition", "International Edition", "International Version", "Asian Edition", "Import Edition", "Vinyl Edition", "Vinyl Reissue", "CD Edition", "Cassette Edition", "Picture Disc Edition", "Record Store Day Edition", "Anniversary Reissue", "Expanded Reissue", "Deluxe Reissue", "Remastered Reissue", "Re-Pressing", "Repress", "Re-Press", "Re-Edit", "Reedition"];
const GRP_T = (() => {
  const pat = t => t.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/-/g, '[-\\s]?').replace(/'/g, "[’'`]?").replace(/\s+/g, '[-\\s]+');
  const alt = GRP_TERMS.slice().sort((a, b) => b.length - a.length).map(pat).join('|') + '|(?:\\d+(?:st|nd|rd|th)[-\\s]+)?anniversary(?:[-\\s]+(?:edition|version|reissue|re-issue|deluxe edition))?|remaster(?:ed)?[-\\s]+\\d{4}|\\d{4}[-\\s]+remaster(?:ed)?(?:[-\\s]+(?:version|edition))?';
  const B = '(?<![\\p{L}\\p{N}])', E = '(?![\\p{L}\\p{N}])';
  return {test: new RegExp(B + '(?:' + alt + ')' + E, 'iu'), tail: new RegExp('[\\s,]+(?:\\d{4}[-\\s]+)?(?:' + alt + ')(?:[-\\s]+\\d{4})?\\s*$', 'iu')};
})();
/* Titel ohne Zusaetze: Klammern mit Begriff, Zusatz nach Bindestrich/Doppelpunkt, Begriff am Titelende */
function grpCore(nm){
  let s = String(nm || '');
  s = s.replace(/\s*[\(\[][^\)\]]*[\)\]]/g, m => GRP_T.test.test(m) ? '' : m);
  const cut = s.search(/\s+[-–—:]\s+(?!.*\s[-–—:]\s)/u);
  if(cut > 0 && GRP_T.test.test(s.slice(cut))) s = s.slice(0, cut);
  for(let i = 0; i < 3; i++){ const t = s.replace(GRP_T.tail, ''); if(t === s || !t.trim()) break; s = t; }
  s = s.trim(); return s || String(nm || '');
}
const grpKey = nm => grpCore(nm).toLowerCase().normalize('NFKD').replace(/[̀-ͯ]/g, '').replace(/[^\p{L}\p{N}]+/gu, '');
const TITLE_GRP = 'Combine releases with the same title that differ only by additions such as Deluxe Edition or Re-Issue into one entry (not for singles)';
let ARTGROUP = true, RG = {groups: [], excl: []};
try { ARTGROUP = localStorage.getItem('artgroup') !== '0'; } catch(e){}
const saveRG = () => { try { if(SESSION) call('POST', '/api/prefs', {relgroups: RG}).catch(() => {}); else localStorage.setItem('relgroups', JSON.stringify(RG)); } catch(e){} };
const grpTog = (id, attr = '') => `<label class="gtog" title="${TITLE_GRP}"><input type="checkbox" id="${id}"${attr}${ARTGROUP ? ' checked' : ''}> Group albums</label>`;
const grpBody = () => ARTGROUP ? {grp: true, gt: GRP_TERMS, rg: RG} : {};
const saveArtGroup = () => { try { if(SESSION) call('POST', '/api/prefs', {artgroup: ARTGROUP}).catch(() => {}); else localStorage.setItem('artgroup', ARTGROUP ? '1' : '0'); } catch(e){} };
/* Eintraege einer Kategorie: einzelne Releases oder Gruppen ({...aeltestes Release, vers, manual, plays = Summe}); Singles werden nie gruppiert */
function grpEntries(k, g){
  if(!ARTGROUP || k === 'Single') return g;
  const byAlb = new Map(g.filter(a => a.alb != null).map(a => [a.alb, a])), ex = new Set(RG.excl), used = new Set(), out = [];
  const old = (x, y) => (+x.year || 9999) - (+y.year || 9999) || (Math.min(...x.tracks.map(t => t.added || 1e12)) - Math.min(...y.tracks.map(t => t.added || 1e12)));
  const mk = (mem, manual) => { mem = mem.slice().sort(old); const rep = mem[0]; return {...rep, name: grpCore(rep.name), plays: mem.reduce((n, a) => n + a.plays, 0), vers: mem, manual}; };
  for(const ids of RG.groups){ const mem = ids.map(i => byAlb.get(i)).filter(a => a && !used.has(a)); if(mem.length >= 2){ mem.forEach(a => used.add(a)); out.push(mk(mem, true)); } }
  const auto = new Map();
  for(const a of g){ if(a.alb == null || used.has(a) || ex.has(a.alb)) continue; const key = grpKey(a.name); if(!key) continue; (auto.get(key) || auto.set(key, []).get(key)).push(a); }
  for(const mem of auto.values()) if(mem.length >= 2){ mem.forEach(a => used.add(a)); out.push(mk(mem, false)); }
  g.forEach(a => { if(!used.has(a)) out.push(a); });
  return out.sort((a, b) => (b.year || 0) - (a.year || 0) || cmpStr(a.name, b.name));
}

const ARTEXP = {name: null, set: new Set()};      /* Kategorien, die in der Reihenansicht ausnahmsweise als volle Liste gezeigt werden */
async function loadArtView(){
  ARTVIEW_LOADED = true;
  try { if(SESSION){ const pr = await call('GET', '/api/prefs'); if(pr.artview) ARTVIEW = pr.artview === 'row' ? 'row' : 'list'; ARTGROUP = pr.artgroup !== false; if(pr.relgroups && typeof pr.relgroups === 'object') RG = {groups: pr.relgroups.groups || [], excl: pr.relgroups.excl || []}; }
        else { const v = localStorage.getItem('artview'); if(v) ARTVIEW = v === 'row' ? 'row' : 'list'; ARTGROUP = localStorage.getItem('artgroup') !== '0'; const r = JSON.parse(localStorage.getItem('relgroups') || 'null'); if(r && typeof r === 'object') RG = {groups: r.groups || [], excl: r.excl || []}; } } catch(e){}
}
const saveArtView = () => { try { if(SESSION) call('POST', '/api/prefs', {artview: ARTVIEW}).catch(() => {}); else localStorage.setItem('artview', ARTVIEW); } catch(e){} };
let FEAT_SINGLES = true;   /* Reihe „Erscheint auf“ auf der Artistseite: Singles zeigen (Standard) oder ausblenden */
const LINKSVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 13a5 5 0 0 0 7.5.5l3-3a5 5 0 0 0-7-7l-1.7 1.7"/><path d="M14 11a5 5 0 0 0-7.5-.5l-3 3a5 5 0 0 0 7 7l1.7-1.7"/></svg>';
const PENSVG = '<svg viewBox="0 0 24 24" width="15" height="15" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/></svg>';
const ptile = x => `<div class="simc">${cov('artist', x.art, 120, true)}<div class="simt">${aLnk(x.name)}</div>${x.n ? `<div class="sims">${x.tracks && x.tracks.length ? `<a href="#" class="lnk" data-cl="${esc(x.name)}" title="Show shared tracks">${x.n} Tracks</a>` : `${x.n} Tracks`}</div>` : ''}</div>`;
async function loadSimilarArtists(e, tok){
  if(!SESSION || e.art == null) return;
  let items = []; try { items = (await call('POST', '/api/library/similar-artists', {art: e.art, hide: hidePayload()})).items || []; } catch(err){}
  const a = $('arel2'); if(!a || a.dataset.tok !== tok) return;      /* inzwischen andere Seite */
  if(items.length) a.insertAdjacentHTML('afterbegin', `<section class="hsec simart"><h3>Similar artists</h3><div class="rg5">${items.slice(0, 10).map(ptile).join('')}</div></section>`);
  else if(!a.children.length) a.remove();
}
/* Fenster „Erscheint auf“: Eintraege ausblenden/einblenden, von Hand hinzugefuegte entfernen, Releases suchen und hinzufuegen (gilt nur fuer diese Kategorie dieses Artists) */
/* Gruppe angeklickt: Auswahl der Version, deren Albumseite geoeffnet werden soll */
/* Artists von Hand zusammenfuehren (nur in CrateLens): zugeordnete Artists erscheinen mit ihren Releases auf der Seite des Haupt-Artists; ein Klick auf ihren Namen fuehrt dorthin */
function openMerge(e, onChange){
  document.getElementById('mrgdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'mrgdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  let links = e.links.slice(), aliases = (e.aliases || []).slice(), nos = new Set((e.nosplit || []).map(x => x.toLowerCase())), hits = [], seq = 0, qt = 0;
  dlg.innerHTML = `<div class="box" style="width:min(560px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Merge artists <small class="hint">· ${esc(e.name)}</small></h3><button id="mg-x">✕</button></div>
    <div class="hint" style="margin:6px 0 10px">The releases of the linked artists also appear on this page, including under “Appears on”. The original names stay on the releases; clicking the name of a linked artist leads to this page. This applies in CrateLens only, nothing is changed in Plex.</div>
    <h4 style="margin:10px 0 2px;font-size:13px">Linked artists</h4><div id="mg-l"></div>
    <h4 style="margin:16px 0 2px;font-size:13px">Never split</h4><div class="hint" style="margin:0 0 4px">For fixed duos such as “A &amp; B” or “A x B”: if this exact name is tagged as album artist or track artist, it is never split into two entries in the participants. Credits with feat. in the title are still split.</div><div id="mg-ns"></div>
    <h4 style="margin:16px 0 4px;font-size:13px">Add artist</h4><input type="search" id="mg-q" placeholder="Search artist …" style="width:100%"><div id="mg-r" style="margin-top:6px"></div>
    <h4 style="margin:16px 0 2px;font-size:13px">Aliases</h4><div class="hint" style="margin:0 0 4px">Other names of this artist that do not have to exist as an artist in your library (for example a different spelling or a former stage name). They are taken into account for the participating artists and for the search for new releases. No tracks or albums are merged.</div><div id="mg-a"></div>
    <div style="display:flex;gap:6px;margin-top:6px"><input type="text" id="mg-an" placeholder="Enter an alias …" style="flex:1" maxlength="80"><button id="mg-ab">Add</button></div></div>`;
  document.body.appendChild(dlg);
  const L = dlg.querySelector('#mg-l'), R = dlg.querySelector('#mg-r'), Q = dlg.querySelector('#mg-q');
  const drawL = () => { L.innerHTML = links.length ? links.map((x, i) => `<div class="hrow">${cov('artist', x.art, 32, true)}<span><b class="t">${esc(x.name)}</b> <small class="hint">${x.n} Tracks</small></span><button data-rm="${i}" title="Remove link">✕</button></div>`).join('') : '<div class="empty">No artists linked yet.</div>'; };
  const NS = dlg.querySelector('#mg-ns');
  const drawN = () => { const nm = [e.name, ...links.map(x => x.name)]; NS.innerHTML = nm.map((x, i) => `<label class="hrow" style="gap:8px;cursor:pointer"><input type="checkbox" data-ns="${i}"${nos.has(x.toLowerCase()) ? ' checked' : ''}><span><b class="t">${esc(x)}</b></span></label>`).join('');
    NS.querySelectorAll('input').forEach(c => c.onchange = async () => { const x = nm[+c.dataset.ns]; try { const r = await call('POST', '/api/artmerge/set', {name: e.name, [c.checked ? 'nosplit_add' : 'nosplit_remove']: [x]}); nos = new Set((r.nosplit || []).map(y => y.toLowerCase())); e.nosplit = r.nosplit || []; onChange(); } catch(err){ c.checked = !c.checked; note('Failed: ' + err.message, 6000); } }); };
  const A = dlg.querySelector('#mg-a'), AN = dlg.querySelector('#mg-an');
  const drawA = () => { A.innerHTML = aliases.length ? aliases.map((x, i) => `<div class="hrow"><span><b class="t">${esc(x)}</b></span><button data-ar="${i}" title="Remove alias">✕</button></div>`).join('') : '<div class="empty">No aliases yet.</div>'; };
  const drawR = () => { R.innerHTML = hits.length ? hits.map((x, i) => `<div class="hrow">${cov('artist', x.art, 32, true)}<span><b class="t">${esc(x.name)}</b> <small class="hint">${x.n} tracks · ${x.plays} Plays</small></span><button data-add="${i}">Add</button></div>`).join('') : (Q.value.trim() ? '<div class="empty">No results.</div>' : ''); };
  const act = async body => {
    let r; try { r = await call('POST', '/api/artmerge/set', {name: e.name, ...body}); } catch(err){ return note('Failed: ' + err.message, 6000); }
    links = r.links || []; e.links = links; aliases = r.aliases || []; e.aliases = aliases; nos = new Set((r.nosplit || []).map(y => y.toLowerCase())); e.nosplit = r.nosplit || []; drawL(); drawA(); drawN(); runSearch(); onChange();
  };
  const runSearch = async () => {
    const q = Q.value.trim(), my = ++seq; if(!q){ hits = []; drawR(); return; }
    let r; try { r = await call('POST', '/api/artmerge/search', {name: e.name, q}); } catch(err){ R.textContent = 'Search failed: ' + err.message; return; }
    if(my !== seq) return; hits = r.items || []; drawR();
  };
  dlg.querySelector('#mg-x').onclick = () => dlg.remove();
  Q.oninput = () => { clearTimeout(qt); qt = setTimeout(runSearch, 250); };
  L.addEventListener('click', ev => { const b = ev.target.closest('button[data-rm]'); if(b) act({remove: [links[+b.dataset.rm].name]}); });
  R.addEventListener('click', ev => { const b = ev.target.closest('button[data-add]'); if(b) act({add: [hits[+b.dataset.add].name]}); });
  A.addEventListener('click', ev => { const b = ev.target.closest('button[data-ar]'); if(b) act({alias_remove: [aliases[+b.dataset.ar]]}); });
  const addAlias = () => { const v = AN.value.trim(); if(!v) return; AN.value = ''; act({alias_add: [v]}); };
  dlg.querySelector('#mg-ab').onclick = addAlias; AN.onkeydown = ev => { if(ev.key === 'Enter'){ ev.preventDefault(); addAlias(); } };
  drawL(); drawA(); drawN(); Q.focus();
}
function openPartList(anchor, part){
  closeMenu(); document.getElementById('partdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'partdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box" style="width:min(640px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:16px">Featured artists <small class="hint">(${part.length})</small></h3><button id="pd-x">✕</button></div><div class="pg">${part.map((e, i) => `<a href="#" data-pi="${i}" title="${esc(e.name)} · ${e.n} tracks on this release${e.inlib === false ? ' · not in your library (click: search new releases)' : ' · ' + e.plays + ' Plays'}"><span class="apim" style="width:100px;height:100px">${e.art != null ? cov('artist', e.art, 100, true) : covq('artist', {n: e.name}, 100, true)}</span><span class="apn">${esc(e.name)}</span></a>`).join('')}</div></div>`;
  document.body.appendChild(dlg);
  dlg.querySelector('#pd-x').onclick = () => dlg.remove();
  dlg.querySelectorAll('a[data-pi]').forEach(a => a.onclick = ev => { ev.preventDefault(); dlg.remove(); const e = part[+a.dataset.pi]; e.inlib === false ? openDisc(e.name) : showArtist({name: e.name}); });
}
function openVersions(anchor, en, pick){
  closeMenu(); const tok = ++MENU_TOK;
  let m = $('simmenu'); if(!m){ m = document.createElement('div'); m.id = 'simmenu'; document.body.appendChild(m); }
  m.innerHTML = `<div style="cursor:default"><b>Which version to open?</b></div>` + en.vers.map((v, i) => `<div data-vi="${i}" style="gap:8px;justify-content:flex-start;align-items:center">${v.alb != null || v.sub == null ? cov('album', v.alb, 32) : covq('album', {n: v.name, s: v.sub}, 32)}<span>${esc(v.name)}<br><small class="hint">${v.year || '–'} · ${v.tracks ? v.tracks.length : v.n} tracks · ${v.plays} Plays</small></span></div>`).join('');
  SIMA = anchor; placeAt(m, anchor);
  const go = pick || (v => v.tracks ? showAlbum(v.tracks) : libTracks({view: 'alb', key: v.key}).then(showAlbum).catch(err => note('Error: ' + err.message, 6000)));
  m.querySelectorAll('[data-vi]').forEach(d => d.onclick = () => { closeMenu(); go(en.vers[+d.dataset.vi]); });
}
/* Fenster „Gruppen“ einer Kategorie: Releases zusammenfassen, einzelne aus einer Gruppe entfernen, Gruppe aufloesen (nur in CrateLens, Plex bleibt unberuehrt) */
function openGroups(k, list, artistName, onChange){
  document.getElementById('grpdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'grpdlg'; dlg.onclick = ev => { if(ev.target === dlg) { dlg.remove(); onChange(); } };
  const sel = new Set(), ids = new Set(list.map(a => a.alb).filter(x => x != null));
  document.body.appendChild(dlg);
  const done = () => { saveRG(); draw(); };
  const draw = () => {
    const ents = grpEntries(k, list).filter(x => x.vers), inG = new Set(ents.flatMap(x => x.vers.map(v => v.alb))), free = list.filter(a => a.alb != null && !inG.has(a.alb));
    const grpHtml = ents.map((en, gi) => `<div class="grp"><div class="gh"><b style="flex:1">${esc(en.name)} <small class="hint">· ${en.vers.length} versions · ${en.manual ? 'by hand' : 'automatic'}</small></b><button data-dis="${gi}" title="Show all releases of this group individually again">Dissolve group</button></div>`
      + en.vers.map((v, vi) => `<div class="hrow">${cov('album', v.alb, 32)}<span><b class="t">${esc(v.name)}</b> <small class="hint">${v.year || '–'} · ${v.tracks.length} tracks · ${v.plays} Plays</small></span><button data-rm="${gi}:${vi}" title="Remove from group">✕</button></div>`).join('') + '</div>').join('') || '<div class="empty">No groups in this category.</div>';
    const freeHtml = free.map(a => `<div class="hrow"><input type="checkbox" data-s="${a.alb}"${sel.has(a.alb) ? ' checked' : ''}>${cov('album', a.alb, 32)}<span><b class="t">${esc(a.name)}</b> <small class="hint">${a.year || '–'} · ${a.tracks.length} tracks · ${a.plays} Plays</small></span></div>`).join('') || '<div class="empty">All releases of this category are already in groups.</div>';
    const nx = RG.excl.filter(x => ids.has(x)).length;
    dlg.innerHTML = `<div class="box" style="width:min(720px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Groups · ${esc(KIND_PL[k])} <small class="hint">· ${esc(artistName)}</small></h3><button id="gp-x">✕</button></div>
      <div class="hint" style="margin:6px 0 10px">Releases with the same title and additions such as Deluxe Edition or Re-Issue are combined automatically. Here you can combine further releases by hand and change groups. This applies only in CrateLens; nothing is changed in Plex.${ARTGROUP ? '' : ' <b>Grouping is switched off (“Group albums”).</b>'}</div>
      <h4 style="margin:10px 0 2px;font-size:13px">Groups</h4>${grpHtml}
      ${nx ? `<div style="margin:6px 0"><a href="#" id="gp-reset" class="lnk">Restore automatic grouping (${nx} removed releases allowed again)</a></div>` : ''}
      <h4 style="margin:16px 0 4px;font-size:13px">Combine</h4>
      <div class="hrow" style="position:sticky;top:-16px;background:var(--card);z-index:1"><span class="hint">${sel.size} selected</span><button id="gp-new" ${sel.size >= 2 ? '' : 'disabled'}>Combine as group</button>${ents.length ? `<select id="gp-to" style="width:auto;max-width:200px">${ents.map((en, gi) => `<option value="${gi}">${esc(en.name)}</option>`).join('')}</select><button id="gp-add" ${sel.size >= 1 ? '' : 'disabled'}>Add to group</button>` : ''}</div>
      ${freeHtml}</div>`;
    dlg.querySelector('#gp-x').onclick = () => { dlg.remove(); onChange(); };
    dlg.querySelectorAll('input[data-s]').forEach(c => c.onchange = () => { c.checked ? sel.add(+c.dataset.s) : sel.delete(+c.dataset.s); draw(); });
    const dropManual = alb => { RG.groups = RG.groups.map(g => g.filter(x => x !== alb)).filter(g => g.length >= 2); };
    dlg.querySelectorAll('button[data-rm]').forEach(b => b.onclick = () => { const [gi, vi] = b.dataset.rm.split(':').map(Number), v = ents[gi].vers[vi]; dropManual(v.alb); if(!RG.excl.includes(v.alb)) RG.excl.push(v.alb); done(); });
    dlg.querySelectorAll('button[data-dis]').forEach(b => b.onclick = () => { const en = ents[+b.dataset.dis]; en.vers.forEach(v => { dropManual(v.alb); if(!RG.excl.includes(v.alb)) RG.excl.push(v.alb); }); done(); });
    const rs = dlg.querySelector('#gp-reset'); if(rs) rs.onclick = ev => { ev.preventDefault(); RG.excl = RG.excl.filter(x => !ids.has(x)); done(); };
    dlg.querySelector('#gp-new').onclick = () => { const m = [...sel]; m.forEach(dropManual); RG.excl = RG.excl.filter(x => !m.includes(x)); RG.groups.push(m); sel.clear(); done(); };
    const ad = dlg.querySelector('#gp-add'); if(ad) ad.onclick = () => { const en = ents[+dlg.querySelector('#gp-to').value], m = [...sel]; m.forEach(dropManual);
      const have = en.vers.map(v => v.alb); en.vers.forEach(v => dropManual(v.alb)); RG.excl = RG.excl.filter(x => !m.includes(x) && !have.includes(x)); RG.groups.push([...have, ...m]); sel.clear(); done(); };
  };
  draw();
}
function openAppears(e, req, feat, onChange){
  document.getElementById('appdlg')?.remove();
  const dlg = document.createElement('div'); dlg.id = 'appdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  let items = feat.slice(), last = -1, hits = [], seq = 0, qt; const sel = new Set();
  dlg.innerHTML = `<div class="box" style="width:min(720px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Appears on <small class="hint" id="ap-n"></small></h3><button id="ap-x">✕</button></div>
    <div class="hint" style="margin:6px 0 10px">Here you can hide entries of this category and add releases by hand. This applies only to “Appears on” for ${esc(e.name)}; nothing is changed in Plex.</div>
    <div class="hrow" style="position:sticky;top:-16px;background:var(--card);z-index:1"><label style="flex:1;display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="ap-all" style="width:auto"> Select all</label><button id="ap-hide" disabled>Hide</button><button id="ap-show" disabled>Show</button><button id="ap-rm" disabled title="Remove entries added by hand">Remove</button></div>
    <div id="ap-list"></div>
    <h4 style="margin:16px 0 4px;font-size:13px">Add release</h4>
    <input type="search" id="ap-q" placeholder="Search album or track …">
    <div id="ap-res" class="hint" style="margin-top:6px"></div></div>`;
  document.body.appendChild(dlg);
  const L = dlg.querySelector('#ap-list'), R = dlg.querySelector('#ap-res');
  const kindOf = x => KIND_NAME[relKind(x.sub)];
  const upd = () => {
    const s = items.filter(x => sel.has(x.alb));
    dlg.querySelector('#ap-hide').disabled = !s.some(x => !x.hidden && !x.man);
    dlg.querySelector('#ap-show').disabled = !s.some(x => x.hidden);
    dlg.querySelector('#ap-rm').disabled = !s.some(x => x.man);
    const sc = items.filter(x => x.alb != null); dlg.querySelector('#ap-all').checked = !!sc.length && sc.every(x => sel.has(x.alb));
  };
  const drawList = () => {
    dlg.querySelector('#ap-n').textContent = `· ${esc(e.name)} · ${items.filter(x => !x.hidden).length} visible` + (items.some(x => x.hidden) ? `, ${items.filter(x => x.hidden).length} hidden` : '');
    L.innerHTML = items.length ? items.map((x, i) => `<div class="hrow${x.hidden ? ' hid' : ''}"><input type="checkbox" data-i="${i}"${sel.has(x.alb) ? ' checked' : ''}${x.alb == null ? ' disabled' : ''}>${cov('album', x.alb, 32)}<span><b class="t">${esc(x.album)}</b> <small class="hint">${esc(x.artist)}${x.year ? ' · ' + x.year : ''} · ${esc(kindOf(x))}${x.man ? ' · added by hand' : ''}${x.hidden ? ' · hidden' : ''}</small></span></div>`).join('')
      : '<div class="empty">No entries yet.</div>';
    upd();
  };
  const drawHits = () => {
    R.innerHTML = hits.length ? hits.map((x, i) => `<div class="hrow">${cov('album', x.alb, 32)}<span><b class="t">${esc(x.album)}</b> <small class="hint">${esc(x.artist)}${x.year ? ' · ' + x.year : ''} · ${esc(kindOf(x))} · match in ${x.via === 'album' ? 'album tag' : x.via === 'title' ? 'title tag' : 'artist tag'}</small></span><button data-add="${i}" title="Add to “Appears on”">+</button></div>`).join('')
      : (dlg.querySelector('#ap-q').value.trim() ? 'No results.' : '');
  };
  const reload = async () => { try { items = (await libTracks(req)).feat || []; } catch(err){} drawList(); };
  const act = async (key, ids, msg) => {
    try { await call('POST', '/api/appears/set', {name: e.name, [key]: ids}); } catch(err){ return note('Failed: ' + err.message, 6000); }
    ids.forEach(id => sel.delete(id)); await reload(); if(key === 'add') runSearch(); onChange(); if(msg) note(msg, 2500);
  };
  const runSearch = async () => {
    const q = dlg.querySelector('#ap-q').value.trim(), my = ++seq;
    if(!q){ hits = []; drawHits(); return; }
    let r; try { r = await call('POST', '/api/appears/search', {name: e.name, q}); } catch(err){ R.textContent = 'Search failed: ' + err.message; return; }
    if(my !== seq) return; hits = r.items || []; drawHits();
  };
  dlg.querySelector('#ap-x').onclick = () => dlg.remove();
  dlg.querySelector('#ap-q').oninput = () => { clearTimeout(qt); qt = setTimeout(runSearch, 300); };
  dlg.querySelector('#ap-all').onchange = ev => { items.forEach(x => { if(x.alb == null) return; ev.target.checked ? sel.add(x.alb) : sel.delete(x.alb); }); drawList(); };
  L.addEventListener('click', ev => {       /* Mehrfachauswahl: Kaestchen anklicken, mit Umschalttaste einen Bereich markieren */
    const c = ev.target.closest('input[data-i]'); if(!c) return; const i = +c.dataset.i;
    if(ev.shiftKey && last >= 0){ const [a, z] = [Math.min(i, last), Math.max(i, last)]; for(let k = a; k <= z; k++){ const x = items[k]; if(x.alb == null) continue; c.checked ? sel.add(x.alb) : sel.delete(x.alb); } drawList(); }
    else { const x = items[i]; c.checked ? sel.add(x.alb) : sel.delete(x.alb); upd(); }
    last = i; });
  R.addEventListener('click', ev => { const b = ev.target.closest('button[data-add]'); if(!b) return; const x = hits[+b.dataset.add]; act('add', [x.alb], `“${x.album}” added`); });
  dlg.querySelector('#ap-hide').onclick = () => act('hide', items.filter(x => sel.has(x.alb) && !x.hidden && !x.man).map(x => x.alb), 'Hidden');
  dlg.querySelector('#ap-show').onclick = () => act('unhide', items.filter(x => sel.has(x.alb) && x.hidden).map(x => x.alb), 'Shown');
  dlg.querySelector('#ap-rm').onclick = () => act('remove', items.filter(x => sel.has(x.alb) && x.man).map(x => x.alb), 'Removed');
  drawList();
}
/* Zuletzt hinzugefuegtes Release: der Eintrag mit dem neuesten Hinzufuegedatum; liegen weitere Releases aus dem laufenden Kalenderjahr weniger als 3 Monate davor (ab diesem Hinzufuegedatum), gewinnt das beste davon (gleiche Reihenfolge wie sonst); sonst bleibt es beim neuesten */
function pickLatest(list, year){
  if(!list.length) return undefined;
  const top = list[0], cut = new Date(top.add * 1000); cut.setMonth(cut.getMonth() - 3); const c = cut.getTime() / 1000;
  return list.find(x => x.add > c && +x.a.year === year) || top;
}
async function showArtist(e){
  const byId = e.key != null || e.artid != null;
  const req = e.key != null ? {view: 'art', key: e.key} : e.artid != null ? {view: 'art', artid: e.artid} : {view: 'art', name: e.name};
  let all; try { all = await libTracks(req); } catch(err){ return note('Error: ' + err.message, 6000); }
  if(!all.length) return note(`“${e.name}” is not contained in the saved library data.`, 6000);
  if(!ARTVIEW_LOADED) await loadArtView();
  const fresh = navEnter(); LASTPAGE = () => showArtist(e.artid != null && !all.main ? {artid: e.artid} : {name: all.main ? all.main.name : all[0].aartist ?? all[0].artist, key: all.main ? undefined : e.key}); if(fresh) histPush('page', LASTPAGE, true);
  const P = t => t.plays, m = new Map(), mn = all.main; e = {name: mn ? mn.name : byId ? (all[0].aartist ?? all[0].artist) : e.name, art: mn ? mn.art : all[0].art, links: all.links || [], aliases: all.aliases || [], nosplit: all.nosplit || [], plays: all.plays != null ? all.plays : all.reduce((s, t) => s + t.plays, 0)};
  if(ARTEXP.name !== e.name){ ARTEXP.name = e.name; ARTEXP.set = new Set(); }
  for(const t of all){ const k = t.alb || t.album; let a = m.get(k);
    if(!a) m.set(k, a = {name: t.album, alb: t.alb, year: t.year, sub: t.sub, src: t.src, auto: t.auto ? relKind(t.auto) : '', ra: t.ra, tracks: [], plays: 0});
    a.tracks.push(t); a.plays += P(t); if(!a.year && t.year) a.year = t.year; }
  const albs = [...m.values()]; albs.forEach(a => { a.tracks.sort(cmpTrack); a.kind = relKind(a.sub); });
  const guessed = all.length > 0 && !all.some(t => t.src === 'tag' || t.src === 'man');
  const topT = all.top ? all.top.filter(t => t.plays > 0) : [...all].filter(t => P(t) > 0).sort((a, b) => P(b) - P(a) || cmpStr(a.title, b.title)).slice(0, 10);
  const topA = [...new Set(albs.map(a => a.kind))].filter(k => k !== 'Single').flatMap(k => grpEntries(k, albs.filter(a => a.kind === k))).filter(a => a.plays > 0).sort((a, b) => b.plays - a.plays || cmpStr(a.name, b.name)).slice(0, 5);
  const row = (a, i, g) => `<tr><td style="width:48px">${cov('album', a.alb, 40)}</td><td><a href="#" class="lnk" data-g="${g}" data-i="${i}"${a.alb != null ? ` data-alb="${a.alb}"` : ''}>${esc(a.name)}</a>${a.vers ? ` <small class="hint">· ${a.vers.length} versions</small>` : ''}</td><td>${a.year || ''}</td><td>${a.tracks.length}</td><td>${a.plays}</td><td>${stars('a', a.alb, a.ra)}</td><td class="act"><button class="play" data-g="${g}" data-p="${i}">▶</button> ${a.alb != null && a.src && !a.vers ? kindBtn(a, `data-g="${g}" data-k="${i}"`) + ' ' : ''}<button data-g="${g}" data-m="${i}" data-menu="1">+</button></td></tr>`;
  const kinds = KIND_ORDER, groups = {a: topA}, SX = {}, ALLK = {};
  const yrs = albs.map(a => +a.year).filter(Boolean), y0 = yrs.length ? Math.min(...yrs) : 0, y1 = yrs.length ? Math.max(...yrs) : 0;
  const active = !yrs.length ? '' : y0 === y1 ? `Years active: <b>${y0}</b> (1 release year)` : `Years active: <b>${y1 - y0}</b> (${y0} – ${y1})`;
  const wq = encodeURIComponent(e.name), wiki = lg => `<a class="lnk" target="_blank" rel="noopener noreferrer" href="https://${lg}.wikipedia.org/w/index.php?search=${wq}&amp;go=Go" title="Wikipedia (${lg.toUpperCase()}) in new tab">Wikipedia ${lg.toUpperCase()} ↗</a>`;
  /* zuletzt hinzugefuegtes Release: neuester Hinzufuegetag; bei gleichem Tag Album/EP vor Single, danach der spaetere Zeitpunkt */
  const dayOf = s => s ? new Date(s * 1000).toLocaleDateString('sv') : '';
  const withAdd = albs.map(a => { const ad = a.tracks.map(t => t.added).filter(x => x > 0); return {a, add: ad.length ? Math.min(...ad) : 0}; }).filter(x => x.add);
  withAdd.sort((x, y) => dayOf(y.add).localeCompare(dayOf(x.add)) || ((x.a.kind === 'Single') - (y.a.kind === 'Single')) || (y.add - x.add) || ((+y.a.year || 0) - (+x.a.year || 0)));
  const thisYear = new Date().getFullYear(), lat = pickLatest(withAdd, thisYear);
  const latHead = lat && lat.a.year && +lat.a.year >= thisYear - 1 ? 'Latest release' : 'Recently added';
  const latTile = lat ? `<div class="alat"><div class="hint" style="font-weight:600;text-transform:uppercase;letter-spacing:.05em;font-size:11px;margin-bottom:6px">${latHead}</div><a href="#" id="alatlnk" class="alatb" title="Open album page">${cov('album', lat.a.alb, 200)}<span style="min-width:0"><b>${esc(lat.a.name)}</b><small>${KIND_NAME[lat.a.kind]}${lat.a.year ? ' · ' + lat.a.year : ''} · ${lat.a.tracks.length} Tracks</small><small>added on ${new Date(lat.add * 1000).toLocaleDateString('en-GB')}</small></span></a></div>` : '';
  let h = `<div class="aback"><button id="aback">← Back</button></div><div class="ahead"><span id="aimgw" title="Right-click: change artist image" style="cursor:context-menu;display:inline-block">${cov('artist', e.art, 200, true)}</span>
    <div class="ainfo"><div class="hint" style="text-transform:uppercase;letter-spacing:.06em;font-size:11px">Artist</div><h2 style="margin:2px 0 4px;font-size:32px;line-height:1.1">${esc(e.name)} <button class="pen" id="amerge" title="Merge artists (CrateLens only)" style="vertical-align:middle">${LINKSVG}</button></h2><span class="hint">${all.length} tracks · ${albs.length} releases · ${e.plays} Plays</span>${e.links.length ? `<br><span class="hint">Merged with: ${e.links.map(x => esc(x.name)).join(', ')}</span>` : ''}
      <div class="ameta">${active ? `<span>${active}</span>` : ''}<span>${wiki('en')} · ${wiki('de')}</span></div>
      <div style="display:flex;gap:6px;margin-top:10px"><button id="aplay">▶ Play all</button><button data-menu="1" id="aadd">+</button><button id="adisc" title="Searches MusicBrainz, Deezer and iTunes for releases missing from your library">🔎 Search new releases</button></div></div>${latTile}</div>`;
  h += '<section class="hsec" style="margin-top:12px"><div class="topbox" style="margin:0;background:none;border:0;padding:0"><div><h3 style="margin:2px 0 6px">Most played releases</h3>' + (topA.length ? `<table class="reltab"><colgroup><col style="width:48px"><col><col style="width:60px"><col style="width:60px"><col style="width:70px"><col style="width:100px"><col style="width:122px"></colgroup><thead><tr><th></th><th>Release</th><th>Year</th><th>Tracks</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${topA.map((a, i) => row(a, i, 'a')).join('')}</tbody></table>` : '<div class="empty">No plays yet</div>') + '</div>';
  h += '<div><h3 style="margin:2px 0 6px">Most played tracks</h3>' + (topT.length ? `<table><thead><tr><th>#</th><th></th><th>Tracks</th><th>Album</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${topT.map((t, i) =>
    `<tr><td>${i + 1}</td><td>${cov('album', t.alb, 32)}</td><td>${t.rk ? TRLNK('data-tp', i, t.title, t.rk) : esc(t.title)}</td><td>${bLnk(t.album, t.bid)}</td><td>${P(t)}</td><td>${stars('t', t.rk, t.r)}</td><td class="act">${t.rk ? HBT('data-th', i) : ''} ${scBtn(t.rk, t.title, t.dur)}<button data-tm="${i}" data-menu="1">+</button></td></tr>`).join('')}</tbody></table>` : '<div class="empty">No plays yet</div>') + '</div></div></section>';
  const asRow = ARTVIEW === 'row', EXP = ARTEXP.set;
  h += `<div class="relhead">All releases <span class="vtog" role="group"><button data-av="list"${asRow ? '' : ' class="on"'} title="Release categories as list">List</button><button data-av="row"${asRow ? ' class="on"' : ''} title="Release categories as tile rows">Row</button></span><label class="gtog" title="Combine releases with the same title that differ only by additions such as Deluxe Edition or Re-Issue into one entry (not for singles)"><input type="checkbox" id="artgrp"${ARTGROUP ? ' checked' : ''}> Group albums</label></div>`;
  const tile = (a, i, k) => `<div class="simc">${cov('album', a.alb, 120)}<div class="simt"><a href="#" class="lnk" data-g="${k}" data-i="${i}"${a.alb != null ? ` data-alb="${a.alb}"` : ''} title="Open album page">${esc(a.name)}</a></div><div class="sims">${a.year || ''}${a.year ? ' · ' : ''}${a.plays} Plays${a.vers ? ' · ' + a.vers.length + ' versions' : ''}</div></div>`;
  const ftile = x => `<div class="simc">${cov('album', x.alb, 120)}<div class="simt">${bLnk(x.album, x.bid, x.artist)}</div><div class="sims">${aLnk(x.artist)}${x.year ? ' · ' + x.year : ''}</div></div>`;
  const frow = (x, i) => `<tr><td style="width:48px">${cov('album', x.alb, 40)}</td><td>${bLnk(x.album, x.bid, x.artist)}<br><small>${aLnk(x.artist)}${x.man ? ' <span class="hint">· added by hand</span>' : ''}</small></td><td>${x.year || ''}</td><td>${x.man ? '–' : x.nx}</td><td>${x.plays}</td><td>${stars('a', x.alb, x.ra)}</td><td class="act"><button class="play" data-fp="${i}" title="Abspielen">▶</button> <button data-fm="${i}" data-menu="1">+</button></td></tr>`;
  const cg = '<colgroup><col style="width:48px"><col><col style="width:60px"><col style="width:60px"><col style="width:70px"><col style="width:100px"><col style="width:122px"></colgroup>';
  const feat = all.feat || [], featAll = feat.filter(x => !x.hidden);
  const featSingle = x => relKind(x.sub) === 'Single' || isSingleAlb(x.album, x.artist);
  const featV = FEAT_SINGLES ? featAll : featAll.filter(x => !featSingle(x));
  const pen = `<button class="pen" id="appen" title="Edit Appears on">${PENSVG}</button>` + (featAll.some(featSingle) ? ` <button class="fsing" id="featsing" title="Show or hide singles in “Appears on” (applies to this row only)">${FEAT_SINGLES ? 'Hide singles' : 'Show singles'}</button>` : '');
  const more = (k, n, noun) => asRow ? `<a href="#" class="smore2" data-open="${k}">Show all ${n} ${noun} as a list</a>` : '';
  const less = k => asRow ? `<a href="#" class="smore2" data-close="${k}">Show as row</a>` : '';
  const featSec = () => {
    if(!featV.length) return `<section class="hsec slim"><h3>Appears on (0) ${pen}</h3></section>`;
    const asList = !asRow || EXP.has('Feat');
    const body = asList ? `<table class="reltab">${cg}<thead><tr><th></th><th>Release</th><th>Year</th><th>Tracks</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${featV.map((x, i) => frow(x, i)).join('')}</tbody></table>${less('Feat')}`
      : `<div class="simgrid">${featV.slice(0, 10).map(ftile).join('')}</div>${featV.length > 10 ? more('Feat', featV.length, 'releases') : ''}`;
    return `<section class="hsec"><h3>Appears on (${featV.length}) ${pen}</h3>${body}</section>`;
  };
  for(const k of ['Album', 'EP', 'Single', 'Feat', 'Mixtape', 'DJ Mix', 'Remix', 'Compilation', 'Demo', 'Live', 'Soundtrack']){
    if(k === 'Feat'){ h += featSec(); continue; }
    const g0 = albs.filter(a => a.kind === k).sort((a, b) => (b.year || 0) - (a.year || 0) || cmpStr(a.name, b.name)); if(!g0.length) continue;
    const g = grpEntries(k, g0); groups[k] = g; ALLK[k] = g0;
    const asList = !asRow || EXP.has(k), lim = !asRow && k === 'Single' && g.length > SINGLE_MAX;
    const tab = (list, from) => `<table class="reltab">${cg}<thead><tr><th></th><th>Album</th><th>Year</th><th>Tracks</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${list.map((a, i) => { const r = row(a, i + from, k); return lim && i >= SINGLE_MAX ? r.replace('<tr>', '<tr class="xr">') : r; }).join('')}</tbody></table>`;
    const body = asList ? tab(g, 0) + (lim ? `<a href="#" class="smore" data-n="${g.length}">Show all ${g.length} singles (${g.length - SINGLE_MAX} more)</a>` : '') + less(k)
      : `<div class="simgrid">${g.slice(0, 10).map((a, i) => tile(a, i, k)).join('')}</div>${g.length > 10 ? more(k, g.length, KIND_PL[k]) : ''}`;
    const gpen = k === 'Single' ? '' : ` <button class="pen" data-gedit="${k}" title="Combine releases of this category into groups or edit groups">${PENSVG}</button>`;
    h += `<section class="hsec"><h3>${KIND_PL[k]} (${g.length})${gpen}</h3>${body}</section>`; }
  const collab = all.collab || [], tok = String(Math.random());
  h += `<div class="arel2" id="arel2" data-tok="${tok}">` + (collab.length ? `<section class="hsec collab"><h3>Frequent collaborations</h3><div class="rg5">${collab.slice(0, 10).map(ptile).join('')}</div></section>` : '') + '</div>';
  if(guessed) h += '<div class="hint" style="margin-top:8px">Note: no album type from Plex is available for these tracks (after “Reload everything” it is picked up if it is maintained in Plex). Until then the type is estimated from the track count (1–2 tracks single, 3–8 EP, 9 or more album) and can be changed manually via the icon.</div>';
  libShell(); const box = $('lartist'); box.innerHTML = h; box.hidden = false; $('ltable').hidden = true; window.scrollTo(0, KEEPY ?? 0);
  $('aback').onclick = navBack;
  const al = $('alatlnk'); if(al) al.onclick = ev => { ev.preventDefault(); showAlbum(lat.a.tracks); };
  const aw = $('aimgw'); if(aw){ call('GET', '/api/artist/fb/' + e.art).then(r => { if(r.fallback) { aw.classList.add('fb'); aw.title = 'Placeholder image (cover of the latest release) – right-click: change artist image'; } }).catch(() => {}); aw.oncontextmenu = ev => { ev.preventDefault(); refreshImgNow('artist', e.art); openArtistImg(e); }; aw.ondblclick = () => { refreshImgNow('artist', e.art); openArtistImg(e); }; }
  $('aplay').onclick = () => playQueue(toItems(albs.slice().sort((a, b) => (b.year || 0) - (a.year || 0)).flatMap(a => a.tracks)), 0);
  $('aadd').title = 'Add to artist collection …'; $('aadd').onclick = () => openCollMenu($('aadd'), 'artist', e.art, e.name);
  const reArtist = () => { const y = window.scrollY, open = box.querySelector('section.hsec.exp') != null; keepY(y); NAV.back = true; LASTPAGE(); setTimeout(() => { if(open){ const a = $('lartist').querySelector('a.smore'); if(a) a.click(); } window.scrollTo(0, y); }, 60); };
  box.querySelectorAll('.vtog button').forEach(b => b.onclick = () => { if(ARTVIEW === b.dataset.av) return; ARTVIEW = b.dataset.av; saveArtView(); reArtist(); });
  box.querySelectorAll('a.smore2').forEach(a => a.onclick = ev => { ev.preventDefault(); if(a.dataset.open) EXP.add(a.dataset.open); else EXP.delete(a.dataset.close); reArtist(); });
  box.querySelectorAll('a.smore').forEach(a => a.onclick = ev => { ev.preventDefault(); const sec = a.closest('section'), on = sec.classList.toggle('exp'); const n = +a.dataset.n; a.textContent = on ? 'Show less' : `Show all ${n} singles (${n - SINGLE_MAX} more)`; });
  const ap = $('appen'); if(ap) ap.onclick = () => openAppears(e, req, feat, reArtist);
  $('amerge').onclick = () => openMerge(e, reArtist);
  $('adisc').onclick = () => openDisc(e.name);
  const fs = $('featsing'); if(fs) fs.onclick = () => { FEAT_SINGLES = !FEAT_SINGLES; reArtist(); };
  box.querySelectorAll('button[data-fp]').forEach(b => b.onclick = async () => { try { playQueue(toItems(await libTracks({view: 'alb', key: featV[+b.dataset.fp].bid})), 0); } catch(err){ note('Error: ' + err.message, 6000); } });
  box.querySelectorAll('button[data-fm]').forEach(b => { b.title = 'Add to album collection …'; b.onclick = () => { const x = featV[+b.dataset.fm]; openCollMenu(b, 'album', x.alb, x.album); }; });
  box.querySelectorAll('button[data-k]').forEach(b => b.onclick = () => openKindMenu(b, groups[b.dataset.g][+b.dataset.k], e.name, reArtist));
  box.querySelectorAll('a[data-tp]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(toItems(topT), +a.dataset.tp); });
  box.querySelectorAll('button[data-th]').forEach(b => b.onclick = () => { const t = topT[+b.dataset.th]; trackHistory({rk: t.rk, name: t.title, sub: t.artist}); });
  box.querySelectorAll('button[data-tm]').forEach(b => b.onclick = () => openMenu(b, [topT[+b.dataset.tm]]));
  box.querySelectorAll('button[data-p]').forEach(b => b.onclick = () => playQueue(toItems(groups[b.dataset.g][+b.dataset.p].tracks), 0));
  box.querySelectorAll('button[data-m]').forEach(b => { b.title = 'Add to album collection …'; b.onclick = () => { const a = groups[b.dataset.g][+b.dataset.m]; openCollMenu(b, 'album', a.alb, a.name); }; });
  box.querySelectorAll('a.lnk[data-g]').forEach(a => a.onclick = ev => { ev.preventDefault(); const en = groups[a.dataset.g][+a.dataset.i]; if(en.vers){ ev.stopPropagation(); openVersions(a, en); } else showAlbum(en.tracks); });
  const ag = $('artgrp'); if(ag) ag.onchange = () => { ARTGROUP = ag.checked; saveArtGroup(); reArtist(); };
  box.querySelectorAll('button[data-gedit]').forEach(b => b.onclick = () => openGroups(b.dataset.gedit, ALLK[b.dataset.gedit] || [], e.name, reArtist));
  box.querySelectorAll('a[data-cl]').forEach(a => a.onclick = ev => { ev.preventDefault(); const c = collab.find(x => x.name === a.dataset.cl); if(c) openCollabTracks(e.name, c); });
  loadSimilarArtists(e, tok);
}

function loadLib(){ if(LIB.meta){ renderLib(); return Promise.resolve(); } return LIB.p || (LIB.p = _loadLib()); }
async function _loadLib(){
  $('lcount').textContent = 'Building the library … (for very large libraries this can take a few seconds the first time)';
  const t0 = performance.now();
  try { LIB.meta = await call('GET', '/api/library/meta'); } catch(e){ $('lcount').textContent = e.message; LIB.p = null; return; }
  LIB.tload = performance.now() - t0;
  if(LIB.meta.rat_pending){ let n = 0; const iv = setInterval(async () => { n++;
      try { const st = await call('GET', '/api/ratings/status'); if(!st.busy || n > 40){ clearInterval(iv); if(st.n && !$('lib').hidden && LIB.view) renderLib(); } } catch(e){ clearInterval(iv); } }, 2000); }
  if(LIB.meta.rat_err) note('Ratings could not be loaded from Plex: ' + LIB.meta.rat_err, 9000);
  $('lgenre').innerHTML = '<option value="">All genres</option>' + LIB.meta.genres.map(x => `<option>${esc(x)}</option>`).join('');
  let lt; const lazy = () => { clearTimeout(lt); lt = setTimeout(renderLib, 250); };
  ['lq','lyf','lyt'].forEach(id => $(id).oninput = lazy); $('lgenre').onchange = renderLib;
  $('lsort').onchange = () => { LSORT[LIB.view].k = $('lsort').value; saveLSort(); renderLib(); }; $('lstar').onchange = renderLib;
  $('lhide').checked = libHide(); $('lhide').onchange = () => { try { localStorage.setItem('libhide', $('lhide').checked ? '1' : '0'); } catch(e){} renderLib(); };
  $('lrev').onclick = () => { LIB.rev = !LIB.rev; LSORT[LIB.view].rev = LIB.rev; saveLSort(); renderLib(); };
  $('lsing').onclick = () => { LIB.singles = !LIB.singles; renderLib(); };
  $('lgrp').onchange = () => { ARTGROUP = $('lgrp').checked; saveArtGroup(); renderLib(); };
  $('lviews').querySelectorAll('button').forEach(b => b.onclick = () => setView(b.dataset.v));
  $('lall').onclick = async () => {
    if(LIB.view !== 'trk'){
      let r; try { r = await call('POST', '/api/library/rks', {...LIB.body, ids: true}); } catch(e){ return note('Error: ' + e.message, 6000); }
      if(r.capped) note(`Only the first ${fmt(r.ids.length)} of ${fmt(r.total)} results are used.`, 8000);
      return openCollMenu($('lall'), LIB.view === 'art' ? 'artist' : 'album', r.ids, ''); }
    return openMenu($('lall'), async () => {
    const r = await call('POST', '/api/library/rks', LIB.body);
    if(r.capped) note(`Only the first ${fmt(r.rks.length)} of ${fmt(r.total)} results are used.`, 8000);
    return r.rks; }); };
  await loadLSort(); setView('trk');
}
async function updateLibrary(){
  const btn = $('lupd'), msg = $('lupmsg'); btn.disabled = true; msg.textContent = 'Starting …';
  const done = (txt, ms) => { btn.disabled = false; msg.textContent = ''; if(txt) note(txt, ms || 8000); };
  try {
    const st = await call('POST', '/api/library/update', {});
    for(;;){
      await new Promise(r => setTimeout(r, 1500));
      const s = await call('GET', '/api/library/update');
      if(s.busy){ msg.textContent = s.msg || '…'; continue; }
      if(s.err) return done('Update failed: ' + s.err, 10000);
      const r = s.res || {}; msg.textContent = 'Rebuilding the library …';
      const tab = ['home','ana','lib','pl','col'].find(x => $('tab-' + x).classList.contains('on')) || 'home';
      if(tab === 'lib' && LIB.meta){
        const g = $('lgenre').value;
        LIB.meta = await call('GET', '/api/library/meta');
        $('lgenre').innerHTML = '<option value="">All genres</option>' + LIB.meta.genres.map(x => `<option>${esc(x)}</option>`).join('');
        $('lgenre').value = g;
        if(!$('lartist').hidden){ $('lartist').hidden = true; $('ltable').hidden = false; }
        await renderLib();
      } else {      /* andere Seite: Bibliothek beim nächsten Öffnen neu laden, aktuelle Seite auffrischen */
        LIB.meta = null; LIB.p = null; TRKC = null; HOME_SEQ++;
        await loadTrkMaps(tab);
        if(tab !== 'pl' && tab !== 'col'){ STATS_DIRTY = true; HIST.quiet = true; try { showTab(tab); } finally { HIST.quiet = false; } }
      }
      const txt = ((r.tracks > 0 ? (r.tracks === 1 ? '1 new track' : `${fmt(r.tracks)} new tracks`) + (r.albums ? (r.albums === 1 ? ' in 1 new album' : ` in ${fmt(r.albums)} new albums`) : '') + ' imported' : 'No new tracks found')
        + ` (library: ${fmt(r.total)} tracks).` + (r.warn || ''));
      msg.textContent = 'Updating images and history …';
      const sy = await syncBoth();
      return done(txt + (sy ? ' ' + sy + '.' : ''), 11000);
    }
  } catch(e){ done('Update failed: ' + e.message, 10000); }
}
/* Mehrfachauswahl in der Bibliothek: Titel -> Playlist, Alben -> Album-Collection, Artists -> Artist-Collection */
const LSEL = new Set(); let LSELLAST = -1;
const selId = (e, v) => v === 'trk' ? e.rk : v === 'alb' ? e.alb : e.art;
function updSel(){
  const n = LSEL.size, b = $('lsel'), v = LIB.view;
  b.hidden = $('lselclr').hidden = !n;
  b.textContent = `${n} ${{trk: 'Tracks', alb: 'Albums', art: 'Artists'}[v]} zu ${{trk: 'Playlist', alb: 'album collection', art: 'artist collection'}[v]} …`;
  const rows = [...$('ltbody').querySelectorAll('.lc:not(:disabled)')]; const a = $('lselall'); if(a) a.checked = !!rows.length && rows.every(c => c.checked);
}
$('ltbody').addEventListener('click', ev => {
  const c = ev.target.closest('.lc'); if(!c) return; const rows = [...$('ltbody').querySelectorAll('tr[data-ri]')], tr = c.closest('tr'), i = rows.indexOf(tr);
  const setRow = (r, on) => { const e = LSHOWN[+r.dataset.ri], id = selId(e, LIB.view), cb = r.querySelector('.lc'); if(id == null) return; cb.checked = on; on ? LSEL.add(id) : LSEL.delete(id); };
  if(ev.shiftKey && LSELLAST >= 0){ const [a, z] = [Math.min(i, LSELLAST), Math.max(i, LSELLAST)]; for(let k = a; k <= z; k++) setRow(rows[k], c.checked); }
  else setRow(tr, c.checked);
  LSELLAST = i; updSel(); });
$('lthead').addEventListener('change', ev => { if(ev.target.id !== 'lselall') return;
  $('ltbody').querySelectorAll('tr[data-ri]').forEach(r => { const e = LSHOWN[+r.dataset.ri], id = selId(e, LIB.view); if(id == null) return; r.querySelector('.lc').checked = ev.target.checked; ev.target.checked ? LSEL.add(id) : LSEL.delete(id); });
  updSel(); });
$('lselclr').onclick = () => { LSEL.clear(); $('ltbody').querySelectorAll('.lc').forEach(c => c.checked = false); updSel(); };
$('lsel').onclick = () => { const v = LIB.view, ids = [...LSEL]; if(!ids.length) return;
  if(v === 'trk') return openMenu($('lsel'), ids.map(rk => ({rk})));
  return openCollMenu($('lsel'), v === 'art' ? 'artist' : 'album', ids, ''); };
function setView(v){
  if(LIB.view !== v) LSEL.clear();
  LIB.view = v; $('lsing').hidden = v !== 'alb'; $('lstar').hidden = v === 'art';
  $('lall').textContent = {trk: 'Add all shown to playlist …', alb: 'Add all shown to album collection …', art: 'Add all shown to artist collection …'}[v];
  $('lall').title = {trk: 'Adds all results shown to a playlist', alb: 'Adds all albums shown to an album collection', art: 'Adds all artists shown to an artist collection'}[v];
  $('lviews').querySelectorAll('button').forEach(b => b.classList.toggle('on', b.dataset.v === v));
  $('lsort').innerHTML = SORTS[v].map(([k,l]) => `<option value="${k}">${l}</option>`).join('');
  const sv = LSORT[v]; if(sv.k && SORTS[v].some(([k]) => k === sv.k)) $('lsort').value = sv.k;
  LIB.rev = sv.rev;
  renderLib();
}
async function renderLib(){
  if(!LIB.meta) return;
  $('lartist').hidden = true; $('ltable').hidden = false;
  if(!LIB.meta.n){ $('lcount').textContent = 'No library data. Run “Reload everything” in the program window.'; $('ltbody').innerHTML = ''; return; }
  if(SESSION && !ARTVIEW_LOADED) await loadArtView();
  const my = ++LIB.seq, v = LIB.view, key = $('lsort').value;
  const body = {view: v, q: $('lq').value, genre: $('lgenre').value, yf: +$('lyf').value || null, yt: +$('lyt').value || null, sort: key, rev: LIB.rev, hide: hidePayload(), nosingle: v === 'alb' && !LIB.singles, minr: +$('lstar').value || 0};
  if(v === 'alb') Object.assign(body, grpBody());
  LIB.body = body; $('lcount').textContent = 'Searching …';
  let res; try { res = await call('POST', '/api/library/query', body); } catch(e){ if(my === LIB.seq) $('lcount').textContent = e.message; return; }
  if(my !== LIB.seq) return;
  if(v === 'trk') res.items.forEach(e => { e.name = e.title; e.n = 1; });
  LSHOWN = res.items;
  $('lgrpw').hidden = v !== 'alb'; $('lgrp').checked = ARTGROUP;
  $('lpmiss').hidden = v !== 'art' || !SESSION;
  $('lsing').textContent = LIB.singles ? 'Hide singles' : 'Show singles'; $('lsing').classList.toggle('on', LIB.singles);
  $('lrev').textContent = '⇅'; $('lrev').title = LIB.rev ? 'Sort order: reversed (click to reset)' : 'Reverse sort order'; $('lrev').classList.toggle('on', LIB.rev);
  $('lcount').textContent = `${fmt(res.total)} ${{trk:'Tracks', alb:'Albums', art:'Artists'}[v]}` + (v !== 'trk' ? ` (from ${fmt(res.ntracks)} tracks)` : ` of ${fmt(res.base)}`) +
    '' +
    ((key === 'added' && !LIB.meta.has_added) ? ' – Note: the added date is missing, please run “Reload everything” in the program window.' : '') +
    (LIB.tload ? ` · build time ${(LIB.tload / 1000).toFixed(1)} s` : '');
  const selHead = '<input type="checkbox" id="lselall" title="Select all loaded rows">';
  const heads = {trk: [selHead, '', 'Tracks', 'Artists', 'Album', 'Duration', 'Rating', 'Plays', 'Genre', 'Year', 'Recently played', 'Added', ''],
                 alb: [selHead, '', 'Album', 'Artists', 'Tracks', 'Rating', 'Plays', 'Genre', 'Year', 'Recently played', 'Added', ''],
                 art: [selHead, '', 'Artists', 'Years active', 'Latest release', 'Plays', 'Album (count)', 'Tracks', 'Recently played', 'Added', '']}[v];
  $('lthead').innerHTML = '<tr>' + heads.map(h => `<th>${h}</th>`).join('') + '</tr>';
  const rowHtml = (e, i) => {
    const c = `<td style="width:48px">${cov(v === 'art' ? 'artist' : 'album', v === 'art' ? e.art : e.alb, 40, v === 'art')}</td>`;
    const nm = v === 'trk' ? `<td>${e.rk ? TRLNK('data-tp', i, e.name, e.rk) : esc(e.name)}</td>` : `<td><a href="#" class="lnk" data-i="${i}" title="${v === 'art' ? 'Open artist page' : 'Open album page'}">${esc(e.name)}</a>${e.vers ? ` <small class="hint">· ${e.vers.length} versions</small>` : ''}</td>`;
    const act = `<td class="act">${v === 'trk' ? (e.rk ? HBT('data-th', i) : '') : `<button class="play" data-p="${i}" title="Play">▶</button>`} ${v === 'trk' ? scBtn(e.rk, e.title, e.dur) : ''}<button data-i="${i}" data-menu="1" title="${v === 'trk' ? 'Add to playlist …' : v === 'alb' ? 'Add to album collection …' : 'Add to artist collection …'}">+</button></td>`;
    const gen = esc((e.genres || []).join(', '));
    const dur = ms => ms ? Math.floor(ms / 60000) + ':' + String(Math.floor(ms / 1000) % 60).padStart(2, '0') : '';
    const act_ = e.y0 == null ? '' : e.y0 === e.y1 ? `${e.y0} (1 release year)` : `${e.y1 - e.y0} (${e.y0} – ${e.y1})`;
    const latr = e.lat ? `${bLnk(e.lat.album, e.lat.bid)}${e.lat.year ? ` <small class="hint">${e.lat.year}</small>` : ''}` : '';
    const cells = v === 'trk' ? `${nm}<td>${aLnk(e.artist)}</td><td>${bLnk(e.album, e.bid)}</td><td>${dur(e.dur)}</td><td>${stars('t', e.rk, e.r)}</td><td data-c="p">${e.plays}</td><td>${gen}</td><td>${e.year || ''}</td><td data-c="l">${dstr(e.last)}</td><td>${astr(e.added)}</td>`
      : v === 'alb' ? `${nm}<td>${aLnk(e.artist)}</td><td>${e.n}</td><td>${stars('a', e.alb, e.r)}</td><td data-c="p">${e.plays}</td><td>${gen}</td><td>${e.year || ''}</td><td data-c="l">${dstr(e.last)}</td><td>${astr(e.added)}</td>`
      : `${nm}<td>${act_}</td><td>${latr}</td><td data-c="p">${e.plays}</td><td>${e.nalb}</td><td>${e.n}</td><td data-c="l">${dstr(e.last)}</td><td>${astr(e.added)}</td>`;
    const sid = v === 'trk' ? e.rk : v === 'alb' ? e.alb : e.art;
    return `<tr data-ri="${i}"><td style="width:26px"><input type="checkbox" class="lc"${sid == null ? ' disabled' : ''}${sid != null && LSEL.has(sid) ? ' checked' : ''}></td>${c}${cells}${act}</tr>`; };
  const tracksOf = e => v === 'trk' ? Promise.resolve([e]) : libTracks({view: v, key: e.key});
  const sel = s => [...$('ltbody').querySelectorAll(s)].filter(x => !x._b && (x._b = 1));
  const bindRows = () => {
    sel('button[data-i]').forEach(b => b.onclick = () => { const e = LSHOWN[+b.dataset.i];
      if(v === 'trk') return openMenu(b, () => tracksOf(e));
      openCollMenu(b, v === 'art' ? 'artist' : 'album', v === 'art' ? e.art : e.alb, e.name); });
    sel('button[data-p]').forEach(b => b.onclick = async () => {
      const e = LSHOWN[+b.dataset.p];
      try { playQueue(toItems(await libTracks({view: v, key: e.key})), 0); } catch(err){ note('Error: ' + err.message, 6000); } });
    sel('a[data-tp]').forEach(a => a.onclick = ev => { ev.preventDefault();
      const e = LSHOWN[+a.dataset.tp];
      try { clickTrack(toItems([e]), 0, true);           // Titelansicht: nur dieser Titel
      } catch(err){ note('Error: ' + err.message, 6000); } });
    sel('button[data-th]').forEach(b => b.onclick = () => { const e = LSHOWN[+b.dataset.th]; trackHistory({rk: e.rk, name: e.title, sub: e.artist}); });
    sel('a.lnk[data-i]').forEach(a => a.onclick = ev => { ev.preventDefault(); const e = LSHOWN[+a.dataset.i];
      if(v === 'art') return showArtist(e); if(e.vers){ ev.stopPropagation(); return openVersions(a, e); } libTracks({view: 'alb', key: e.key}).then(showAlbum).catch(err => note('Error: ' + err.message, 6000)); });
  };
  if(LIB.io){ LIB.io.disconnect(); LIB.io = null; }
  $('ltbody').innerHTML = LSHOWN.map(rowHtml).join('') + (LSHOWN.length < res.total ? '<tr id="lmore"><td colspan="12" class="hint" style="text-align:center">More entries load as you scroll down …</td></tr>' : '');
  bindRows(); updSel();
  /* Endloses Nachladen: erreicht man das Ende der Liste, werden die naechsten 200 Eintraege geholt */
  let busy = false;
  const io = LIB.io = new IntersectionObserver(async es => {
    if(busy || !es.some(e => e.isIntersecting)) return; busy = true;
    try {
      const r = await call('POST', '/api/library/query', {...body, offset: LSHOWN.length}); if(my !== LIB.seq) return;
      if(v === 'trk') r.items.forEach(e => { e.name = e.title; e.n = 1; });
      const start = LSHOWN.length; r.items.forEach(e => LSHOWN.push(e));
      const m = $('lmore'); if(m) m.insertAdjacentHTML('beforebegin', r.items.map((e, j) => rowHtml(e, start + j)).join(''));
      bindRows(); updSel();
      if(!r.items.length || LSHOWN.length >= res.total){ io.disconnect(); if(m) m.remove(); }
    } catch(err){ note('Error while loading more: ' + err.message, 6000); }
    finally { busy = false; const m = $('lmore'); if(my === LIB.seq && m && LIB.io === io){ io.unobserve(m); setTimeout(() => { if(LIB.io === io && $('lmore')) io.observe($('lmore')); }, 150); } }
  }, {rootMargin: '600px'});
  if($('lmore')) io.observe($('lmore'));
}

/* ---------- Player (Wiedergabe über den lokalen Server, Zählung per Plex-Scrobble) ---------- */
const PLAY = {q: [], i: -1, scrobbled: false, mode: 'direct', rs: null, sumNext: 0}, aud = $('aud');
const MP = {win: null, el: null, kind: '', key: ''};
const NP = {open: false, info: new Map(), vinyl: false, qm: 'next', pre: null, seq: 0, albTried: new Set()};
let FIRSTCLICK = false;      // nach dem Wiederherstellen der Warteschlange: der erste Klick auf einen Titel spielt ihn immer sofort
function playQueue(items, idx){
  const clicked = items[idx]; PLAY.q = items.filter(x => x.rk); PLAY.i = PLAY.q.indexOf(clicked);
  if(PLAY.i < 0) return; loadCurrent('direct');
}
/* Warteschlange: laeuft bereits ein Titel, wird ein weiterer an erster Stelle (direkt nach dem laufenden) eingereiht statt sofort gespielt */
const isPlaying = () => PLAY.i >= 0 && !!PLAY.q[PLAY.i] && !$('player').hidden && !aud.ended;
/* Bewertungen fuer Eintraege ohne bekannten Wert (z. B. aus der Statistik) nachladen und im Player/in der Warteschlange anzeigen */
async function ensureRat(items){
  const need = items.filter(x => x && x.rk && x.r === undefined); if(!need.length) return;
  try { const r = (await call('POST', '/api/track/ratings', {rks: [...new Set(need.map(x => x.rk))]})).r; need.forEach(x => { x.r = r[x.rk] ?? null; });
    paintPlayerStars(); if(!$('qpanel').hidden) renderQueue(); npQueue(); if(MP.el) mpRest(); } catch(e){}
}
function paintPlayerStars(){ const t = PLAY.q[PLAY.i]; $('p-stars').innerHTML = t && t.rk ? stars('t', t.rk, t.r === undefined ? null : t.r) : ''; }
let CLICKQ = 'next';     // Klick auf einen Titel waehrend der Wiedergabe: 'next' = als Naechstes einreihen, 'end' = ans Ende der Warteschlange, 'play' = sofort abspielen
const CLICKM = ['next', 'end', 'play'];
const clickQReflect = () => { const b = $('p-mode'); b.textContent = CLICKQ === 'next' ? '⤵ Next' : CLICKQ === 'end' ? '⤓ At end' : '▶ Now'; b.title = CLICKQ === 'next' ? 'Clicking a track queues it as next if something is already playing (click to switch to “end of queue”)' : CLICKQ === 'end' ? 'Clicking a track adds it to the end of the queue if something is already playing (click to switch to “play immediately”)' : 'Clicking a track plays it immediately, even if something is already playing (click to switch to “queue as next”)'; };
$('p-mode').onclick = () => { CLICKQ = CLICKM[(CLICKM.indexOf(CLICKQ) + 1) % CLICKM.length]; clickQReflect(); try { if(SESSION) call('POST', '/api/prefs', {clickm: CLICKQ}).catch(() => {}); else localStorage.setItem('clickm', CLICKQ); } catch(e){} };
async function loadClickPref(){ try { if(SESSION){ const pr = await call('GET', '/api/prefs'); if(CLICKM.includes(pr.clickm)) CLICKQ = pr.clickm; else if(pr.clickq != null) CLICKQ = pr.clickq ? 'next' : 'play'; } else { const v = localStorage.getItem('clickm'); if(CLICKM.includes(v)) CLICKQ = v; else { const o = localStorage.getItem('clickq'); if(o != null) CLICKQ = o === '1' ? 'next' : 'play'; } } } catch(e){} clickQReflect(); }
loadClickPref();
/* Klick auf einen Titel: betrifft immer nur diesen einen Titel (Alben und Playlists werden ueber ihre Abspielen-Knoepfe gespielt). Laeuft schon etwas, kommt der Titel je nach Umschalter
   als Naechstes oder ans Ende der Warteschlange; sonst oder bei „sofort“ startet die Wiedergabe mit diesem Titel allein */
function clickTrack(items, idx){
  const it = items[idx]; if(!it || !it.rk) return;
  const first = FIRSTCLICK; FIRSTCLICK = false;
  if(first) return playQueue([it], 0);        // erster Klick nach dem Wiederherstellen: immer sofort abspielen, der Umschalter gilt erst ab dem zweiten
  if(CLICKQ !== 'play' && isPlaying()) return CLICKQ === 'end' ? enqueueEnd(it) : enqueue(it);
  playQueue([it], 0);
}
const TPLAY = bid => SESSION && bid != null ? `<button class="tplay" data-tbid="${bid}" title="Play album">▶</button>` : '';
document.addEventListener('click', ev => { const b = ev.target.closest && ev.target.closest('button[data-tbid]'); if(!b) return; ev.preventDefault(); ev.stopPropagation(); playAlbumBy({view: 'alb', key: +b.dataset.tbid}); }, true);
async function playAlbumBy(o){ try { const t = await libTracks(o); if(!t.length) return note('No tracks found', 4000); playQueue(toItems(t), 0); } catch(e){ note('Error: ' + e.message, 6000); } }
async function playPlaylistById(id){ try { const it = (await call('GET', '/api/playlists/' + id)).items; if(!it.length) return note('The playlist is empty', 4000); playQueue(it.map(x => ({rk: x.rk, title: x.title, artist: x.artist, dur: x.duration, alb: x.alb, r: x.r})), 0); } catch(e){ note('Error: ' + e.message, 6000); } }
/* Restzeit der Warteschlange (laufender Titel + alle folgenden) am Warteschlangen-Symbol */
function fmtLeft(sec){ const m = Math.ceil(sec / 60); return sec < 60 ? '< 1 min' : (m >= 60 ? Math.floor(m / 60) + ' h ' + String(m % 60).padStart(2, '0') + ' min' : m + ' min'); }
function qTimeReflect(){
  const cur = PLAY.q[PLAY.i], el = $('p-qt'), b = $('p-queue');
  if(!cur){ el.textContent = ''; b.title = 'Show and edit the queue'; return; }
  const d = isFinite(aud.duration) && aud.duration > 0 ? aud.duration : (cur.dur || 0) / 1000, at = PLAY.rs ? PLAY.rs.pos : aud.currentTime || 0;
  const left = Math.max(0, d - at) + PLAY.sumNext, t = new Date(Date.now() + left * 1000);
  el.textContent = left > 0 ? ' · ' + fmtLeft(left) : '';
  const txt = fmtLeft(left).replace('< 1 min', 'less than 1 min'), hhmm = String(t.getHours()).padStart(2, '0') + ':' + String(t.getMinutes()).padStart(2, '0');
  b.title = 'Show and edit the queue' + (left > 0 ? '\n' + `${txt} left (until approx. ${hhmm}), including the time left of the current track` : '');
}
/* Spielerzustand (Warteschlange, Titel, Position) merken, damit es nach dem Beenden dort weitergeht */
const PS = {last: 0, timer: null, armed: false};
function playerBody(){
  const i = PLAY.i, st = Math.max(0, i - 10), q = PLAY.q.slice(st, st + 300).map(x => ({rk: x.rk, title: x.title, artist: x.artist, dur: x.dur, alb: x.alb, r: x.r}));
  return {q, i: i - st, pos: PLAY.rs ? PLAY.rs.pos : (aud.currentTime || 0), sc: !!PLAY.scrobbled};
}
function savePlayer(beacon){
  if(!SESSION || !PS.armed) return; PS.last = Date.now();
  const body = PLAY.q.length && PLAY.i >= 0 ? playerBody() : {q: []};
  if(beacon){ try { navigator.sendBeacon('/api/player/state?k=' + encodeURIComponent(SESSION), new Blob([JSON.stringify(body)], {type: 'application/json'})); } catch(e){} return; }
  call('POST', '/api/player/state', body).catch(() => {});
}
function savePlayerSoon(){ clearTimeout(PS.timer); PS.timer = setTimeout(() => savePlayer(), 400); }
async function restorePlayer(){
  if(!SESSION) return;
  try {
    const r = (await call('GET', '/api/player/state')).state; if(!r || !r.q || !r.q.length || PLAY.q.length) return;
    PLAY.q = r.q; PLAY.i = Math.min(Math.max(+r.i || 0, 0), r.q.length - 1); FIRSTCLICK = true;
    loadCurrent('direct', {pos: +r.pos || 0, sc: !!r.sc});      // nur laden: kein Abspielen, kein Zaehlen; weiter geht es mit Play
  } catch(e){}
}
restorePlayer();
function enqueueEnd(item){ PLAY.q.push(item); updQ(); note(`Added to end of queue: ${item.title}`, 2500); }
function enqueue(item){ PLAY.q.splice(PLAY.i + 1, 0, item); updQ(); note(`Up next: ${item.title}`, 2500); }
function updQ(){ $('p-qn').textContent = Math.max(0, PLAY.q.length - PLAY.i - 1); PLAY.sumNext = PLAY.q.slice(PLAY.i + 1).reduce((a, x) => a + (x.dur || 0) / 1000, 0); qTimeReflect(); savePlayerSoon(); paintPlayerStars(); ensureRat(PLAY.q.slice(Math.max(0, PLAY.i))); if(!$('qpanel').hidden) renderQueue(); npQueue(); if(MP.el) mpRest(); }
function renderQueue(){
  const box = $('qpanel'), cur = PLAY.q[PLAY.i], up = PLAY.q.slice(PLAY.i + 1);
  box.innerHTML = `<div class="qh"><span>Queue (${up.length})</span><span><button id="q-clear" ${up.length ? '' : 'disabled'} style="border:0;background:none;cursor:pointer;color:var(--mute)">Leeren</button> <button id="q-x" style="border:0;background:none;cursor:pointer;color:var(--mute)">✕</button></span></div>` +
    (cur ? `<div class="qr cur"><span>▶</span><span class="qt" title="${esc(cur.title)} – ${esc(cur.artist)}"><b class="qn">${esc(cur.title)}</b><small class="hint qa">${esc(cur.artist)}</small></span>${stars('t', cur.rk, cur.r === undefined ? null : cur.r)}</div>` : '') +
    (up.length ? up.map((x, j) => `<div class="qr" draggable="true" data-j="${j}"><button data-go="${j}" title="Play now">▶</button><span class="qt" title="${esc(x.title)} – ${esc(x.artist)}"><span class="qn">${esc(x.title)}</span><small class="hint qa">${esc(x.artist)}</small></span>${stars('t', x.rk, x.r === undefined ? null : x.r)}<button data-up="${j}" title="Nach oben">↑</button><button data-dn="${j}" title="Nach unten">↓</button><button data-rm="${j}" title="Entfernen">✕</button></div>`).join('') : '<div class="empty" style="padding:10px">No more tracks</div>');
  const base = PLAY.i + 1, mv = (a, b) => { if(b < 0 || b >= up.length) return; const [x] = PLAY.q.splice(base + a, 1); PLAY.q.splice(base + b, 0, x); updQ(); };
  $('q-x').onclick = () => { box.hidden = true; };
  $('q-clear').onclick = () => { PLAY.q.length = PLAY.i + 1; updQ(); };
  box.querySelectorAll('[data-go]').forEach(b => b.onclick = () => { PLAY.i = base + +b.dataset.go; loadCurrent('direct'); });
  box.querySelectorAll('[data-up]').forEach(b => b.onclick = () => mv(+b.dataset.up, +b.dataset.up - 1));
  box.querySelectorAll('[data-dn]').forEach(b => b.onclick = () => mv(+b.dataset.dn, +b.dataset.dn + 1));
  box.querySelectorAll('[data-rm]').forEach(b => b.onclick = () => { PLAY.q.splice(base + +b.dataset.rm, 1); updQ(); });
  let from = null;
  box.querySelectorAll('.qr[data-j]').forEach(r => {
    r.ondragstart = e => { from = +r.dataset.j; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', String(from)); };
    r.ondragover = e => { if(from != null){ e.preventDefault(); r.classList.add('dragover'); } };
    r.ondragleave = () => r.classList.remove('dragover');
    r.ondrop = e => { e.preventDefault(); const to = +r.dataset.j; const f = from; from = null; if(f != null && f !== to) mv(f, to); else renderQueue(); };
  });
}
$('p-queue').onclick = () => { const b = $('qpanel'); b.hidden = !b.hidden; if(!b.hidden) renderQueue(); };
/* Live-Meldung an Plex ("Jetzt läuft"): alle 10 s und bei Start/Pause/Stopp. Die gemeldete Position bleibt unter 90 %,
   damit Plex nicht zusätzlich selbst zählt – gezählt wird nur einmal durch den Manager (scrobble). */
const TL = {t: null, timer: null};
function tlSend(state, t, beacon, first){
  t = t || TL.t; if(!t || !SESSION) return;
  const d = isFinite(aud.duration) && aud.duration > 0 ? aud.duration * 1000 : (t.dur || 0); if(!d) return;
  const body = {rk: t.rk, state, first: !!first, time: Math.round(Math.min((aud.currentTime || 0) * 1000, d * 0.85)), dur: Math.round(d)};
  if(beacon){ try { navigator.sendBeacon('/api/timeline?k=' + encodeURIComponent(SESSION), new Blob([JSON.stringify(body)], {type: 'application/json'})); } catch(e){} return; }
  call('POST', '/api/timeline', body).catch(() => {});
}
function tlStop(){ clearInterval(TL.timer); TL.timer = null; if(TL.t){ tlSend('stopped', TL.t); TL.t = null; } }
/* Aktuell spielender Titel, Album und Artist: pinke Schrift in allen Ansichten (Links auf Titel, Album und Artist; wird nach jedem Neuaufbau einer Ansicht und bei Titelwechsel gesetzt) */
function markPlaying(){
  document.querySelectorAll('.np').forEach(e => e.classList.remove('np'));
  const t = PLAY.q && PLAY.q[PLAY.i]; if(!t || $('player').hidden) return;
  const out = el => !el.closest('#player, #qpanel, #np');
  if(t.rk != null) document.querySelectorAll(`a[data-sim="${t.rk}"]`).forEach(a => { if(out(a)) a.classList.add('np'); });
  const lc = x => String(x || '').trim().toLowerCase(), parts = x => lc(x).split(/\s*(?:&|,|;|\bfeat\.?|\bft\.?|\bfeaturing\b|\bund\b|\band\b|\+|\s+x\s+)\s*/).filter(Boolean);
  if(t.bid != null || t.album) document.querySelectorAll('a.lnk[data-album]').forEach(a => { if(!out(a)) return;
    if(t.bid != null ? String(t.bid) === a.dataset.bid : (lc(a.dataset.album) === lc(t.album) && (!a.dataset.aa || lc(a.dataset.aa) === lc(t.artist)))) a.classList.add('np'); });
  const pa = new Set(parts(t.artist));
  if(pa.size) document.querySelectorAll('a.lnk[data-artist]').forEach(a => { if(out(a) && (lc(a.dataset.artist) === lc(t.artist) || pa.has(lc(a.dataset.artist)))) a.classList.add('np'); });
}
let NPT; new MutationObserver(() => { clearTimeout(NPT); NPT = setTimeout(markPlaying, 150); }).observe(document.body, {childList: true, subtree: true});
function loadCurrent(mode, rs){
  const t = PLAY.q[PLAY.i]; if(!t) return;
  tlStop(); PS.armed = true;
  PLAY.rs = rs || null;      // rs: wiederhergestellter Titel (Position, schon gezaehlt?) - wird pausiert geladen
  PLAY.scrobbled = rs ? !!rs.sc : false; PLAY.mode = mode; PLAY.t0 = Date.now() - (rs ? rs.pos * 1000 : 0); PLAY.tl1 = false;
  $('p-title').textContent = t.title; $('p-title').dataset.sim = t.rk != null ? t.rk : ''; if(t.rk == null) delete $('p-title').dataset.sim; $('p-artist').textContent = t.artist; $('p-cov').innerHTML = cov('album', t.alb, 48);
  if(t.alb == null){        // Titel ohne Albumangabe (z. B. aus der Statistik): Cover nachtraeglich ueber die Bibliothek ermitteln
    call('POST', '/api/track/albums', {rks: [t.rk]}).then(r => { const a = r.albs[t.rk]; if(a != null){ t.alb = a; if(PLAY.q[PLAY.i] === t) $('p-cov').innerHTML = cov('album', a, 48); } }).catch(() => {}); }
  $('player').hidden = false; document.body.classList.add('hasplayer');
  updQ(); markPlaying(); NP.pre = null; if(NP.open) npFill(); if(MP.el) mpFill();
  aud.src = `/stream/${encodeURIComponent(t.rk)}?k=${encodeURIComponent(SESSION)}&mode=${mode}`;
  if(rs){ aud.addEventListener('loadedmetadata', () => { try { if(PLAY.rs === rs && rs.pos > 0) aud.currentTime = rs.pos; } catch(e){} qTimeReflect(); }, {once: true}); return; }
  aud.play().catch(() => {});
}
/* ---------- Now Playing: Vollbild fuer den laufenden Titel (Klick auf das Cover in der Playerleiste) ---------- */
const NP_COV = 400, NP_AV = 60;
const npDur = ms => { const s = Math.round((ms || 0) / 1000); return Math.floor(s / 60) + ':' + String(s % 60).padStart(2, '0'); };
function npInfo(rk){      // Beteiligte eines Titels (zwischengespeichert, damit der naechste Titel schon vorher bereitsteht)
  if(!NP.info.has(rk)){ if(NP.info.size > 200) NP.info.delete(NP.info.keys().next().value);
    NP.info.set(rk, call('POST', '/api/np/info', {rk}).catch(() => { NP.info.delete(rk); return {people: []}; })); }
  return NP.info.get(rk);
}
const npAvatar = p => p.art != null ? cov('artist', p.art, NP_AV, true) : covq('artist', {n: p.name}, NP_AV, true);
function npCover(){
  const t = PLAY.q[PLAY.i], box = $('np-cv'); if(!t) return;
  const img = t.alb != null ? cov('album', t.alb, NP_COV) : '';
  box.innerHTML = NP.vinyl ? `<div class="npd vspin"><div class="npl2">${img}</div><div class="nph"></div></div>` : `<div class="npsq">${img}</div>`;
  $('np-v').checked = NP.vinyl; npSpin();
}
function npSpin(){ const d = $('np-cv').querySelector('.npd'); if(d) d.classList.toggle('paused', aud.paused || aud.ended); }
function npGo(name){ npClose(); goLib(() => showArtist({name}), null); }
const npPerson = p => p && p.inlib === false ? openDisc(p.name) : npGo(p ? p.name : '');      /* Beteiligte ohne Eintrag in der Bibliothek: statt der Artistseite die Suche nach neuen Releases */
const npTip = p => esc(p.name) + (p.inlib === false ? ' · not in your library (click: search new releases)' : '');
function npPeople(people){
  const box = $('np-ppl'), show = people.slice(0, 6), more = people.length - show.length;
  box.innerHTML = show.map((p, i) => `<a data-pi="${i}" title="${npTip(p)}">${npAvatar(p)}<span><b>${esc(p.name)}</b><small>${p.role}</small></span></a>`).join('')
    + (more > 0 ? `<button class="npbtn" id="np-more" style="align-self:flex-start">＋ ${more} more</button>` : '');
  box.querySelectorAll('a[data-pi]').forEach(a => a.onclick = () => npPerson(show[+a.dataset.pi]));
  const mb = $('np-more'); if(mb) mb.onclick = () => {
    document.getElementById('partdlg')?.remove();
    const dlg = document.createElement('div'); dlg.id = 'partdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
    dlg.innerHTML = `<div class="box" style="width:min(640px,94vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:16px">Artists <small class="hint">(${people.length})</small></h3><button id="pd-x">✕</button></div><div class="pg">${people.map((p, i) => `<a href="#" data-pi="${i}" title="${npTip(p)}"><span class="apim" style="width:100px;height:100px">${p.art != null ? cov('artist', p.art, 100, true) : covq('artist', {n: p.name}, 100, true)}</span><span class="apn">${esc(p.name)}</span><small class="hint">${p.role}</small></a>`).join('')}</div></div>`;
    document.body.appendChild(dlg); dlg.querySelector('#pd-x').onclick = () => dlg.remove();
    dlg.querySelectorAll('a[data-pi]').forEach(a => a.onclick = ev => { ev.preventDefault(); dlg.remove(); npPerson(people[+a.dataset.pi]); });
  };
}
function npFill(){
  const t = PLAY.q[PLAY.i]; if(!t){ npClose(); return; }
  $('np-t').textContent = t.title; $('np-a').textContent = t.artist || ''; $('np-m').textContent = ''; $('np-ppl').innerHTML = '';
  npCover(); npQueue(); npSleep();
  const my = ++NP.seq;
  npInfo(t.rk).then(r => { if(my !== NP.seq || !NP.open) return;
    if(r.alb != null && t.alb == null){ t.alb = r.alb; npCover(); }
    const m = $('np-m'); m.textContent = '';
    if(r.album){ const a = document.createElement('a'); a.textContent = r.album; a.onclick = () => { npClose(); openCurAlbum(); }; m.appendChild(a); m.appendChild(document.createTextNode([r.year ? ' · ' + r.year : '', r.ix ? ' · Track ' + r.ix : ''].join(''))); }
    const first = (r.people || [])[0]; $('np-a').onclick = () => first ? npPerson(first) : npGo(t.artist);
    npPeople(r.people || []); });
}
function npQueue(){
  if(!NP.open) return;
  const cur = PLAY.q[PLAY.i], up = PLAY.q.slice(PLAY.i + 1), base = PLAY.i + 1, shown = up.slice(0, 300), lst = $('np-ql'), top = lst.scrollTop;
  $('np-st').innerHTML = cur && cur.rk != null ? stars('t', cur.rk, cur.r === undefined ? null : cur.r) : '';
  $('np-qn').textContent = `Queue · ${up.length} Tracks`;
  $('np-qr').textContent = cur ? 'remaining: ' + fmtLeft(Math.max(0, (isFinite(aud.duration) && aud.duration > 0 ? aud.duration : (cur.dur || 0) / 1000) - (aud.currentTime || 0)) + PLAY.sumNext) : '';
  const row = (x, j, isCur) => `<div class="qrow${isCur ? ' cur' : ''}"${isCur ? '' : ` draggable="true" data-j="${j}"`}><span class="g">${isCur ? '▶' : '⋮⋮'}</span><div class="qc">${x.alb != null ? cov('album', x.alb, 46) : ''}</div><div class="qt"${isCur ? '' : ` data-go="${j}" title="Play now"`}><b>${esc(x.title)}</b><small>${esc(x.artist)}</small></div>${stars('t', x.rk, x.r === undefined ? null : x.r)}<span class="qd">${npDur(x.dur)}</span>${isCur ? '' : `<button class="qx" data-rm="${j}" title="Entfernen">✕</button>`}</div>`;
  lst.innerHTML = (cur ? row(cur, -1, true) : '') + shown.map((x, j) => row(x, j, false)).join('') + (up.length > shown.length ? `<div class="hint" style="padding:8px">… and ${up.length - shown.length} more</div>` : '') + (!up.length ? '<div class="hint" style="padding:10px">No more tracks</div>' : '');
  lst.scrollTop = top;
  const mv = (a, b) => { if(b < 0 || b >= up.length) return; const [x] = PLAY.q.splice(base + a, 1); PLAY.q.splice(base + b, 0, x); updQ(); };
  lst.querySelectorAll('[data-go]').forEach(b => b.onclick = () => { PLAY.i = base + +b.dataset.go; loadCurrent('direct'); });
  lst.querySelectorAll('[data-rm]').forEach(b => b.onclick = () => { PLAY.q.splice(base + +b.dataset.rm, 1); updQ(); });
  let from = null;
  lst.querySelectorAll('.qrow[data-j]').forEach(r => {
    r.ondragstart = e => { from = +r.dataset.j; e.dataTransfer.effectAllowed = 'move'; e.dataTransfer.setData('text/plain', String(from)); };
    r.ondragover = e => { if(from != null){ e.preventDefault(); r.classList.add('dragover'); } };
    r.ondragleave = () => r.classList.remove('dragover');
    r.ondrop = e => { e.preventDefault(); const to = +r.dataset.j, f = from; from = null; if(f != null && f !== to) mv(f, to); else npQueue(); };
  });
  const need = [cur, ...shown].filter(x => x && x.alb == null && x.rk != null && !NP.albTried.has(x.rk));      // fehlende Cover ueber die Bibliothek nachladen
  if(need.length){ need.forEach(x => NP.albTried.add(x.rk));
    call('POST', '/api/track/albums', {rks: need.map(x => x.rk).slice(0, 300)}).then(r => { let ch = false; need.forEach(x => { const a = r.albs[x.rk]; if(a != null){ x.alb = a; ch = true; } }); if(ch && NP.open){ npQueue(); if(PLAY.q[PLAY.i] === cur && cur.alb != null) npCover(); } }).catch(() => {}); }
}
function npModeReflect(){ document.querySelectorAll('#np .seg button').forEach(b => b.classList.toggle('on', b.dataset.m === NP.qm)); }
let NPS = 0, NPST;
function npSearch(){
  const q = $('np-s').value.trim(), res = $('np-res'), my = ++NPS;
  if(q.length < 2){ res.hidden = true; res.innerHTML = ''; return; }
  call('POST', '/api/np/search', {q}).then(r => { if(my !== NPS) return;
    const it = r.items || []; res.hidden = false;
    res.innerHTML = it.length ? it.map((x, i) => `<div class="qrow" data-i="${i}"><div class="qc" style="width:38px;height:38px;flex-basis:38px">${x.alb != null ? cov('album', x.alb, 38) : ''}</div><div class="qt"><b>${esc(x.title)}</b><small>${esc(x.artist)}${x.album ? ' · ' + esc(x.album) : ''}</small></div>${stars('t', x.rk, x.r === undefined ? null : x.r)}<span class="qd">${npDur(x.dur)}</span><button data-add="${i}" title="${NP.qm === 'end' ? 'Add to end of queue' : 'Queue next'}">＋</button></div>`).join('') : '<div class="hint" style="padding:10px">Nothing found</div>';
    res.querySelectorAll('[data-add]').forEach(b => b.onclick = () => { const x = it[+b.dataset.add], item = {rk: x.rk, title: x.title, artist: x.artist, dur: x.dur, alb: x.alb, r: x.r}; NP.qm === 'end' ? enqueueEnd(item) : enqueue(item); });
  }).catch(e => { if(my === NPS){ res.hidden = false; res.innerHTML = `<div class="hint" style="padding:10px">${esc(e.message)}</div>`; } });
}
function npSleep(){
  if(!NP.open) return;
  const h = $('np-sl'), mins = [30, 60, 90, 120, 150, 180], d = SLEEP.at ? new Date(SLEEP.at) : null, hhmm = d ? String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0') : '';
  const st = SLEEP.pend && !SLEEP.mode ? 'The computer is about to shut down' : SLEEP.fin ? 'Waiting for the current track to end' : SLEEP.mode === 'queue' ? 'After the end of the queue' : SLEEP.mode === 'time' ? `Time left: ${sleepLeft()} (until approx. ${hhmm})` : '';
  h.innerHTML = `<div class="nplb">Sleep timer</div><div class="row">${mins.map(m => `<button data-sm="${m}"${SLEEP.mode === 'time' && SLEEP.min === m ? ' class="on"' : ''}>${m} min</button>`).join('')}<button id="nps-q"${SLEEP.mode === 'queue' ? ' class="on"' : ''}>After the queue</button></div>
    <div class="st">${st ? `<span class="act">⏲ ${st}</span>` : ''}<label title="If a track is playing when the time is up, it is played to the end"><input type="checkbox" id="nps-end"${SLEEP.end ? ' checked' : ''}> Finish current track</label><label><input type="checkbox" id="nps-off"${SLEEP.off ? ' checked' : ''}> Shut down the computer afterwards</label>${SLEEP.mode ? '<button id="nps-no">Off</button>' : ''}${SLEEP.pend ? '<button id="nps-ab">Cancel shutdown</button>' : ''}</div>`;
  const sync = () => { SLEEP.end = h.querySelector('#nps-end').checked; SLEEP.off = h.querySelector('#nps-off').checked; };
  h.querySelector('#nps-end').onchange = h.querySelector('#nps-off').onchange = sync;
  h.querySelectorAll('button[data-sm]').forEach(b => b.onclick = () => { sync(); sleepSet('time', +b.dataset.sm); });
  h.querySelector('#nps-q').onclick = () => { sync(); sleepSet('queue'); };
  const no = h.querySelector('#nps-no'); if(no) no.onclick = () => { sleepClear(); note('Sleep timer switched off', 3000); };
  const ab = h.querySelector('#nps-ab'); if(ab) ab.onclick = () => sleepAbort();
}
function npOpen(){ if(!PLAY.q[PLAY.i]) return; NP.open = true; $('np').hidden = false; npModeReflect(); npFill(); }
function npClose(){ NP.open = false; NP.seq++; $('np').hidden = true; document.getElementById('partdlg')?.remove(); }
$('np-x').onclick = npClose;
document.addEventListener('keydown', ev => { if(ev.key === 'Escape' && NP.open && !document.getElementById('partdlg') && ev.target.id !== 'np-s') npClose(); });
$('np-v').onchange = ev => { NP.vinyl = ev.target.checked; npCover(); try { if(SESSION) call('POST', '/api/prefs', {npvinyl: NP.vinyl}).catch(() => {}); else localStorage.setItem('npvinyl', NP.vinyl ? '1' : ''); } catch(e){} };
document.querySelectorAll('#np .seg button').forEach(b => b.onclick = () => { NP.qm = b.dataset.m; npModeReflect(); npSearch(); try { if(SESSION) call('POST', '/api/prefs', {npqm: NP.qm}).catch(() => {}); else localStorage.setItem('npqm', NP.qm); } catch(e){} });
$('np-s').oninput = () => { clearTimeout(NPST); NPST = setTimeout(npSearch, 250); };
$('np-clr').onclick = () => { PLAY.q.length = PLAY.i + 1; updQ(); };
async function loadNpPref(){ try { if(SESSION){ const pr = await call('GET', '/api/prefs'); NP.vinyl = !!pr.npvinyl; if(pr.npqm === 'end') NP.qm = 'end'; } else { NP.vinyl = !!localStorage.getItem('npvinyl'); if(localStorage.getItem('npqm') === 'end') NP.qm = 'end'; } } catch(e){} npModeReflect(); }
loadNpPref();
/* 10 Sekunden vor dem Titelende: Beteiligte und Bilder des naechsten Titels vorladen, damit der Wechsel ohne Verzoegerung erscheint */
aud.addEventListener('timeupdate', () => {
  const n = PLAY.q[PLAY.i + 1]; if(!n || !SESSION || !(NP.open || MP.el) || !isFinite(aud.duration) || aud.duration - aud.currentTime > 10 || NP.pre === n.rk) return; NP.pre = n.rk;
  const pic = src => { const im = new Image(); im.src = src; };
  if(n.alb != null) pic(`/img/album/${n.alb}?k=${encodeURIComponent(SESSION)}&w=${NP_COV * 2}`);
  npInfo(n.rk).then(r => (r.people || []).slice(0, 4).forEach(p => pic(p.art != null ? `/img/artist/${p.art}?k=${encodeURIComponent(SESSION)}&w=${NP_AV * 2}` : `/img/q/artist?k=${encodeURIComponent(SESSION)}&w=${NP_AV * 2}&n=${encodeURIComponent(p.name)}`)));
});
['play', 'pause', 'ended', 'playing'].forEach(e => aud.addEventListener(e, () => { npSpin(); mpTick(); }));
aud.addEventListener('timeupdate', mpTick);
/* ---------- Miniplayer: kleines Zusatzfenster (Document Picture-in-Picture, sonst Popup, sonst Kasten in der Seite); beim Schliessen geht es zurueck zu Now Playing ---------- */
const mpImg = html => html.replace(/data-src="\//g, 'src="' + location.origin + '/');
const mpCss = () => `html,body{margin:0;background:#131012}
#mp{--acc:${getComputedStyle(document.documentElement).getPropertyValue('--acc') || '#c0638a'};color:#ece9e2;font:14px Inter,'Segoe UI',Arial,sans-serif;background:radial-gradient(500px 400px at 4% 1%,color-mix(in srgb,var(--acc) 30%,transparent),transparent 62%),radial-gradient(500px 500px at 100% 100%,color-mix(in srgb,var(--acc) 22%,transparent),transparent 62%),#131012;min-height:100vh;box-sizing:border-box;padding-bottom:12px}
#mp *{box-sizing:border-box}
#mp .hd{height:34px;background:#0b090a;border-bottom:1px solid #2c2c2a;display:flex;align-items:center;padding:0 10px;font-size:12px;color:#9a968c;gap:8px}
#mp .hd span{flex:1}
#mp button{background:rgba(20,14,18,.7);color:#ece9e2;border:1px solid #38303a;border-radius:6px;padding:2px 8px;font-size:12px;cursor:pointer}
html,body{scrollbar-gutter:stable both-edges}
#mp .bd{padding:16px 30px 0}
#mp .art{width:300px;max-width:100%;aspect-ratio:1;margin:0 auto}
#mp .cv{width:100%;height:100%;border-radius:10px;overflow:hidden;box-shadow:0 18px 50px rgba(0,0,0,.55);background:#2a2128}
#mp img.cov{width:100%;height:100%;object-fit:cover;display:block}
#mp .npd{width:100%;height:100%;border-radius:50%;position:relative;background:radial-gradient(circle at 28% 22%,color-mix(in srgb,var(--acc) 34%,transparent),transparent 58%),radial-gradient(circle,#2a1322 0,#200d19 100%);box-shadow:0 18px 50px rgba(0,0,0,.6),0 0 46px color-mix(in srgb,var(--acc) 28%,transparent);animation:npspin 8s linear infinite}
#mp .npd.paused{animation-play-state:paused}
#mp .npd:before{content:"";position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 20deg,transparent 0 10%,rgba(255,160,205,.26) 17%,transparent 27% 58%,rgba(255,160,205,.18) 68%,transparent 78%)}
#mp .npd .l{position:absolute;left:25%;top:25%;width:50%;height:50%;border-radius:50%;overflow:hidden;border:3px solid #0a0a0a}
#mp .npd i{position:absolute;left:50%;top:50%;width:10px;height:10px;margin:-5px 0 0 -5px;border-radius:50%;background:#0b0b0b;z-index:2}
@keyframes npspin{to{transform:rotate(360deg)}}
#mp .tt{text-align:center;margin-top:14px}#mp .tt b{font-size:20px;display:block}#mp .tt a{font-size:14px;text-decoration:underline;color:#ece9e2}
#mp .st{text-align:center;margin-top:8px;min-height:26px}
#mp .stars{display:inline-block;font-size:24px;letter-spacing:3px;line-height:1;cursor:pointer;user-select:none;color:transparent;background:linear-gradient(90deg,#c9648d var(--p,0%),#4a3f48 var(--p,0%));-webkit-background-clip:text;background-clip:text}
#mp .pr{display:flex;align-items:center;gap:8px;margin-top:10px;font-size:11px;color:#9a968c}
#mp .bar{flex:1;height:6px;background:#2c2c2a;border-radius:3px;position:relative;cursor:pointer}#mp .bar i{position:absolute;left:0;top:0;bottom:0;background:var(--acc);border-radius:3px;width:0}
#mp .ct{display:flex;justify-content:center;gap:18px;margin-top:6px}#mp .ct button{border:0;background:none;font-size:20px}
#mp .pp{display:flex;justify-content:center;gap:14px;margin-top:12px}
#mp .pp div{display:flex;flex-direction:column;align-items:center;width:64px;font-size:11px;white-space:nowrap}
#mp .pp div span{margin-top:4px;max-width:64px;overflow:hidden;text-overflow:ellipsis}
#mp .pp img.cov{width:46px;height:46px;border-radius:50%}
#mp .pp .pl{width:46px;height:46px;border-radius:50%;border:1.5px dashed #6c6068;display:flex;align-items:center;justify-content:center;color:#c9c2c7;font-weight:600;font-size:15px}
#mp .ql{padding:12px 14px 0}
#mp .ql .lb{font-size:11px;letter-spacing:.06em;text-transform:uppercase;color:#9a968c;margin-bottom:4px}
#mp .ql .r{display:flex;gap:8px;align-items:center;padding:5px 6px;border-bottom:1px solid #2a2128;font-size:13px}
#mp .ql .r.c{background:color-mix(in srgb,var(--acc) 18%,transparent);border-radius:5px;color:#f3b3cf}
#mp .ql .r .n{flex:1;overflow:hidden;white-space:nowrap;text-overflow:ellipsis}#mp .ql .r .n small{color:#9a968c;font-size:13px}#mp .ql .r .d{color:#9a968c}`;
function mpFill(){
  const root = MP.el, t = PLAY.q[PLAY.i]; if(!root) return; if(!t){ mpShut(false); return; }
  const key = t.rk + '|' + t.alb + '|' + NP.vinyl, img = t.alb != null ? mpImg(cov('album', t.alb, 300)) : '';
  if(MP.key !== key){ MP.key = key;
    root.querySelector('.art').innerHTML = NP.vinyl ? `<div class="npd${aud.paused ? ' paused' : ''}"><div class="l">${img}</div><i></i></div>` : `<div class="cv">${img}</div>`; }
  root.querySelector('.tt').innerHTML = `<b>${esc(t.title)}</b><a>${esc(t.artist || '')}</a>`;
  if(t.alb == null && t.rk != null) call('POST', '/api/track/albums', {rks: [t.rk]}).then(r => { const a = r.albs[t.rk]; if(a != null && PLAY.q[PLAY.i] === t){ t.alb = a; mpFill(); } }).catch(() => {});
  npInfo(t.rk).then(r => { if(!MP.el || PLAY.q[PLAY.i] !== t) return;
    const pe = r.people || [], show = pe.length > 4 ? pe.slice(0, 3) : pe;
    root.querySelector('.pp').innerHTML = show.map(p => `<div title="${esc(p.name)}">${mpImg(npAvatar(p))}<span>${esc(p.name.split(' ')[0])}</span></div>`).join('') + (pe.length > 4 ? `<div title="${esc(pe.slice(3).map(p => p.name).join(', '))}"><b class="pl">+${pe.length - 3}</b><span>more</span></div>` : ''); });
  mpRest(); mpTick();
}
function mpRest(){
  const root = MP.el; if(!root) return; const q = PLAY.q.slice(PLAY.i, PLAY.i + 4), c0 = q[0];
  root.querySelector('.st').innerHTML = c0 && c0.rk != null ? stars('t', c0.rk, c0.r === undefined ? null : c0.r) : '';
  root.querySelector('.ql').innerHTML = `<div class="lb">Playing now and next</div>` + q.map((x, j) => `<div class="r${j ? '' : ' c'}"><span style="width:14px">${j ? '' : '▶'}</span><span class="n"><span>${esc(x.title)}</span> <small>· ${esc(x.artist || '')}</small></span><span class="d">${npDur(x.dur)}</span></div>`).join('');
}
function mpTick(){
  const root = MP.el; if(!root) return; const d = isFinite(aud.duration) && aud.duration > 0 ? aud.duration : ((PLAY.q[PLAY.i] || {}).dur || 0) / 1000, c = aud.currentTime || 0, f = s => Math.floor(s / 60) + ':' + String(Math.floor(s % 60)).padStart(2, '0');
  root.querySelector('.bar i').style.width = (d ? Math.min(100, c / d * 100) : 0) + '%'; root.querySelector('.tc').textContent = f(c); root.querySelector('.td').textContent = f(d);
  root.querySelector('.pl2').textContent = aud.paused ? '▶' : '⏸';
  const v = root.querySelector('.npd'); if(v) v.classList.toggle('paused', aud.paused || aud.ended);
}
function mpGone(){ if(!MP.el) return; clearInterval(MP.poll); const back = MP.back; MP.win = null; MP.el = null; MP.key = ''; if(back && PLAY.q[PLAY.i]) npOpen(); }
function mpShut(back){      // back: danach wieder Now Playing zeigen
  if(!MP.el) return; MP.back = !!back;
  if(MP.kind === 'inpage'){ const e = MP.el.parentNode; MP.el.remove(); if(e) e.remove(); mpGone(); return; }
  try { MP.win.close(); } catch(e){} setTimeout(() => { if(MP.el) mpGone(); }, 300);
}
async function mpOpen(){
  if(MP.el || !PLAY.q[PLAY.i]) return;
  let w = null, kind = '';
  try { if(window.documentPictureInPicture){ w = await documentPictureInPicture.requestWindow({width: 360, height: 700}); kind = 'pip'; } } catch(e){ w = null; }
  if(!w){ try { w = window.open('', 'cl_mini', 'popup=yes,width=360,height=700'); if(w) kind = 'win'; } catch(e){ w = null; } }
  let doc, host;
  if(w){ doc = w.document; doc.title = 'CrateLens · Miniplayer'; if(!doc.head) doc.documentElement.appendChild(doc.createElement('head')); if(!doc.body) doc.documentElement.appendChild(doc.createElement('body'));
    const st = doc.createElement('style'); st.textContent = mpCss(); doc.head.appendChild(st); host = doc.body; MP.win = w; }
  else { kind = 'inpage'; doc = document; if(!document.getElementById('mpcss')){ const st = document.createElement('style'); st.id = 'mpcss'; st.textContent = mpCss().replace('html,body{margin:0;background:#131012}', ''); document.head.appendChild(st); }
    host = document.createElement('div'); host.style.cssText = 'position:fixed;right:16px;bottom:76px;width:360px;max-height:calc(100vh - 100px);overflow:auto;z-index:9;border-radius:10px;border:1px solid #38303a'; document.body.appendChild(host); }
  MP.kind = kind; MP.back = true; MP.key = '';
  const root = doc.createElement('div'); root.id = 'mp';
  root.innerHTML = `<div class="hd"><span>CrateLens · Miniplayer</span><button class="bk">⤢ Back to Now Playing</button></div><div class="bd"><div class="art"></div><div class="tt"></div><div class="st"></div><div class="pr"><span class="tc">0:00</span><div class="bar"><i></i></div><span class="td">0:00</span></div><div class="ct"><button class="pv">⏮</button><button class="pl2">⏸</button><button class="nx">⏭</button></div><div class="pp"></div></div><div class="ql"></div>`;
  host.appendChild(root); MP.el = root; npClose();
  root.querySelector('.bk').onclick = () => mpShut(true);
  root.querySelector('.pv').onclick = () => $('p-prev').click(); root.querySelector('.nx').onclick = () => $('p-next').click();
  root.querySelector('.pl2').onclick = () => { if(aud.paused) aud.play().catch(() => {}); else aud.pause(); };
  const stb = root.querySelector('.st');
  stb.onmousemove = ev => { const el = ev.target.closest && ev.target.closest('.stars'); if(!el) return; if(el.dataset.o == null) el.dataset.o = el.style.getPropertyValue('--p'); el.style.setProperty('--p', starVal(el, ev) * 20 + '%'); };
  stb.onmouseout = ev => { const el = ev.target.closest && ev.target.closest('.stars'); if(el && el.dataset.o != null && !el.contains(ev.relatedTarget)){ el.style.setProperty('--p', el.dataset.o); delete el.dataset.o; } };
  stb.onclick = ev => { const el = ev.target.closest && ev.target.closest('.stars'); if(el){ ev.preventDefault(); rateStars(el, ev); } };
  root.querySelector('.bar').onclick = ev => { const r = ev.currentTarget.getBoundingClientRect(); if(isFinite(aud.duration) && aud.duration > 0) aud.currentTime = Math.max(0, Math.min(1, (ev.clientX - r.left) / r.width)) * aud.duration; };
  if(w){ w.addEventListener('pagehide', mpGone); MP.poll = setInterval(() => { if(w.closed) mpGone(); }, 700); }
  mpFill();
}
$('np-mini').onclick = mpOpen;
function openCurAlbum(){ const t = PLAY.q[PLAY.i]; if(!t) return;
  goLib(() => libTracks({view: 'alb', rk: t.rk}).then(r => r.length ? showAlbum(r) : note('The album is not contained in the library data.', 5000)).catch(e => note('Error: ' + e.message, 5000)), $('p-cov').querySelector('img.cov')); }
$('p-cov').style.cursor = 'pointer'; $('p-cov').title = 'Full-screen view (Now Playing)';
$('p-cov').onclick = npOpen;
function nextTrack(d){ const n = PLAY.i + d; if(n >= 0 && n < PLAY.q.length){ PLAY.i = n; loadCurrent('direct'); } }
async function scrobble(){
  if(PLAY.scrobbled) return; PLAY.scrobbled = true; const t = PLAY.q[PLAY.i]; if(!t) return; savePlayer();
  try { const r = await call('POST', '/api/scrobble', {rk: t.rk, dur: t.dur || 0, guard: true, since: Math.round((Date.now() - (PLAY.t0 || Date.now())) / 1000)});
    if(r.external){ note(`Already counted in Plex (e.g. by Plexamp): ${t.title}`, 4000); refreshHistory(1); }
    else { note(`Counted: ${t.title}`, 2500); if(r.play) liveCounted(r.play); } }
  catch(e){ note('Counting failed: ' + e.message, 5000); }
}
aud.ontimeupdate = () => {
  qTimeReflect(); if(!aud.paused && !PLAY.rs && Date.now() - PS.last > 5000) savePlayer();
  const t = PLAY.q[PLAY.i]; if(!t || PLAY.scrobbled || aud.paused) return;      // gezaehlt wird nur beim Abspielen, nie beim Springen im pausierten Titel
  const d = isFinite(aud.duration) && aud.duration > 0 ? aud.duration : (t.dur || 0) / 1000;
  if(d > 0 && aud.currentTime / d >= 0.9) scrobble();
};
aud.onplaying = () => { PLAY.rs = null; FIRSTCLICK = false; const t = PLAY.q[PLAY.i]; if(!t) return; TL.t = t; tlSend('playing', t, false, !PLAY.tl1); PLAY.tl1 = true; clearInterval(TL.timer); TL.timer = setInterval(() => { if(!aud.paused) tlSend('playing', TL.t); }, 10000); };
aud.onseeked = () => { if(PLAY.rs) PLAY.rs.pos = aud.currentTime; };
aud.onpause = () => { if(!aud.ended) savePlayer(); if(aud.ended || !TL.t) return; clearInterval(TL.timer); TL.timer = null; tlSend('paused', TL.t); };
aud.onended = () => { scrobble(); tlStop(); if(PLAY.i >= PLAY.q.length - 1){ clearTimeout(PS.timer); PS.armed = false; if(SESSION) call('POST', '/api/player/state', {q: []}).catch(() => {}); } if(SLEEP.fin || (SLEEP.mode === 'queue' && PLAY.i >= PLAY.q.length - 1)){ sleepFire(); return; } nextTrack(1); };
window.addEventListener('beforeunload', () => { if(TL.t) tlSend('stopped', TL.t, true); clearTimeout(PS.timer); savePlayer(true); });
aud.onerror = () => { if(PLAY.mode === 'direct') loadCurrent('transcode', PLAY.rs); else note('This track cannot be played.', 6000); };
$('p-prev').onclick = () => nextTrack(-1); $('p-next').onclick = () => nextTrack(1);
$('p-close').onclick = () => { tlStop(); PLAY.q = []; PLAY.i = -1; PLAY.rs = null; FIRSTCLICK = false; $('qpanel').hidden = true; npClose(); mpShut(false); updQ(); aud.pause(); aud.removeAttribute('src'); aud.load(); $('player').hidden = true; document.body.classList.remove('hasplayer'); };

/* ---------- Zufallsmix der Tageszeit (erste Kachel der Tageszeit-Reihe) ---------- */
const MIXN = {Morgen: 'Coffee & Crates', Mittag: 'Noon Cuts', Nachmittag: 'Golden Hour Grooves', Abend: 'Dusk Tapes', Nacht: 'After Dark', Frühling: 'Petrichor', Sommer: 'Heatwave', Herbst: 'Golden Leaf', Winter: 'Whiteout'};
const MIXI = {Morgen: '☕', Mittag: '☀️', Nachmittag: '🌤️', Abend: '🌆', Nacht: '🌙', Frühling: '🌸', Sommer: '☀️', Herbst: '🍂', Winter: '❄️'};
const MIXC = {Frühling: 'sp', Sommer: 'su', Herbst: 'au', Winter: 'wi'};
const MIXK = {Morning: 'Morgen', Midday: 'Mittag', Afternoon: 'Nachmittag', Evening: 'Abend', Night: 'Nacht', Spring: 'Frühling', Summer: 'Sommer', Autumn: 'Herbst'};      // die englische Fassung liefert englische Namen der Tages- und Jahreszeiten
function mixTile(label, kind){
  label = MIXK[label] || label;
  const se = kind === 'season', cls = se ? MIXC[label] : label;
  return `<div class="simc"><div class="mixt m-${esc(cls)}" id="${se ? 'seasonmix' : 'todmix'}" tabindex="0" title="${se ? 'Plays random tracks from the most played of this season. Right-click: settings.' : 'Plays random tracks from the most played of this time of day. Right-click: settings.'}"><span class="mi">${MIXI[label] || '🎵'}</span><span class="mp">▶</span><span class="mn">${esc(MIXN[label] || label)}</span></div><div class="simt">Random mix</div><div class="sims">Right-click: settings</div></div>`;
}
function bindMix(el){
  for(const kind of ['tod', 'season']){
    const t = el.querySelector(kind === 'season' ? '#seasonmix' : '#todmix'); if(!t) continue;
    t.onclick = () => playMix(t, kind);
    t.onkeydown = ev => { if(ev.key === 'Enter' || ev.key === ' '){ ev.preventDefault(); playMix(t, kind); } };
    t.oncontextmenu = ev => { ev.preventDefault(); openMixOpts(kind); };
  }
}
async function playMix(t, kind){
  if(t.dataset.busy) return; t.dataset.busy = '1';
  try {
    const r = await call('POST', '/api/mix/' + kind, {hide: hidePayload()});
    if(!r.tracks.length) return note(kind === 'season' ? 'No matching tracks for this season. A right-click on the tile lets you adjust genres, rating and pool size.' : 'No matching tracks for this time of day. A right-click on the tile lets you adjust genres, rating and pool size.', 7000);
    playQueue(toItems(r.tracks), 0);
    note(`${MIXN[MIXK[r.label] || r.label] || 'Random mix'}: ${r.tracks.length} tracks, the first one is playing, the rest are in the queue`, 5000);
  } catch(e){ note('Random mix failed: ' + e.message, 6000); }
  finally { delete t.dataset.busy; }
}
async function openMixOpts(kind){
  if($('mixdlg')) return;
  let o; try { o = await call('GET', '/api/mix/opts?kind=' + kind); } catch(e){ return note('Random mix: ' + e.message, 6000); }
  const sel = new Set(o.sel), se = kind === 'season';
  const dlg = document.createElement('div'); dlg.id = 'mixdlg'; dlg.onclick = ev => { if(ev.target === dlg) tryClose(); };
  const stOpt = [['0', 'No filter']].concat(Array.from({length: 10}, (_, k) => [String(k + 1), `at least ${((k + 1) / 2).toLocaleString('en-GB')} ${k + 1 === 2 ? 'star' : 'stars'}`]));
  dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Random mix: settings</h3><button id="mx-ok2" class="primary">Save</button><button id="mx-x">✕</button></div>
    <div class="hint" style="margin:8px 0">${se ? 'The mix picks random tracks from the most played tracks of the current season that match these settings. With no selection, all genres count. Genres come from the genre information in your library (Plex usually keeps them on the album or artist).' : 'The mix picks random tracks from the most played tracks of the current time of day that match these settings. With no selection, all genres count. Genres come from the genre information in your library (Plex usually keeps them on the album or artist).'}</div>
    <input type="search" id="mx-q" placeholder="Filter genres …" style="width:100%;box-sizing:border-box">
    <div class="gl" id="mx-gl"></div>
    <div class="hint" id="mx-n"></div>
    <label style="display:flex;gap:8px;align-items:center;margin:10px 0 4px">Rating: <select id="mx-r">${stOpt.map(([v, t]) => `<option value="${v}"${+v === o.minr ? ' selected' : ''}>${t}</option>`).join('')}</select></label>
    <div class="hint">Tracks without a rating are left out while the rating filter is on.</div>
    <div class="nums"><label><span>Pool size (after the genre and rating filter)</span><input type="number" id="mx-p" step="10"></label>
    <label><span>Number of tracks to play</span><input type="number" id="mx-c2" step="1"></label></div>
    <div class="hint">Pool: ${o.lim.pool[0]}–${o.lim.pool[1]}, tracks: ${o.lim.n[0]}–${o.lim.n[1]} (at most as many as the pool).</div>
    <div style="display:flex;gap:8px;justify-content:space-between;margin-top:14px"><button id="mx-none">Clear selection</button><span><button id="mx-c">Cancel</button> <button id="mx-ok" class="primary">Save</button></span></div></div>`;
  document.body.appendChild(dlg);
  for(const [id, lim, v] of [['#mx-p', o.lim.pool, o.pool], ['#mx-c2', o.lim.n, o.n]]){ const e = dlg.querySelector(id); e.min = lim[0]; e.max = lim[1]; e.value = v; }
  const gl = dlg.querySelector('#mx-gl'), q = dlg.querySelector('#mx-q'), cnt = dlg.querySelector('#mx-n');
  const paintG = () => {
    const w = q.value.trim().toLowerCase(), list = o.genres.filter(g => !w || g.toLowerCase().includes(w));
    gl.innerHTML = list.length ? list.map(g => `<label><input type="checkbox" data-g="${esc(g)}"${sel.has(g) ? ' checked' : ''}> ${esc(g)}</label>`).join('') : '<div class="empty">No genres found</div>';
    gl.querySelectorAll('input[data-g]').forEach(c => c.onchange = () => { if(c.checked) sel.add(c.dataset.g); else sel.delete(c.dataset.g); upd(); });
  };
  const upd = () => { cnt.textContent = sel.size ? `${sel.size} ${sel.size === 1 ? 'genre' : 'genres'} selected` : 'No genre selected: all genres'; };
  q.oninput = paintG; paintG(); upd();
  dlg.querySelector('#mx-none').onclick = () => { sel.clear(); paintG(); upd(); };
  const clamp = (el, lim, d) => { let v = parseInt(el.value, 10); if(!(v >= 0)) v = d; return Math.max(lim[0], Math.min(lim[1], v)); };
  const cur = () => { const pool = clamp(dlg.querySelector('#mx-p'), o.lim.pool, o.pool); return {genres: [...sel].sort(), minr: +dlg.querySelector('#mx-r').value, pool, n: Math.min(pool, clamp(dlg.querySelector('#mx-c2'), o.lim.n, o.n))}; };
  const start = JSON.stringify(cur());
  const tryClose = () => { if(JSON.stringify(cur()) === start || confirm('Discard unsaved changes?')) dlg.remove(); };
  dlg.querySelector('#mx-x').onclick = dlg.querySelector('#mx-c').onclick = tryClose;
  const save = async () => {
    const c = cur();
    try { await call('POST', '/api/mix/opts', {kind, genres: [...sel], minr: c.minr, pool: c.pool, n: c.n}); dlg.remove(); note('Random mix saved', 3000); }
    catch(e){ note('Saving failed: ' + e.message, 6000); }
  };
  dlg.querySelector('#mx-ok').onclick = dlg.querySelector('#mx-ok2').onclick = save;
  q.focus();
}

/* ---------- gemeinsame Titel einer Kollaboration (Klick auf die Anzahl auf der Artistseite) ---------- */
function openCollabTracks(artist, c){
  if($('cdlg')) $('cdlg').remove();
  const all = c.tracks || [], STEP = 20; let shown = Math.min(STEP, all.length);
  const dlg = document.createElement('div'); dlg.id = 'cdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  const paint = () => {
    dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Shared tracks: ${esc(artist)} and ${esc(c.name)} (${all.length})</h3><button id="cd-x">✕</button></div>
      <div class="hint" style="margin:6px 0">Sorted by plays. A click on the title plays it or queues it.</div>
      ${all.slice(0, shown).map((t, i) => `<div class="hrow"><span>${TRLNK('data-ct', i, t.title, t.rk)}<br><small class="hint">${esc(t.artist)} · ${esc(t.album || '')}</small></span><span style="flex:0 0 70px;text-align:right">${t.plays} Plays</span>${HBT('data-ch', i)}<button data-cm="${i}" data-menu="1" title="Add to playlist …">+</button></div>`).join('')}
      ${shown < all.length ? `<a href="#" class="smore" id="cd-more" style="display:block;margin-top:10px">Show more (${all.length - shown} weitere)</a>` : ''}</div>`;
    dlg.querySelector('#cd-x').onclick = () => dlg.remove();
    dlg.querySelectorAll('a[data-ct]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(toItems(all), +a.dataset.ct); });
    dlg.querySelectorAll('button[data-ch]').forEach(b => b.onclick = () => { const t = all[+b.dataset.ch]; trackHistory({rk: t.rk, name: t.title, sub: t.artist}); });
    dlg.querySelectorAll('button[data-cm]').forEach(b => b.onclick = () => openMenu(b, [all[+b.dataset.cm]]));
    const m = dlg.querySelector('#cd-more'); if(m) m.onclick = ev => { ev.preventDefault(); shown = all.length; paint(); };
  };
  paint(); document.body.appendChild(dlg);
}

/* ---------- Einschlaf-Timer (Uhr ganz rechts in der Playerleiste) ---------- */
const SLEEP = {tm: null, mode: null, off: false, pend: false, end: true, fin: false, at: 0};      // end: laufenden Titel noch zu Ende spielen (vorausgewaehlt); fin: Zeit ist um, wartet auf das Titelende; at: Ablaufzeit des Timers
const SLEEP_ICON = $('p-sleep').textContent.trim();      // das urspruengliche Uhr-Symbol des Knopfs
function sleepLeft(){      // Restzeit kurz: 42 min / 1 h 05 min / < 1 min
  const left = Math.max(0, SLEEP.at - Date.now()), m = Math.ceil(left / 60000);
  return left < 60000 ? '< 1 min' : (m >= 60 ? Math.floor(m / 60) + ' h ' + String(m % 60).padStart(2, '0') + ' min' : m + ' min');
}
function sleepReflect(){
  const b = $('p-sleep'); b.classList.toggle('on', !!SLEEP.mode || SLEEP.pend);
  b.textContent = SLEEP.mode === 'time' && !SLEEP.fin ? SLEEP_ICON + ' ' + sleepLeft() : SLEEP.fin ? SLEEP_ICON + ' …' : SLEEP.mode === 'queue' ? SLEEP_ICON + ' ⇥' : SLEEP_ICON;      // aktiver Timer: Restzeit direkt im Knopf (… = wartet auf das Titelende, ⇥ = Ende der Warteschlange)
  if(!SLEEP.mode && !SLEEP.pend) b.title = 'Sleep timer';
  npSleep();
}
setInterval(() => { if(SLEEP.mode === 'time' && !SLEEP.fin) sleepReflect(); }, 15000);
function sleepClear(){ clearTimeout(SLEEP.tm); SLEEP.tm = null; SLEEP.mode = null; SLEEP.fin = false; SLEEP.at = 0; sleepReflect(); }
/* Beim Ueberfahren der Uhr: wie lange der Timer noch laeuft */
function sleepTitle(){
  if(SLEEP.pend && !SLEEP.mode) return 'The computer is about to shut down';
  if(!SLEEP.mode) return 'Sleep timer';
  if(SLEEP.fin) return 'Sleep timer: waiting for the current track to end';
  if(SLEEP.mode === 'queue') return 'Sleep timer: after the end of the queue';
  const d = new Date(SLEEP.at), txt = sleepLeft().replace('< 1 min', 'less than 1 min'), hhmm = String(d.getHours()).padStart(2, '0') + ':' + String(d.getMinutes()).padStart(2, '0');
  return `Sleep timer: ${txt} left (until ${hhmm})`;
}
$('p-sleep').addEventListener('mouseenter', () => { $('p-sleep').title = sleepTitle(); });
$('p-sleep').addEventListener('mousemove', () => { const t = sleepTitle(); if($('p-sleep').title !== t && SLEEP.mode === 'time') $('p-sleep').title = t; });
function sleepDue(){      // Zeit abgelaufen: mit Haken „laufenden Titel beenden“ erst am Titelende anhalten
  if(SLEEP.end && !aud.paused && !aud.ended){ SLEEP.fin = true; SLEEP.tm = null; sleepReflect(); return; }
  sleepFire();
}
async function sleepFire(){
  const off = SLEEP.off; sleepClear();
  aud.pause();
  note('Sleep timer: playback paused', 5000);
  if(off){
    try { const r = await call('POST', '/api/poweroff', {}); if(r.ok){ SLEEP.pend = true; sleepReflect(); note('The computer shuts down in about one minute. To cancel: clock in the player bar.', 12000); } else note('Shutdown failed: ' + (r.err || 'unknown error'), 9000); }
    catch(e){ note('Shutdown failed: ' + e.message, 9000); }
  }
}
function sleepSet(mode, min){
  sleepClear(); SLEEP.mode = mode; SLEEP.min = mode === 'time' ? min : 0;
  if(mode === 'time'){ SLEEP.at = Date.now() + min * 60000; SLEEP.tm = setTimeout(sleepDue, min * 60000); }
  sleepReflect();
  note(mode === 'time' ? `Sleep timer: ${min} Minutes${SLEEP.end ? ', the current track will be finished first' : ''}${SLEEP.off ? ', then the computer is shut down' : ''}` : `Sleep timer: after the end of the queue${SLEEP.off ? ', then the computer is shut down' : ''}`, 5000);
}
async function sleepAbort(){ try { const r = await call('POST', '/api/poweroff', {cancel: true}); if(r.ok){ SLEEP.pend = false; sleepReflect(); note('Shutdown cancelled', 4000); } else note('Cannot cancel: ' + (r.err || 'unknown error'), 8000); } catch(e){ note('Cannot cancel: ' + e.message, 8000); } }
function sleepPanel(){
  const b = $('sleeppanel');
  if(!b.hidden){ b.hidden = true; return; }
  const mins = [30, 60, 90, 120, 150, 180];
  b.innerHTML = `<div style="display:flex;align-items:baseline"><b style="flex:1">Sleep timer</b><button id="sl-x" style="border:0;background:none;cursor:pointer;color:var(--mute)">✕</button></div>
    <div class="sg">${mins.map(m => `<button data-sm="${m}">${m} min</button>`).join('')}</div>
    <button id="sl-q" style="width:100%">After the queue</button>
    <label title="If a track is playing when the time is up, it is played to the end (does not apply to “After the queue”)"><input type="checkbox" id="sl-end"${SLEEP.end ? ' checked' : ''}> Finish current track</label>
    <label><input type="checkbox" id="sl-off"${SLEEP.off ? ' checked' : ''}> Shut down the computer afterwards</label>
    ${SLEEP.mode ? '<button id="sl-no" style="width:100%;margin-top:8px">Switch timer off</button>' : ''}
    ${SLEEP.pend ? '<button id="sl-ab" style="width:100%;margin-top:8px">Cancel shutdown</button>' : ''}`;
  b.hidden = false;
  b.querySelector('#sl-x').onclick = () => { b.hidden = true; };
  b.querySelector('#sl-off').onchange = ev => { SLEEP.off = ev.target.checked; };
  b.querySelector('#sl-end').onchange = ev => { SLEEP.end = ev.target.checked; };
  b.querySelectorAll('button[data-sm]').forEach(x => x.onclick = () => { SLEEP.off = b.querySelector('#sl-off').checked; SLEEP.end = b.querySelector('#sl-end').checked; sleepSet('time', +x.dataset.sm); b.hidden = true; });
  b.querySelector('#sl-q').onclick = () => { SLEEP.off = b.querySelector('#sl-off').checked; sleepSet('queue'); b.hidden = true; };
  const no = b.querySelector('#sl-no'); if(no) no.onclick = () => { sleepClear(); note('Sleep timer switched off', 3000); b.hidden = true; };
  const ab = b.querySelector('#sl-ab'); if(ab) ab.onclick = () => { sleepAbort(); b.hidden = true; };
}
$('p-sleep').onclick = ev => { ev.stopPropagation(); sleepPanel(); };
document.addEventListener('click', ev => { const b = $('sleeppanel'); if(!b.hidden && !b.contains(ev.target)) b.hidden = true; });


/* ---------- Tabs & Start ---------- */
/* Gerade gezaehlte Wiedergabe sofort in Statistik und Bibliothek anzeigen (ohne Neuladen des Verlaufs) */
let STATS_DIRTY = false;
function addRow(r, alb, art, bump, live){
  const row = {...r, t: new Date(r.ts), day: r.ts.slice(0, 10), live: !!live};
  if(!isNaN(row.t)){
    let mx = ''; for(const x of ALL) if(x.day > mx) mx = x.day; if($('to').value === mx && row.day > mx) $('to').value = row.day;
    if(!live){ const k = ALL.findIndex(x => x.live && x.rk === r.rk && Math.abs(x.t - row.t) <= 120000);
      if(k >= 0){ const old = ALL[k]; ALL.splice(k, 1); const j = DATA.indexOf(old); if(j >= 0) DATA.splice(j, 1); } }
    ALL.push(row); if(!isEx(row)) DATA.push(row); STATS_DIRTY = true; if(!$('app').hidden){ STATS_DIRTY = false; render(); } }
  if(!bump || !LIB.view || !LSHOWN.length) return;
  const v = LIB.view;
  LSHOWN.forEach((e, i) => {
    if(v === 'trk' ? e.rk !== r.rk : v === 'alb' ? e.alb !== alb : e.art !== art) return;
    e.plays = (e.plays || 0) + 1; if(!e.last || r.ts > e.last) e.last = r.ts;
    const tr = $('ltbody').querySelector(`tr[data-ri="${i}"]`); if(!tr) return;
    const p = tr.querySelector('[data-c="p"]'), l = tr.querySelector('[data-c="l"]');
    if(p) p.textContent = e.plays; if(l) l.textContent = dstr(e.last);
  });
}
const liveCounted = pl => addRow(pl.row, pl.alb, pl.art, true, true);
/* Neue Wiedergaben aus Plex (auch aus Plexamp & Co.) automatisch nachladen – ohne Neueinlesen im Programmfenster */
/* Abspielverlauf eines Titels (Statistik): einzelne Wiedergaben ansehen und loeschen */
function dropPlay(res, rk){
  const dt = new Date(res.ts).getTime();
  const k = ALL.findIndex(x => x.rk === rk && Math.abs(x.t - dt) <= 2000);
  if(k >= 0){ const old = ALL[k]; ALL.splice(k, 1); const j = DATA.indexOf(old); if(j >= 0) DATA.splice(j, 1); }
  STATS_DIRTY = true; if(!$('app').hidden){ STATS_DIRTY = false; render(); }
  LSHOWN.forEach((e, i) => {
    if(LIB.view === 'trk' ? e.rk !== rk : LIB.view === 'alb' ? e.alb !== res.alb : e.art !== res.art) return;
    e.plays = Math.max(0, (e.plays || 0) - 1); if(LIB.view === 'trk') e.last = res.last;
    const tr = $('ltbody').querySelector(`tr[data-ri="${i}"]`); if(!tr) return;
    const p = tr.querySelector('[data-c="p"]'), l = tr.querySelector('[data-c="l"]');
    if(p) p.textContent = e.plays; if(l && LIB.view === 'trk') l.textContent = dstr(e.last);
  });
}
/* Verlauf: eine Zeile pro Wiedergabe, neueste oben; einzelne Wiedergaben loeschen */
const VL = {off: 0, busy: false, seq: 0, del: false, done: 0, tot: 0};
async function loadVerlauf(reset){
  if(VL.busy && !reset) return; const seq = reset ? ++VL.seq : VL.seq; if(reset){ VL.off = 0; $('vl-body').innerHTML = ''; } VL.busy = true;
  let r; try { r = await call('POST', '/api/verlauf', {offset: VL.off, limit: 100, q: $('vl-q').value, from: $('vl-from').value, to: $('vl-to').value}); }
  catch(e){ VL.busy = false; return note('History could not be loaded: ' + e.message, 6000); }
  VL.busy = false; if(seq !== VL.seq) return;
  const fmtD = ts => { const d = new Date(ts); return d.toLocaleDateString('en-GB') + ' ' + d.toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit', second: '2-digit'}); };
  const tb = $('vl-body');
  tb.insertAdjacentHTML('beforeend', r.items.map(x => `<tr data-rk="${x.rk}" data-ork="${x.ork}" data-ts="${esc(x.ts)}"${x.cl != null ? ` data-cl="${x.cl}"` : ''}><td><input type="checkbox" class="vl-c"></td><td>${esc(fmtD(x.ts))}</td><td>${x.alb != null ? cov('album', x.alb, 32) : ''}</td><td>${esc(x.track)}</td><td>${aLnk(x.artist)}</td><td>${x.album ? `<a href="#" class="lnk" data-album="${esc(x.album)}"${x.alb != null ? ` data-albid="${x.alb}"` : ''} data-aa="${esc(x.artist)}" title="Open album page">${esc(x.album)}</a>` : ''}</td><td class="vl-nr" title="${x.nr != null ? x.nr + '. play of this track' : ''}">${x.nr != null ? x.nr + '.' : ''}</td><td>${esc(x.user)}</td><td class="act"><button data-vd title="Delete this play">✕</button></td></tr>`).join(''));
  VL.off += r.items.length; $('vl-more').hidden = !r.more; vlSel();
  $('vl-n').textContent = r.total != null ? `· ${r.total.toLocaleString('en-GB')} Plays` : (r.more ? '' : `· ${VL.off} results`);
  if(!VL.off) tb.innerHTML = '<tr><td colspan="9" class="empty">No plays</td></tr>';
}
$('vl-more').onclick = () => loadVerlauf(false);
let VLT; $('vl-q').oninput = () => { clearTimeout(VLT); VLT = setTimeout(() => loadVerlauf(true), 250); };
$('vl-from').onchange = $('vl-to').onchange = () => loadVerlauf(true);
$('vl-x').onclick = () => { $('vl').hidden = true; };
$('vl').addEventListener('click', ev => { if(ev.target.closest('a.lnk[data-artist], a.lnk[data-album], img.cov[data-src]')) $('vl').hidden = true; });   /* Klick auf Artist/Album/Cover: Fenster schliessen, Zielseite wird sichtbar */
$('vl').onclick = ev => { if(ev.target === $('vl')) $('vl').hidden = true; };
$('vlbtn').onclick = () => { $('vl').hidden = false; loadVerlauf(true); };
const vlRows = () => [...$('vl-body').querySelectorAll('tr[data-ts]')];
const vlVis = () => vlRows().filter(r => !$('vl-body').classList.contains('vl-only') || r.classList.contains('vl-dup'));
/* Rosa markieren: derselbe Titel zweimal direkt hintereinander mit hoechstens 120 s Abstand (nur Anzeige, es wird nichts geloescht) */
function vlMark(){
  const rows = vlRows(); rows.forEach(r => { r.classList.remove('vl-dup'); r.title = ''; });
  for(let i = 1; i < rows.length; i++){ const a = rows[i - 1], b = rows[i];
    const ka = a.dataset.cl != null ? 'c' + a.dataset.cl : 'r' + a.dataset.rk, kb = b.dataset.cl != null ? 'c' + b.dataset.cl : 'r' + b.dataset.rk;
    if(ka !== kb) continue;
    const gap = Math.abs(new Date(a.dataset.ts) - new Date(b.dataset.ts)) / 1000;
    if(gap <= 120){ [a, b].forEach(r => { r.classList.add('vl-dup'); r.title = `Duplicate: same track twice in a row (${Math.round(gap)} s apart)`; }); } }
}
function vlSel(){ vlMark(); const n = vlRows().filter(r => r.querySelector('.vl-c').checked).length; const b = $('vl-del');
  b.disabled = !n || VL.del; b.textContent = VL.del ? `Deleting … ${VL.done}/${VL.tot}` : (n ? `${n} delete selected` : 'Delete selected'); $('vl-all').checked = !!n && n === vlVis().length; }
let VLLAST = -1;
function vlRenum(tr){      /* nach dem Loeschen: spaetere Plays desselben Titels ruecken eine Nummer nach vorn (ausser bei gleichem Zeitpunkt) */
  const cl = tr.dataset.cl, ts = tr.dataset.ts; if(cl == null) return;
  const same = vlRows().filter(r => r !== tr && r.dataset.cl === cl);
  if(same.some(r => r.dataset.ts === ts)) return;
  same.forEach(r => { if(r.dataset.ts > ts){ const c = r.querySelector('.vl-nr'), n = parseInt(c.textContent); if(n > 1){ c.textContent = (n - 1) + '.'; c.title = (n - 1) + '. play of this track'; } } });
}
$('vl-all').onchange = () => { vlVis().forEach(r => r.querySelector('.vl-c').checked = $('vl-all').checked); vlSel(); };
$('vl-dupf').onclick = () => { const on = !$('vl-body').classList.contains('vl-only'); $('vl-body').classList.toggle('vl-only', on); $('vl-dupf').classList.toggle('on', on); if(on) vlRows().forEach(r => { if(!r.classList.contains('vl-dup')) r.querySelector('.vl-c').checked = false; }); VLLAST = -1; vlSel(); };
$('vl-body').addEventListener('click', ev => { const c = ev.target.closest('.vl-c'); if(!c) return; const rows = vlVis(), i = rows.indexOf(c.closest('tr'));
  if(ev.shiftKey && VLLAST >= 0){ const [a, z] = [Math.min(i, VLLAST), Math.max(i, VLLAST)]; for(let k = a; k <= z; k++) rows[k].querySelector('.vl-c').checked = c.checked; }
  VLLAST = i; vlSel(); });
$('vl-del').onclick = async () => {
  const sel = vlRows().filter(r => r.querySelector('.vl-c').checked); if(!sel.length || VL.del) return;
  if(!confirm(`${sel.length} Really delete these plays?\n\nThey will also be removed from the Plex history if they are found there. This cannot be undone.`)) return;
  VL.del = true; VL.done = 0; VL.tot = sel.length; vlSel(); let fail = 0, local = 0;
  for(const tr of sel){
    try { const res = await call('POST', '/api/verlauf/delete', {rk: +tr.dataset.rk, ork: +tr.dataset.ork, ts: tr.dataset.ts}); dropPlay(res, +tr.dataset.rk); vlRenum(tr); tr.remove(); VL.off = Math.max(0, VL.off - 1); if(res.local_only) local++; }
    catch(e){ fail++; tr.querySelector('.vl-c').checked = false; }
    VL.done++; vlSel();
  }
  VL.del = false; VLLAST = -1; vlSel();
  note(`${sel.length - fail} deleted` + (local ? ` (${local} only in the manager, not found in Plex)` : '') + (fail ? `, ${fail} fehlgeschlagen` : ''), 6000);
};
$('vl-body').onclick = async ev => {
  const b = ev.target.closest('button[data-vd]'); if(!b) return; const tr = b.closest('tr');
  const ts = tr.dataset.ts, rk = +tr.dataset.rk, ork = +tr.dataset.ork;
  if(!confirm(`Really delete “${tr.children[3].textContent}” from ${tr.children[1].textContent} from the history?\n\nThe play will also be removed from the Plex history if it is found there.`)) return;
  b.disabled = true;
  try { const res = await call('POST', '/api/verlauf/delete', {rk, ork, ts}); dropPlay(res, rk); vlRenum(tr); tr.remove(); VL.off = Math.max(0, VL.off - 1);
    note(res.local_only ? 'Deleted, but not found in Plex (only removed in the manager).' : 'Play deleted', res.local_only ? 7000 : 2500); }
  catch(e){ b.disabled = false; note('Deletion failed: ' + e.message, 7000); }
};
async function trackHistory(e){
  let plays, view = null; try { const rr = await call('POST', '/api/track/history', {rk: e.rk}); plays = rr.plays; view = rr.view; } catch(err){ return note('History could not be loaded: ' + err.message, 6000); }
  const dlg = document.createElement('div'); dlg.id = 'histdlg';
  const fmtD = ts => { const d = new Date(ts); return d.toLocaleDateString('en-GB') + ' ' + d.toLocaleTimeString('en-GB', {hour: '2-digit', minute: '2-digit'}); };
  const draw = () => {
    dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">${esc(e.name)} <small class="hint">${esc(e.sub || '')} · ${plays.length} Plays</small></h3><button id="hd-x">✕</button></div>` +
      (view != null ? `<div class="hint" style="margin:4px 0 6px" title="Plex keeps its play count separate from the history; it does not drop when history entries are deleted.">Plex play count: <b>${view}</b> · history entries: <b>${plays.length}</b>${view !== plays.length ? ' · <b>Difference ' + (view - plays.length > 0 ? '+' : '') + (view - plays.length) + '</b>' : ''}</div>` : '') +
      (plays.length ? plays.map((p, i) => `<div class="hrow"><span>${esc(fmtD(p.ts))}${p.user ? ' · ' + esc(p.user) : ''}${p.local ? ' <small class="hint" title="Known only to the manager (e.g. from the Plex play count); the count in Plex remains unchanged">local only</small>' : ''}</span><button data-d="${i}" title="Delete this play">✕</button></div>`).join('') : '<div class="empty">No plays</div>') + '</div>';
    dlg.querySelector('#hd-x').onclick = () => dlg.remove();
    dlg.querySelectorAll('button[data-d]').forEach(b => b.onclick = async () => {
      const p = plays[+b.dataset.d];
      if(!confirm(`Really delete the play from ${fmtD(p.ts)}?` + (p.local ? '\n\nThis play is known only to the manager; it is removed here, the count in Plex remains unchanged.' : '\n\nIt will also be removed from the Plex history.'))) return;
      try { const res = await call('POST', '/api/track/delete', {rk: e.rk, key: p.key, ts: p.ts}); plays.splice(+b.dataset.d, 1); dropPlay(res, e.rk); note('Play deleted', 2500); draw(); }
      catch(err){ note('Deletion failed: ' + err.message, 7000); } });
  };
  dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  draw(); document.body.appendChild(dlg);
}
async function reloadRows(){
  const r = await call('GET', '/api/history');
  ALL = r.rows.map(x => ({...x, t: new Date(x.ts), day: x.ts.slice(0,10)})).filter(x => !isNaN(x.t));
  DATA = ALL.filter(x => !isEx(x)); TRKC = null; render();
  await loadTrkMaps('ana'); LIB.meta = null; LIB.p = null; HOME_SEQ++;
}
async function openAlias(){
  const dlg = document.createElement('div'); dlg.id = 'aliasdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  const line = e => `${esc(e.artist)} – ${esc(e.title)}`;
  const change = async (path, body, msg) => { try { await call('POST', path, body); await reloadRows(); note(msg, 3500); await draw(); } catch(e){ note('Failed: ' + e.message, 7000); } };
  const draw = async () => {
    let r; try { r = await call('GET', '/api/alias'); } catch(e){ return note('Assignments could not be loaded: ' + e.message, 6000); }
    dlg.innerHTML = `<div class="box" style="width:min(860px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Assign tracks</h3><button id="al-x">✕</button></div>
      <div class="hint" style="margin:6px 0 10px">For tracks that are no longer in the library but have a new track of the same name (e.g. after retagging “A – Title (feat. B)” to “A &amp; B – Title”). The plays then move to the new track, also in album and artist counts. The original stays saved and the assignment can be undone.</div>
      <h4 style="margin:8px 0 4px">Suggestions (${r.items.length})</h4>
      ${r.items.length ? `<div style="margin-bottom:8px"><button id="al-all" class="primary">Accept all suggestions</button></div>` : ''}
      ${r.items.map((e, i) => `<div class="hrow"><span><b>Old:</b> ${line(e)} <small class="hint">${esc(e.album || '')} · ${e.plays} Plays</small><br><b>New:</b> <select data-i="${i}" style="max-width:100%">${e.cands.map(c => `<option value="${c.rk}">${esc(c.artist)} – ${esc(c.title)} (${esc(c.album)}${c.year ? ', ' + c.year : ''})</option>`).join('')}</select></span><button data-ok="${i}">Assign</button></div>`).join('') || '<div class="empty">No matching tracks found.</div>'}
      <h4 style="margin:14px 0 4px">Existing assignments (${r.done.length})</h4>
      ${r.done.map(d => `<div class="hrow"><span>${esc(d.artist)} – ${esc(d.title)} <b>→</b> ${esc(d.artist_new)} – ${esc(d.title_new)} <small class="hint">${d.plays} Plays</small></span><button data-undo="${d.old}">Undo</button></div>`).join('') || '<div class="empty">None yet.</div>'}</div>`;
    dlg.querySelector('#al-x').onclick = () => dlg.remove();
    const pick = i => [r.items[i].rk, +dlg.querySelector(`select[data-i="${i}"]`).value];
    dlg.querySelectorAll('button[data-ok]').forEach(b => b.onclick = () => change('/api/alias/set', {pairs: [pick(+b.dataset.ok)]}, 'tracks assigned'));
    if(r.items.length) dlg.querySelector('#al-all').onclick = () => { if(confirm(`${r.items.length} Apply assignments?`)) change('/api/alias/set', {pairs: r.items.map((_, i) => pick(i))}, 'Assignments applied'); };
    dlg.querySelectorAll('button[data-undo]').forEach(b => b.onclick = () => change('/api/alias/remove', {old: +b.dataset.undo}, 'Assignment undone'));
  };
  document.body.appendChild(dlg); await draw();
}
$('aliasbtn').onclick = openAlias;
/* ---------- Feat.-Dubletten: Plays des aelteren Eintrags auf den neueren uebertragen ---------- */
async function openFeat(){
  const dlg = document.createElement('div'); dlg.id = 'aliasdlg'; dlg.onclick = ev => { if(ev.target === dlg && !dlg.dataset.busy) dlg.remove(); };
  const line = e => `${esc(e.artist)} – ${esc(e.title)}`;
  const rt = x => x.r ? ` <small class="hint">★ ${x.r / 2}</small>` : '';
  let busy = false; const sel = new Set();
  const draw = async () => {
    let r; try { r = await call('GET', '/api/feat/info'); } catch(e){ return note('Could not be loaded: ' + e.message, 6000); }
    dlg.innerHTML = `<div class="box" style="width:min(860px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Transfer plays (${r.items.length})</h3><button id="ft-x">✕</button></div>
      <div class="hint" style="margin:6px 0 10px"><b>Warning:</b> For every play of the older entry, a new play is counted for the newer track in Plex (<b>date: now</b>, Plex cannot backdate) and the old history entry in Plex is <b>deleted</b> – this cannot be undone. The original play times are lost as a result. Each play takes about 1–2 seconds; the transfer continues in the background, so you can close this window and keep working.<br>The star rating is also copied from the old track to the new one, provided the new track has no rating yet. If the old track has no rating, the new one gets 5 stars from 5 transferred plays upwards and 4 stars below that. An existing rating on the new track is never changed.</div>
      ${r.items.length ? `<div class="hrow" style="position:sticky;top:0;background:var(--card);z-index:1"><label style="flex:1;display:flex;gap:6px;align-items:center;margin:0"><input type="checkbox" id="ft-all" style="width:auto"> Select all</label><button id="ft-sel" class="primary" disabled>Transfer selected</button></div>` : '<div class="empty">No cases found.</div>'}
      ${r.items.map((e, i) => `<div class="hrow"><input type="checkbox" data-ck="${i}" style="width:auto"${XFER.q.includes(e.head.rk) ? ' disabled' : ''}><span><b>New (stays):</b> ${line(e.head)} <small class="hint">${esc(e.head.album || '')} · ${e.head.plays} Plays</small>${rt(e.head)}<br>${e.olds.map(o => `<b>Old:</b> ${line(o)} <small class="hint">${esc(o.album || '')} · ${o.plays} plays (${o.first} – ${o.last})</small>${rt(o)}`).join('<br>')}</span><button data-go="${i}" class="primary"${XFER.q.includes(e.head.rk) ? ' disabled' : ''}>${XFER.q.includes(e.head.rk) ? 'being transferred …' : e.plays + ' plays to transfer'}</button></div>`).join('')}
      <div id="ft-st" class="hint" style="margin-top:8px"></div></div>`;
    dlg.querySelector('#ft-x').onclick = () => { if(!busy) dlg.remove(); };
    const cks = [...dlg.querySelectorAll('input[data-ck]')], allck = dlg.querySelector('#ft-all'), selbtn = dlg.querySelector('#ft-sel');
    const upd = () => {
      const items = r.items.filter((e, i) => sel.has(e.head.rk) && !XFER.q.includes(e.head.rk)), pl = items.reduce((n, e) => n + e.plays, 0);
      if(selbtn){ selbtn.disabled = !items.length; selbtn.textContent = items.length ? `${items.length} selected to transfer (${pl} plays)` : 'Transfer selected'; }
      const open = cks.filter(c => !c.disabled); if(allck) allck.checked = open.length > 0 && open.every(c => c.checked);
    };
    const start = async items => {
      const txt = items.length === 1 ? `Transfer ${items[0].plays} plays from\n${items[0].olds.map(o => '  ' + o.artist + ' – ' + o.title).join('\n')}\nto\n  ${items[0].head.artist} – ${items[0].head.title}?`
        : `Transfer ${items.reduce((n, e) => n + e.plays, 0)} plays of ${items.length} tracks?`;
      if(!confirm(txt + '\n\nThe old history entries will be deleted in Plex, and the new plays get the current date. This cannot be undone.\nThe transfer runs in the background; the tracks are processed one after another.')) return;
      try { const j = await call('POST', '/api/feat/run', {items: items.map(e => ({head: e.head.rk, olds: e.olds.map(o => o.rk)}))}); items.forEach(e => sel.delete(e.head.rk)); xferApply(j); }
      catch(ex){ return note('Could not be started: ' + ex.message, 6000); }
      note('Transfer is running in the background', 3000); await draw();
    };
    cks.forEach(c => { c.checked = sel.has(r.items[+c.dataset.ck].head.rk) && !c.disabled; c.onchange = () => { const k = r.items[+c.dataset.ck].head.rk; c.checked ? sel.add(k) : sel.delete(k); upd(); }; });
    if(allck) allck.onchange = () => { cks.forEach(c => { if(c.disabled) return; c.checked = allck.checked; const k = r.items[+c.dataset.ck].head.rk; allck.checked ? sel.add(k) : sel.delete(k); }); upd(); };
    if(selbtn) selbtn.onclick = () => start(r.items.filter(e => sel.has(e.head.rk) && !XFER.q.includes(e.head.rk)));
    upd();
    dlg.querySelectorAll('button[data-go]').forEach(b => b.onclick = () => start([r.items[+b.dataset.go]]));
  };
  dlg.redraw = draw;
  document.body.appendChild(dlg); await draw();
}
$('featbtn').onclick = openFeat;
/* ---------- Artist-Duplikate: gleiche Namen im Artist-Tag, ignorieren oder in Plex zusammenfuehren ---------- */
async function openDupes(){
  const dlg = document.createElement('div'); dlg.id = 'aliasdlg'; dlg.onclick = ev => { if(ev.target === dlg && !dlg.dataset.busy) dlg.remove(); };
  const keep = {};
  let R = null;
  const draw = async (fetch = true) => {
    if(fetch){
      dlg.innerHTML = '<div class="box" style="width:min(860px,95vw)"><div class="hint"><span class="spin"></span> Searching Plex for duplicates …</div></div>';
      try { R = await call('GET', '/api/artdupes'); }
      catch(e){ dlg.innerHTML = `<div class="box" style="width:min(860px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Artist duplicates</h3><button id="dp-x">✕</button></div><div class="hint" style="margin:10px 0">Could not be loaded: ${esc(e.message)}</div><button id="dp-re">Try again</button></div>`;
        dlg.querySelector('#dp-x').onclick = () => dlg.remove(); dlg.querySelector('#dp-re').onclick = () => draw(true); return; }
    }
    const r = R;
    const grp = (g, gi) => {
      if(keep[g.name] == null || !g.artists.some(a => a.rk === keep[g.name])) keep[g.name] = g.artists.slice().sort((a, b) => b.tracks - a.tracks || a.rk - b.rk)[0].rk;
      return `<div class="hrow dgrp" style="display:block"><div style="display:flex;gap:10px;align-items:baseline;flex-wrap:wrap"><b>${esc(g.name)}</b> <small class="hint">${g.artists.length} entries in Plex</small></div>
        ${g.artists.map(a => `<label style="display:flex;gap:10px;align-items:center;margin:8px 0;cursor:pointer"><input type="radio" name="dk${gi}" data-g="${gi}" data-rk="${a.rk}" style="width:auto"${keep[g.name] === a.rk ? ' checked' : ''}>${cov('artist', a.rk, 40, true)}<span><b>Keep</b> <small class="hint">· ${a.tracks} tracks · ${a.plays} plays · ${a.albums.length} releases</small><br><small class="hint">${a.albums.length ? a.albums.slice(0, 20).map(x => esc(x.title) + (x.year ? ' (' + x.year + ')' : '')).join(' · ') + (a.albums.length > 20 ? ' · …' : '') : 'no releases'}</small></span></label>`).join('')}
        <div style="display:flex;gap:8px;flex-wrap:wrap"><button data-ign="${gi}" title="Do not show this match again (it reappears if another entry with this name is added)">Ignore</button><button class="primary" data-mrg="${gi}" title="Merge the other entries in Plex into the selected artist">Merge in Plex</button></div></div>`;
    };
    dlg.innerHTML = `<div class="box" style="width:min(860px,95vw)"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Artist duplicates (${r.groups.length})</h3><button id="dp-rl" title="Reload the list from Plex">Reload list</button><button id="dp-x">✕</button></div>
      <div class="hint" style="margin:6px 0 10px">Shown are artists whose name in the artist tag matches <b>exactly</b> in Plex but which are kept as separate entries. When merging, all releases are kept and assigned to the selected artist. <b>Caution:</b> Merging happens in Plex and can hardly be undone there. “Ignore” changes nothing in Plex.</div>
      ${r.groups.length ? r.groups.map(grp).join('') : '<div class="hint">No duplicates found.</div>'}
      ${r.ignored.length ? `<details style="margin-top:12px"><summary class="hint" style="cursor:pointer">Ignored matches (${r.ignored.length})</summary>${r.ignored.map((g, i) => `<div class="hrow"><span style="flex:1">${esc(g.name)} <small class="hint">${g.rks.length} entries</small></span><button data-un="${i}">Show again</button></div>`).join('')}</details>` : ''}
      <div id="dp-st" class="hint" style="margin-top:8px"></div></div>`;
    dlg.querySelector('#dp-x').onclick = () => { if(!dlg.dataset.busy) dlg.remove(); };
    dlg.querySelector('#dp-rl').onclick = () => { if(!dlg.dataset.busy) draw(true); };
    dlg.querySelectorAll('input[data-rk]').forEach(i => i.onchange = () => { keep[r.groups[+i.dataset.g].name] = +i.dataset.rk; });
    dlg.querySelectorAll('button[data-ign]').forEach(b => b.onclick = async () => {
      const g = r.groups[+b.dataset.ign];
      try { await call('POST', '/api/artdupes/ignore', {name: g.name, rks: g.rks}); } catch(e){ return note('Failed: ' + e.message, 6000); }
      note(`“${g.name}” will be ignored from now on`, 3000); R.groups.splice(+b.dataset.ign, 1); R.ignored.push({name: g.name, rks: g.rks}); await draw(false);
    });
    dlg.querySelectorAll('button[data-un]').forEach(b => b.onclick = async () => {
      const g = r.ignored[+b.dataset.un];
      try { await call('POST', '/api/artdupes/unignore', {name: g.name}); } catch(e){ return note('Failed: ' + e.message, 6000); }
      await draw();
    });
    dlg.querySelectorAll('button[data-mrg]').forEach(b => b.onclick = async () => {
      const g = r.groups[+b.dataset.mrg], k = keep[g.name], others = g.artists.filter(a => a.rk !== k).map(a => a.rk);
      const ka = g.artists.find(a => a.rk === k);
      if(!confirm(`Merge ${others.length} other ${others.length > 1 ? 'entries' : 'entry'} for “${g.name}” in Plex into the selected entry (${ka.tracks} tracks, ${ka.albums.length} releases)?\n\nAll releases will be assigned to the selected artist. This happens in Plex and can hardly be undone there.`)) return;
      dlg.dataset.busy = '1'; b.disabled = true; $('dp-st').innerHTML = '<span class="spin"></span> Plex is merging …';
      let j; try { j = await call('POST', '/api/artdupes/merge', {name: g.name, keep: k, others}); }
      catch(e){ delete dlg.dataset.busy; $('dp-st').textContent = ''; b.disabled = false; return alert('Merge failed: ' + e.message); }
      delete dlg.dataset.busy;
      call('GET', '/api/library/singles').then(x => { SINGLES = new Set(x.keys); if(DATA.length) statsRefresh(); }).catch(() => {});
      note(`“${g.name}” merged (${j.tracks} tracks, ${j.albums} releases)`, 5000); R.groups.splice(+b.dataset.mrg, 1); await draw(false);
    });
  };
  document.body.appendChild(dlg); await draw();
}
$('dupbtn').onclick = openDupes;

/* Uebertragung laeuft als Hintergrundauftrag im Programm; hier nur Statusanzeige */
const XFER = {q: [], busy: false, timer: null};
function xferApply(j){
  const was = XFER.busy; XFER.q = j.queued || []; XFER.busy = !!j.busy;
  const st = $('xferst');
  if(j.busy){ st.hidden = false; st.textContent = `⏳ Transferring plays … ${j.done} / ${j.total}` + (j.cur ? ` (${j.cur})` : ''); if(!XFER.timer) XFER.timer = setInterval(xferPoll, 1500); }
  else {
    if(XFER.timer){ clearInterval(XFER.timer); XFER.timer = null; }
    if(was){
      st.hidden = !j.err; st.textContent = j.err ? 'Transfer aborted: ' + j.err : '';
      reloadRows().then(() => { note(j.err ? `Transfer aborted after ${j.done} Plays: ${j.err}` : `${j.done} plays to transfer`, 7000); const d = $('aliasdlg'); if(d && d.redraw) d.redraw(); });
    }
  }
}
async function xferPoll(){ try { xferApply(await call('GET', '/api/feat/job')); } catch(e){} }
setTimeout(xferPoll, 1500);

let HIST_BUSY = false;
async function refreshHistory(days, silent){
  if(HIST_BUSY || !SESSION || !ALL.length) return null; HIST_BUSY = true;
  try { const r = await call('POST', '/api/history/refresh', days ? {days} : {}); (r.new || []).forEach(x => addRow(x.row, x.alb, x.art, !x.matched, false));
        const n = r.new ? r.new.length : 0;
        if(days && !silent) note(n ? `${n} missing plays added` : 'No missing plays found', 4000);
        return {n}; }
  catch(e){ if(days && !silent) note('History check failed: ' + e.message, 6000); return days ? {err: e.message} : null; }   // im Hintergrund still ignorieren
  finally { HIST_BUSY = false; }
}
setTimeout(refreshHistory, 4000);
let TH_BUSY = false;
async function refreshThumbs(manual, silent){
  if(TH_BUSY || !SESSION) return null; TH_BUSY = true;
  try {
    const r = await call('POST', '/api/thumbs/refresh', {});
    if(r.artists || r.albums){
      document.querySelectorAll('img.cov[src]').forEach(im => { if(im.classList.contains('ph')) return reloadCov(im); const u = im.getAttribute('src').replace(/&_r=\d+/, ''); im.src = u + '&_r=' + Date.now(); });
    }
    if(manual && !silent) note(r.busy ? 'Update already in progress' : (r.artists || r.albums) ? `${r.artists} artist images and ${r.albums} covers updated` : 'All images are up to date', 4000);
    return r;
  } catch(e){ if(manual && !silent) note('Refreshing images failed: ' + e.message, 6000); return manual ? {err: e.message} : null; }
  finally { TH_BUSY = false; }
}
/* Bilder und Verlauf in einem Schritt (Knopf „Bilder/Verlauf“ und nach „Update“); liefert einen Satz fuer die Rueckmeldung */
/* Transfer album types assigned by hand that are not yet in Plex to Plex with a button of their own. The button opens a window in which the pause between two albums is set (default 120 seconds); the program throttles: one album per pause (Plex is not overloaded), keeps running in the background and resumes where it stopped after an interruption. */
const RELPUSH = {run: false};
async function relPushRefresh(){
  if(!SESSION) return null;
  try {
    const st = await call('GET', '/api/reltype/push'), b = $('relpush');
    b.title = `Transfers the album types assigned by hand that are not yet in Plex to Plex (the album's format and subformat; the music files stay untouched). This takes a while: to avoid overloading the Plex server, only one album is transferred every ${st.interval} seconds (the pause can be set after the click).`;
    if(!RELPUSH.run){ b.textContent = `⇪ Album types (${st.pending})`; b.disabled = !st.pending; }
    return st;
  } catch(e){ return null; }
}
async function relPushWatch(st){
  const b = $('relpush'); RELPUSH.run = true; b.disabled = true;
  try {
    while(st.busy){ b.textContent = `⇪ Album types: ${st.done} of ${st.total}`; await new Promise(r => setTimeout(r, 3000)); st = await call('GET', '/api/reltype/push'); }
    if(st.total) note(st.err ? `Album types to Plex: ${st.ok} of ${st.total} transferred, stopped (${st.err})`
      : st.fail ? `${st.ok} of ${st.total} album types transferred to Plex, ${st.fail} not accepted` + (st.fails && st.fails.length ? ` (${st.fails[0]})` : '') : `${st.ok} album types transferred to Plex`, 12000);
  } catch(e){ note('Transferring album types to Plex failed: ' + e.message, 8000); }
  finally { RELPUSH.run = false; await relPushRefresh(); }
}
async function relPushRun(){
  if(RELPUSH.run || $('rpdlg')) return;
  let st;
  try { st = await call('GET', '/api/reltype/push'); } catch(e){ return note('Transferring album types to Plex failed: ' + e.message, 8000); }
  if(st.busy){ relPushWatch(st); return; }
  if(!st.pending){ note('All album types assigned by hand are already in Plex.', 4000); return relPushRefresh(); }
  const dlg = document.createElement('div'); dlg.id = 'rpdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Transfer album types to Plex (${st.pending})</h3><button id="rp-x">✕</button></div>
    <div class="hint" style="margin:8px 0">Transfers the album types assigned by hand that are not yet in Plex (the album's format and subformat; the music files stay untouched). One album is transferred at a time, then CrateLens waits for the pause you set.</div>
    <label style="display:flex;gap:8px;align-items:center;margin:12px 0 4px">Pause between two albums: <input type="number" id="rp-iv" min="1" max="600" step="1" value="${st.interval}" style="width:80px"> seconds</label>
    <div class="hint" id="rp-est"></div>
    <div class="hint" style="margin-top:8px">Pauses shorter than ${st.default} seconds are at your own risk: they can briefly overload Plex because it has to process every change for the whole album.</div>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px"><button id="rp-c">Cancel</button><button id="rp-go" class="primary">Start transfer</button></div></div>`;
  document.body.appendChild(dlg);
  const inp = dlg.querySelector('#rp-iv'), est = dlg.querySelector('#rp-est'), go = dlg.querySelector('#rp-go');
  const val = () => { const v = Number(inp.value); return Number.isFinite(v) && v >= 1 && v <= 600 ? Math.round(v) : null; };
  const upd = () => {
    const v = val(); go.disabled = !v;
    if(!v){ est.textContent = 'Please enter a pause between 1 and 600 seconds.'; return; }
    const m = Math.max(1, Math.round(Math.max(0, st.pending - 1) * v / 60));
    est.textContent = `Duration: about ${m} ${m === 1 ? 'minute' : 'minutes'}. You can keep using CrateLens in the meantime.`;
  };
  inp.oninput = upd; upd();
  dlg.querySelector('#rp-x').onclick = dlg.querySelector('#rp-c').onclick = () => dlg.remove();
  go.onclick = async () => {
    const v = val(); if(!v) return;
    go.disabled = true;
    try {
      const r = await call('POST', '/api/reltype/push', {interval: v});
      dlg.remove();
      if(!r.total){ note('All album types assigned by hand are already in Plex.', 4000); return relPushRefresh(); }
      const min = Math.max(1, Math.round(Math.max(0, r.total - 1) * r.interval / 60));
      note(`Transfer started: ${r.total} album ${r.total === 1 ? 'type' : 'types'}, one every ${r.interval} seconds (about ${min} ${min === 1 ? 'minute' : 'minutes'}). You can keep using CrateLens.`, 10000);
      relPushWatch(r);
    } catch(e){ dlg.remove(); note('Transferring album types to Plex failed: ' + e.message, 8000); }
  };
  inp.focus(); inp.select();
}
$('relpush').onclick = relPushRun;
async function syncBoth(){
  const [r, h] = await Promise.all([refreshThumbs(true, true), refreshHistory(60, true)]);
  const parts = [];
  if(r && r.err) parts.push('Refreshing images failed: ' + r.err);
  else if(r && r.busy) parts.push('Image update already in progress');
  else if(r) parts.push((r.artists || r.albums) ? `${r.artists} artist images and ${r.albums} covers updated` : 'All images are up to date');
  if(h && h.err) parts.push('History check failed: ' + h.err);
  else if(h) parts.push(h.n ? `${h.n} missing plays added` : 'No missing plays found');
  return parts.join(' · ');
}
$('syncchk').onclick = async () => { const b = $('syncchk'); b.disabled = true; note('Reading images and Plex history …', 2500); const t = await syncBoth(); b.disabled = false; if(t) note(t, 5000); };
$('lupd').onclick = updateLibrary;
/* Schliessen-Warnung (Schalter in der Kopfzeile, standardmaessig aus): Wenn noch Musik laeuft, muss das Schliessen/Neuladen des Fensters bestaetigt werden (den Text des Dialogs bestimmt der Browser) */
let CLOSEWARN = false;
async function loadCloseWarn(){ try { if(SESSION) CLOSEWARN = !!(await call('GET', '/api/prefs')).closewarn; else CLOSEWARN = localStorage.getItem('closewarn') === '1'; } catch(e){} $('closewarn').checked = CLOSEWARN; }
$('closewarn').onchange = () => { CLOSEWARN = $('closewarn').checked; try { if(SESSION) call('POST', '/api/prefs', {closewarn: CLOSEWARN}).catch(() => {}); else localStorage.setItem('closewarn', CLOSEWARN ? '1' : '0'); } catch(e){} };
window.addEventListener('beforeunload', ev => {
  const a = $('aud');
  if(CLOSEWARN && ((a && !$('player').hidden && !a.paused && !a.ended) || bgBusy())){ ev.preventDefault(); ev.returnValue = ''; return ''; }
});
/* laeuft im Hintergrund noch etwas (Aktualisierung, Uebertragung, Vinyl, Release aktualisieren, Verlauf/Bilder, Loeschen, Ladevorgang)? */
function bgBusy(){      /* nur Vorgaenge, die man selbst angestossen hat; die stillen automatischen Pruefungen (Verlauf, Bilder, Ladeanzeige) loesen die Warnung nicht aus */
  return !!($('lupd').disabled || $('syncchk').disabled || RELPUSH.run || VINYL.run || RREF.run || XFER.busy || VL.del);
}
/* Prozessanzeige in der Kopfzeile: alle Hintergrundvorgaenge, auch die stillen, mit Laufzeit; Klick oeffnet die Liste */
let AUDW = 0, BGSRV = {};
const PROC = {t: new Map(), list: []};
function procList(){
  const L = [], add = (id, label) => L.push({id, label});
  if($('lupd').disabled) add('upd', 'Update from Plex');
  if($('syncchk').disabled) add('sync', 'Updating images and history');
  if(RELPUSH.run) add('rel', 'Transferring album types to Plex');
  if(VINYL.run) add('vin', 'Vinyl scrobbling');
  if(RREF.run) add('rref', 'Updating release');
  if(XFER.busy) add('xfer', 'Transferring plays');
  if(VL.del) add('del', 'Deleting plays');
  if(HIST_BUSY) add('hist', 'Checking plays in Plex (automatic)');
  if(TH_BUSY) add('th', 'Reading image references from Plex');
  if(YIR.p) add('yir', 'Calculating your musical journey');
  if(IMGQ.length + imgActive > 0) add('img', `Loading images (${IMGQ.length + imgActive})`);
  if(AUDW) add('aud', 'Starting track');
  if(BUSYN > 0) add('page', 'Loading page');
  if(BGSRV.ratings) add('srat', 'Server: loading ratings from Plex');
  if(BGSRV.warm) add('swarm', 'Server: preparing caches');
  if(BGSRV.thumbs && !TH_BUSY) add('sth', 'Server: reading image references from Plex');
  if(BGSRV.hist && !HIST_BUSY) add('shist', 'Server: checking plays in Plex');
  return L;
}
function procTick(){
  const L = procList(), now = Date.now(), ids = new Set(L.map(x => x.id));
  for(const x of L) if(!PROC.t.has(x.id)) PROC.t.set(x.id, now);
  for(const k of [...PROC.t.keys()]) if(!ids.has(k)) PROC.t.delete(k);
  PROC.list = L.map(x => ({...x, sec: Math.max(0, Math.round((now - PROC.t.get(x.id)) / 1000))}));
  const b = $('procbtn'), c = $('proccnt'); if(!b) return;
  b.classList.toggle('on', L.length > 0); c.hidden = !L.length; c.textContent = L.length;
  b.title = !L.length ? 'No background processes – click for details' : L.length === 1 ? 'One background process is running – click for details' : `${L.length} background processes are running – click for details`;
  if($('procdlg')) procPaint();
}
function procPaint(){
  const box = $('procdlg'); if(!box) return;
  const body = box.querySelector('#procbody');
  body.innerHTML = PROC.list.length ? `<table class="reltab" style="width:100%"><tbody>${PROC.list.map(x => `<tr><td>${esc(x.label)}</td><td style="text-align:right;white-space:nowrap" class="hint">${x.sec} s</td></tr>`).join('')}</tbody></table>` : '<div class="empty">Nothing is running in the background right now.</div>';
}
async function procSrv(){
  if(!SESSION || document.hidden) return;
  try { BGSRV = await call('GET', '/api/bg'); } catch(e){ BGSRV = {}; }
  procTick();
}
$('procbtn').onclick = () => {
  if($('procdlg')) return $('procdlg').remove();
  const dlg = document.createElement('div'); dlg.id = 'procdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Running background processes</h3><button id="proc-x">✕</button></div><div id="procbody" style="margin-top:10px"></div><div class="hint" style="margin-top:10px">The list updates by itself. Automatic checks run in the background and do not trigger the warning on closing.</div></div>`;
  document.body.appendChild(dlg); dlg.querySelector('#proc-x').onclick = () => dlg.remove(); procSrv(); procTick();
};
aud.addEventListener('loadstart', () => { AUDW = AUDW || Date.now(); });
['playing', 'error', 'abort', 'emptied', 'pause'].forEach(ev => aud.addEventListener(ev, () => { AUDW = 0; }));
setInterval(procTick, 700);
setInterval(() => { if($('procdlg')) procSrv(); }, 1500);
setInterval(procSrv, 5000);
$('brand').onclick = () => { if(!$('tabs').hidden) { showTab('home'); window.scrollTo(0, 0); } };   /* Logo/Name = Startseite (der Tab bleibt) */
/* kein automatischer Abgleich aller Bildverweise mehr beim Start: Bilder werden bei Bedarf geholt (Server prueft aeltere einzeln); der Knopf „Bilder/Verlauf“ gleicht weiterhin alles ab */
/* ---------- Startseite ---------- */
let MISSING = new Set(), TRKMAP = {}, TRKART = {}, TRKC = null, HOME_SEQ = 0, setRangeDays = () => {};
/* Startseite: die Reihen werden nacheinander aufgebaut. Zuerst kommen Wiedergabelisten und Collection-Reihen (kommen aus Plex), die Statistik-Reihen (Heavy Rotation, Top Artists, Tageszeit)
   folgen, sobald das Programm sie berechnet hat. Der Ladeschleier endet nach den ersten Reihen; wer die Seite erneut besucht, sieht sofort den alten Stand, der reihenweise aktualisiert wird. */
const HEAVYY = {a: false, t: false};      /* Jahresbutton der Startseite: nur Releases des aktuellen Kalenderjahres (nur fuer diese Sitzung) */
async function renderHome(){
  const box = $('homebody'), my = ++HOME_SEQ;
  const warmHome = !!box.querySelector('#hs-pl') && !box.querySelector('#hs-pl .hload');      /* Startseite war schon einmal aufgebaut: alter Stand bleibt sichtbar, Reihen werden still aktualisiert */
  let bd = !warmHome; if(bd) busy(true); const unbusy = () => { if(bd){ bd = false; busy(false); } };
  try {
  const SEC = ['pl', 'neu', 'heavy', 'artists', 'fav', 'jub', 'tod', 'season'], secEl = k => box.querySelector('#hs-' + k);
  if(!secEl('pl')) box.innerHTML = SEC.map(k => `<section class="hsec" id="hs-${k}"><div class="hint hload" style="padding:8px">Loading …</div></section>`).join('') + '<div class="hint" id="hs-err" style="margin-top:10px" hidden></div>';
  const HCN = {neu: 'new release', fav: 'favorite album', jub: 'anniversar'};

  const rowH = (k, label, hc) => { const c = (hc.coll || {})[k] || {items: []};
    return `<h3>${esc(c.title || label)}${c.title && c.items.length ? '<button class="shuf" data-shufc="' + k + '" title="Shuffle a new selection">🔀</button>' : ''}${c.title && k !== 'fav' ? `<a class="yfix" href="${esc(c.web || '#')}" target="_blank" rel="noopener noreferrer" title="Open the collection in the Plex Web App">Edit year filter in Plex</a>` : ''}</h3>` + (c.items.length
      ? `<div class="hgrid">${c.items.map(a => `<div class="simc">${cov('album', a.alb, 220)}${TPLAY(a.bid)}<div class="simt">${bLnk(a.album, a.bid)}</div><div class="sims">${aLnk(a.artist)}${a.year ? ' · ' + a.year : ''}</div></div>`).join('')}</div>`
      : c.title ? '<div class="empty">The collection is empty.</div>'
      : `<div class="empty">No collection “${esc(label)}” found in Plex.<br>The home page looks for an album collection whose name contains “${HCN[k]}”. The guide below shows how to create it as a smart collection.</div><div class="hcact"><a class="btn hcsmart" href="#" target="_blank" rel="noopener noreferrer">Create smart collection ↗</a></div>${colTips(k, label)}`); };
  const plH = pl => { const top5 = pl.slice(0, 5); return '<h3>Your playlists</h3>' + (top5.length
    ? `<div class="hplgrid">${top5.map(p => `<div class="hpl" data-pl="${p.id}">${cov('playlist', p.id, 48)}<span style="min-width:0;flex:1"><b>${esc(p.title)}</b><small>${p.count} Tracks</small></span><button class="play" data-hppl="${p.id}" title="Play playlist">▶</button></div>`).join('')}</div><div style="text-align:right;margin:6px 4px 0"><a href="#" class="lnk" id="hplmore" title="Go to the Playlists page">more</a></div>`
    : '<div class="empty">No playlists</div>'); };
  const heavyH = (T, A, cy, ya, yt) => { const yb = (k, on) => ` <button class="yrb${on ? ' on' : ''}" data-yrb="${k}" title="Show only releases of the current calendar year">${cy}</button>`; let h = '<h3>Heavy Rotation</h3><div class="topbox" style="margin:0;background:none;border:0;padding:0"><div><h3 style="margin:2px 0 4px"><a href="#" class="lnk" data-stat="28" data-list="l-album" title="Go to statistics (period: last 4 weeks)">Most played releases</a>' + yb('a', ya) + ' ' + grpTog('hgrp') + '</h3>' + (A.length
    ? `<table class="reltab"><colgroup><col style="width:48px"><col><col style="width:60px"><col style="width:70px"><col style="width:100px"><col style="width:96px"></colgroup><thead><tr><th></th><th>Release</th><th>Year</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${A.map((a, i) =>
      `<tr><td>${cov('album', a.alb, 40)}</td><td>${a.vers ? `<a href="#" class="lnk" data-hv="${i}" title="Choose version">${esc(a.album)}</a> <small class="hint">· ${a.vers.length} versions</small>` : bLnk(a.album, a.bid)}<br><small>${aLnk(a.artist)}</small></td><td>${a.year || ''}</td><td>${a.plays}</td><td>${stars('a', a.alb, a.ra)}</td><td class="act"><button class="play" data-ap="${i}">▶</button> <button data-apm="${i}" data-menu="1">+</button></td></tr>`).join('')}</tbody></table><div style="text-align:right;margin:6px 4px 0"><a href="#" class="lnk" data-stat="28" data-list="l-album" title="Go to statistics (period: last 4 weeks)">more</a></div>`
    : '<div class="empty">' + (ya ? 'No plays of releases from the current year in the last 4 weeks' : 'No plays in the last 4 weeks') + '</div>') + '</div>';
  h += '<div><h3 style="margin:10px 0 4px"><a href="#" class="lnk" data-stat="14" data-list="l-track" title="Go to statistics (period: last 2 weeks)">Most played tracks</a>' + yb('t', yt) + '</h3>' + (T.length
    ? `<table><thead><tr><th>#</th><th></th><th>Tracks</th><th>Album</th><th>Plays</th><th>Rating</th><th></th></tr></thead><tbody>${T.map((x, i) =>
      `<tr><td>${i + 1}</td><td>${cov('album', x.alb, 32)}</td><td>${x.rk ? TRLNK('data-tp', i, x.title, x.rk) : esc(x.title)}<br>${aLnk(x.artist)}</td><td>${bLnk(x.album, x.bid)}</td><td>${x.plays}</td><td>${stars('t', x.rk, x.r)}</td><td class="act">${x.rk ? HBT('data-th', i) : ''} ${scBtn(x.rk, x.title, x.dur)}<button data-tm="${i}" data-menu="1">+</button></td></tr>`).join('')}</tbody></table><div style="text-align:right;margin:6px 4px 0"><a href="#" class="lnk" data-stat="14" data-list="l-track" title="Go to statistics (period: last 2 weeks)">more</a></div>`
    : '<div class="empty">' + (yt ? 'No plays of tracks from releases of the current year in the last 2 weeks' : 'No plays in the last 2 weeks') + '</div>') + '</div></div>'; return h; };
  const artH = AR => '<h3>Top Artists</h3>' + (AR.length
    ? `<div class="hgrid hg10">${AR.map(x => `<div class="simc">${cov('artist', x.art, 220, true)}<div class="simt">${aLnk(x.name)}</div><div class="sims">${x.plays} Plays</div></div>`).join('')}</div>`
    : '<div class="empty">No artists with a release this year and plays in the last 8 weeks</div>');
  const rotGrid = (td, kind) => `<div class="hgrid hg10">${mixTile(td.label, kind)}${td.items.map(a => `<div class="simc">${cov('album', a.alb, 220)}${TPLAY(a.bid)}<div class="simt">${bLnk(a.album, a.bid)}</div><div class="sims">${aLnk(a.artist)} · ${a.plays} Plays</div></div>`).join('')}</div>`;
  const shufB = kind => `<button class="shuf" data-shuf="${kind}" title="Shuffle a new selection">🔀</button>`;
  const todH = td => `<h3>${esc(td.label)} mood from your collection${shufB('tod')}</h3>${rotGrid(td, 'tod')}`
    + (td.items.length ? '' : '<div class="empty">There are no plays at this time of day yet.</div>');
  const seasonH = se => `<h3>Your weather report: ${esc(se.label)}${shufB('season')}</h3>${rotGrid(se, 'season')}`
    + (se.items.length ? '' : '<div class="empty">There are no plays in this season yet.</div>');
  const paint = (k, html, post) => { if(my !== HOME_SEQ) return; const el = secEl(k); if(!el) return; el.innerHTML = html; el.hidden = false;
    el.classList.toggle('isempty', !!el.querySelector('.empty') && !el.querySelector('table, .hgrid, .hplgrid')); if(post) post(el); };
  const hq = part => call('POST', '/api/home', {hide: hidePayload(), part, ...grpBody()}).catch(e => ({err: e.message}));
  const fail = (k, e) => paint(k, `<div class="empty">${esc(e)}</div>`);
  const bindShuf = el => el.querySelectorAll('button[data-shuf]').forEach(b => b.onclick = async () => {      /* neue Albenauswahl dieser Reihe (sonst bleibt sie eine Stunde stabil) */
    const kind = b.dataset.shuf;
    const rr = await call('POST', '/api/home', {hide: hidePayload(), part: kind, shuffle: true}).catch(e => ({err: e.message}));
    if(my !== HOME_SEQ) return;
    if(rr.err) return note('Shuffling failed: ' + rr.err, 5000);
    if(kind === 'tod' && rr.tod) paint('tod', todH(rr.tod), e2 => { bindMix(e2); bindShuf(e2); }); else if(rr.season) paint('season', seasonH(rr.season), e2 => { bindMix(e2); bindShuf(e2); }); });
  const bindStat = el => el.querySelectorAll('a[data-stat]').forEach(a => a.onclick = ev => { ev.preventDefault(); showTab('ana'); setRangeDays(+a.dataset.stat); const l = $(a.dataset.list); if(l && l.parentElement) l.parentElement.scrollIntoView({block: 'start'}); });
  const pP = call('GET', '/api/playlists?home=1').then(r => r.playlists).catch(() => []), cP = hq('coll');
  /* Statistik-Reihen nacheinander (sie teilen sich teure Zwischenspeicher), parallel zu den Plex-Reihen */
  const sP = (async () => {
    const h = await hq('heavy'); if(my !== HOME_SEQ) return;
    if(h.err) fail('heavy', h.err); else { const paintHeavy = () => { const Y = h.yr, cy = Y ? Y.year : new Date().getFullYear(), ya = !!(HEAVYY.a && Y), yt = !!(HEAVYY.t && Y), T = yt ? Y.tracks : h.tracks, A = ya ? Y.albums : h.albums;
      paint('heavy', heavyH(T, A, cy, ya, yt), el => { bindStat(el);
        el.querySelectorAll('button[data-yrb]').forEach(b => b.onclick = () => { HEAVYY[b.dataset.yrb] = !HEAVYY[b.dataset.yrb]; paintHeavy(); });
        el.querySelectorAll('a[data-tp]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack(toItems(T), +a.dataset.tp); });
        el.querySelectorAll('button[data-th]').forEach(b => b.onclick = () => { const t = T[+b.dataset.th]; trackHistory({rk: t.rk, name: t.title, sub: t.artist}); });
        el.querySelectorAll('button[data-tm]').forEach(b => b.onclick = () => openMenu(b, [T[+b.dataset.tm]]));
        { const hg = el.querySelector('#hgrp'); if(hg) hg.onchange = () => { ARTGROUP = hg.checked; saveArtGroup(); renderHome(); }; }
        el.querySelectorAll('a[data-hv]').forEach(a => a.onclick = ev => { ev.preventDefault(); ev.stopPropagation(); openVersions(a, A[+a.dataset.hv]); });
        el.querySelectorAll('button[data-ap]').forEach(b => b.onclick = async () => { try { playQueue(toItems(await libTracks({view: 'alb', key: A[+b.dataset.ap].bid})), 0); } catch(e){ note('Error: ' + e.message, 5000); } });
        el.querySelectorAll('button[data-apm]').forEach(b => { b.title = 'Add to album collection …'; b.onclick = () => openCollMenu(b, 'album', A[+b.dataset.apm].alb, A[+b.dataset.apm].album); }); }); }; paintHeavy(); }
    const ar = await hq('artists'); if(my !== HOME_SEQ) return;
    if(ar.err) fail('artists', ar.err); else paint('artists', artH(ar.artists || []));
    const t = await hq('tod'); if(my !== HOME_SEQ) return;
    if(t.err) fail('tod', t.err); else if(t.tod) paint('tod', todH(t.tod), el => { bindMix(el); bindShuf(el); }); else { const el = secEl('tod'); if(el) el.hidden = true; }
    const se = await hq('season'); if(my !== HOME_SEQ) return;
    if(se.err) fail('season', se.err); else if(se.season) paint('season', seasonH(se.season), el => { bindMix(el); bindShuf(el); }); else { const el = secEl('season'); if(el) el.hidden = true; }
  })();
  const [pls, hc] = await Promise.all([pP, cP]); if(my !== HOME_SEQ) return;
  PL.list = pls.length ? pls : PL.list;
  paint('pl', plH(pls), el => { const mo = el.querySelector('#hplmore'); if(mo) mo.onclick = ev => { ev.preventDefault(); $('tab-pl').click(); }; el.querySelectorAll('button[data-hppl]').forEach(b => b.onclick = ev => { ev.stopPropagation(); playPlaylistById(b.dataset.hppl); }); el.querySelectorAll('.hpl').forEach(e2 => e2.onclick = async () => { showTab('pl'); await loadPlaylists(); PL.creating = false; openPlaylist(e2.dataset.pl); }); });
  if(hc.err){ ['neu', 'fav', 'jub'].forEach(k => fail(k, hc.err)); }
  else { const CL = {neu: 'New releases', fav: 'Favorite albums', jub: 'Anniversaries'};
    const collPost = k => el => { homeSmartLinks(el); el.querySelectorAll('button[data-shufc]').forEach(b => b.onclick = async () => {      /* neue Auswahl dieser Collection-Reihe */
      const rr = await call('POST', '/api/home', {hide: hidePayload(), part: 'coll', shuffle: true, coll: k}).catch(e => ({err: e.message}));
      if(my !== HOME_SEQ) return;
      if(rr.err || !(rr.coll || {})[k]) return note('Shuffling failed: ' + (rr.err || ''), 5000);
      hc.coll[k] = rr.coll[k]; paint(k, rowH(k, CL[k], hc), collPost(k)); }); };
    ['neu', 'fav', 'jub'].forEach(k => paint(k, rowH(k, CL[k], hc), collPost(k)));
    const er = $('hs-err'); if(er){ er.hidden = !(hc.coll || {}).err; er.textContent = (hc.coll || {}).err ? 'Collections could not be loaded: ' + hc.coll.err : ''; } }
  yirPaintRow();
  if(!renderHome.prefs){ renderHome.prefs = true; loadHomePref(); }
  unbusy();
  await sP; if(my !== HOME_SEQ) return;
  yirEnsure();
  } finally { unbusy(); }
}
$('hsearch').oninput = () => {      /* Eingabe auf der Startseite: weiter in der Bibliothek, Suche dort fortsetzen (Text sofort uebernehmen und Fokus sofort setzen, damit nichts verloren geht, auch wenn die Bibliothek noch laedt) */
  const v = $('hsearch').value; if(!v) return;
  $('hsearch').value = '';
  const q = $('lq'); q.value = v;
  showTab('lib');
  q.focus(); q.setSelectionRange(v.length, v.length);
};
const loadTrkMaps = tab => SESSION ? call('POST', '/api/track/merge', {}).then(r => { const n = JSON.stringify(r.map) + JSON.stringify(r.tart) + (r.missing || []).length; if(n !== JSON.stringify(TRKMAP) + JSON.stringify(TRKART) + MISSING.size){ TRKMAP = r.map; TRKART = r.tart || {}; MISSING = new Set(r.missing || []); $('missnote').textContent = MISSING.size ? (MISSING.size === 1 ? '1 track with plays is' : `${fmt(MISSING.size)} tracks with plays are`) + ' no longer in the library.' : ''; STATS_DIRTY = true; if(tab === 'ana') { STATS_DIRTY = false; render(); } } }).catch(() => {}) : null;
function showTab(t){
  if(t !== 'yir') histPush('tab:' + t, () => showTab(t));
  if(t !== 'pl' && !$('pl').hidden) smartLeave();      /* Smart-Playlist wird verlassen: Titelzahl in der Liste aktualisieren */
  $('app').hidden = t !== 'ana' || !DATA.length; $('pl').hidden = t !== 'pl'; $('col').hidden = t !== 'col'; $('lib').hidden = t !== 'lib'; $('home').hidden = t !== 'home'; $('yir').hidden = t !== 'yir';
  ['home','ana','lib','pl','col'].forEach(x => $('tab-'+x).classList.toggle('on', (t === 'yir' ? 'home' : t) === x));
  if(t==='home') renderHome();
  loadTrkMaps(t);
  if(t==='pl') loadPlaylists(true, true);
  if(t==='col') loadCollections(true, true);
  fitLists();
  if(t==='lib') loadLib();
  if(t==='ana' && STATS_DIRTY){ STATS_DIRTY = false; render(); }
}
['home','ana','lib','pl','col'].forEach(x => $('tab-' + x).onclick = () => { NAV.stack.length = 0; NAV.origin = null; showTab(x); });

$('file').onchange = e => e.target.files[0] && e.target.files[0].text().then(t => init(JSON.parse(t)));
document.body.ondragover = e => e.preventDefault();
document.body.ondrop = e => { e.preventDefault(); const f = e.dataTransfer.files[0]; f && f.text().then(t => init(JSON.parse(t))); };


/* ---------- Deine musikalische Reise (Jahresrückblick) ---------- */
const YIR = {now: '', idx: {}, cur: null, sig: '', p: null};
const YIR_MIN = 200;                   /* mindestens so viele Plays im Kalenderjahr, damit eine Kachel entsteht */
const YT = {head: 'My Musical Journey', mid: 'Now and Then: Top Picks by Period', stand: 'As of', recalc: 'Recalculate', exp: 'Export as JPG', back: '← Back',
  all: 'Overall', art: 'Top Artists', rel: 'Top Releases', trk: 'Top Tracks', relk: 'Releases',
  plays: 'Plays', time: 'Listening time', artists: 'Artists', tracks: 'Tracks', avg: 'Ø plays/day',
  heat: 'When do you listen? (weekday × time of day)', days: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], more: 'more', dec: 's',
  gone: 'No longer in Plex', none: 'No plays', busy: 'Calculating …',
  expbusy: 'Creating JPG …', experr: 'Export failed', recalcok: 'Recalculated', fail: 'Your musical journey could not be loaded',
  tip: 'Open'};
const YE = {head: 'My Musical Journey', mid: 'Now and Then: Top Picks by Period', stand: 'As of', all: 'Overall', art: 'Top Artists', rel: 'Top Releases', trk: 'Top Tracks', relk: 'Releases',
  plays: 'Plays', time: 'Listening time', artists: 'Artists', tracks: 'Tracks', avg: 'Avg. plays/day',
  heat: 'When do you listen? (weekday × hour)', days: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], dec: 's'};
const YQR = {n: 35, d: 'M1 1h7v1h-7zM9 1h3v1h-3zM17 1h1v1h-1zM20 1h3v1h-3zM24 1h1v1h-1zM27 1h7v1h-7zM1 2h1v1h-1zM7 2h1v1h-1zM9 2h4v1h-4zM15 2h1v1h-1zM17 2h2v1h-2zM22 2h1v1h-1zM24 2h2v1h-2zM27 2h1v1h-1zM33 2h1v1h-1zM1 3h1v1h-1zM3 3h3v1h-3zM7 3h1v1h-1zM10 3h6v1h-6zM19 3h3v1h-3zM23 3h1v1h-1zM25 3h1v1h-1zM27 3h1v1h-1zM29 3h3v1h-3zM33 3h1v1h-1zM1 4h1v1h-1zM3 4h3v1h-3zM7 4h1v1h-1zM9 4h1v1h-1zM11 4h2v1h-2zM19 4h1v1h-1zM27 4h1v1h-1zM29 4h3v1h-3zM33 4h1v1h-1zM1 5h1v1h-1zM3 5h3v1h-3zM7 5h1v1h-1zM10 5h2v1h-2zM17 5h3v1h-3zM25 5h1v1h-1zM27 5h1v1h-1zM29 5h3v1h-3zM33 5h1v1h-1zM1 6h1v1h-1zM7 6h1v1h-1zM14 6h1v1h-1zM16 6h3v1h-3zM22 6h2v1h-2zM25 6h1v1h-1zM27 6h1v1h-1zM33 6h1v1h-1zM1 7h7v1h-7zM9 7h1v1h-1zM11 7h1v1h-1zM13 7h1v1h-1zM15 7h1v1h-1zM17 7h1v1h-1zM19 7h1v1h-1zM21 7h1v1h-1zM23 7h1v1h-1zM25 7h1v1h-1zM27 7h7v1h-7zM9 8h2v1h-2zM13 8h1v1h-1zM16 8h3v1h-3zM20 8h1v1h-1zM25 8h1v1h-1zM1 9h1v1h-1zM3 9h2v1h-2zM6 9h3v1h-3zM11 9h2v1h-2zM15 9h5v1h-5zM21 9h5v1h-5zM27 9h1v1h-1zM30 9h1v1h-1zM32 9h2v1h-2zM5 10h1v1h-1zM11 10h1v1h-1zM14 10h1v1h-1zM17 10h5v1h-5zM24 10h1v1h-1zM27 10h2v1h-2zM30 10h4v1h-4zM2 11h1v1h-1zM5 11h1v1h-1zM7 11h1v1h-1zM9 11h3v1h-3zM14 11h1v1h-1zM17 11h1v1h-1zM19 11h1v1h-1zM21 11h1v1h-1zM23 11h2v1h-2zM26 11h5v1h-5zM32 11h2v1h-2zM1 12h3v1h-3zM5 12h2v1h-2zM8 12h1v1h-1zM13 12h1v1h-1zM18 12h1v1h-1zM20 12h2v1h-2zM28 12h1v1h-1zM30 12h1v1h-1zM33 12h1v1h-1zM2 13h1v1h-1zM7 13h2v1h-2zM10 13h1v1h-1zM12 13h1v1h-1zM15 13h3v1h-3zM20 13h1v1h-1zM23 13h4v1h-4zM28 13h3v1h-3zM4 14h1v1h-1zM6 14h1v1h-1zM9 14h1v1h-1zM11 14h2v1h-2zM15 14h1v1h-1zM21 14h3v1h-3zM25 14h1v1h-1zM28 14h1v1h-1zM30 14h1v1h-1zM32 14h1v1h-1zM3 15h3v1h-3zM7 15h3v1h-3zM11 15h2v1h-2zM15 15h1v1h-1zM18 15h1v1h-1zM20 15h1v1h-1zM22 15h1v1h-1zM27 15h1v1h-1zM29 15h1v1h-1zM31 15h1v1h-1zM2 16h2v1h-2zM5 16h2v1h-2zM8 16h2v1h-2zM12 16h5v1h-5zM22 16h1v1h-1zM24 16h1v1h-1zM26 16h2v1h-2zM29 16h3v1h-3zM3 17h1v1h-1zM7 17h2v1h-2zM10 17h1v1h-1zM13 17h1v1h-1zM17 17h1v1h-1zM19 17h1v1h-1zM21 17h4v1h-4zM26 17h2v1h-2zM29 17h3v1h-3zM2 18h4v1h-4zM10 18h1v1h-1zM12 18h5v1h-5zM20 18h2v1h-2zM23 18h5v1h-5zM29 18h2v1h-2zM32 18h2v1h-2zM3 19h3v1h-3zM7 19h4v1h-4zM13 19h4v1h-4zM19 19h1v1h-1zM21 19h2v1h-2zM25 19h5v1h-5zM31 19h2v1h-2zM1 20h1v1h-1zM3 20h1v1h-1zM8 20h1v1h-1zM10 20h1v1h-1zM13 20h1v1h-1zM15 20h1v1h-1zM18 20h3v1h-3zM24 20h2v1h-2zM29 20h1v1h-1zM32 20h1v1h-1zM2 21h1v1h-1zM5 21h1v1h-1zM7 21h8v1h-8zM16 21h2v1h-2zM22 21h1v1h-1zM30 21h2v1h-2zM33 21h1v1h-1zM1 22h6v1h-6zM8 22h3v1h-3zM12 22h1v1h-1zM16 22h2v1h-2zM22 22h1v1h-1zM24 22h1v1h-1zM26 22h2v1h-2zM31 22h1v1h-1zM33 22h1v1h-1zM7 23h3v1h-3zM11 23h1v1h-1zM13 23h1v1h-1zM15 23h2v1h-2zM18 23h2v1h-2zM21 23h2v1h-2zM24 23h5v1h-5zM32 23h2v1h-2zM2 24h1v1h-1zM5 24h2v1h-2zM8 24h1v1h-1zM11 24h2v1h-2zM14 24h1v1h-1zM16 24h1v1h-1zM19 24h2v1h-2zM25 24h1v1h-1zM27 24h4v1h-4zM32 24h2v1h-2zM1 25h1v1h-1zM3 25h1v1h-1zM6 25h3v1h-3zM10 25h2v1h-2zM15 25h1v1h-1zM18 25h1v1h-1zM20 25h1v1h-1zM23 25h8v1h-8zM9 26h1v1h-1zM13 26h1v1h-1zM16 26h2v1h-2zM19 26h4v1h-4zM25 26h1v1h-1zM29 26h2v1h-2zM1 27h7v1h-7zM9 27h1v1h-1zM11 27h5v1h-5zM18 27h4v1h-4zM24 27h2v1h-2zM27 27h1v1h-1zM29 27h1v1h-1zM32 27h1v1h-1zM1 28h1v1h-1zM7 28h1v1h-1zM9 28h1v1h-1zM12 28h2v1h-2zM16 28h4v1h-4zM21 28h2v1h-2zM24 28h2v1h-2zM29 28h3v1h-3zM33 28h1v1h-1zM1 29h1v1h-1zM3 29h3v1h-3zM7 29h1v1h-1zM10 29h2v1h-2zM14 29h7v1h-7zM22 29h8v1h-8zM31 29h2v1h-2zM1 30h1v1h-1zM3 30h3v1h-3zM7 30h1v1h-1zM9 30h4v1h-4zM17 30h1v1h-1zM21 30h4v1h-4zM28 30h1v1h-1zM30 30h1v1h-1zM33 30h1v1h-1zM1 31h1v1h-1zM3 31h3v1h-3zM7 31h1v1h-1zM9 31h2v1h-2zM15 31h5v1h-5zM21 31h1v1h-1zM23 31h1v1h-1zM27 31h2v1h-2zM31 31h1v1h-1zM1 32h1v1h-1zM7 32h1v1h-1zM11 32h2v1h-2zM15 32h1v1h-1zM18 32h1v1h-1zM23 32h3v1h-3zM27 32h3v1h-3zM33 32h1v1h-1zM1 33h7v1h-7zM9 33h1v1h-1zM13 33h3v1h-3zM17 33h2v1h-2zM20 33h1v1h-1zM22 33h1v1h-1zM27 33h1v1h-1zM29 33h1v1h-1zM31 33h1v1h-1z'};
const yirTick = () => new Promise(r => setTimeout(r, 0));
const yirDays = (y, stand, final) => { const end = final ? `${y}-12-31` : (stand < `${y}-12-31` ? stand : `${y}-12-31`); return Math.max(1, Math.round((new Date(end + 'T00:00:00') - new Date(`${y}-01-01T00:00:00`)) / 864e5) + 1); };
/* Zaehlung wie auf der Statistikseite: Ausblendungen, Dubletten-Regel, fehlende Titel */
function yirGroups(){
  const g = new Map(), hm = $('hidemiss').checked && MISSING.size;
  for(const r of DATA){ if(hm && r.rk && MISSING.has(r.rk)) continue; const y = +r.day.slice(0, 4); let a = g.get(y); if(!a) g.set(y, a = []); a.push(r); }
  return g;
}
async function yirBuild(y, rows, stand, kind, final){
  const sc = rs => { const m0 = METRIC; METRIC = 'n'; try { return statCore(rs); } finally { METRIC = m0; } };      /* immer nach Plays sortieren, ohne die Auswahl der Statistikseite zu stoeren */
  const top = async rs => { await yirTick(); const c = sc(rs); return {c, art: c.art.slice(0, 5).map(e => ({name: e.name, n: e.n})), rel: c.alb.slice(0, 5).map(e => ({name: e.name, sub: e.sub, n: e.n})),
    trk: c.trk.slice(0, 5).map(e => ({name: e.name, sub: e.sub, n: e.n, rk: e.rk || null})), plays: rs.length}; };
  const T = await top(rows), strip = t => { const {c, ...o} = t; return o; };
  const cols = [{k: 'all', ...strip(T)}];
  const yearRows = rows.filter(r => r.year === y);
  if(yearRows.length) cols.push({k: 'y', from: y, to: y, ...strip(await top(yearRows))});
  const dy = Math.floor(y / 10) * 10, decs = [...new Set(rows.filter(r => r.year && r.year <= y).map(r => Math.floor(r.year / 10) * 10))].sort((a, b) => b - a);
  for(const d of decs){
    const from = d, to = d === dy ? y - 1 : d + 9; if(to < from) continue;
    const rs = rows.filter(r => r.year >= from && r.year <= to); if(rs.length) cols.push({k: 'd', from, to, ...strip(await top(rs))});
  }
  const H = Array.from({length: 7}, () => Array(24).fill(0));
  rows.forEach(r => { H[(r.t.getDay() + 6) % 7][r.t.getHours()]++; });
  const ms = rows.reduce((s, r) => s + (r.dur || 0), 0), days = yirDays(y, stand, final);
  return {year: y, kind, final, stand, created: new Date().toISOString(), days,
    kpi: {plays: rows.length, ms, artists: T.c.art.length, tracks: T.c.trk.length, albums: T.c.alb.length, avg: rows.length / days},
    cols, heat: H, noyear: rows.filter(r => !r.year).length};
}
async function yirSave(y, d){ await call('POST', '/api/yir/save', {year: y, data: d}); YIR.idx[y] = {none: !!d.none, final: !!d.final, stand: d.stand, plays: (d.kpi || {}).plays || 0}; }
/* Planung: Vergangene Jahre ab 200 Plays endgueltig, aktuelles Jahr ab dem 01.12. als einmaliger Zwischenstand */
async function yirRun(){
  const r = await call('GET', '/api/yir'); YIR.now = r.now; YIR.idx = r.years || {};
  await Promise.all([loadTrkMaps(), SINGLES_P]);
  const sig = [DATA.length, MISSING.size, SINGLES.size, YIR.now, Object.keys(YIR.idx).length].join('|');
  if(sig === YIR.sig) return;
  const today = YIR.now, Y = +today.slice(0, 4), dec = +today.slice(5, 7) === 12, g = yirGroups();
  const years = [...g.keys()].sort((a, b) => a - b);
  for(const y of years){
    const rows = g.get(y), ex = YIR.idx[y];
    if(y < Y){
      if(ex && ex.final && !ex.none) continue;
      if((ex && !ex.none) || rows.length >= YIR_MIN){ await yirSave(y, await yirBuild(y, rows, today, 'past', true)); await yirTick(); }
    } else if(y === Y && dec && !ex){
      if(rows.length >= YIR_MIN) await yirSave(y, await yirBuild(y, rows, today, 'dec', false)); else await yirSave(y, {none: true, final: false, stand: today, kpi: {plays: rows.length}});
      await yirTick();
    }
  }
  YIR.sig = [DATA.length, MISSING.size, SINGLES.size, YIR.now, Object.keys(YIR.idx).length].join('|');
}
function yirEnsure(){
  if(!SESSION) return Promise.resolve();
  if(!YIR.p) YIR.p = yirRun().catch(() => {}).finally(() => { YIR.p = null; yirPaintRow(); });
  return YIR.p;
}
function yirPaintRow(){
  const box = $('homebody'); if(!box) return;
  const old = $('yirsec'); if(old) old.remove();
  const ys = Object.keys(YIR.idx).filter(k => !YIR.idx[k].none).sort((a, b) => b - a);
  if(!ys.length || !box.querySelector('.hsec')) return;
  const now = YIR.now || new Date().toISOString().slice(0, 10), mo = +now.slice(5, 7), dd = +now.slice(8, 10), first = mo === 12 || (mo === 1 && dd <= 7);
  const sec = document.createElement('section'); sec.className = 'hsec'; sec.id = 'yirsec';
  sec.innerHTML = `<h3>${YT.head}</h3><div class="yirgrid">${ys.map(y => `<a href="#" class="yirt" data-y="${y}" title="${YT.tip}"><span>${y}</span></a>`).join('')}</div>`;
  if(first) box.prepend(sec); else box.appendChild(sec);
  sec.querySelectorAll('.yirt').forEach(a => a.onclick = ev => { ev.preventDefault(); showYir(+a.dataset.y); });
}
/* Zeilenverteilung: hoechstens 4 Spalten je Zeile, moeglichst gleichmaessig, kuerzere Zeile unten und zentriert */
function yirSizes(n){ const rows = Math.ceil(n / 4), per = Math.ceil(n / rows), s = Array(Math.floor(n / per)).fill(per); if(n % per) s.push(n % per); return {per, sizes: s}; }
function yirPresent(){
  if(yirPresent.c && yirPresent.c.n === DATA.length + '|' + MISSING.size) return yirPresent.c;
  const art = new Set(), alb = new Set(), hm = MISSING.size;
  for(const r of DATA){ if(r.rk && hm && MISSING.has(r.rk)) continue; art.add(lc(r.artist)); alb.add(kAlb(r.album, r.artist)); }
  return yirPresent.c = {n: DATA.length + '|' + MISSING.size, art, alb};
}
function yirPageHtml(d, o){
  const X = !!o.exp, L = X ? {...YT, ...YE} : YT, loc = X ? 'en-US' : 'de-DE', nf = n => Math.round(n).toLocaleString(loc);
  const P = X ? null : yirPresent();
  const lab = c => c.k === 'all' ? L.all : c.k === 'y' ? String(c.from) : (c.from === c.to ? String(c.from) : (c.to === c.from + 9 ? `${c.from}${L.dec}` : `${c.from}–${c.to}`));
  const cov = (kind, o2) => X ? `<img class="cov${kind === 'artist' ? ' round' : ''}" width="34" height="34" data-src="/img/q/${kind}?k=${encodeURIComponent(SESSION)}&w=68${o2.n != null ? '&n=' + encodeURIComponent(o2.n) : ''}${o2.s ? '&s=' + encodeURIComponent(o2.s) : ''}${o2.rk ? '&rk=' + o2.rk : ''}" alt="">` : covq(kind, o2, 34, kind === 'artist');
  const li = (e, i, kind, cm) => {
    const max = cm[0].n || 1, name = esc(e.name), sub = e.sub ? esc(e.sub) : '';
    let nm, img;
    if(kind === 'art'){ img = cov('artist', {n: e.name}); nm = (!X && P.art.has(lc(e.name))) ? `<a href="#" class="lnk" data-ya="${esc(e.name)}">${name}</a>` : name; }
    else if(kind === 'rel'){ const n0 = e.vers ? e.vers[0].name : e.name; img = cov('album', {n: n0, s: e.sub}); nm = (!X && P.alb.has(kAlb(n0, e.sub))) ? `<a href="#" class="lnk" data-yb="${esc(n0)}" data-yaa="${sub}">${name}</a>` : name; }
    else { img = e.rk ? cov('track', {rk: e.rk}) : ''; nm = (!X && e.rk && !MISSING.has(e.rk)) ? `<a href="#" class="lnk" data-yt="${e.rk}" data-sim="${e.rk}" data-yn="${name}" data-ys="${sub}">${name}</a>` : name; }
    return `<li><i class="fill" style="width:${Math.max(18, e.n / max * 100).toFixed(1)}%"></i><span class="rk">${i + 1}</span>${img}<span class="nm">${nm}${sub ? `<small>${sub}</small>` : ''}</span><span class="ct">${nf(e.n)}</span></li>`;
  };
  const box = (c, ci, kind, title) => `<div class="ybox"><h4>${title}</h4><ol>${c[kind].map((e, i) => li(e, i, kind, c[kind])).join('')}</ol>${X || !c[kind].length ? '' : `<a href="#" class="ymore" data-yc="${ci}" data-yk="${kind}">${L.more}</a>`}</div>`;
  const ds = new Date(d.stand + 'T00:00:00'), dstr = X ? ds.toLocaleDateString('en-US', {month: 'short', day: 'numeric', year: 'numeric'}) : ds.toLocaleDateString('en-GB');
  const k = d.kpi, kp = [[L.plays, nf(k.plays)], [L.time, k.ms ? fmtTime(k.ms) : '–'], [L.artists, nf(k.artists)], [L.relk, nf(k.albums)], [L.tracks, nf(k.tracks)], [L.avg, k.avg.toFixed(1).replace('.', X ? '.' : ',')]];
  const cols = d.cols.map((c, ci) => { const t = lab(c); return `<section class="ycol"><h3>${t}</h3>${box(c, ci, 'art', L.art)}${box(c, ci, 'rel', L.rel)}${box(c, ci, 'trk', L.trk)}</section>`; });
  const {per, sizes} = yirSizes(cols.length); let pos = 0, rows = '';
  for(const sz of sizes){ rows += `<div class="yrow">${cols.slice(pos, pos + sz).join('')}</div>`; pos += sz; }
  const hmx = Math.max(1, ...d.heat.flat());
  let heat = '<div></div>' + Array.from({length: 24}, (_, i) => `<div class="h">${i % 3 === 0 ? i : ''}</div>`).join('');
  L.days.forEach((dn, i) => { heat += `<div class="d">${dn}</div>` + d.heat[i].map(v => `<div class="c" style="opacity:${v ? Math.max(.08, v / hmx).toFixed(2) : .04}"></div>`).join(''); });
  const head = X ? '' : `<div class="ybar"><button id="yback">${YT.back}</button><span style="flex:1"></span><button id="yrecalc">${YT.recalc}</button><button id="yexp" class="primary">${YT.exp}</button></div>`;
  return head + `<div class="yh"><h1>${L.head} ${d.year}</h1><span>${L.stand}${X ? ' ' : ': '}${dstr}</span></div><div class="yheat"><h4>${L.heat}</h4><div class="heat">${heat}</div></div><div class="ykpis">${kp.map(([l, v]) => `<div class="ykpi"><b>${v}</b><span>${l}</span></div>`).join('')}</div><h2 class="ymid">${L.mid}</h2><div class="ycols" style="--per:${per}">${rows}</div>`;
}
const YIR_CSS = `
.yw{color:var(--ink);font:15px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif}
.yw,.yw *{box-sizing:border-box}
.yw .yh{display:flex;align-items:baseline;gap:18px;margin:6px 0 4px;flex-wrap:wrap}
.yw .yh h1{margin:0;font-size:46px;font-style:italic;letter-spacing:.5px;display:block}
.yw .yh span{color:var(--mute);font-size:17px}
.yw .ykpis{display:grid;grid-template-columns:repeat(6,1fr);gap:14px;margin:14px 0 26px}
.yw .ykpi{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.yw .ykpi b{display:block;font-size:24px}.yw .ykpi span{color:var(--mute);font-size:13px}
.yw .ykpi{background:color-mix(in srgb,var(--acc) 24%,var(--card));border-color:color-mix(in srgb,var(--acc) 45%,var(--line))}
.yw .ykpi:nth-child(3n+2){background:color-mix(in srgb,#9b6bd6 24%,var(--card));border-color:color-mix(in srgb,#9b6bd6 45%,var(--line))}
.yw .ykpi:nth-child(3n){background:color-mix(in srgb,#e0805a 24%,var(--card));border-color:color-mix(in srgb,#e0805a 45%,var(--line))}
.yw .ymid{text-align:center;font-size:26px;font-style:italic;font-weight:600;margin:6px 0 18px}
.yw .ycols{display:flex;flex-direction:column;gap:6px}
.yw .yrow{display:flex;justify-content:center;gap:18px;align-items:flex-start;flex-wrap:wrap}
.yw .ycol{flex:0 0 calc((100% - (var(--per) - 1) * 18px) / var(--per));min-width:0}
.yw .ycol h3{margin:0 0 10px;font-size:22px;font-style:italic;padding:0 4px;display:flex;flex-direction:column;gap:2px;min-height:58px;justify-content:flex-end}
.yw .ycol h3 span{font-size:12px;font-style:normal;font-weight:400;color:var(--mute);letter-spacing:.04em}
.yw .ybox{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px 10px 8px;margin-bottom:14px}
.yw .ybox h4{margin:2px 4px 8px;font-size:11px;text-transform:uppercase;letter-spacing:.07em;color:var(--mute)}
.yw .ybox ol{list-style:none;margin:0;padding:0}
.yw .ybox li{position:relative;display:flex;gap:8px;align-items:center;padding:5px;border-radius:5px;overflow:hidden;min-height:44px}
.yw .ybox li .fill{position:absolute;left:0;top:0;bottom:0;background:var(--bar);opacity:.7;z-index:0}
.yw .ybox li>*{position:relative;z-index:1}
.yw .ybox .rk{width:16px;text-align:right;color:var(--mute);font-size:12px;flex:none}
.yw .ybox img.cov{width:34px;height:34px;flex:none;display:block;border-radius:6px;margin:0}
.yw .ybox img.cov.round{border-radius:50%}
.yw .ybox .nm{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:14px;line-height:1.2}
.yw .ybox .nm small{display:block;color:var(--mute);font-size:12px;margin:0;overflow:hidden;text-overflow:ellipsis}
.yw .ybox .ct{font-weight:600;font-variant-numeric:tabular-nums;font-size:14px}
.yw .ymore{display:block;text-align:right;font-size:12px;padding:2px 6px 0;color:var(--acc)}
.yw .yheat{margin-top:14px;background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px}
.yw .yheat h4{margin:0 0 10px;font-size:14px}
.yw .heat{display:grid;grid-template-columns:34px repeat(24,1fr);gap:3px;font-size:11px;color:var(--mute)}
.yw .heat .c{height:24px;border-radius:3px;background:var(--acc)}.yw .heat .h{text-align:center}.yw .heat .d{align-self:center}
.yw .ybar{display:flex;gap:8px;align-items:center;margin:0 0 14px;flex-wrap:wrap}
@media(max-width:1000px){.yw .ykpis{grid-template-columns:repeat(3,1fr)}.yw .ycol{flex-basis:100%}}
.yw.yx{padding:44px 56px 40px}
.yw.yx .yrow{flex-wrap:nowrap}
.yw .ytop{display:flex;align-items:center;gap:34px;padding:30px 36px;border-radius:22px;border:1px solid rgba(192,99,138,.35);box-shadow:0 10px 40px rgba(0,0,0,.45);margin-bottom:26px}
.yw .ytop .logo{display:block;line-height:0;border-radius:28px;box-shadow:0 0 0 1px rgba(192,99,138,.5),0 8px 30px rgba(192,99,138,.35)}
.yw .ytop .yt{flex:1;font-size:64px;line-height:1.05;letter-spacing:.3px;font-weight:700;-webkit-background-clip:text;background-clip:text;color:transparent}
.yw .ytop .yq{display:flex;align-items:center;gap:16px;font-size:20px}
.yw .ytop .yq svg{width:136px;height:136px;border-radius:12px;padding:12px}
.yw.ysq{width:1080px;height:1080px;overflow:hidden;padding:48px 56px;display:flex;flex-direction:column;--cs:164px}
.ysq .srows{flex:1;display:flex;flex-direction:column;justify-content:space-evenly;gap:26px}
.ysq .ytop{padding:16px 26px;gap:22px;margin-bottom:18px;border-radius:20px}
.ysq .ytop .logo{border-radius:22px}.ysq .ytop .logo svg{width:92px;height:92px}
.ysq .ytop .yt{font-size:50px}
.ysq .ytop .yq{font-size:20px;gap:14px;color:var(--ink)}.ysq .ytop .yq svg{width:144px;height:144px;padding:10px}
.ysq .ysub{font-size:25px;color:var(--mute);margin:0 4px 54px}
.ysq .ysub b{color:var(--acc);font-weight:600}
.ysq .srow{display:flex;align-items:center;gap:0;background:color-mix(in srgb,var(--card) 50%,transparent);border:1px solid var(--line);border-radius:16px;padding:8px 16px}
.ysq .srow .sl{flex:0 0 226px;white-space:nowrap;font-size:30px;font-weight:700;color:var(--acc);padding-left:4px}
.ysq .srow .si{flex:1;min-width:0;text-align:center;padding:0 8px}
.ysq .srow img.cov{width:var(--cs);height:var(--cs);display:block;margin:0 auto 8px;border-radius:10px;object-fit:cover}
.ysq .srow img.cov.round{border-radius:50%}
.ysq .srow .sn{font-size:22px;line-height:1.25;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;color:var(--ink)}
.ysq .srow.fb{align-items:flex-start}
.ysq .srow.fb .sl{align-self:flex-start;padding-top:calc(var(--cs) / 2 - 18px)}
.ysq .srow.fb .sn{white-space:normal;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;word-break:break-word}
.ysq .shm{display:grid;grid-template-columns:84px repeat(8,1fr);gap:8px;margin-top:6px}
.ysq .shm .d{align-self:center;font-size:22px;color:var(--mute)}
.ysq .shm .c{height:64px;border-radius:8px;background:var(--acc)}
.ysq .shm .x{text-align:center;font-size:22px;color:var(--mute);padding-top:4px}
.ysq .skp{display:flex;gap:44px;margin:26px 4px 0}
.ysq .skp b{display:block;font-size:46px;color:var(--acc);line-height:1.1}.ysq .skp span{font-size:22px;color:var(--mute)}
`;
const YIR_THEME = {
  dark: {vars: '--bg:#161615;--card:rgba(32,28,31,.82);--ink:#ece9e2;--mute:#9a968c;--line:#3a2f36;--acc:#c0638a;--bar:#4a2c3a',
    bg: 'radial-gradient(900px 700px at 4% 1%,rgba(236,64,140,.60),transparent 62%),radial-gradient(800px 900px at 100% 6%,rgba(110,30,150,.55),transparent 62%),radial-gradient(900px 800px at 104% 30%,rgba(190,30,110,.50),transparent 62%),radial-gradient(800px 900px at -4% 42%,rgba(130,16,60,.60),transparent 62%),radial-gradient(800px 700px at 100% 58%,rgba(240,96,120,.30),transparent 62%),radial-gradient(900px 900px at 0% 76%,rgba(104,28,130,.50),transparent 62%),radial-gradient(1100px 800px at 60% 102%,rgba(236,64,140,.50),transparent 62%),linear-gradient(170deg,#040304 0%,#1a0914 30%,#07050a 55%,#1d0a1a 78%,#060406 100%)',
    top: 'linear-gradient(120deg,rgba(192,99,138,.30),rgba(20,12,17,.85) 55%,rgba(8,7,8,.9))', title: 'linear-gradient(90deg,#fff,#f3b3cf 55%,#e57aa6)', qr: '#1a0f16', qrbg: '#ffffff'},
  light: {vars: '--bg:#f6f5f2;--card:rgba(255,255,255,.86);--ink:#1d1d1b;--mute:#76736c;--line:#ead9e1;--acc:#a63d68;--bar:#f0cfdf',
    bg: 'radial-gradient(900px 700px at 4% 1%,rgba(244,130,176,.65),transparent 62%),radial-gradient(800px 900px at 100% 6%,rgba(214,186,245,.65),transparent 62%),radial-gradient(900px 800px at 104% 30%,rgba(248,160,196,.60),transparent 62%),radial-gradient(800px 900px at -4% 42%,rgba(255,200,180,.60),transparent 62%),radial-gradient(800px 700px at 100% 58%,rgba(244,130,176,.40),transparent 62%),radial-gradient(900px 900px at 0% 76%,rgba(222,190,248,.55),transparent 62%),radial-gradient(1100px 800px at 60% 102%,rgba(244,130,176,.55),transparent 62%),linear-gradient(170deg,#ffffff 0%,#fdeef4 30%,#fff 55%,#fbe6f0 78%,#fff 100%)',
    top: 'linear-gradient(120deg,rgba(236,150,186,.55),rgba(255,255,255,.9) 60%,#fff)', title: 'linear-gradient(90deg,#7d1f4a,#c0306f)', qr: '#1a0f16', qrbg: '#ffffff'}};
const YIR_LOGO = '<svg viewBox="0 0 64 64" width="132" height="132"><rect width="64" height="64" rx="14" fill="#1f2328"/><circle cx="32" cy="32" r="22" fill="#2f3540"/><circle cx="32" cy="32" r="7" fill="#c9648d"/><circle cx="32" cy="32" r="2" fill="#1f2328"/><path d="M32 14a18 18 0 0 1 18 18" fill="none" stroke="#c9648d" stroke-width="4" stroke-linecap="round"/></svg>';
(() => { const st = document.createElement('style'); st.id = 'yircss'; st.textContent = YIR_CSS; document.head.appendChild(st); })();
function yirWire(d){
  const root = $('yir');
  $('yback').onclick = () => navBack();
  $('yrecalc').onclick = () => yirRecalc(d.year);
  $('yexp').onclick = () => yirExportAsk(d);
  root.querySelectorAll('a[data-ya]').forEach(a => a.onclick = ev => { ev.preventDefault(); const n = a.dataset.ya; goLib(() => showArtistByName(n), a.closest('li').querySelector('img.cov')); });
  root.querySelectorAll('a[data-yb]').forEach(a => a.onclick = ev => { ev.preventDefault(); const n = a.dataset.yb, s = a.dataset.yaa; goLib(() => showAlbumBy(n, s), a.closest('li').querySelector('img.cov')); });
  root.querySelectorAll('a[data-yt]').forEach(a => a.onclick = ev => { ev.preventDefault(); clickTrack([{rk: +a.dataset.yt, title: a.dataset.yn, artist: a.dataset.ys, dur: 0}], 0, true); });
  root.querySelectorAll('a.ymore').forEach(a => a.onclick = ev => { ev.preventDefault(); yirMore(d, d.cols[+a.dataset.yc], a.dataset.yk); });
}
/* "mehr": die Statistikseite oeffnet live (nicht eingefroren) mit vorbelegten Filtern */
function yirMore(d, c, kind){
  showTab('ana');
  const a = `${d.year}-01-01`, z = `${d.year}-12-31`;
  $('from').value = a < $('from').min ? $('from').min : a; $('to').value = z > $('to').max ? $('to').max : z;
  $('yfrom').value = c.k === 'all' ? '' : c.from; $('yto').value = c.k === 'all' ? '' : c.to; $('noyear').checked = false;
  state.genres.clear(); $('user').value = ''; buildGenres();
  const tn = $('topn'); if(+tn.value < 50) tn.value = '50';
  render();
  const l = $({art: 'l-artist', rel: 'l-album', trk: 'l-track'}[kind]); if(l && l.parentElement) l.parentElement.scrollIntoView({block: 'start'});
}
async function showYir(y){
  let d; busy(true);
  try { await Promise.all([loadTrkMaps(), SINGLES_P]); } catch(e){}      /* Links der Seite brauchen die geladene Bibliothek (welche Titel/Alben es noch gibt) */
  try { d = (await call('POST', '/api/yir/get', {year: y})).data; } catch(e){ d = null; } finally { busy(false); }
  if(!d || d.none) return note(YT.fail, 4000);
  const fresh = navEnter(); LASTPAGE = () => showYir(y); if(fresh) histPush('page', LASTPAGE, true);
  YIR.cur = d;
  const sy = window.scrollY;
  showTab('yir');
  const el = $('yir'); el.innerHTML = `<div class="yw">${yirPageHtml(d, {})}</div>`;
  yirWire(d); window.scrollTo(0, 0); yirPreload();
}
/* Auf den Rueckblick-Seiten werden alle Cover sofort geladen (zuerst die im Sichtbereich, dann der Rest von oben nach unten), damit beim Scrollen keine Platzhalter stehen */
function yirPreload(){
  const imgs = [...$('yir').querySelectorAll('img[data-src]')].filter(i => !i.getAttribute('src'));
  const vis = i => { const r = i.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight + 150; };
  imgs.sort((a, b) => vis(b) - vis(a));      /* stabil: Sichtbare zuerst, Rest in Seitenreihenfolge */
  imgs.forEach(i => { i.dataset.pre = '1'; imgIO.unobserve(i); IMGQ.push(i); });
  pumpImg();
}
async function yirRecalc(y){
  busy(true);
  try {
    await Promise.all([loadTrkMaps(), SINGLES_P]);
    const r = await call('GET', '/api/yir'); YIR.now = r.now; const Y = +YIR.now.slice(0, 4);
    const rows = (yirGroups().get(y)) || [];
    const d = await yirBuild(y, rows, YIR.now, y < Y ? 'past' : 'dec', y < Y);
    await yirSave(y, d); YIR.cur = d;
    $('yir').innerHTML = `<div class="yw">${yirPageHtml(d, {})}</div>`; yirWire(d); yirPreload(); note(YT.recalcok, 2500);
  } catch(e){ note('Error: ' + e.message, 5000); }
  finally { busy(false); }
}
/* Quadratische Social-Media-Exporte (1080 x 1080): 1 = drei Reihen (Top-Artists, Top-Releases ohne Singles, Top-Titel; Gesamt, alle Erscheinungsjahre), 2 = Heatmap Wochentag x Uhrzeit (3-Stunden-Spalten) */
const YSM = {head: 'Your musical journey', plays: 'plays', time: 'listening', peak: 'peak time', art: 'Top Artists', rel: 'Top Releases', trk: 'Top Tracks'};
function yirSquareHtml(d, mode){
  const L = YSM, nf = n => Math.round(n).toLocaleString('en-US'), c0 = d.cols[0], k = d.kpi, days = YE.days;
  const hrs = k.ms ? Math.round(k.ms / 3600000) : 0;
  if(mode === 'sm1'){
    const q = (kind, o2) => `<img class="cov${kind === 'artist' ? ' round' : ''}" data-src="/img/q/${kind}?k=${encodeURIComponent(SESSION)}&w=380${o2.n != null ? '&n=' + encodeURIComponent(o2.n) : ''}${o2.s ? '&s=' + encodeURIComponent(o2.s) : ''}${o2.rk ? '&rk=' + o2.rk : ''}" alt="">`;
    const row = (title, items, kind) => `<div class="srow"><div class="sl">${title}</div>${items.slice(0, 3).map(e => `<div class="si">${q(kind, kind === 'track' ? {rk: e.rk} : kind === 'album' ? {n: e.name, s: e.sub} : {n: e.name})}<div class="sn">${esc(e.name)}</div></div>`).join('')}${'<div class="si"></div>'.repeat(Math.max(0, 3 - items.length))}</div>`;
    return `<div class="ysub">${L.head} ${d.year} · <b>${nf(k.plays)}</b> ${L.plays} · <b>${nf(hrs)} h</b></div>` + `<div class="srows">${row(L.art, c0.art, 'artist')}${row(L.rel, c0.rel, 'album')}${row(L.trk, c0.trk, 'track')}</div>`;
  }
  const bins = days.map((_, i) => Array.from({length: 8}, (_, b) => d.heat[i][b * 3] + d.heat[i][b * 3 + 1] + d.heat[i][b * 3 + 2]));
  const mx = Math.max(1, ...bins.flat());
  let pk = {v: -1, day: 0, b: 0}; bins.forEach((r, i) => r.forEach((v, b) => { if(v > pk.v) pk = {v, day: i, b}; }));      // Spitzenzeitraum wie in der Abbildung: die staerkste 3-Stunden-Spalte
  let g = ''; days.forEach((dn, i) => { g += `<div class="d">${dn}</div>` + bins[i].map(v => `<div class="c" style="opacity:${v ? Math.max(.08, v / mx).toFixed(2) : .04}"></div>`).join(''); });
  g += '<div></div>' + Array.from({length: 8}, (_, b) => `<div class="x">${b * 3}h</div>`).join('');
  return `<div class="ysub">${L.head} ${d.year} · when you listen</div><div class="shm">${g}</div><div class="skp"><div><b>${nf(k.plays)}</b><span>${L.plays}</span></div><div><b>${nf(hrs)} h</b><span>${L.time}</span></div><div><b>${days[pk.day]} ${pk.b * 3}–${pk.b * 3 + 3} h</b><span>${L.peak}</span></div></div>`;
}
/* Social Media 1: Reihen, deren Namen nicht in eine Zeile passen, bekommen den Fallback (Kachel, Kategorie oben, Namen auf bis zu zwei Zeilen); die Bildgroesse ist in allen Reihen gleich und wird so gewaehlt, dass alles ins Quadrat passt */
function yirFitSquare(node){
  const rows = [...node.querySelectorAll('.srow')];
  rows.forEach(r => r.classList.toggle('fb', [...r.querySelectorAll('.sn')].some(e => e.scrollWidth > e.clientWidth + 1)));
  for(let cs = 164; cs >= 80; cs -= 4){
    node.style.setProperty('--cs', cs + 'px');
    if(rows[rows.length - 1].getBoundingClientRect().bottom <= node.getBoundingClientRect().bottom - 48) break;
  }
}
/* JPG-Export: aus den gespeicherten Daten, immer im aktuell eingestellten Design, ohne Links */
const YIR_POSTER_K = 4;       // Poster: vierfache Pixelzahl je Seite (bei 1300 px Breite 5200 px = A0 mit rund 150 dpi)
function yirExportAsk(d){
  if($('xdlg')) return;
  const {per} = yirSizes(d.cols.length), W = Math.max(1300, per * 420 + (per - 1) * 18 + 112);
  const dlg = document.createElement('div'); dlg.id = 'xdlg'; dlg.onclick = ev => { if(ev.target === dlg) dlg.remove(); };
  dlg.innerHTML = `<div class="box"><div style="display:flex;gap:10px;align-items:baseline"><h3 style="margin:0;flex:1;font-size:15px">Export JPG: choose size</h3><button id="xd-x">✕</button></div>
    <label class="xo"><input type="radio" name="xs" value="1" checked><span><b>Current size</b><br><span class="hint">${W} pixels wide, suited for screen and sharing</span></span></label>
    <label class="xo"><input type="radio" name="xs" value="${YIR_POSTER_K}"><span><b>Poster (A0)</b><br><span class="hint">${W * YIR_POSTER_K} pixels wide, four times the resolution: can be printed up to A0 (about 150 dpi). The file is much larger and the export takes a little longer.</span></span></label>
    <label class="xo"><input type="radio" name="xs" value="sm1"><span><b>Social Media 1</b><br><span class="hint">Quadratisch (1080 × 1080 Pixel) für Instagram und TikTok: deine Top 3 Künstler*innen, Veröffentlichungen und Titel als Bilder</span></span></label>
    <label class="xo"><input type="radio" name="xs" value="sm2"><span><b>Social Media 2</b><br><span class="hint">Quadratisch (1080 × 1080 Pixel): deine Heatmap nach Wochentag und Uhrzeit mit drei Kennzahlen</span></span></label>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px"><button id="xd-c">Cancel</button><button id="xd-go" class="primary">Export</button></div></div>`;
  document.body.appendChild(dlg);
  dlg.querySelector('#xd-x').onclick = dlg.querySelector('#xd-c').onclick = () => dlg.remove();
  dlg.querySelector('#xd-go').onclick = () => { const v = dlg.querySelector('input[name=xs]:checked').value, sq = v === 'sm1' || v === 'sm2'; dlg.remove(); yirExport(d, sq ? 1 : +v, sq ? v : null); };
}
async function yirExport(d, scale, mode){
  const btn = $('yexp'); btn.disabled = true; const t0 = btn.textContent; btn.textContent = YT.expbusy;
  const host = document.createElement('div');
  try {
    const th = YIR_THEME[document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'];
    const {per} = yirSizes(d.cols.length), W = mode ? 1080 : Math.max(1300, per * 420 + (per - 1) * 18 + 112);
    const poster = scale > 1;
    const qr = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${YQR.n} ${YQR.n}" style="background:${th.qrbg}"><path fill="${th.qr}" d="${YQR.d}"/></svg>`;
    const top = `<div class="ytop" style="background:${th.top}"><span class="logo">${YIR_LOGO}</span><div class="yt" style="background-image:${th.title}">CrateLens for Plex</div><div class="yq"><div>Get it on GitHub</div>${qr}</div></div>`;
    host.style.cssText = `position:absolute;left:-99999px;top:0;width:${W}px`;
    host.innerHTML = `<div class="yw yx${mode ? ' ysq' : ''}" style="${th.vars};background:${th.bg};width:${W}px">${top}${mode ? yirSquareHtml(d, mode) : yirPageHtml(d, {exp: true})}</div>`;
    document.body.appendChild(host);
    if(mode === 'sm1') yirFitSquare(host.firstChild);
    const imgs = [...host.querySelectorAll('img[data-src]')], cache = new Map();
    const inline = async im => { let u = im.dataset.src; if(poster) u = u.replace(/&w=(\d+)/, (m, w) => '&w=' + Math.min(600, w * 2)); if(!cache.has(u)) cache.set(u, fetch(u).then(r => r.ok ? r.blob() : Promise.reject()).then(b => new Promise(res => { const f = new FileReader(); f.onload = () => res(f.result); f.readAsDataURL(b); })).catch(() => '')); const v = await cache.get(u); if(v) im.setAttribute('src', v); else im.style.visibility = 'hidden'; im.removeAttribute('data-src'); };
    for(let i = 0; i < imgs.length; i += 6) await Promise.all(imgs.slice(i, i + 6).map(inline));
    const node = host.firstChild, H = mode ? 1080 : Math.ceil(node.getBoundingClientRect().height);
    const css = YIR_CSS.replace(/\n/g, ' ');
    const xml = new XMLSerializer().serializeToString(node);
    let k = scale > 1 ? scale : 1; k = Math.min(k, 16000 / Math.max(W, H), Math.sqrt(2.2e8 / (W * H)));      // Browsergrenzen fuer Leinwaende beachten
    const PW = Math.floor(W * k), PH = Math.floor(H * k);
    const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="${PW}" height="${PH}" viewBox="0 0 ${W} ${H}"><foreignObject x="0" y="0" width="${W}" height="${H}"><div xmlns="http://www.w3.org/1999/xhtml"><style>${css}</style>${xml}</div></foreignObject></svg>`;
    const img = new Image(); await new Promise((res, rej) => { img.onload = res; img.onerror = rej; img.src = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg); });
    const cv = document.createElement('canvas'); cv.width = PW; cv.height = PH; const cx = cv.getContext('2d'); cx.fillStyle = '#111'; cx.fillRect(0, 0, PW, PH); cx.drawImage(img, 0, 0, PW, PH);
    const blob = await new Promise(res => cv.toBlob(res, 'image/jpeg', .92));
    if(!blob) throw new Error('canvas');
    const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `CrateLens_Musical_Journey_${d.year}${poster ? '_Poster' : ''}${mode ? '_Social_Media_' + mode.slice(2) : ''}.jpg`; document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
  } catch(e){ note(YT.experr + (e && e.message ? ': ' + e.message : ''), 6000); }
  finally { host.remove(); btn.disabled = false; btn.textContent = t0; }
}
/* ---------- Design: dunkel (Standard) oder hell, Umschalter oben rechts ---------- */
function applyTheme(t, save){
  t = t === 'light' ? 'light' : 'dark'; document.documentElement.dataset.theme = t;
  const b = $('themebtn'); if(b){ $('themeico').textContent = t === 'dark' ? '☀' : '☾'; b.title = t === 'dark' ? YT.tolight : YT.todark; }
  if(save){ try { if(SESSION) call('POST', '/api/prefs', {theme: t}).catch(() => {}); else localStorage.setItem('theme', t); } catch(e){} }
}
YT.tolight = 'Switch to the light theme'; YT.todark = 'Switch to the dark theme';
$('themebtn').onclick = () => applyTheme(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light', true);
(async () => { let t = 'dark'; try { if(SESSION) t = (await call('GET', '/api/prefs')).theme || 'dark'; else t = localStorage.getItem('theme') || 'dark'; } catch(e){} applyTheme(t, false); })();

[
  'renderLib','loadLib','openPlaylist','openCollection','showArtist','showAlbumBy'
].forEach(n => { window[n] = withBusy(window[n]); });
/* Playlists/Collections: beim erneuten Oeffnen des Reiters kein Ladeschleier (alter Stand sofort, Auffrischen im Hintergrund) */
{ const lp = withBusy(loadPlaylists), lc2 = withBusy(loadCollections), rawP = loadPlaylists, rawC = loadCollections;
  window.loadPlaylists = (k, swr) => (swr && PL.list.length ? rawP : lp)(k, swr);
  window.loadCollections = (k, swr) => (swr && (COL.list.album.length + COL.list.artist.length) ? rawC : lc2)(k, swr); }
if(SESSION){
  busy(true);
  $('tabs').hidden = false; $('plsave').hidden = false; $('lupd').hidden = false; $('relpush').hidden = false; $('cwlbl').hidden = false; loadCloseWarn(); relPushRefresh().then(st => { if(st && st.busy) relPushWatch(st); });
  Promise.all([call('GET','/api/settings').catch(() => ({})), call('GET','/api/history')])
    .then(([s, r]) => { setExcl(s); init(r.rows); showTab('home'); SINGLES_P = call('GET', '/api/library/singles').then(x => { SINGLES = new Set(x.keys); if(DATA.length) statsRefresh(); }).catch(() => {}); })
    .catch(e => { $('nodata').hidden = false; $('nodata').textContent = 'Error while loading: ' + e.message; })
    .finally(() => busy(false));
} else {
  try { const v = JSON.parse(localStorage.getItem('plexExcl')); setExcl(Array.isArray(v) ? {excluded: v} : v); } catch(e){ setExcl({}); }
  if(EMBEDDED) init(EMBEDDED); else $('drop').hidden = false;
}
/* Alle Fenster (Overlays mit .box) lassen sich an der Titelzeile verschieben; ausgenommen das Auswahlfenster des +-Knopfs (data-nodrag). Position wird nicht gemerkt. */
(() => {
  const IDS = /^(histdlg|aliasdlg|appdlg|grpdlg|partdlg|mrgdlg|rpdlg|procdlg|cdlg|mixdlg|xdlg|discdlg|pmdlg|pcm)$/;
  const arm = ov => {
    if(ov._drag) return; ov._drag = 1;
    let st = null, moved = false;
    ov.addEventListener('pointerdown', ev => {
      if(ov.dataset.nodrag || ev.button > 0) return;
      const h = ev.target.closest && ev.target.closest('.box h3'), box = ov.querySelector('.box');
      if(!h || !box || ev.target.closest('button,input,select,textarea,a')) return;
      const r = box.getBoundingClientRect(), dx0 = box._dx || 0, dy0 = box._dy || 0;
      st = {x: ev.clientX, y: ev.clientY, dx0, dy0, minx: -(r.left - dx0), maxx: innerWidth - (r.right - dx0), miny: -(r.top - dy0), maxy: innerHeight - (r.bottom - dy0), id: ev.pointerId, box};
      moved = false; try { h.setPointerCapture(ev.pointerId); } catch(e){}
    });
    ov.addEventListener('pointermove', ev => {
      if(!st || ev.pointerId !== st.id) return;
      const dx = Math.min(Math.max(st.dx0 + ev.clientX - st.x, st.minx), st.maxx), dy = Math.min(Math.max(st.dy0 + ev.clientY - st.y, st.miny), st.maxy);
      if(Math.abs(ev.clientX - st.x) + Math.abs(ev.clientY - st.y) > 3) moved = true;
      st.box._dx = dx; st.box._dy = dy; st.box.style.transform = `translate(${dx}px,${dy}px)`;
    });
    const end = ev => { if(st && ev.pointerId === st.id){ st = null; if(moved){ ov._dragged = Date.now(); } } };
    ov.addEventListener('pointerup', end); ov.addEventListener('pointercancel', end);
    ov.addEventListener('click', ev => { if(ov._dragged && Date.now() - ov._dragged < 400){ ev.stopImmediatePropagation(); ev.preventDefault(); } }, true);
  };
  new MutationObserver(ms => ms.forEach(m => m.addedNodes.forEach(n => { if(n.nodeType === 1 && IDS.test(n.id)) arm(n); }))).observe(document.body, {childList: true});
  /* Schutz vor versehentlichem Schliessen: Ein Klick neben das Fenster schliesst es nicht mehr (das Fenster wackelt kurz); geschlossen wird mit X, Abbrechen oder Schliessen. Ausnahmen: die Auswahl beim +-Knopf (data-nodrag), der Zufallsmix (fragt bei ungespeicherten Aenderungen selbst nach) und die reinen Ansichtsfenster (Verlauf, Hintergrundprozesse, Zusammenarbeit, Beteiligte, JPG-Groesse). */
  const GUARD = /^(aliasdlg|appdlg|grpdlg|mrgdlg|rpdlg|discdlg|pmdlg|pcm|aid)$/;
  document.addEventListener('click', ev => {
    const ov = ev.target;
    if(!ov || ov.nodeType !== 1 || !GUARD.test(ov.id) || ov.dataset.nodrag || ov.parentNode !== document.body) return;
    ev.stopImmediatePropagation(); ev.preventDefault();
    const b = ov.querySelector('.box'); if(!b) return;
    b.classList.remove('shake'); void b.offsetWidth; b.classList.add('shake');
  }, true);
})();
</script>
</body>
</html>
'''

STATE = {"base": None, "token": None, "section": None, "rows": [], "lib": [], "mid": None,
         "key": secrets.token_urlsafe(24), "backed_up": False, "srv": None, "port": None,
         "thumbs": {"album": {}, "artist": {}, "playlist": {}}}


def set_thumbs(albums, athumb):
    STATE["thumbs"]["album"] = {k: v.get("thumb") for k, v in (albums or {}).items() if isinstance(v, dict) and v.get("thumb")}
    STATE["thumbs"]["artist"] = {k: v for k, v in (athumb or {}).items() if v}
    try:
        _thumb_overrides_apply()
    except Exception:
        pass


# ---------------- Plex-API ----------------
def _hdrs():
    return {"Accept": "application/json", "X-Plex-Client-Identifier": CLIENT_ID,
            "X-Plex-Product": "CrateLens for Plex", "X-Plex-Version": "1.0",
            "X-Plex-Device-Name": "CrateLens for Plex"}


def _is_local_host(host):
    h = (host or "").strip("[]").lower()
    if not h:
        return False
    try:
        ip = ipaddress.ip_address(h)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        pass
    return h == "localhost" or h.endswith(".local") or "." not in h


def check_secure(base):
    """Unverschluesseltes http ist nur im lokalen Netz erlaubt."""
    u = urllib.parse.urlparse(base if "://" in base else "http://" + base)
    if u.scheme == "http" and not _is_local_host(u.hostname):
        raise RuntimeError("Unencrypted connections (http) to a non-local server are not allowed. Please use the https address.")


def api(base, token, path, method="GET", **params):
    check_secure(base)
    tmo = params.pop("_timeout", 60)
    params["X-Plex-Token"] = token
    url = base.rstrip("/") + path + "?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, method=method, headers=_hdrs())
    try:
        with urllib.request.urlopen(req, timeout=tmo) as r:
            body = r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Plex responded with HTTP {e.code} ({method} {path})")
    if not body.strip():
        return {}
    data = json.loads(body)
    return data.get("MediaContainer", data)


def paged(base, token, path, log, label, **params):
    start, items = 0, []
    while True:
        mc = api(base, token, path, **params, **{"X-Plex-Container-Start": start, "X-Plex-Container-Size": PAGE})
        got = mc.get("Metadata", [])
        items += got
        total = mc.get("totalSize")
        log(f"{label}: {len(items)}" + (f" / {total}" if total else ""))
        start += PAGE
        if not got or (total is not None and len(items) >= total) or (total is None and len(got) < PAGE):
            return items


def list_music_libraries(base, token):
    mc = api(base, token, "/library/sections")
    return [(d["key"], d["title"]) for d in mc.get("Directory", []) if d.get("type") == "artist"]


def tags(m):
    return [g["tag"] for g in m.get("Genre", []) if g.get("tag")]


def pick_format(vals):
    """Hat ein Album mehrere Format-Werte (z. B. Album + Live, wie MusicBrainz sie vergibt), gewinnt der spezifischste."""
    vals = [v for v in vals if v]
    if not vals:
        return ""
    prio = ("Live", "Demo", "Remix", "Soundtrack", "Mixtape", "DJ Mix", "Compilation", "Single", "EP", "Album")
    def rank(v):
        k = sub_kind(v)
        return prio.index(k) if k in prio else len(prio)
    return min(vals, key=rank)


def subf(m):
    """Release-Typ aus Plex: das Feld „Format“ (Album / EP / Single / Live ...); bei mehreren Werten der spezifischste."""
    # Plex trennt Format (Album / EP / Single) und Subformat (Live, Compilation, Soundtrack, Remix ...)
    return pick_format([g["tag"] for g in (m.get("Format") or []) + (m.get("Subformat") or []) if g.get("tag")])


def format_pass(base, token, key, log, albums):
    """Release-Typen ueber die Plex-Filter „format“ (Album / EP / Single) und „subformat“ (Live, Compilation ...) bestimmen (klappt auch, wenn die Listenantwort das Feld nicht enthaelt)."""
    found = {}
    sub_ok = True
    for flt in ("format", "subformat"):
        try:
            mc = api(base, token, f"/library/sections/{key}/{flt}")
            fm = {d.get("title"): d.get("key") for d in mc.get("Directory", []) if d.get("title") and d.get("key")}
        except Exception:
            if flt == "format":
                return False
            sub_ok = False
            continue
        for name, fid in fm.items():
            try:
                items = paged(base, token, f"/library/sections/{key}/all", log, f"Typ {name}", type=9, **{flt: fid})
            except Exception:
                if flt == "format":
                    return False
                sub_ok = False
                break
            for a in items:
                k_ = str(a["ratingKey"])
                found[k_] = pick_format([found[k_], name]) if k_ in found else name
    for k, a in albums.items():
        if k in found:
            a["sub"] = found[k]
        elif (a.get("sub") or "").strip().lower() in (("album", "ep", "single", "mixtape", "mixtape/street", "dj mix", "dj-mix", "djmix", "compilation", "live", "demo", "remix", "soundtrack") if sub_ok else ("album", "ep", "single")):
            a["sub"] = ""
    return True


def year_of(s):
    s = str(s or "")[:4]
    return int(s) if s.isdigit() else None


def _lib_fetch(base, token, key, log, label, typ, since):
    extra = {"addedAt>>": since} if since else {}      # Plex-Filter: hinzugefuegt seit (>=)
    return paged(base, token, f"/library/sections/{key}/all", log, label, type=typ, **extra)


def build_lib(tr, albums, artists):
    lib = []
    for rk, t in tr.items():
        alb = albums.get(t["prk"], {})
        lib.append({"rk": int(rk), "title": t["title"], "artist": t["artist"], "album": t["album"],
                    "year": alb.get("year") or t.get("year"),
                    "genres": alb.get("genres") or artists.get(t["grk"], []), "dur": t["dur"], "sub": alb.get("sub") or "",
                    "added": t.get("added") or 0, "disc": t.get("disc") or 1, "ix": t.get("ix") or 0, "tartist": t.get("tart") or "",
                    "alb": int(t["prk"]) if str(t.get("prk")).isdigit() else None,
                    "art": int(t["grk"]) if str(t.get("grk")).isdigit() else None})
    return lib


def export(base, token, section_key, log, since=None, cache=None):
    """Liest Bibliothek (inkrementell, wenn ein gueltiger Cache vorliegt) und neue Wiedergaben.
    Gibt (Wiedergaben, Bibliotheksliste, neuer Cache, Anzahl neuer Titel, inkrementell?) zurueck."""
    inc = isinstance(cache, dict) and cache.get("v") == 3 and bool(cache.get("synced"))
    lsince = int(cache["synced"]) - 86400 if inc else None      # 1 Tag Sicherheitsabstand, Doppelte werden zusammengefuehrt
    artists = dict(cache["artists"]) if inc else {}
    athumb = dict(cache.get("athumb") or {}) if inc else {}
    albums = dict(cache["albums"]) if inc else {}
    tr = dict(cache["tracks"]) if inc else {}
    sync_start = int(time.time())

    log("Reading artists ..." if not inc else "Looking for new artists ...")
    for a in _lib_fetch(base, token, section_key, log, "Artists", 8, lsince):
        artists[str(a["ratingKey"])] = tags(a)
        athumb[str(a["ratingKey"])] = a.get("thumb")
    log("Reading albums ..." if not inc else "Looking for new albums ...")
    for a in _lib_fetch(base, token, section_key, log, "albums", 9, lsince):
        albums[str(a["ratingKey"])] = {"year": a.get("year") or year_of(a.get("originallyAvailableAt")), "genres": tags(a), "thumb": a.get("thumb"), "sub": subf(a)}
    log("Reading release types ...")
    format_pass(base, token, section_key, log, albums)
    log("Reading tracks ..." if not inc else "Looking for new tracks ...")
    n_new = 0
    tsince = lsince if (inc and cache.get("tart")) else None      # Titel-Interpret (originalTitle) fehlt in aelteren Staenden: einmal alle Titel neu lesen
    for t in _lib_fetch(base, token, section_key, log, "tracks", 10, tsince):
        k = str(t["ratingKey"])
        if k not in tr:
            n_new += 1
        tr[k] = {"title": t.get("title") or "", "artist": t.get("grandparentTitle") or "", "album": t.get("parentTitle") or "",
                 "prk": str(t.get("parentRatingKey")), "grk": str(t.get("grandparentRatingKey")),
                 "year": t.get("parentYear") or t.get("year"), "dur": t.get("duration") or 0,
                 "added": t.get("addedAt") or 0, "disc": t.get("parentIndex") or 1, "ix": t.get("index") or 0,
                 "tart": (t.get("originalTitle") or "") if (t.get("originalTitle") or "") != (t.get("grandparentTitle") or "") else ""}
    if inc:   # neue Titel in bereits bekannten Alben/Artists: fehlende Metadaten einzeln nachholen
        for t in tr.values():
            for kind, key, store in (("album", t["prk"], albums), ("artist", t["grk"], artists)):
                if key != "None" and key not in store:
                    try:
                        m = api(base, token, f"/library/metadata/{int(key)}").get("Metadata", [{}])[0]
                        if kind == "album":
                            store[key] = {"year": m.get("year") or year_of(m.get("originallyAvailableAt")), "genres": tags(m), "thumb": m.get("thumb"), "sub": subf(m)}
                        else:
                            store[key] = tags(m); athumb[key] = m.get("thumb")
                    except Exception:
                        store[key] = {"year": None, "genres": []} if kind == "album" else []

    try:
        accounts = {str(a["id"]): a.get("name") or f"Konto {a['id']}" for a in api(base, token, "/accounts").get("Account", [])}
    except Exception:
        accounts = {}
    lib = build_lib(tr, albums, artists)

    extra = {"viewedAt>": since} if since else {}
    hist = paged(base, token, "/status/sessions/history/all", log, "plays",
                 librarySectionID=section_key, sort="viewedAt:desc", **extra)
    rows = []
    for h in hist:
        if h.get("type") != "track" or not h.get("viewedAt"):
            continue
        rk = str(h.get("ratingKey"))
        t = tr.get(rk, {})
        prk = str(h.get("parentRatingKey") or t.get("prk"))
        grk = str(h.get("grandparentRatingKey") or t.get("grk"))
        alb = albums.get(prk, {})
        rows.append({
            "ts": datetime.fromtimestamp(int(h["viewedAt"])).isoformat(),
            "artist": h.get("grandparentTitle") or "Unknown",
            "album": h.get("parentTitle") or "Unknown",
            "track": h.get("title") or "Unknown",
            "year": alb.get("year") or t.get("year"),
            "genres": alb.get("genres") or artists.get(grk, []),
            "user": accounts.get(str(h.get("accountID")), str(h.get("accountID", ""))),
            "rk": int(h["ratingKey"]) if h.get("ratingKey") else None,
            "dur": t.get("dur") or 0,
        })
    rows.sort(key=lambda r: r["ts"])
    noy = sum(1 for r in rows if not r["year"])
    log(f"{len(rows)} plays read, {noy} of them without release year, {len(lib)} tracks in the library.")
    newcache = {"v": 3, "tart": 1, "synced": sync_start, "artists": artists, "athumb": athumb, "albums": albums, "tracks": tr}
    return rows, lib, newcache, n_new, inc


# ---------------- Anmeldung ueber plex.tv ----------------
def tv(method, path, token=None, **params):
    if token:
        params["X-Plex-Token"] = token
    url = TV_BASE + path + ("?" + urllib.parse.urlencode(params) if params else "")
    req = urllib.request.Request(url, method=method, headers=_hdrs(), data=b"" if method == "POST" else None)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            body = r.read().decode("utf-8")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"plex.tv responded with HTTP {e.code}")
    return json.loads(body) if body.strip() else {}


def pin_login(log, open_url, timeout=300):
    """Anmeldung wie bei der Plex-App: Browser oeffnen, dort anmelden, Token wird uebergeben."""
    pin = tv("POST", "/api/v2/pins", strong="true")
    open_url(AUTH_BASE + "/auth#?" + urllib.parse.urlencode(
        {"clientID": CLIENT_ID, "code": pin["code"], "context[device][product]": "CrateLens for Plex"}))
    log("Please sign in to Plex in the browser window that has opened and confirm ...")
    end = time.time() + timeout
    while time.time() < end:
        time.sleep(2)
        p = tv("GET", f"/api/v2/pins/{pin['id']}", code=pin["code"])
        if p.get("authToken"):
            return p["authToken"]
    raise RuntimeError("Sign-in not completed (timed out).")


def reachable(base):
    try:
        check_secure(base)
        urllib.request.urlopen(urllib.request.Request(base.rstrip("/") + "/identity", headers=_hdrs()), timeout=3).read()
        return True
    except Exception:
        return False


def find_servers(token):
    res = tv("GET", "/api/v2/resources", token, includeHttps=1, includeRelay=0, includeIPv6=0)
    out = []
    for r in res if isinstance(res, list) else []:
        if "server" not in (r.get("provides") or ""):
            continue
        cands = []
        for c in sorted(r.get("connections") or [], key=lambda c: not c.get("local")):
            if c.get("relay"):
                continue
            if c.get("uri") and str(c["uri"]).startswith("https://"):
                cands.append(c["uri"])
            if c.get("address") and c.get("port"):
                if c.get("local") and _is_local_host(c["address"]):
                    cands.append(f"http://{c['address']}:{c['port']}")
        for base in dict.fromkeys(cands):
            if reachable(base):
                out.append((r.get("name") or "Server", base))
                break
    return out


# ---------------- lokale Zwischenspeicher ----------------
def load_json(p):
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except Exception:
        return []


def merge_rows(old, new):
    seen, out = set(), []
    for r in old + new:
        k = (r["ts"], r["artist"], r["album"], r["track"], r["user"])
        if k not in seen:
            seen.add(k); out.append(r)
    out.sort(key=lambda r: r["ts"])
    return out


# ---------------- Playlists ----------------
def _key_ok(v):
    """Sitzungsschluessel im konstanten Zeitaufwand vergleichen."""
    try:
        return secrets.compare_digest(str(v or "").encode("utf-8"), str(STATE["key"]).encode("utf-8"))
    except Exception:
        return False


def conn():
    if not (STATE["base"] and STATE["token"]):
        raise RuntimeError("Not connected to Plex. Click “Reconnect” in the program window.")
    check_secure(STATE["base"])      # auch Bilder, Stream und Poster-Upload (Token in der Adresse) nur verschluesselt, ausser im lokalen Netz
    return STATE["base"], STATE["token"]


RAT = {"t": {}, "a": {}, "ts": 0.0, "busy": False, "err": "", "th": None, "loaded": False}
HB = {"busy": False}          # laeuft gerade eine Verlaufsabfrage bei Plex (Anzeige der Hintergrundprozesse)


def ratings_load():
    """Zuletzt gespeicherte Bewertungen sofort bereitstellen (die aktuelle Abfrage bei Plex laeuft danach im Hintergrund)."""
    if RAT["loaded"]:
        return
    RAT["loaded"] = True
    try:
        d = json.loads(RAT_FILE.read_text(encoding="utf-8"))
        RAT["t"] = {int(k): float(v) for k, v in (d.get("t") or {}).items()}
        RAT["a"] = {int(k): float(v) for k, v in (d.get("a") or {}).items()}
    except Exception:
        pass


def ratings_refresh(wait=False):
    """Holt alle bewerteten Titel/Alben (Plex userRating 0-10) im Hintergrund; hoechstens alle 5 Minuten."""
    ratings_load()
    if not (STATE.get("base") and STATE.get("token") and STATE.get("section")):
        return
    if not RAT["busy"] and time.time() - RAT["ts"] >= 300:
        RAT["busy"] = True

        def work():
            try:
                b, t = conn()
                new = {}
                for typ, key in ((10, "t"), (9, "a")):
                    d, start, first = {}, 0, True
                    while True:
                        mc = api(b, t, f"/library/sections/{STATE['section']}/all", type=typ,
                                 **{"userRating>>": 0.1, "X-Plex-Container-Start": start, "X-Plex-Container-Size": 2000})
                        got = mc.get("Metadata", [])
                        if first and any(g.get("userRating") is None for g in got):
                            raise RuntimeError("Plex ignored the rating filter")
                        first = False
                        for g in got:
                            if g.get("userRating") is not None:
                                d[int(g["ratingKey"])] = float(g["userRating"])
                        start += len(got)
                        if len(got) < 2000 or start >= (mc.get("totalSize") or 0):
                            break
                    new[key] = d
                RAT["t"], RAT["a"], RAT["err"] = new["t"], new["a"], ""
                try:
                    RAT_FILE.write_text(json.dumps({"t": new["t"], "a": new["a"]}), encoding="utf-8")
                except Exception:
                    pass
            except Exception as e:
                RAT["err"] = str(e)
            finally:
                RAT["ts"] = time.time(); RAT["busy"] = False
        RAT["th"] = threading.Thread(target=work, daemon=True); RAT["th"].start()
    if wait and RAT["th"] is not None:
        RAT["th"].join(timeout=40)


def rate_item(kind, id_, stars):
    """Bewertung in Plex setzen (stars 0,5 ... 5; None loescht)."""
    b, t = conn()
    id_ = int(id_)
    r10 = -1 if not stars else max(1, min(10, int(round(float(stars) * 2))))
    api(b, t, "/:/rate", method="PUT", key=id_, identifier="com.plexapp.plugins.library", rating=r10)
    d = RAT["a" if kind == "a" else "t"]
    if r10 < 0:
        d.pop(id_, None)
    else:
        d[id_] = float(r10)


PL_POSTER = {}      # (Playlist-ID, composite/thumb/updatedAt) -> Bildpfad; Plex wird je Playlist nur einmal gefragt


def _pl_cover(b, t, p):
    """Eigenes (hochgeladenes) Playlist-Bild bevorzugen, sonst das von Plex erzeugte Mosaik."""
    pid = str(p["ratingKey"])
    ck = (pid, p.get("thumb"), p.get("composite"), p.get("updatedAt"))
    if ck in PL_POSTER:
        return PL_POSTER[ck]
    res = p.get("composite")
    diag = {"id": pid, "title": p.get("title"), "thumb": p.get("thumb"), "composite": p.get("composite"), "updatedAt": p.get("updatedAt")}
    try:
        mc = api(b, t, f"/library/metadata/{pid}/posters")
        posters = mc.get("Metadata") or mc.get("Directory") or []
        diag["posters"] = [{k: x.get(k) for k in ("key", "ratingKey", "provider", "selected")} for x in posters][:8]
        sel = next((x for x in posters if str(x.get("selected", "0")).lower() in ("1", "true")), None)
        key = str((sel or {}).get("ratingKey") or (sel or {}).get("key") or "")
        if sel and not ("composite" in key or "generated" in key):
            res = f"/library/metadata/{pid}/thumb/{int(p.get('updatedAt') or 0)}"        # liefert das ausgewaehlte Bild
        elif p.get("thumb") and "composite" not in str(p.get("thumb")):
            res = p["thumb"]
    except Exception as e:
        diag["posters_err"] = str(e)
        if p.get("thumb"):
            res = p["thumb"]
    diag["verwendet"] = res
    PL_DIAG.append(diag)
    PL_POSTER[ck] = res
    try:
        (DATA / "playlist_bilder_diagnose.json").write_text(json.dumps(PL_DIAG[-60:], ensure_ascii=False, indent=1), encoding="utf-8")
    except Exception:
        pass
    return res


PL_DIAG = []


def pl_list(covers=True):
    """Alle Playlists. covers=False (Auswahlmenue „+“): keine Cover-Abfragen je Playlist, STATE["thumbs"] bleibt unveraendert."""
    b, t = conn()
    mc = api(b, t, "/playlists", playlistType="audio")
    out = [{"id": str(p["ratingKey"]), "title": p.get("title", ""), "smart": bool(int(p.get("smart") or 0)),
            "count": p.get("leafCount", 0), "duration": p.get("duration", 0)} for p in mc.get("Metadata", [])]
    if not covers:
        return out
    th = {}
    for p in mc.get("Metadata", []):
        c = _pl_cover(b, t, p)
        if c:
            th[str(p["ratingKey"])] = c
    STATE["thumbs"]["playlist"] = th
    return out


def pl_items(pid):
    b, t = conn()
    items = paged(b, t, f"/playlists/{int(pid)}/items", lambda m: None, "")
    return [{"item": str(i.get("playlistItemID", i["ratingKey"])),   # Smart-Playlists liefern keine playlistItemID
             "rk": str(i["ratingKey"]), "title": i.get("title", ""),
             "artist": i.get("originalTitle") or i.get("grandparentTitle", ""), "aartist": i.get("grandparentTitle", ""),
             "album": i.get("parentTitle", ""), "duration": i.get("duration", 0),
             "alb": i.get("parentRatingKey"),
             "r": i["userRating"] if i.get("userRating") is not None else RAT["t"].get(int(i["ratingKey"]))}
            for i in items]


def ensure_backup():
    if STATE["backed_up"]:
        return None
    out = []
    for p in pl_list():
        out.append({**p, "items": [] if p["smart"] else pl_items(p["id"])})
    BACKUP_DIR.mkdir(exist_ok=True)
    f = BACKUP_DIR / f"Playlists_{datetime.now():%Y%m%d_%H%M%S}.json"
    f.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    STATE["backed_up"] = True
    return str(f)


def editable(pid):
    p = next((x for x in pl_list() if x["id"] == str(int(pid))), None)
    if not p:
        raise RuntimeError("Playlist not found.")
    if p["smart"]:
        raise RuntimeError("Smart playlists cannot be edited here.")


def uri(rks):
    if not STATE["mid"]:
        b, t = conn()
        STATE["mid"] = api(b, t, "/")["machineIdentifier"]
    ids = ",".join(str(int(x)) for x in rks)
    return f"server://{STATE['mid']}/com.plexapp.plugins.library/library/metadata/{ids}"


WRITE_TMO = 300      # Sekunden: Hinzufuegen/Anlegen bei Playlists und Collections (Plex baut die Liste dabei neu auf und kann bei Last lange brauchen); alle anderen Aufrufe bleiben bei 60 s


def pl_add(pid, rks):
    b, t = conn()
    for i in range(0, len(rks), 50):
        api(b, t, f"/playlists/{int(pid)}/items", method="PUT", uri=uri(rks[i:i + 50]), _timeout=WRITE_TMO)


def pl_create(title, rks):
    b, t = conn()
    title = (title or "").strip()
    if not title or not rks:
        raise RuntimeError("A name and at least one track are required.")
    bk = ensure_backup()
    mc = api(b, t, "/playlists", method="POST", type="audio", title=title, smart=0, uri=uri(rks[:50]), _timeout=WRITE_TMO)
    pid = str(mc["Metadata"][0]["ratingKey"])
    if len(rks) > 50:
        pl_add(pid, rks[50:])
    return {"id": pid, "backup": bk}


RECENT_FILE = DATA / "zuletzt_verwendet.json"


def recent_get():
    try:
        d = json.loads(RECENT_FILE.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def recent_mark(kind, cid):
    """Zuletzt gewaehlte Playlist/Collection merken (zuletzt verwendete zuerst), damit sie im Menue oben steht."""
    if kind not in ("playlist", "album", "artist"):
        raise RuntimeError("Unknown type")
    d = recent_get()
    lst = [x for x in d.get(kind, []) if x != str(cid)]
    d[kind] = ([str(cid)] + lst)[:30]
    RECENT_FILE.write_text(json.dumps(d), encoding="utf-8")
    return d


def coll_list(kind):
    """Bearbeitbare (nicht intelligente) Collections der Musikbibliothek, nach Art ('album' oder 'artist')."""
    b, t = conn()
    out = []
    for c in api(b, t, f"/library/sections/{STATE['section']}/collections").get("Metadata", []):
        if str(c.get("smart") or "0") in ("1", "true") or (c.get("subtype") or kind) != kind:
            continue
        out.append({"id": str(c["ratingKey"]), "title": c.get("title", ""), "count": int(c.get("childCount") or 0)})
    out.sort(key=lambda x: x["title"].lower())
    return out


def coll_all():
    """Alle Collections der Musikbibliothek fuer den Collections-Reiter: {'album': [...], 'artist': [...]}, inkl. intelligenter (smart=True, nur lesbar)."""
    b, t = conn()
    out = {"album": [], "artist": []}
    for c in api(b, t, f"/library/sections/{STATE['section']}/collections").get("Metadata", []):
        kind = c.get("subtype") or ""
        if kind not in out:
            continue
        out[kind].append({"id": str(c["ratingKey"]), "title": c.get("title", ""), "count": int(c.get("childCount") or 0),
                          "smart": str(c.get("smart") or "0") in ("1", "true")})
    for k in out:
        out[k].sort(key=lambda x: x["title"].lower())
    return out


def coll_items(cid):
    """Eintraege einer Collection (Alben bzw. Kuenstler*innen)."""
    b, t = conn()
    items = paged(b, t, f"/library/collections/{int(cid)}/children", lambda m: None, "")
    out = []
    for i in items:
        kind = i.get("type") or "album"
        out.append({"id": str(i["ratingKey"]), "type": kind, "title": i.get("title", ""),
                    "artist": i.get("parentTitle", "") if kind == "album" else "",
                    "year": i.get("year"), "n": i.get("leafCount") if kind == "album" else i.get("childCount")})
    return out


def coll_remove(cid, ids):
    """Eintraege aus einer (nicht intelligenten) Collection entfernen. Die Alben/Kuenstler*innen selbst bleiben in der Bibliothek."""
    b, t = conn()
    cid = int(cid)
    al = coll_all()
    c = next((x for x in al["album"] + al["artist"] if x["id"] == str(cid)), None)
    if not c:
        raise RuntimeError("Collection not found.")
    if c["smart"]:
        raise RuntimeError("Smart collections cannot be edited here.")
    done, failed = 0, 0
    for i in ids:
        try:
            api(b, t, f"/library/collections/{cid}/items/{int(i)}", method="DELETE")
            done += 1
        except Exception:
            failed += 1
    _TTL.clear()
    return {"removed": done, "failed": failed}


def coll_add(cid, rks):
    b, t = conn()
    c = next((x for x in coll_list("album") + coll_list("artist") if x["id"] == str(int(cid))), None)
    if not c:
        raise RuntimeError("Collection not found or not editable (smart collections cannot be edited here).")
    for i in range(0, len(rks), 50):
        api(b, t, f"/library/collections/{int(cid)}/items", method="PUT", uri=uri(rks[i:i + 50]), _timeout=WRITE_TMO)
    _TTL.clear()
    return {"ok": True}


def coll_create(kind, title, rks):
    b, t = conn()
    title = (title or "").strip()
    if not title or not rks:
        raise RuntimeError("A name and at least one entry are required.")
    mc = api(b, t, "/library/collections", method="POST", type=9 if kind == "album" else 8, title=title, smart=0,
             sectionId=STATE["section"], uri=uri(rks[:50]), _timeout=WRITE_TMO)
    cid = str(mc["Metadata"][0]["ratingKey"])
    if len(rks) > 50:
        coll_add(cid, rks[50:])
    _TTL.clear()
    return {"id": cid}


# ---------- Playlists und Collections: Popup (Name, Beschreibung, Bild, Regeln, Loeschen) und Erstellen-Fenster ----------
_PC_KINDS = ("playlist", "collection")
_SF_LEVEL = {"artist": 8, "album": 9, "track": 10}
_SF_TAGS = ("genre", "style", "mood", "country", "label", "collection")


def _pc_meta(kind, id_):
    b, t = conn()
    if kind not in _PC_KINDS:
        raise RuntimeError("Unbekannte Art.")
    path = f"/playlists/{int(id_)}" if kind == "playlist" else f"/library/metadata/{int(id_)}"
    m = (api(b, t, path).get("Metadata") or [None])[0]
    if not m:
        raise RuntimeError("Eintrag nicht gefunden.")
    return b, t, m


def smart_rules(content, sec=None):
    """Filterregeln einer Smart Playlist/Collection aus der Filter-Adresse von Plex in eine lesbare Liste uebersetzen.
    Unbekanntes bleibt als Rohwert stehen (nichts erfinden). Rueckgabe: {'type','sort','limit','rules':[...]}."""
    content = raw0 = content or ""
    if content.startswith("library://") and "/directory/" in content:   # Smart Playlists: Filteradresse steckt URL-codiert in library://<id>/directory/<adresse>
        content = urllib.parse.unquote(content.split("/directory/", 1)[1])
    elif "?" not in content and "%3F" in content.upper():
        content = urllib.parse.unquote(content)
    q = content.split("?", 1)[1] if "?" in content else ""
    out = {"type": None, "sort": None, "limit": None, "rules": [], "raw": raw0}
    tags = {}
    def tagname(level, field, val):
        key = (level, field)
        if key not in tags:
            tags[key] = {}
            try:
                b, t = conn()
                for d in api(b, t, f"/library/sections/{sec or STATE['section']}/{field}", type=_SF_LEVEL.get(level, 8)).get("Directory", []):
                    tags[key][str(d.get("key"))] = d.get("title", "")
            except Exception:
                pass
        return tags[key].get(str(val), str(val))
    for k, v in urllib.parse.parse_qsl(q, keep_blank_values=True):
        if k == "type":
            out["type"] = {"8": "artist", "9": "album", "10": "track"}.get(v, v)
        elif k == "sort":
            out["sort"] = v
        elif k == "limit":
            out["limit"] = v
        elif k == "push":
            out["rules"].append({"t": "open"})
        elif k == "pop":
            out["rules"].append({"t": "close"})
        elif k in ("and", "or"):
            out["rules"].append({"t": k})
        elif k in ("includeCollections", "includeExternalMedia", "includeGuids", "includeAdvanced", "X-Plex-Token"):
            continue
        else:
            op = "eq"
            for suf, o in ((">>", "gte"), ("<<", "lte"), ("!", "ne")):
                if k.endswith(suf):
                    k, op = k[:-len(suf)], o
                    break
            level, field = (k.split(".", 1) if "." in k else ("", k))
            vals = [x for x in v.split(",") if x != ""] or [v]
            if field in _SF_TAGS:
                vals = [tagname(level or out["type"] or "artist", field, x) for x in vals]
            if field in ("title", "summary"):       # Textfelder: einfaches "=" bedeutet bei Plex "enthaelt", "==" genau
                if op == "eq":
                    op = "is" if v.startswith("=") else "contains"
                elif op == "ne":
                    op = "ncontains"
                vals = [v[1:] if v.startswith("=") else v]
            out["rules"].append({"t": "rule", "level": level, "f": field, "op": op, "v": ", ".join(vals)})
    return out


def pc_info(kind, id_):
    b, t, m = _pc_meta(kind, id_)
    smart = str(m.get("smart") or "0") in ("1", "true") or str(m.get("content") or "").startswith("library://")
    if kind == "playlist" and not smart:      # die Einzelabfrage einer Playlist nennt "smart" nicht immer: Liste befragen
        try:
            for p in api(b, t, "/playlists").get("Metadata", []):
                if str(p.get("ratingKey")) == str(int(id_)):
                    smart = str(p.get("smart") or "0") in ("1", "true")
                    m = dict(m); m.setdefault("content", p.get("content"))
                    break
        except Exception:
            pass
    res = {"kind": kind, "id": str(int(id_)), "title": m.get("title", ""), "summary": m.get("summary", "") or "", "smart": smart}
    if smart:
        res["filter"] = smart_rules(m.get("content") or "")
    res["web"] = plexweb_url(kind, id_)
    return res


def pc_save(kind, id_, title=None, summary=None):
    b, t, m = _pc_meta(kind, id_)
    id_ = int(id_)
    if title is not None and not title.strip():
        raise RuntimeError("Leerer Name.")
    if kind == "playlist":
        ensure_backup()
        kw = {}
        if title is not None and title.strip() != m.get("title", ""):
            kw["title"] = title.strip()
        if summary is not None and summary != (m.get("summary") or ""):
            kw["summary"] = summary
        if kw:
            api(b, t, f"/playlists/{id_}", method="PUT", **kw)
    else:
        kw = {"type": 18, "id": id_}
        if title is not None and title.strip() != m.get("title", ""):
            kw.update({"title.value": title.strip(), "title.locked": 1})
        if summary is not None and summary != (m.get("summary") or ""):
            kw.update({"summary.value": summary, "summary.locked": 1})
        if len(kw) > 2:
            api(b, t, f"/library/sections/{STATE['section']}/all", method="PUT", **kw)
    _pc_changed(kind, id_)
    return {"ok": True}


def _pc_changed(kind, id_):
    _TTL.clear()
    HOME_PRE["pl"] = None
    try:
        for k in [k for k in PL_POSTER if k[0] == str(int(id_))]:
            PL_POSTER.pop(k, None)
        STATE["thumbs"].get("playlist", {}).pop(str(int(id_)), None)
        for f in IMG_DIR.glob(f"{kind}_{int(id_)}_*.bin"):
            f.unlink()
    except Exception:
        pass
    IMG_FAIL.pop((kind, int(id_)), None)


def pc_images(kind, id_):
    b, t, m = _pc_meta(kind, id_)
    plex, err = [], None
    try:
        mc = api(b, t, f"/library/metadata/{int(id_)}/posters")
        for x in mc.get("Metadata") or mc.get("Directory") or []:
            key = str(x.get("ratingKey") or x.get("key") or "")
            th = x.get("thumb") or (x.get("key") if str(x.get("key") or "").startswith("/") else None)
            plex.append({"key": key, "thumb": th, "selected": str(x.get("selected", "0")).lower() in ("1", "true"),
                         "std": "composite" in key or "generated" in key})
    except Exception as e:
        err = str(e)
    return {"name": m.get("title", ""), "plex": plex, "plex_err": err}


def pc_set_image(kind, id_, key=None, url=None, data_b64=None):
    b, t, m = _pc_meta(kind, id_)
    _poster_put(b, t, id_, key, url, data_b64)
    _pc_changed(kind, id_)
    return {"ok": True, "v": int(time.time())}


def pc_delete(kind, id_):
    """Playlist bzw. Collection loeschen. Die Titel/Alben/Kuenstler*innen bleiben in der Bibliothek; Plex entfernt nur die Zusammenstellung."""
    b, t, m = _pc_meta(kind, id_)
    id_ = int(id_)
    if kind == "playlist":
        bk = ensure_backup()
        api(b, t, f"/playlists/{id_}", method="DELETE")
    else:
        bk = None
        api(b, t, f"/library/collections/{id_}", method="DELETE")
    _pc_changed(kind, id_)
    return {"ok": True, "backup": bk}


def plexweb_url(kind=None, id_=None):
    """Adresse in der Plex Web App (ohne Anmeldedaten): Detailseite eines Eintrags bzw. die Musikbibliothek."""
    b, t = conn()
    if not STATE["mid"]:
        STATE["mid"] = api(b, t, "/")["machineIdentifier"]
    root = b.rstrip("/") + "/web/index.html#!/server/" + STATE["mid"]
    if kind == "playlist" and id_ is not None:
        return root + "/playlist?key=" + urllib.parse.quote(f"/playlists/{int(id_)}", safe="")
    if kind == "collection" and id_ is not None:
        return root + "/details?key=" + urllib.parse.quote(f"/library/collections/{int(id_)}", safe="")
    return b.rstrip("/") + "/web/index.html#!/media/" + STATE["mid"] + "/com.plexapp.plugins.library?source=" + str(STATE["section"])


def search_items(q):
    """Suche nach Alben und Artists fuer das Erstellen-Fenster einer Collection (aus dem Bibliotheksindex im Speicher)."""
    q = (q or "").strip().lower()
    if len(q) < 2:
        return {"albums": [], "artists": []}
    ix = ensure_index(); lib = ix["lib"]
    albs, arts = [], []
    for (n, s), k in ix["bidx"].items():
        if q in (n or "").lower() or q in (s or "").lower():
            i = lib[ix["by_b"][k][0]].get("alb")
            if i is not None:
                albs.append({"id": str(i), "title": n or "", "artist": s or ""})
                if len(albs) >= 30:
                    break
    for n, k in ix["aidx"].items():
        if q in (n or "").lower():
            i = lib[ix["by_a"][k][0]].get("art")
            if i is not None:
                arts.append({"id": str(i), "title": n or ""})
                if len(arts) >= 30:
                    break
    albs.sort(key=lambda x: (x["title"].lower(), x["artist"].lower())); arts.sort(key=lambda x: x["title"].lower())
    return {"albums": albs, "artists": arts}


_PARTS = {}


def part_key(rk):
    rk = int(rk)
    if rk not in _PARTS:
        b, t = conn()
        mc = api(b, t, f"/library/metadata/{rk}")
        _PARTS[rk] = mc["Metadata"][0]["Media"][0]["Part"][0]["key"]
    return _PARTS[rk]


def search_tracks(q):
    b, t = conn()
    mc = api(b, t, "/hubs/search", query=q, sectionId=STATE["section"], limit=30)
    out = []
    for h in mc.get("Hub", []):
        if h.get("type") == "track":
            for m in h.get("Metadata", []):
                out.append({"rk": str(m["ratingKey"]), "title": m.get("title", ""),
                            "artist": m.get("originalTitle") or m.get("grandparentTitle", ""), "aartist": m.get("grandparentTitle", ""),
                            "album": m.get("parentTitle", "")})
    return out


# ---------------------------------------------------------------- Bibliotheksabfragen (serverseitig, auch fuer sehr grosse Bibliotheken)
LIBX = {"sig": None, "lock": threading.Lock()}
DELETED = []   # geloeschte Wiedergaben [{"rk", "ts"}]: werden beim Abgleich nicht wieder angelegt
try:
    DELETED.extend(json.loads(DEL_FILE.read_text(encoding="utf-8")))
except Exception:
    pass


def _was_deleted(rk, dt):
    for d in DELETED:
        if d["rk"] == rk:
            try:
                if abs((datetime.fromisoformat(d["ts"]) - dt).total_seconds()) <= 180:
                    return True
            except Exception:
                pass
    return False


LIVE = []      # im Manager abgespielte Titel seit dem letzten Verlaufsabgleich (nur im Speicher, damit nichts doppelt gespeichert wird)


def _norm(s):
    s = str(s or "")
    if s.isascii():
        return s.casefold()
    s = unicodedata.normalize("NFKD", s).casefold()
    return "".join(c for c in s if not unicodedata.combining(c))


def _lc(s):
    return str(s if s is not None else "").strip().lower()


def _digits(ts):
    d = re.sub(r"\D", "", str(ts or ""))[:14]
    return int(d) if d else 0


def live_play(rk, dur, force=False):
    """Gezaehlte Wiedergabe sofort in Statistik und Bibliothek einrechnen (Plex selbst hat sie schon; beim naechsten Verlaufsabgleich ersetzt Plex diese Zeile)."""
    ix = ensure_index()
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {t["rk"]: i for i, t in enumerate(ix["lib"])}
        i = rki.get(rk)
        if i is None:
            return None
        t = ix["lib"][i]
        now = datetime.now().replace(microsecond=0)
        for r0 in ([] if force else list(STATE["rows"][-200:]) + LIVE):      # derselbe Titel zaehlt innerhalb von 60 s nur einmal
            if r0.get("rk") == rk and abs((datetime.fromisoformat(r0["ts"]) - now).total_seconds()) <= 60:
                return None
        ts = now.isoformat()
        user = STATE["rows"][-1].get("user", "") if STATE["rows"] else ""
        row = {"ts": ts, "artist": t["artist"], "album": t["album"], "track": t["title"], "year": t.get("year"),
               "genres": t.get("genres") or [], "user": user, "rk": rk, "dur": t.get("dur") or dur}
        LIVE.append(row)
        ix["PLY"][i] += 1; ix["LST"][i] = ts; ix["LSN"][i] = _digits(ts)
        old_sig = ix["sig"]
        ix["sig"] = (id(STATE["lib"]), len(STATE["lib"]), id(STATE["rows"]), len(STATE["rows"]), len(LIVE))
        ix["rki_sig"] = ix["sig"]
        # Die teuren Zwischenspeicher (Zeitstempel je Titel, Titelgruppen) nicht verwerfen, sondern um diese eine Wiedergabe ergaenzen: so bleibt die Startseite nach jedem neuen Titel schnell
        # (ohne das wurden sie bei sehr grossen Bibliotheken nach jedem Titelstart mehrere Sekunden lang neu berechnet). Kopie beim Schreiben, damit parallel lesende Anfragen nichts davon merken.
        try:
            if ix.get("tsd") is not None and ix.get("tsd_sig") == old_sig:
                d = ix["tsd"]
                was = i in d
                if was:
                    d[i] = d[i] | {ts}      # vorhandener Schluessel: die Groesse des Dicts aendert sich nicht
                else:
                    d = dict(d); d[i] = {ts}; ix["tsd"] = d
                ix["tsd_sig"] = ix["sig"]
                if ix.get("clu") is not None and ix.get("clu_sig") == old_sig:
                    if was:
                        ix["clu_sig"] = ix["sig"]      # derselbe Titel war schon gespielt: die Gruppen bleiben gleich
                    elif _clu_add(ix, i, d):
                        ix["clu_sig"] = ix["sig"]      # erster Play dieses Titels: nur die Gruppen mit gleichem Titelschluessel werden neu gebildet; scheitert etwas, bleibt der Stand veraltet und alles wird wie bisher komplett neu berechnet
        except Exception:
            pass
        ix["fcache"] = None
        return {"row": row, "alb": t.get("alb"), "art": t.get("art")}


def _clu_add(ix, i, d):
    """Titel i wurde zum ersten Mal gespielt (d: neue Zeitstempel je Titel, enthaelt i). Die Titelgruppen (_clusters) zerfallen vollstaendig nach dem Titelschluessel (_tkey: Titel ohne feat.-Zusatz):
    gleicher Artist+Titel, Dauer-/Jahresvergleich und die Zusatzregel A & B <-> A feat. B verbinden nur Titel mit gleichem Schluessel. Deshalb genuegt es, alle gespielten Titel mit dem Schluessel von i
    neu zu gruppieren und nur die betroffenen Gruppen zu ersetzen; das Ergebnis ist dasselbe wie bei der Neuberechnung ueber alle Titel (bis auf die Reihenfolge der Gruppen in der Liste).
    Laeuft unter der Sperre von live_play, deshalb nur bereits vorhandene Zwischenspeicher nutzen. Gibt False zurueck, wenn etwas nicht passt (dann wird wie bisher komplett neu berechnet)."""
    pi = ix.get("pidx")
    bt = pi.get("bytitle") if pi else None
    if bt is None:
        return False
    lib, cls, cmap = ix["lib"], ix["clu"], ix["clmap"]
    S = [j for j in bt.get(_tkey(lib[i]["title"]), ()) if j in d]
    if i not in S:
        return False
    old = set()
    for j in S:
        if j != i:
            k = cmap.get(j)
            if k is None:
                return False
            old.add(k)
    if {m for k in old for m in cls[k]} != set(S) - {i}:
        return False      # die alten Gruppen liegen nicht vollstaendig im Schluessel: Sicherheitsabbruch
    new = _clusters(ix, S)
    if {m for c in new for m in c} != set(S):
        return False
    cls2, cm2 = list(cls), dict(cmap)      # Kopie beim Schreiben, damit parallel lesende Anfragen nichts davon merken
    free = sorted(old)
    for c in new:
        if free:
            k = free.pop(0); cls2[k] = c
        else:
            k = len(cls2); cls2.append(c)
        for m in c:
            cm2[m] = k
    for k in sorted(free, reverse=True):      # uebrige freie Plaetze schliessen: letzte Gruppe nachruecken
        last = len(cls2) - 1
        if k != last:
            mv = cls2[last]; cls2[k] = mv
            for m in mv:
                cm2[m] = k
        cls2.pop()
    ix["clu"], ix["clmap"] = cls2, cm2
    return True


def history_refresh(days=None):
    """Neue Wiedergaben (auch aus Plexamp & Co.) automatisch aus Plex holen und in Verlauf, Statistik und Bibliothek einrechnen."""
    b, t = conn()
    key = STATE["section"]
    ix = ensure_index()
    rows = STATE["rows"]
    # 3 Tage Ueberlappung: Plexamp & Co. tragen manche Wiedergaben (z. B. nach Offline-Hoeren) mit aelterem Zeitstempel nach
    since = int(datetime.fromisoformat(rows[-1]["ts"]).timestamp()) - 3 * 86400 if rows else None
    if days:
        since = min(since if since else 10 ** 12, int(time.time()) - int(days) * 86400)
    extra = {"viewedAt>": since} if since else {}
    hist = paged(b, t, "/status/sessions/history/all", lambda m: None, "", librarySectionID=key, sort="viewedAt:desc", **extra)
    if STATE.get("accounts") is None:
        try:
            STATE["accounts"] = {str(a["id"]): a.get("name") or f"Konto {a['id']}" for a in api(b, t, "/accounts").get("Account", [])}
        except Exception:
            STATE["accounts"] = {}
    try:        # was laeuft gerade (auch in Plexamp)? Diese Version ist die, die aufgezeichnet wird
        for m_ in api(b, t, "/status/sessions").get("Metadata", []):
            if m_.get("type") == "track" and m_.get("ratingKey"):
                if _NP_LAST.get("rk") != int(m_["ratingKey"]):
                    _NP_LAST["rk"] = int(m_["ratingKey"]); rewarm_albums()      # anderer Titel laeuft (z. B. in Plexamp)
                NOWPLAY[_tkey(m_.get("title") or "")] = (int(m_["ratingKey"]), time.time())
    except Exception:
        pass

    def _other_version_played(rk, title):
        v = NOWPLAY.get(_tkey(title))
        return bool(v and v[0] != rk and time.time() - v[1] <= 300)
    iso0 = datetime.fromtimestamp(since).isoformat() if since else ""
    known, byrk = set(), {}
    for r in reversed(rows):
        if r["ts"] < iso0:
            break
        known.add((r["ts"], r["artist"], r["album"], r["track"], r["user"]))
        if r.get("rk"):
            byrk.setdefault(r["rk"], []).append(datetime.fromisoformat(r["ts"]))
    # Derselbe Titel auf zwei verknuepften Veroeffentlichungen: Plex traegt beim Zaehlen beide ein; behalten wird nur der zuerst bekannte
    # (bei Vinyl/Klick: der tatsaechlich gezaehlte). Schluessel: Titel ohne Zusaetze, Zeitfenster 10 s, anderer ratingKey.
    bytk = {}
    for r in LIVE:
        if r.get("rk"):
            bytk.setdefault(_tkey(r["track"]), []).append((datetime.fromisoformat(r["ts"]), r["rk"]))
    for r in reversed(rows):
        if r["ts"] < iso0:
            break
        if r.get("rk"):
            bytk.setdefault(_tkey(r["track"]), []).append((datetime.fromisoformat(r["ts"]), r["rk"]))

    def _linked_dup(rk, title, dt, dur=0):
        # Plex traegt die verknuepfte Veroeffentlichung je nach Abspielweg (Player, Plexamp, Vinyl) mit unterschiedlichem Zeitstempel ein
        # (z. B. Wiedergabebeginn statt Ende). Derselbe Titel auf einer anderen Veroeffentlichung innerhalb einer Titellaenge gilt daher als Doppel.
        win = min(600, max(120, (dur or 0) / 1000 + 60))
        for d2, rk2 in bytk.get(_tkey(title), ()):
            if rk2 != rk and abs((dt - d2).total_seconds()) <= win:
                return True
        return False
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
        new = []
        for h in hist:
            if h.get("type") != "track" or not h.get("viewedAt") or not h.get("ratingKey"):
                continue
            if since and int(h["viewedAt"]) < since:
                continue
            rk = int(h["ratingKey"])
            i = rki.get(rk)
            lt = ix["lib"][i] if i is not None else {}
            r = {"ts": datetime.fromtimestamp(int(h["viewedAt"])).isoformat(),
                 "artist": h.get("grandparentTitle") or "Unknown", "album": h.get("parentTitle") or "Unknown",
                 "track": h.get("title") or "Unknown", "year": lt.get("year"), "genres": lt.get("genres") or [],
                 "user": STATE["accounts"].get(str(h.get("accountID")), str(h.get("accountID", ""))), "rk": rk, "dur": lt.get("dur") or 0}
            k = (r["ts"], r["artist"], r["album"], r["track"], r["user"])
            if k in known or _was_deleted(rk, datetime.fromisoformat(r["ts"])):
                continue
            known.add(k)
            matched = None
            for lv in LIVE:           # vorlaeufige Manager-Zeile derselben Wiedergabe ersetzen
                if lv["rk"] == rk and abs((datetime.fromisoformat(lv["ts"]) - datetime.fromisoformat(r["ts"])).total_seconds()) <= 120:
                    matched = lv; break
            dtr = datetime.fromisoformat(r["ts"])
            if matched is None and any(abs((dtr - o2).total_seconds()) <= 60 for o2 in byrk.get(rk, [])):
                continue          # derselbe Titel zaehlt innerhalb von 60 s nur einmal
            if matched is None and _other_version_played(rk, r["track"]):
                continue          # verknuepfte Version: aufgezeichnet wird die tatsaechlich abgespielte Version
            if matched is None and _linked_dup(rk, r["track"], dtr, r.get("dur")):
                continue          # Doppeleintrag der verknuepften Veroeffentlichung
            byrk.setdefault(rk, []).append(dtr)
            bytk.setdefault(_tkey(r["track"]), []).append((dtr, rk))
            if matched is not None:
                LIVE.remove(matched)
            elif i is not None:
                ix["PLY"][i] += 1
                if r["ts"] > ix["LST"][i]:
                    ix["LST"][i] = r["ts"]; ix["LSN"][i] = _digits(r["ts"])
            new.append({"row": r, "alb": lt.get("alb"), "art": lt.get("art"), "matched": matched is not None})
        # Zweiter Weg: "zuletzt gespielt" direkt an den Titeln. Plex fuehrt per /:/scrobble gezaehlte Wiedergaben manchmal nur dort,
        # nicht im Verlauf. Jeder Titel ohne passende Wiedergabe (+-3 min) im Verlauf bekommt eine Zeile fuer seine letzte Wiedergabe.
        try:
            near = {}
            for r in reversed(rows):
                if r["ts"] < iso0:
                    break
                if r.get("rk"):
                    near.setdefault(r["rk"], []).append(datetime.fromisoformat(r["ts"]))
            for x in new:
                near.setdefault(x["row"]["rk"], []).append(datetime.fromisoformat(x["row"]["ts"]))
            user0 = rows[-1].get("user", "") if rows else ""
            mc = api(b, t, f"/library/sections/{key}/all", type=10, sort="lastViewedAt:desc",
                     **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 1000 if days else 300})
            for g in mc.get("Metadata", []):
                lv = g.get("lastViewedAt")
                if not lv:
                    continue
                if since and int(lv) < since:
                    break
                rk = int(g["ratingKey"])
                dt = datetime.fromtimestamp(int(lv))
                if any(abs((dt - o2).total_seconds()) <= 180 for o2 in near.get(rk, [])) or _was_deleted(rk, dt):
                    continue
                if _other_version_played(rk, g.get("title") or "") or _linked_dup(rk, g.get("title") or "", dt, g.get("duration")):
                    continue
                i = rki.get(rk)
                lt = ix["lib"][i] if i is not None else {}
                r = {"ts": dt.isoformat(), "artist": g.get("grandparentTitle") or lt.get("artist") or "Unknown",
                     "album": g.get("parentTitle") or lt.get("album") or "Unknown", "track": g.get("title") or "Unknown",
                     "year": lt.get("year"), "genres": lt.get("genres") or [], "user": user0, "rk": rk, "dur": lt.get("dur") or 0}
                matched = None
                for lv2 in LIVE:
                    if lv2["rk"] == rk and abs((datetime.fromisoformat(lv2["ts"]) - dt).total_seconds()) <= 180:
                        matched = lv2; break
                if matched is not None:
                    LIVE.remove(matched)
                elif i is not None:
                    ix["PLY"][i] += 1
                    if r["ts"] > ix["LST"][i]:
                        ix["LST"][i] = r["ts"]; ix["LSN"][i] = _digits(r["ts"])
                near.setdefault(rk, []).append(dt)
                bytk.setdefault(_tkey(r["track"]), []).append((dt, rk))      # sonst wuerde die verknuepfte Version desselben Durchlaufs als zweiter Play zaehlen
                new.append({"row": r, "alb": lt.get("alb"), "art": lt.get("art"), "matched": matched is not None})
        except Exception:
            pass
        if new:
            rows.extend(x["row"] for x in new)
            rows.sort(key=lambda r: r["ts"])
            ix["fcache"] = None
            snapshot = list(rows)
        ix["sig"] = (id(STATE["lib"]), len(STATE["lib"]), id(rows), len(rows), len(LIVE))
        ix["rki_sig"] = ix["sig"]
    if new:
        def _save():     # Speichern ausserhalb der Sperre und im Hintergrund, damit Abfragen nicht warten
            try:
                OUT_JSON.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
            except Exception:
                pass
        threading.Thread(target=_save, daemon=True).start()
    return new


def bg_busy():
    """Laeuft im Programm gerade ein Hintergrundvorgang (Aktualisierung aus Plex, Plays-Uebertragung, Bild-/Bewertungsabgleich)?"""
    return bool(LUPD.get("busy") or FJOB.get("busy") or RP.get("busy"))      # nur Vorgaenge, die der Nutzer angestossen hat; stille automatische Abfragen (Bewertungen, Bildabgleich) gehoeren nicht dazu


LUPD = {"busy": False, "msg": "", "err": None, "res": None}


def _scan_running(b, t, key):
    """Laeuft in Plex gerade ein Bibliotheks-Scan? (Abschnitts-Attribut 'refreshing' bzw. Aktivitaetenliste)"""
    try:
        for d in api(b, t, "/library/sections").get("Directory", []):
            if str(d.get("key")) == str(key) and str(d.get("refreshing", "0")).lower() in ("1", "true"):
                return True
    except Exception:
        pass
    try:
        for a in api(b, t, "/activities").get("Activity", []):
            ty = str(a.get("type") or "")
            if ty.startswith("library.update") or ty.startswith("library.refresh"):
                return True
    except Exception:
        pass
    return False


def library_update():
    """Plex-Scan anstossen, auf dessen Ende warten und danach neue Titel/Alben/Kuenstler*innen in die Bibliothek der App einlesen."""
    if LUPD["busy"]:
        return False
    LUPD.update(busy=True, msg="Starte Plex-Scan …", err=None, res=None)

    def work():
        try:
            b, t = conn()
            key = STATE["section"]
            warn = ""
            try:
                api(b, t, f"/library/sections/{key}/refresh")
                time.sleep(2)
                LUPD["msg"] = "Plex is reading the media data …"
                idle, t0 = 0, time.time()
                while time.time() - t0 < 1500:
                    idle = 0 if _scan_running(b, t, key) else idle + 1
                    if idle >= 2:
                        break
                    time.sleep(3)
            except Exception as e:
                warn = f" (Plex scan could not be started: {e})"
            LUPD["msg"] = "Reading new tracks from Plex …"
            cache = load_json(OUT_LIB)
            if not isinstance(cache, dict):
                cache = None
            old_n, old_alb = len(STATE["lib"]), len({(x["album"], x["artist"]) for x in STATE["lib"]})
            # Wiedergaben werden hier nicht gelesen (since = jetzt); das uebernimmt anschliessend der normale Verlaufsabgleich
            _rows, lib, newcache, n_new, inc = export(b, t, key, lambda m: LUPD.update(msg=m), since=int(time.time()), cache=cache)
            OUT_LIB.write_text(json.dumps(newcache, ensure_ascii=False), encoding="utf-8")
            set_thumbs(newcache["albums"], newcache.get("athumb"))
            STATE["lib"] = lib
            RAT["ts"] = 0
            try:
                ratings_refresh()
            except Exception:
                pass
            threading.Thread(target=warm_caches, daemon=True).start()
            LUPD["res"] = {"tracks": len(lib) - old_n, "albums": max(0, len({(x["album"], x["artist"]) for x in lib}) - old_alb), "total": len(lib),
                           "inc": inc, "warn": warn}
        except Exception as e:
            LUPD["err"] = str(e)
        finally:
            LUPD["busy"] = False
    threading.Thread(target=work, daemon=True).start()
    return True


def track_history(rk):
    """Abspielverlauf eines Titels: Plex-Verlauf (mit Eintrags-ID, loeschbar) plus Wiedergaben, die nur lokal bekannt sind."""
    b, t = conn()
    if STATE.get("accounts") is None:
        try:
            STATE["accounts"] = {str(a["id"]): a.get("name") or f"Konto {a['id']}" for a in api(b, t, "/accounts").get("Account", [])}
        except Exception:
            STATE["accounts"] = {}
    out = []
    try:
        mc = api(b, t, "/status/sessions/history/all", metadataItemID=rk, sort="viewedAt:desc",
                 **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 500})
        for h in mc.get("Metadata", []):
            if int(h.get("ratingKey") or 0) != rk or not h.get("viewedAt"):
                continue
            out.append({"key": h.get("historyKey") or h.get("key"), "ts": datetime.fromtimestamp(int(h["viewedAt"])).isoformat(),
                        "user": STATE["accounts"].get(str(h.get("accountID")), str(h.get("accountID", "")))})
    except Exception as e:
        raise RuntimeError(f"Plex history could not be read: {e}")
    have = [datetime.fromisoformat(x["ts"]) for x in out]
    for r in list(STATE["rows"]) + LIVE:
        if r.get("rk") == rk:
            dt = datetime.fromisoformat(r["ts"])
            if not any(abs((dt - o2).total_seconds()) <= 180 for o2 in have):
                out.append({"key": None, "ts": r["ts"], "user": r.get("user", ""), "local": True}); have.append(dt)
    out.sort(key=lambda x: x["ts"], reverse=True)
    return out


def verlauf_list(body):
    """Abspielverlauf, neueste zuerst; optional Textfilter (Titel, Artist, Album, Nutzer)."""
    off = max(0, int(body.get("offset") or 0)); lim = min(500, max(1, int(body.get("limit") or 100)))
    q = (body.get("q") or "").strip().lower()
    d0 = (body.get("from") or "")[:10]; d1 = (body.get("to") or "")[:10]
    ix = ensure_index()
    rows = STATE["rows"]
    allr = list(rows) + sorted(LIVE, key=lambda r: r["ts"])
    if any(allr[i]["ts"] > allr[i + 1]["ts"] for i in range(max(0, len(rows) - 3), len(allr) - 1)):
        allr.sort(key=lambda r: r["ts"])
    tsd = _all_tsd(ix)       # Nummer des Plays: wie in der Statistik (Titelgruppen, gleiche Zeitpunkte zaehlen einmal), nur berechnet, nicht gespeichert
    if ix.get("clu_sig") != ix["sig"] or ix.get("clu") is None:
        cls0 = _clusters(ix, tsd)
        ix["clu"], ix["clmap"], ix["clu_sig"] = cls0, {i0: k0 for k0, m0 in enumerate(cls0) for i0 in m0}, ix["sig"]
    cls, cmap = ix["clu"], ix["clmap"]
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
        out, n, more = [], 0, False
        nrc = {}
        for j in range(len(allr) - 1, -1, -1):
            r = allr[j]
            i = rki.get(r.get("rk"))
            lt = ix["lib"][i] if i is not None else {}
            art = lt.get("tartist") or r["artist"]
            if (d0 and r["ts"][:10] < d0) or (d1 and r["ts"][:10] > d1):
                continue
            if q and q not in f"{r['track']} {art} {r['artist']} {r['album']} {r.get('user') or ''}".lower():
                continue
            n += 1
            if n <= off:
                continue
            if len(out) >= lim:
                more = True
                break
            o = r.get("o") or {}
            nr, k = None, cmap.get(i) if i is not None else None
            if k is not None:
                if k not in nrc:
                    nrc[k] = sorted(set().union(*(tsd.get(m, ()) for m in cls[k])))
                st = nrc[k]; p0 = bisect.bisect_left(st, r["ts"])
                if p0 < len(st) and st[p0] == r["ts"]:
                    nr = p0 + 1
            out.append({"nr": nr, "cl": k, "ts": r["ts"], "artist": art, "album": r["album"], "track": r["track"], "user": r.get("user") or "",
                        "rk": r.get("rk"), "ork": o.get("rk") or r.get("rk"), "alb": lt.get("alb"), "gone": bool(r.get("rk")) and i is None})
    return {"items": out, "more": more, "total": None if (q or d0 or d1) else len(allr)}


def verlauf_delete(rk, ork, ts):
    """Eine Wiedergabe aus dem Verlauf loeschen: Plex-Eintrag (falls auffindbar) und Manager."""
    key, dt = None, datetime.fromisoformat(ts)
    try:
        best = None
        for p in track_history(int(ork or rk)):
            if not p.get("key"):
                continue
            d = abs((datetime.fromisoformat(p["ts"]) - dt).total_seconds())
            if d <= 180 and (best is None or d < best[0]):
                best = (d, p["key"])
        key = best[1] if best else None
    except Exception:
        key = None
    res = delete_play(int(rk), key, ts)
    res["local_only"] = key is None
    return res


def delete_play(rk, key, ts):
    """Eine Wiedergabe loeschen: in Plex (falls Verlaufseintrag) und im Manager; wird beim Abgleich nicht wieder angelegt."""
    b, t = conn()
    rk = int(rk)
    dt = datetime.fromisoformat(ts)
    if key:
        m = re.search(r"/status/sessions/history/(\d+)", str(key))
        if not m:
            raise RuntimeError("Unknown history ID")
        api(b, t, f"/status/sessions/history/{m.group(1)}", method="DELETE")
    ix = ensure_index()
    rows = STATE["rows"]
    with LIBX["lock"]:
        best, bd = None, 10 ** 9
        for j in range(len(rows) - 1, -1, -1):
            r = rows[j]
            if r.get("rk") == rk:
                d = abs((datetime.fromisoformat(r["ts"]) - dt).total_seconds())
                if d < bd:
                    best, bd = j, d
                if d == 0:
                    break
        removed = None
        if best is not None and bd <= 180:
            removed = rows.pop(best)
        else:
            for lv in LIVE:
                if lv["rk"] == rk and abs((datetime.fromisoformat(lv["ts"]) - dt).total_seconds()) <= 180:
                    LIVE.remove(lv); removed = lv; break
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
        i = rki.get(rk)
        res = {"ok": True, "ts": removed["ts"] if removed else ts, "alb": None, "art": None, "plays": None, "last": ""}
        if i is not None:
            if removed is not None and ix["PLY"][i] > 0:
                ix["PLY"][i] -= 1
            last = max([r["ts"] for r in list(rows) + LIVE if r.get("rk") == rk] or [""])
            ix["LST"][i] = last; ix["LSN"][i] = _digits(last) if last else 0
            res.update(alb=ix["lib"][i].get("alb"), art=ix["lib"][i].get("art"), plays=ix["PLY"][i], last=last)
        ix["fcache"] = None
        ix["sig"] = (id(STATE["lib"]), len(STATE["lib"]), id(rows), len(rows), len(LIVE)); ix["rki_sig"] = ix["sig"]
        snapshot = list(rows)
    DELETED.append({"rk": rk, "ts": ts})
    try:
        DEL_FILE.write_text(json.dumps(DELETED), encoding="utf-8")
    except Exception:
        pass
    def _save():
        try:
            OUT_JSON.write_text(json.dumps(snapshot, ensure_ascii=False), encoding="utf-8")
        except Exception:
            pass
    threading.Thread(target=_save, daemon=True).start()
    return res


REL_KINDS = ("Album", "EP", "Single", "Mixtape", "DJ Mix", "Remix", "Compilation", "Demo", "Live", "Soundtrack")


def sub_kind(sub):
    """Release-Typ aus dem Plex-Feld „Format“; None, wenn das Feld leer ist. Unbekannte Werte (z. B. Soundtrack) gelten als Album."""
    s = (sub or "").strip().lower()
    if not s:
        return None
    if s == "single" or "single" in s:
        return "Single"
    if s == "ep":
        return "EP"
    if "mixtape" in s or s == "street":
        return "Mixtape"
    if re.sub(r"[\s_-]+", "", s) in ("djmix", "djmixes"):
        return "DJ Mix"
    if "remix" in s:
        return "Remix"
    if s in ("demo", "demos"):
        return "Demo"
    if "soundtrack" in s:
        return "Soundtrack"
    if s in ("compilation", "compilations"):
        return "Compilation"
    if s in ("live", "live album", "livealbum", "live-album"):
        return "Live"
    return "Album"


def count_kind(n):
    """Regel 3 (nur ohne Plex-Angabe): 1-2 Titel Single, 3-8 EP, ab 9 Album."""
    return "Single" if n <= 2 else "EP" if n <= 8 else "Album"


def rel_key(artist, album, year):
    return f"{_norm(artist)}\x01{_norm(album)}\x01{year or ''}"


def relman_load():
    try:
        d = json.loads(PREFS.read_text(encoding="utf-8"))
        r = d.get("reltype") if isinstance(d, dict) else None
    except Exception:
        r = None
    return r if isinstance(r, dict) else {}


# ---------------------------------------------------------------- Albumtyp nach Plex schreiben (Format / Subformat des Albums; die Musikdateien bleiben unberuehrt)
REL_PLEX = {"Album": ("Album", None), "EP": ("EP", None), "Single": ("Single", None), "Live": ("Album", "Live"), "Compilation": ("Album", "Compilation"),
            "Remix": ("Album", "Remix"), "Soundtrack": ("Album", "Soundtrack"), "Demo": ("Album", "Demo"), "Mixtape": ("Album", "Mixtape/Street"), "DJ Mix": ("Album", "DJ Mix")}
PUSH_INTERVAL = 120      # Voreinstellung (Empfehlung: Plex braucht je Album Zeit): Sekunden zwischen zwei Albumtypen (im Fenster des Knopfs einstellbar, PUSH_MIN bis PUSH_MAX; Plex wird hoechstens mit einem Album je Pause belastet)
PUSH_MIN, PUSH_MAX = 1, 600
PUSH_SLEEP = time.sleep      # austauschbar (Tests)
RP = {"busy": False, "done": 0, "total": 0, "ok": 0, "fail": 0, "err": "", "interval": PUSH_INTERVAL, "fails": []}
RP_DIAG_FILE = "albumtyp_plex_diagnose.json"
RP_DIAG_MAX = 300
_DIAG_LOCK = threading.Lock()


def _diag_add(entry):
    """Eintrag in die Diagnosedatei (bleibt ueber Sitzungen erhalten; auch Abbrueche mit der Antwort von Plex)."""
    entry = dict(entry); entry["zeit"] = datetime.now().isoformat(timespec="seconds")
    with _DIAG_LOCK:
        try:
            old = json.loads((DATA / RP_DIAG_FILE).read_text(encoding="utf-8"))
            old = old if isinstance(old, list) else []
        except Exception:
            old = []
        old.append(entry)
        try:
            (DATA / RP_DIAG_FILE).write_text(json.dumps(old[-RP_DIAG_MAX:], ensure_ascii=False, indent=1), encoding="utf-8")
        except Exception:
            pass


def _tagnorm(x):
    """Plex-Werte vergleichen ohne Gross-/Kleinschreibung, Leerzeichen und Bindestriche („DJ Mix“ = „dj-mix“)."""
    return re.sub(r"[^a-z0-9]+", "", _lc(x or ""))
_PUSH_LOCK = threading.Lock()


def _push_clamp(v):
    try:
        v = float(v)
        if v != v:
            return None
    except (TypeError, ValueError):
        return None
    return int(max(PUSH_MIN, min(PUSH_MAX, round(v))))


def push_interval():
    """Eingestellte Pause zwischen zwei Alben (zuletzt benutzter Wert, sonst die Voreinstellung)."""
    v = _push_clamp(_prefs_read().get("relpush_interval"))
    return PUSH_INTERVAL if (not v or v == 20) else v     # 20 s war die alte Voreinstellung: ein darauf gespeicherter Wert wird auf die neue Empfehlung angehoben


def _pushlog_set(alb, val):
    """Interne Sicherung: vor dem Senden wird das Album als \"gesendet\" vermerkt und erst nach der bestaetigten Uebernahme in Plex wieder ausgetragen. Nach einem Abbruch
    (Absturz, Fenster geschlossen, Netzfehler) stehen nur Alben darin, deren Uebernahme nicht bestaetigt ist; sie werden beim naechsten Start zuerst erneut uebertragen. Wird nicht angezeigt."""
    with _PUSH_LOCK:
        d = _prefs_read()
        lg = d.get("reltype_pushlog") if isinstance(d.get("reltype_pushlog"), dict) else {}
        if val is None:
            lg.pop(str(alb), None)
        else:
            lg[str(alb)] = val
        d["reltype_pushlog"] = lg
        _prefs_write(d)


def _pushlog_read():
    lg = _prefs_read().get("reltype_pushlog")
    return lg if isinstance(lg, dict) else {}


def _pushed_read():
    p = _prefs_read().get("reltype_pushed")
    return p if isinstance(p, dict) else {}


def _pushed_write(upd):
    """upd: {Album-ID: Typ oder None (= Eintrag loeschen)}; unter Sperre, damit sich Einzel- und Sammelabgleich nicht in die Quere kommen."""
    with _PUSH_LOCK:
        d = _prefs_read()
        p = d.get("reltype_pushed") if isinstance(d.get("reltype_pushed"), dict) else {}
        for k, v in upd.items():
            if v is None:
                p.pop(str(k), None)
            else:
                p[str(k)] = v
        d["reltype_pushed"] = p
        _prefs_write(d)


def _tag_name(sec, flt, want):
    """Schreibweise eines Format-/Subformat-Werts so, wie Plex sie in dieser Bibliothek schon fuehrt (Gross-/Kleinschreibung); sonst der Standardname."""
    if not want:
        return want
    b, t = conn()
    try:
        titles = _ttl(("fmt", sec, flt), 600, lambda: [d.get("title") for d in api(b, t, f"/library/sections/{sec}/{flt}").get("Directory", []) if d.get("title")])
    except Exception:
        titles = []
    w = _lc(want)
    for x in titles:
        if _lc(x) == w:
            return x
    if "mixtape" in w:
        for x in titles:
            if "mixtape" in _lc(x):
                return x
    return want


def plex_push_type(alb, kind):
    """Typ eines Albums als Format (Album/EP/Single) und Subformat (Live, Compilation ...) in Plex setzen und die Felder sperren, damit ein Metadaten-Refresh sie nicht zurueckschreibt.
    Danach wird zur Kontrolle gelesen, was Plex gespeichert hat. Gibt (ok, Meldung) zurueck."""
    b, t = conn()
    sec = STATE["section"]
    fmt, sub = REL_PLEX[kind]
    fmt, sub = _tag_name(sec, "format", fmt), _tag_name(sec, "subformat", sub)
    alb = int(alb)
    rd = lambda: (api(b, t, f"/library/metadata/{alb}").get("Metadata") or [{}])[0]
    m = rd()
    cf, cs = [x.get("tag") for x in (m.get("Format") or []) if x.get("tag")], [x.get("tag") for x in (m.get("Subformat") or []) if x.get("tag")]
    params = {"type": 9, "id": alb, "format.locked": 1, "subformat.locked": 1}
    low = lambda l: [_tagnorm(x) for x in l]
    gone_f = [x for x in cf if _tagnorm(x) != _tagnorm(fmt)]
    if gone_f:
        params["format[].tag.tag-"] = ",".join(gone_f)
    if _tagnorm(fmt) not in low(cf):
        params["format[0].tag.tag"] = fmt
    gone_s = [x for x in cs if not sub or _tagnorm(x) != _tagnorm(sub)]
    if gone_s:
        params["subformat[].tag.tag-"] = ",".join(gone_s)
    if sub and _tagnorm(sub) not in low(cs):
        params["subformat[0].tag.tag"] = sub
    t0 = time.time()
    api(b, t, f"/library/sections/{sec}/all", method="PUT", **params)

    def check():
        m2 = rd()
        nf, ns = [x.get("tag") for x in (m2.get("Format") or []) if x.get("tag")], [x.get("tag") for x in (m2.get("Subformat") or []) if x.get("tag")]
        return nf, ns, set(low(nf)) == {_tagnorm(fmt)} and set(low(ns)) == ({_tagnorm(sub)} if sub else set())
    nf, ns, ok = check()
    if not ok:
        PUSH_SLEEP(1.5)       # Plex uebernimmt die Aenderung mitunter einen Moment spaeter: noch einmal lesen
        nf, ns, ok = check()
    msg = "" if ok else f"Plex then reports format “{', '.join(nf) or '–'}” and subformat “{', '.join(ns) or '–'}” (expected: {fmt}{' + ' + sub if sub else ''})"
    _diag_add({"alb": alb, "typ": kind, "vorher": [cf, cs], "gesendet": {k: v for k, v in params.items()}, "danach": [nf, ns], "ok": ok, "dauer_s": round(time.time() - t0, 1)})
    return ok, msg


def rel_push_one(alb, kind):
    """Einzelner Albumtyp nach Plex; merkt sich bei Erfolg, dass der Stand uebertragen ist. Fehler werden als Meldung zurueckgegeben, nie geworfen."""
    _pushlog_set(alb, {"typ": kind, "phase": "gesendet", "ts": int(time.time())})
    t00 = time.time()
    try:
        if kind is None:
            rel_unlock(alb)
            _pushlog_set(alb, None)
            return {"ok": True, "msg": ""}
        ok, msg = plex_push_type(alb, kind)
    except Exception as e:
        _pushlog_set(alb, {"typ": kind, "phase": "offen", "ts": int(time.time())})
        _diag_add({"alb": alb, "typ": kind, "ok": False, "fehler": f"{type(e).__name__}: {e}"[:300], "dauer_s": round(time.time() - t00, 1)})
        return {"ok": False, "msg": str(e)[:200]}
    if ok:
        _pushed_write({alb: kind})
        _pushlog_set(alb, None)
    else:
        _pushlog_set(alb, {"typ": kind, "phase": "offen", "ts": int(time.time())})
    return {"ok": ok, "msg": msg}


def rel_unlock(alb):
    """Zurueck auf automatisch: Sperre von Format/Subformat in Plex loesen und Plex das Album neu einlesen lassen (dann gilt wieder der Tag aus den Dateien)."""
    b, t = conn()
    api(b, t, f"/library/sections/{STATE['section']}/all", method="PUT", **{"type": 9, "id": int(alb), "format.locked": 0, "subformat.locked": 0})
    try:
        api(b, t, f"/library/metadata/{int(alb)}/refresh", method="PUT")
        time.sleep(2)
    except Exception:
        pass
    _pushed_write({alb: None})


UNLOCK_MARK = "~frei"


def rel_pending():
    """Manuell zugeordnete Alben, deren Typ noch nicht (oder anders) nach Plex uebertragen wurde: [(Album-ID, Typ)];
    dazu zurueck auf automatisch gesetzte Alben, deren Sperre in Plex noch zu loesen ist: (Album-ID, None)."""
    ix = ensure_index()
    pushed = _pushed_read()
    out = []
    man = set()
    for b in range(len(ix["bmeta"])):
        if ix["bsrc"][b] == "man":
            alb = ix["lib"][ix["by_b"][b][0]].get("alb")
            if alb is not None:
                man.add(str(alb))
                if pushed.get(str(alb)) != ix["bkind"][b]:
                    out.append((alb, ix["bkind"][b]))
    for k, v in pushed.items():
        if v == UNLOCK_MARK and k not in man:
            try: out.append((int(k), None))
            except ValueError: pass
    sent = {k for k, v in _pushlog_read().items() if isinstance(v, dict) and v.get("phase") == "gesendet"}
    if sent:                    # unterbrochene Albumtypen (gesendet, aber nicht bestaetigt) zuerst, damit keiner liegen bleibt
        out.sort(key=lambda x: 0 if str(x[0]) in sent else 1)
    return out


def rel_push_status():
    """Stand des Abgleichs plus Zahl der noch nicht uebertragenen manuellen Albumtypen."""
    d = dict(RP)
    d["pending"] = max(0, RP["total"] - RP["done"]) if RP["busy"] else len(rel_pending())
    if not RP["busy"]:
        d["interval"] = push_interval()
    d["default"] = PUSH_INTERVAL
    return d


def rel_push_start(interval=None):
    """Alle noch nicht uebertragenen manuellen Albumtypen im Hintergrund nach Plex schreiben, nur ueber den eigenen Knopf, und gebremst: ein Album je PUSH_INTERVAL Sekunden
    (dauert eine Anfrage laenger, wird entsprechend laenger gewartet). Die Pause stellt der Nutzer im Fenster des Knopfs ein (Voreinstellung 120 s) und wird fuer das naechste Mal gemerkt. Ist bereits alles uebertragen, passiert nichts. Lehnt Plex die ersten drei Aenderungen ab, bricht der Abgleich ab.
    Der Stand wird nach jedem Album gespeichert; ein abgebrochener Abgleich setzt beim naechsten Start dort fort."""
    if RP["busy"]:
        return rel_push_status()
    iv = _push_clamp(interval) or push_interval()
    items = rel_pending()
    RP.update(busy=bool(items), done=0, total=len(items), ok=0, fail=0, err="", interval=iv, fails=[])
    if not items:
        return rel_push_status()
    if interval is not None:
        with _PUSH_LOCK:
            d = _prefs_read(); d["relpush_interval"] = iv; _prefs_write(d)

    def work():
        first_fail = []
        try:
            for n, (alb, kind) in enumerate(items):
                t0 = time.time()
                r = rel_push_one(alb, kind)
                RP["done"] += 1
                if r["ok"]:
                    RP["ok"] += 1
                else:
                    RP["fail"] += 1
                    first_fail.append(r["msg"])
                    RP["fails"] = (RP.get("fails", []) + [f"Album {alb}: {r['msg'] or 'unknown reason'}"])[:5]
                    if RP["ok"] == 0 and RP["fail"] >= 3:
                        RP["err"] = first_fail[0] or "Plex did not accept the change"
                        break
                if n < len(items) - 1:
                    PUSH_SLEEP(max(iv, 3 * (time.time() - t0)))
        except Exception as e:
            RP["err"] = str(e)[:200]
        finally:
            RP["busy"] = False
    threading.Thread(target=work, daemon=True).start()
    return rel_push_status()


def reread_album(alb, index=True):
    """Metadaten (Format, Jahr, Genres, Cover) eines Albums frisch aus Plex lesen und in Bibliothek und Zwischenspeicher uebernehmen."""
    base, token = conn()
    m = (api(base, token, f"/library/metadata/{int(alb)}").get("Metadata") or [{}])[0]
    key = str(int(alb))
    c = load_json(OUT_LIB)
    old = (c.get("albums", {}).get(key) if isinstance(c, dict) else None) or {}
    seen = [g["tag"] for g in (m.get("Format") or []) + (m.get("Subformat") or []) if g.get("tag")]
    if STATE.get("section"):             # zusaetzlich immer ueber die Plex-Filter suchen: die Einzelabfrage liefert Subformate nicht zuverlaessig (ohne die grosse Gruppe „Album“)
        sec = STATE["section"]
        for flt in ("format", "subformat"):
            try:
                fm = {d.get("title"): d.get("key") for d in api(base, token, f"/library/sections/{sec}/{flt}").get("Directory", []) if d.get("title") and d.get("key")}
                for name, fid in fm.items():
                    if name.strip().lower() == "album" or name in seen:
                        continue
                    if any(str(x.get("ratingKey")) == key for x in paged(base, token, f"/library/sections/{sec}/all", lambda *_: None, name, type=9, **{flt: fid})):
                        seen.append(name)
            except Exception:
                pass
    new_sub = pick_format(seen)
    new_sub = new_sub or (old.get("sub") or "")          # nichts gefunden: bekannter Wert bleibt
    new = {"year": m.get("year") or year_of(m.get("originallyAvailableAt")) or old.get("year"), "genres": tags(m) or old.get("genres") or [],
           "thumb": m.get("thumb") or old.get("thumb"), "sub": new_sub}
    if isinstance(c, dict) and isinstance(c.get("albums"), dict):
        c["albums"][key] = new
        OUT_LIB.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
        set_thumbs(c["albums"], c.get("athumb"))
    arts = c.get("artists", {}) if isinstance(c, dict) else {}
    with LIBX["lock"]:
        for x in STATE["lib"]:
            if x.get("alb") == int(alb):
                x["sub"], x["year"] = new["sub"], new["year"]
                x["genres"] = new["genres"] or arts.get(str(x.get("art")), [])
    if index:
        index_update_release(alb=int(alb), meta=True)
    return {"sub": new_sub, "year": new["year"], "seen": seen}


def reread_release(alb):
    """Ein einzelnes Release auffrischen: Plex liest die Metadaten dieses Albums neu ein, danach liest CrateLens nur dieses Release (Album und Titel) neu.
    Der Bibliotheksindex wird nur dann ganz neu aufgebaut, wenn Titel hinzukamen, wegfielen oder umbenannt wurden; sonst wird nur dieses Release im Index angepasst."""
    base, token = conn()
    alb = int(alb)
    try:
        api(base, token, f"/library/metadata/{alb}/refresh", method="PUT")
    except Exception as e:
        raise RuntimeError(f"Plex could not refresh the release: {e}")
    time.sleep(2)
    idle, t0 = 0, time.time()
    while time.time() - t0 < 60:
        idle = 0 if _scan_running(base, token, STATE.get("section")) else idle + 1
        if idle >= 2:
            break
        time.sleep(2)
    res = reread_album(alb, index=False)
    kids = api(base, token, f"/library/metadata/{alb}/children").get("Metadata") or []
    c = load_json(OUT_LIB)
    cached = isinstance(c, dict) and isinstance(c.get("tracks"), dict)
    arts = c.get("artists", {}) if isinstance(c, dict) else {}
    newtr = {}
    for t in kids:
        newtr[str(t["ratingKey"])] = {"title": t.get("title") or "", "artist": t.get("grandparentTitle") or "", "album": t.get("parentTitle") or "",
                                      "prk": str(t.get("parentRatingKey") or alb), "grk": str(t.get("grandparentRatingKey")),
                                      "year": t.get("parentYear") or t.get("year"), "dur": t.get("duration") or 0,
                                      "added": t.get("addedAt") or 0, "disc": t.get("parentIndex") or 1, "ix": t.get("index") or 0,
                                      "tart": (t.get("originalTitle") or "") if (t.get("originalTitle") or "") != (t.get("grandparentTitle") or "") else ""}
    alb_entry = ((c.get("albums") or {}).get(str(alb)) if cached else None) or {"year": res["year"], "genres": [], "sub": res["sub"]}
    built = {x["rk"]: x for x in build_lib(newtr, {str(newtr[k]["prk"]): alb_entry for k in newtr}, arts)}
    renamed = False
    with LIBX["lock"]:
        lib = STATE["lib"]
        olds = {x["rk"]: x for x in lib if x.get("alb") == alb}
        added = [rk for rk in built if rk not in olds]
        removed = {rk for rk in olds if rk not in built}
        for rk, x in olds.items():
            n = built.get(rk)
            if n is None:
                continue
            if any(x.get(f) != n.get(f) for f in ("title", "artist", "album", "tartist", "disc", "ix")):
                renamed = True
            x.update({f: n[f] for f in ("title", "artist", "album", "tartist", "disc", "ix", "dur", "added", "year", "genres", "sub", "alb", "art")})
        if added or removed:
            STATE["lib"] = [x for x in lib if not (x.get("alb") == alb and x["rk"] in removed)] + [built[rk] for rk in added]
        if added or removed or renamed:
            LIBX["sig"] = None
    if cached:
        for rk in removed:
            c["tracks"].pop(str(rk), None)
        c["tracks"].update(newtr)
        OUT_LIB.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
    RAT["ts"] = 0
    full = bool(added or removed or renamed)
    if not full:
        index_update_release(alb=alb, meta=True)
    return {"sub": res["sub"], "year": res["year"], "seen": res["seen"], "tracks": len(newtr), "added": len(added), "removed": len(removed), "full": full}


def artdupes_list():
    """Artist-Duplikate: Artists in Plex, deren Name im Artist-Tag exakt uebereinstimmt (mehrere Eintraege mit gleichem Titel). Bereits ignorierte Treffer
    bleiben ausgeblendet, solange kein weiterer Eintrag mit diesem Namen hinzukommt."""
    b, t = conn(); key = STATE.get("section")
    if not key:
        raise RuntimeError("No music library selected.")
    arts = paged(b, t, f"/library/sections/{key}/all", lambda m: None, "Artists", type=8)
    groups = {}
    for a in arts:
        nm = a.get("title") or ""
        if nm:
            groups.setdefault(nm, []).append(a)
    ign = _prefs_read().get("artdupes_ign")
    ign = ign if isinstance(ign, dict) else {}
    ix = ensure_index()
    plays, ntr = {}, {}
    for i, x in enumerate(ix["lib"]):
        if x.get("art") is not None:
            plays[x["art"]] = plays.get(x["art"], 0) + ix["PLY"][i]
            ntr[x["art"]] = ntr.get(x["art"], 0) + 1
    out, hidden = [], []
    for nm, lst in sorted(groups.items(), key=lambda kv: _lc(kv[0])):
        if len(lst) < 2:
            continue
        rks = sorted(int(a["ratingKey"]) for a in lst)
        ent = {"name": nm, "rks": rks}
        if nm in ign and not (set(rks) - set(int(x) for x in ign[nm])):
            hidden.append(ent)
            continue
        ent["artists"] = []
        for a in sorted(lst, key=lambda a: int(a["ratingKey"])):
            rk = int(a["ratingKey"])
            albs = {}
            try:      # alle Titel des Artists live lesen: so sind auch Singles/EPs dabei (die Alben-Abfrage von Plex liefert sie teils nicht mit)
                leaves = paged(b, t, f"/library/metadata/{rk}/allLeaves", lambda m: None, "tracks")
            except Exception:
                leaves = []
            for x in leaves:
                pk = x.get("parentRatingKey")
                if pk is not None and int(pk) not in albs:
                    albs[int(pk)] = {"alb": int(pk), "title": x.get("parentTitle") or "", "year": x.get("parentYear") or x.get("year") or 0}
            try:
                for k in api(b, t, f"/library/metadata/{rk}/children").get("Metadata") or []:
                    albs.setdefault(int(k["ratingKey"]), {"alb": int(k["ratingKey"]), "title": k.get("title") or "", "year": k.get("year") or 0})
            except Exception:
                pass
            ent["artists"].append({"rk": rk, "tracks": len(leaves) or ntr.get(rk, 0), "plays": plays.get(rk, 0), "added": a.get("addedAt") or 0,
                                   "albums": sorted(albs.values(), key=lambda v: (v["year"] or 9999, _lc(v["title"])))})
        out.append(ent)
    return {"groups": out, "ignored": hidden}


def artdupes_ignore(body, on=True):
    nm = str(body.get("name") or "")
    if not nm:
        raise ValueError("Artist missing")
    d = _prefs_read()
    ign = d.get("artdupes_ign") if isinstance(d.get("artdupes_ign"), dict) else {}
    if on:
        ign[nm] = sorted({int(x) for x in (body.get("rks") or [])})
    else:
        ign.pop(nm, None)
    d["artdupes_ign"] = ign
    _prefs_write(d)
    return {"ok": True}


def artdupes_merge(body):
    """Mehrere Artist-Eintraege mit gleichem Namen in Plex zu einem zusammenfuehren (Plex: PUT /library/metadata/<bleibt>/merge?ids=...).
    Danach werden die Titel dieses Artists neu aus Plex gelesen und Bibliothek, Zwischenspeicher und Index angepasst."""
    nm = str(body.get("name") or "")
    keep = int(body.get("keep"))
    others = sorted({int(x) for x in (body.get("others") or [])} - {keep})
    if not nm or not others:
        raise ValueError("Angaben unvollstaendig")
    b, t = conn()
    for rk in [keep] + others:      # Sicherheitsnetz: nur Eintraege mit exakt dem gleichen Namen zusammenfuehren
        m = (api(b, t, f"/library/metadata/{rk}").get("Metadata") or [{}])[0]
        if (m.get("title") or "") != nm:
            raise RuntimeError(f"Entry {rk} is no longer called “{nm}” in Plex; please reload the list.")
    api(b, t, f"/library/metadata/{keep}/merge", method="PUT", ids=",".join(str(x) for x in others))
    time.sleep(1)
    allrk = {keep, *others}
    leaves = paged(b, t, f"/library/metadata/{keep}/allLeaves", lambda m: None, "tracks")
    newtr = {}
    for x in leaves:
        newtr[str(x["ratingKey"])] = {"title": x.get("title") or "", "artist": x.get("grandparentTitle") or "", "album": x.get("parentTitle") or "",
                                      "prk": str(x.get("parentRatingKey")), "grk": str(x.get("grandparentRatingKey") or keep),
                                      "year": x.get("parentYear") or x.get("year"), "dur": x.get("duration") or 0,
                                      "added": x.get("addedAt") or 0, "disc": x.get("parentIndex") or 1, "ix": x.get("index") or 0,
                                      "tart": (x.get("originalTitle") or "") if (x.get("originalTitle") or "") != (x.get("grandparentTitle") or "") else ""}
    c = load_json(OUT_LIB)
    cached = isinstance(c, dict) and isinstance(c.get("tracks"), dict)
    calb = (c.get("albums") or {}) if cached else {}
    arts = c.get("artists", {}) if isinstance(c, dict) else {}
    for prk in {v["prk"] for v in newtr.values()}:      # Alben, die es im Zwischenspeicher noch nicht gibt (zusammengefuehrte Alben)
        if prk not in calb and prk.isdigit():
            try:
                reread_album(int(prk), index=False)
            except Exception:
                pass
    c = load_json(OUT_LIB)
    calb = (c.get("albums") or {}) if isinstance(c, dict) and isinstance(c.get("albums"), dict) else {}
    built = build_lib(newtr, {k: calb.get(k) or {} for k in {v["prk"] for v in newtr.values()}}, arts)
    with LIBX["lock"]:
        lib = STATE["lib"]
        STATE["lib"] = [x for x in lib if x.get("art") not in allrk] + built
        LIBX["sig"] = None
    if cached:
        for rk in [k for k, v in c["tracks"].items() if str(v.get("grk")) in {str(x) for x in allrk}]:
            c["tracks"].pop(rk, None)
        c["tracks"].update(newtr)
        for o in others:
            if isinstance(c.get("artists"), dict):
                c["artists"].pop(str(o), None)
        OUT_LIB.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
    d = _prefs_read()      # Ignorier-Eintrag zu diesem Namen entfaellt
    ign = d.get("artdupes_ign")
    if isinstance(ign, dict) and nm in ign:
        ign.pop(nm, None); d["artdupes_ign"] = ign; _prefs_write(d)
    RAT["ts"] = 0
    return {"ok": True, "tracks": len(newtr), "albums": len({v["prk"] for v in newtr.values()})}



def album_type(sub, n, man):
    """Reihenfolge: 1. manuell, 2. Plex-Format (Feld bzw. Filter), 3. Titelanzahl. Gibt (Typ, Quelle) zurueck."""
    if man in REL_KINDS:
        return man, "man"
    k = sub_kind(sub)
    if k:
        return k, "tag"
    return count_kind(n), "est"


def _rel_manfk(man):
    return {v.get("k"): v.get("t") for v in man.values() if isinstance(v, dict) and v.get("k")}


def _rel_eval(sub, n, ext, al, ar, man, manfk):
    """Typ eines Releases bestimmen: (Typ, Quelle, automatischer Typ, automatische Quelle). Wird beim Indexaufbau und beim gezielten Update eines Releases benutzt."""
    alb_id, yr = ext if ext else (None, None)
    mv = man.get(str(alb_id)) if alb_id is not None else None
    mt = mv.get("t") if isinstance(mv, dict) else None
    if mt not in REL_KINDS:
        mt = manfk.get(rel_key(ar, al, yr))
    ak, asr = album_type(sub, n, None)
    k, sr = album_type(sub, n, mt)
    return k, sr, ak, asr


def index_update_release(alb=None, album=None, artist=None, meta=False):
    """Nur ein Release im Bibliotheksindex neu bewerten (Typ, Quelle, Singles-Kennzeichen; mit meta=True auch Jahr, Genres und davon abhaengige Zwischenspeicher),
    statt den ganzen Index neu aufzubauen. Gibt False zurueck, wenn das Release nicht gefunden wurde; dann wird beim naechsten Zugriff alles neu aufgebaut."""
    ix = ensure_index()
    with LIBX["lock"]:
        b = _balb(ix).get(int(alb)) if alb is not None else None
        if b is None and album is not None:
            b = ix["bidx"].get((album, artist))
        if b is None:
            LIBX["sig"] = None
            return False
        man = relman_load()
        members = ix["by_b"][b]
        sub = next((x.get("sub") for x in (ix["lib"][i] for i in members) if x.get("sub")), "")
        first = ix["lib"][members[0]]
        ix["bext"][b] = (first.get("alb"), first.get("year"))
        al, ar = ix["bmeta"][b]
        k, sr, ak, asr = _rel_eval(sub, len(members), ix["bext"][b], al, ar, man, _rel_manfk(man))
        ix["bkind"][b], ix["bsrc"][b], ix["bauto"][b], ix["bautosrc"][b] = k, sr, ak, asr
        ix["sing"][b] = (k == "Single")
        ix["rotc"] = None            # Tageszeit-/Jahreszeit-Rubriken der Startseite haengen an den Singles
        if meta:
            gen = set()
            for t in ix["lib"]:
                gen.update(t.get("genres") or [])
            ix["genres"] = sorted(gen)
            ix["fcache"] = None
            for k_ in ("clu", "clmap", "clu_sig", "adj", "adj_sig", "feat_ref", "feat_sig", "apl", "apl_sig", "mrg", "feat_cases", "yra", "albgrp", "artgrp"):
                ix[k_] = None        # Titelgruppen und Doppelzaehlungen haengen am Jahr
    return True


def ensure_index():
    lib, rows = STATE["lib"], STATE["rows"]
    sig = (id(lib), len(lib), id(rows), len(rows), len(LIVE))
    with LIBX["lock"]:
        if LIBX["sig"] == sig:
            return LIBX
        if ALIAS:
            aliases_apply()
        if not SNAP["tried"] and _snap_restore(lib, rows, sig):
            return LIBX
        plays, last = {}, {}
        for r in list(rows) + LIVE:
            rk = r.get("rk")
            if rk:
                plays[rk] = plays.get(rk, 0) + 1
                ts = r.get("ts") or ""
                if ts > last.get(rk, ""):
                    last[rk] = ts
        n = len(lib)
        S, PLY, LST, LSN, AID, BID = [None] * n, [0] * n, [""] * n, [0] * n, [0] * n, [0] * n
        anames, aidx, bmeta, bidx, by_a, by_b, sing, bsub, bext = [], {}, [], {}, [], [], [], [], []
        for i, t in enumerate(lib):
            artist, album, rk = t["artist"], t["album"], t["rk"]
            # Suchtexte je Ansicht: Artist = Interpret- oder Album-Interpret-Tag; Titel = zusaetzlich Titel; Album = zusaetzlich Album
            sa = f"{artist} {t.get('tartist') or ''}".lower()
            S[i] = (sa, f"{sa} {t['title']}".lower(), f"{sa} {album}".lower())
            PLY[i] = plays.get(rk, 0)
            l = last.get(rk, "")
            LST[i] = l
            LSN[i] = _digits(l) if l else 0
            a = aidx.get(artist)
            if a is None:
                a = aidx[artist] = len(anames); anames.append(artist); by_a.append([])
            bk = (album, artist)
            b = bidx.get(bk)
            if b is None:
                b = bidx[bk] = len(bmeta); bmeta.append(bk); by_b.append([]); sing.append(False); bsub.append(""); bext.append(None)
            if not bsub[b]:
                bsub[b] = t.get("sub") or ""
            if not bext[b]:
                bext[b] = (t.get("alb"), t.get("year"))
            AID[i], BID[i] = a, b
            by_a[a].append(i); by_b[b].append(i)
        man = relman_load(); manfk = _rel_manfk(man)
        bkind, bsrc, bauto, bautosrc = [], [], [], []
        for b, (al, ar) in enumerate(bmeta):
            k, sr, ak, asr = _rel_eval(bsub[b], len(by_b[b]), bext[b], al, ar, man, manfk)
            bkind.append(k); bsrc.append(sr); bauto.append(ak); bautosrc.append(asr)
            sing[b] = (k == "Single")
        anorm = [_norm(x) for x in anames]
        bnorm = [_norm(x[0]) for x in bmeta]
        tnorm = [_norm(t["title"]) for t in lib]
        order = sorted(range(n), key=lambda i: (tnorm[i], i))
        RT = [0] * n
        for r_, i in enumerate(order):
            RT[i] = r_
        order = sorted(range(n), key=lambda i: (anorm[AID[i]], bnorm[BID[i]], lib[i].get("disc") or 1, lib[i].get("ix") or 0, RT[i]))
        RA = [0] * n
        for r_, i in enumerate(order):
            RA[i] = r_
        gen = set()
        for t in lib:
            gen.update(t.get("genres") or [])
        LIBX.update(sig=sig, lib=lib, n=n, S=S, PLY=PLY, LST=LST, LSN=LSN, AID=AID, BID=BID, anames=anames, aidx=aidx,
                    bmeta=bmeta, bidx=bidx, sing=sing, bkind=bkind, bsrc=bsrc, bauto=bauto, bautosrc=bautosrc, bext=bext, by_a=by_a, by_b=by_b, anorm=anorm, bnorm=bnorm, RT=RT, RA=RA,
                    genres=sorted(gen), fcache=None, hcache=None,
                    tsd=None, tsd_sig=None, adj=None, adj_sig=None, tk=None, tk_sig=None, balb=None, balb_sig=None, rki=None, rki_sig=None,
                    pidx=None, apl=None, apl_sig=None, clu=None, clmap=None, clu_sig=None, mrg=None, feat_cases=None, yra=None, albgrp=None, artgrp=None, feat_ref=None, feat_sig=None, gen=LIBX.get("gen", 0) + 1)
        return LIBX


def _hidden(ix, hide):
    """Indizes nach den Ausblendregeln der Auswertung (nur wenn eingeschaltet)."""
    n = ix["n"]
    if not hide or not hide.get("on"):
        return range(n)
    key = json.dumps(hide, sort_keys=True)
    if ix.get("hcache") and ix["hcache"][0] == key:
        return ix["hcache"][1]
    sa, sb = set(hide.get("sa") or []), set(hide.get("sb") or [])
    stk = {int(x) for x in (hide.get("stk") or []) if str(x).lstrip("-").isdigit()}
    stn = set(hide.get("stn") or [])
    ha = {i for i, nm in enumerate(ix["anames"]) if _lc(nm) in sa}
    hb = {i for i, (al, ar) in enumerate(ix["bmeta"]) if _lc(al) + "\x01" + _lc(ar) in sb}
    AID, BID, lib = ix["AID"], ix["BID"], ix["lib"]
    idx = [i for i in range(n) if AID[i] not in ha and BID[i] not in hb and lib[i]["rk"] not in stk]
    if stn:
        idx = [i for i in idx if _lc(lib[i]["title"]) + "\x01" + _lc(lib[i]["artist"]) not in stn]
    ix["hcache"] = (key, idx)
    return idx


def _filtered(ix, body):
    hide = body.get("hide")
    q, g = (body.get("q") or "").strip().lower(), body.get("genre") or ""
    yf, yt = body.get("yf") or None, body.get("yt") or None
    minr = int(body.get("minr") or 0) if body.get("view") in ("trk", "alb") else 0       # Mindestbewertung in Plex-Skala 0-10 (2 = 1 Stern)
    view = body.get("view") if body.get("view") in ("art", "alb", "trk") else "trk"
    key = json.dumps([q, g, yf, yt, hide, minr, view if (minr or q) else None, RAT.get("ts") if minr else None], sort_keys=True)
    if ix.get("fcache") and ix["fcache"][0] == key:
        return ix["fcache"][1], ix["fcache"][2]
    base = _hidden(ix, hide)
    idx, lib, S = base, ix["lib"], ix["S"]
    if q:
        vi = {"art": 0, "trk": 1, "alb": 2}[view]
        words = q.split()                       # jedes Wort muss im Suchtext der Ansicht vorkommen (Gross-/Kleinschreibung egal)
        idx = [i for i in idx if all(w in S[i][vi] for w in words)]
    if g:
        idx = [i for i in idx if g in (lib[i].get("genres") or [])]
    if yf or yt:
        def ok(i):
            y = lib[i].get("year")
            return bool(y) and (not yf or y >= yf) and (not yt or y <= yt)
        idx = [i for i in idx if ok(i)]
    if minr:
        if body.get("view") == "trk":
            idx = [i for i in idx if (RAT["t"].get(lib[i]["rk"]) or 0) >= minr]
        else:
            idx = [i for i in idx if (RAT["a"].get(lib[i].get("alb")) or 0) >= minr]
    ix["fcache"] = (key, idx, len(base))
    return idx, len(base)


def _trow(ix, i):
    t = ix["lib"][i]
    return {"rk": t["rk"], "title": t["title"], "artist": t.get("tartist") or t["artist"], "aartist": t["artist"], "album": t["album"], "year": t.get("year"),
            "genres": t.get("genres") or [], "dur": t.get("dur") or 0, "sub": ix["bkind"][ix["BID"][i]], "src": ix["bsrc"][ix["BID"][i]],
            "auto": ix["bauto"][ix["BID"][i]] if ix["bsrc"][ix["BID"][i]] == "man" else "", "added": t.get("added") or 0,
            "disc": t.get("disc") or 1, "ix": t.get("ix") or 0, "alb": t.get("alb"), "art": t.get("art"),
            "plays": ix["PLY"][i], "last": ix["LST"][i], "bid": ix["BID"][i], "aid": ix["AID"][i],
            "r": RAT["t"].get(t["rk"]), "ra": RAT["a"].get(t.get("alb"))}


LIB_LIMIT = 200


def _group_rows(ix, idx, gid):
    """Grundwerte je Gruppe (Album bzw. Artist): Titelzahl, Plays, zuletzt gespielt, hinzugefuegt, erster Titel, Jahr, Alben."""
    lib, PLY, LSN, BID = ix["lib"], ix["PLY"], ix["LSN"], ix["BID"]
    groups = {}
    for i in idx:
        g = groups.get(gid[i])
        if g is None:
            groups[gid[i]] = g = [0, 0, 0, 0, i, 0, set()]       # n, plays, last, added, first, year, albums
        g[0] += 1
        g[1] += PLY[i]
        if LSN[i] > g[2]:
            g[2] = LSN[i]
        ad = lib[i].get("added") or 0
        if ad > g[3]:
            g[3] = ad
        if not g[5] and lib[i].get("year"):
            g[5] = lib[i]["year"]
        g[6].add(BID[i])
    return groups


ALB_MAX_AGE = 300      # Sekunden: laenger gilt der vorberechnete Stand der Listen nie als aktuell (zusaetzliche Sicherung neben der Signatur und den Ruecksetzstellen)
ALB_REFRESH_AGE = 240      # ab diesem Alter (aber noch vor dem Verfall) wird der Stand im Hintergrund erneuert, damit nach 5 Minuten schon ein frischer bereitliegt
_REFRESHING = set()


def _cached_groups(ix, key, build):
    """Gemeinsame Logik der vorberechneten Listen: gueltig bei gleicher Signatur und Alter < ALB_MAX_AGE; ab ALB_REFRESH_AGE wird im Hintergrund schon ein neuer Stand gebaut
    (der alte, noch gueltige wird bis dahin weiter verwendet); ist der Stand abgelaufen, wird sofort neu gebaut."""
    sig0 = ix["sig"]
    c = ix.get(key)
    now = time.time()
    if c is not None and c[0] == sig0 and now - c[1] < ALB_MAX_AGE:
        if now - c[1] >= ALB_REFRESH_AGE and key not in _REFRESHING:
            _REFRESHING.add(key)

            def work():
                try:
                    ix[key] = (sig0, time.time(), build(ix))
                except Exception:
                    pass
                finally:
                    _REFRESHING.discard(key)
            threading.Thread(target=work, daemon=True).start()
        return c[2]
    gr = build(ix)
    ix[key] = (sig0, time.time(), gr)
    return gr


def _alb_groups(ix):
    """Grundwerte aller Alben der ungefilterten Albumliste. Zwischengespeichert bis sich Bibliothek oder Verlauf aendern (Signatur), bei Aenderung von Jahr/Genre/Typ ausdruecklich zurueckgesetzt,
    hoechstens ALB_MAX_AGE Sekunden alt und bei jedem Titelwechsel im Player im Hintergrund neu aufgebaut. Der Zwischenspeicher wird nicht veraendert, nur gelesen."""
    return _cached_groups(ix, "albgrp", lambda x: _group_rows(x, range(x["n"]), x["BID"]))


def _art_groups(ix):
    """Grundwerte aller Artists der ungefilterten Artistliste samt Plays nach Track-Artist; gleiche Absicherungen wie _alb_groups (Signatur, Ruecksetzen, hoechstens ALB_MAX_AGE Sekunden alt).
    Der Zwischenspeicher wird nur gelesen, nie veraendert."""
    def build(x):
        gr = _group_rows(x, range(x["n"]), x["AID"])
        ap = _art_plays(x, None)
        for k, g in gr.items():
            g[1] = ap.get(_lc(x["anames"][k]), 0)
        return gr
    return _cached_groups(ix, "artgrp", build)


def rewarm_albums():
    """Bei echter Wiedergabe (Player/Plexamp, nicht beim Scrobbeln): Album- und Artistliste frisch im Hintergrund vorberechnen."""
    def work():
        try:
            ix = ensure_index()
            ix["albgrp"] = ix["artgrp"] = None
            _alb_groups(ix)
            _art_groups(ix)
        except Exception:
            pass
    threading.Thread(target=work, daemon=True).start()


# ---------------------------------------------------------------- Gruppierung von Versionen (Re-Release, Deluxe, Remaster ...) in Ranglisten
_GRP_CACHE = {}


def _grp_pat(t):
    s = re.sub(r"[.*+?^${}()|\[\]\\]", lambda m: "\\" + m.group(0), t)
    s = s.replace("-", r"[-\s]?").replace("'", "[\u2019'`]?")
    return re.sub(r"\s+", lambda m: r"[-\s]+", s)


def _grp_rx(terms):
    """Dieselben Erkennungsregeln wie im Browser (GRP_T): Begriffsliste kommt vom Browser, damit beide Seiten gleich gruppieren."""
    rx = _GRP_CACHE.get(terms)
    if rx is None:
        alt = "|".join(_grp_pat(t) for t in sorted(terms, key=len, reverse=True)) + \
              r"|(?:\d+(?:st|nd|rd|th)[-\s]+)?anniversary(?:[-\s]+(?:edition|version|reissue|re-issue|deluxe edition))?|remaster(?:ed)?[-\s]+\d{4}|\d{4}[-\s]+remaster(?:ed)?(?:[-\s]+(?:version|edition))?"
        B, E = r"(?<![^\W_])", r"(?![^\W_])"
        rx = (re.compile(B + "(?:" + alt + ")" + E, re.I), re.compile(r"[\s,]+(?:\d{4}[-\s]+)?(?:" + alt + r")(?:[-\s]+\d{4})?\s*$", re.I), {})
        if len(_GRP_CACHE) > 4:
            _GRP_CACHE.clear()
        _GRP_CACHE[terms] = rx
    return rx


def _grp_core(rx, nm):
    s = str(nm or "")
    s = re.sub(r"\s*[\(\[][^\)\]]*[\)\]]", lambda m: "" if rx[0].search(m.group(0)) else m.group(0), s)
    m = re.search(r"\s+[-\u2013\u2014:]\s+(?!.*\s[-\u2013\u2014:]\s)", s)
    if m and m.start() > 0 and rx[0].search(s[m.start():]):
        s = s[:m.start()]
    for _ in range(3):
        t = rx[1].sub("", s)
        if t == s or not t.strip():
            break
        s = t
    s = s.strip()
    return s or str(nm or "")


def _grp_key(rx, nm):
    k = rx[2].get(nm)
    if k is None:      # Schluessel je Titel merken: bei sehr grossen Bibliotheken wird sonst jede Seite der Albumliste neu berechnet
        c = unicodedata.normalize("NFKD", _grp_core(rx, nm).lower())
        c = re.sub("[\u0300-\u036f]", "", c)
        k = re.sub(r"[\W_]+", "", c)
        if len(rx[2]) > 400000:
            rx[2].clear()
        rx[2][nm] = k
    return k


def _grp_plan(body):
    """Gruppierung aus der Anfrage (Schalter, Begriffsliste und von Hand gebildete Gruppen des Browsers); None = nicht gruppieren."""
    if not body.get("grp") or not isinstance(body.get("gt"), list) or not body["gt"]:
        return None
    terms = tuple(str(x) for x in body["gt"][:400])
    rg = body.get("rg") if isinstance(body.get("rg"), dict) else {}

    def ints(l):
        out = []
        for x in (l or [])[:5000]:
            try:
                out.append(int(x))
            except (TypeError, ValueError):
                pass
        return out
    return {"rx": _grp_rx(terms), "groups": [ints(l) for l in (rg.get("groups") or [])[:500] if isinstance(l, list)], "excl": set(ints(rg.get("excl")))}


def _grp_old(ix, b):
    """Sortierschluessel 'aeltestes Release zuerst': Jahr, dann fruehestes Hinzufuegedatum."""
    mem = ix["by_b"][b]
    try:
        y = int(str(ix["lib"][mem[0]].get("year") or "")[:4])
    except ValueError:
        y = 0
    ad = [ix["lib"][i].get("added") for i in mem if ix["lib"][i].get("added")]
    return (y or 9999, min(ad) if ad else 10 ** 12, b)


def _grp_sets(ix, plan, bids):
    """Gruppen (Listen von Release-Keys, aelteste zuerst) unter den uebergebenen Releases: erst von Hand gebildete, dann automatisch erkannte (gleicher Artist, gleiche Kategorie, gleicher Titel ohne Zusatz). Singles werden nie automatisch gruppiert."""
    bset, used, out = set(bids), set(), []
    balb = _balb(ix)
    for ids in plan["groups"]:
        mem = []
        for i in ids:
            b = balb.get(i)
            if b is not None and b in bset and b not in used and b not in mem:
                mem.append(b)
        if len(mem) >= 2:
            used.update(mem)
            out.append(mem)
    auto = {}
    for b in bids:
        if b in used or ix["sing"][b]:
            continue
        a_ = ix["lib"][ix["by_b"][b][0]].get("alb")
        if a_ is not None and int(a_) in plan["excl"]:
            continue
        key = _grp_key(plan["rx"], ix["bmeta"][b][0])
        if key:
            auto.setdefault((_lc(ix["bmeta"][b][1]), ix["bkind"][b], key), []).append(b)
    out.extend(m for m in auto.values() if len(m) >= 2)
    return [sorted(m, key=lambda b: _grp_old(ix, b)) for m in out]


def _grp_vers(ix, mem, plays):
    return [{"key": m, "bid": m, "alb": ix["lib"][ix["by_b"][m][0]].get("alb"), "name": ix["bmeta"][m][0], "year": ix["lib"][ix["by_b"][m][0]].get("year"),
             "plays": plays.get(m, 0), "n": len(ix["by_b"][m])} for m in mem]


def _grp_rank(ix, per, plan, top):
    """Rangliste {Release-Key: Plays} -> [(Rep-Key, Plays-Summe, [Mitglieder])] absteigend; mit Plan werden Versionen zusammengefasst (Summe der Plays, aeltestes Release als Vertreter)."""
    ents = {b: (n, [b]) for b, n in per.items()}
    if plan:
        for mem in _grp_sets(ix, plan, list(per)):
            for b in mem:
                ents.pop(b, None)
            ents[mem[0]] = (sum(per[b] for b in mem), mem)
    return sorted(((b, n, m) for b, (n, m) in ents.items()), key=lambda e: (-e[1], ix["bnorm"][e[0]]))[:top]


def _grp_album_row(ix, b, n, mem, per, plan):
    t = ix["lib"][ix["by_b"][b][0]]
    e = {"bid": b, "alb": t.get("alb"), "album": _grp_core(plan["rx"], t["album"]) if len(mem) > 1 else t["album"], "artist": t["artist"], "year": t.get("year"),
         "plays": n, "n": len(ix["by_b"][b]), "ra": RAT["a"].get(t.get("alb"))}
    if len(mem) > 1:
        e["vers"] = _grp_vers(ix, mem, per)
    return e



def lib_query(body):
    ix = ensure_index()
    idx, base = _filtered(ix, body)
    view, key, rev = body.get("view") or "trk", body.get("sort") or "plays", bool(body.get("rev"))
    lib, PLY, LSN, LST, RT, RA = ix["lib"], ix["PLY"], ix["LSN"], ix["LST"], ix["RT"], ix["RA"]
    if view == "trk":
        keyf = {"plays": lambda i: (-PLY[i], RT[i]), "last": lambda i: (-LSN[i], RT[i]),
                "added": lambda i: (-(lib[i].get("added") or 0), RT[i]), "artist": lambda i: RA[i],
                "title": lambda i: RT[i], "year": lambda i: (-(lib[i].get("year") or 0), RT[i])}.get(key) or (lambda i: (-PLY[i], RT[i]))
        off, upto = max(0, int(body.get("offset") or 0)), max(0, int(body.get("offset") or 0)) + LIB_LIMIT
        if upto > 4000:
            pick = sorted(idx, key=keyf, reverse=rev)[off:upto]
        else:
            pick = (heapq.nlargest if rev else heapq.nsmallest)(upto, idx, key=keyf)[off:]
        return {"total": len(idx), "ntracks": len(idx), "base": base, "items": [_trow(ix, i) for i in pick]}
    AID, BID = ix["AID"], ix["BID"]
    full = isinstance(idx, range) and len(idx) == ix["n"]      # ungefilterte Liste: Grundwerte je Album/Artist aus dem Zwischenspeicher
    groups = _alb_groups(ix) if (view == "alb" and full) else _art_groups(ix) if (view == "art" and full) else None
    if groups is None:
        groups = _group_rows(ix, idx, BID if view == "alb" else AID)
    if view == "art" and not full:
        # Plays eines Artists nach Track-Artist (ungeteilt, gleiche Titel/Zeitpunkte nur einmal); Releases, Titel- und Albumzahl bleiben beim Album-Artist
        ap = _art_plays(ix, None if isinstance(idx, range) else set(idx))
        for k, g in groups.items():
            g[1] = ap.get(_lc(ix["anames"][k]), 0)
    if view == "alb" and body.get("nosingle"):
        sg = ix["sing"]
        groups = {k: g for k, g in groups.items() if not sg[k]}
    vm, orig = {}, groups
    plan = _grp_plan(body) if view == "alb" else None
    if plan:
        groups = dict(groups)
        for mem in _grp_sets(ix, plan, list(groups)):
            gs = [orig[b] for b in mem]
            adds = [g[3] for g in gs if g[3]]
            ng = list(gs[0])
            ng[1], ng[2], ng[3] = sum(g[1] for g in gs), max(g[2] for g in gs), (min(adds) if adds else gs[0][3])
            for b in mem:
                del groups[b]
            groups[mem[0]] = ng
            vm[mem[0]] = mem
    hide = body.get("hide") or {}
    if view == "art" and hide.get("on") and hide.get("sl"):
        sl = set(hide["sl"])
        groups = {k: g for k, g in groups.items() if _lc(ix["anames"][k]) not in sl}
    anorm, bnorm = ix["anorm"], ix["bnorm"]
    nm = (lambda k: bnorm[k]) if view == "alb" else (lambda k: anorm[k])
    sk = {"plays": lambda k, g: (-g[1], nm(k)), "last": lambda k, g: (-g[2], nm(k)), "added": lambda k, g: (-g[3], nm(k)),
          "artist": lambda k, g: (anorm[AID[g[4]]], nm(k)), "title": lambda k, g: nm(k), "alpha": lambda k, g: nm(k),
          "year": lambda k, g: (-g[5], nm(k))}.get(key) or (lambda k, g: (-g[1], nm(k)))
    off = max(0, int(body.get("offset") or 0))
    ordered = sorted(groups.items(), key=lambda kv: sk(kv[0], kv[1]), reverse=rev)[off:off + LIB_LIMIT]
    items = []
    for k, g in ordered:
        t = lib[g[4]]
        # letzter Wiedergabezeitpunkt als Text: aus erstem Treffer mit passender Zahl
        lastt = ""
        if g[2]:
            for j in (itertools.chain.from_iterable(ix["by_b"][m_] for m_ in vm.get(k, (k,))) if view == "alb" else ix["by_a"][k]):
                if LSN[j] == g[2]:
                    lastt = LST[j]; break
        e = {"key": k, "n": g[0], "plays": g[1], "last": lastt, "added": g[3], "year": g[5] or None, "art": t.get("art")}
        if view == "alb":
            e.update(name=t["album"], artist=t["artist"], album=t["album"], genres=t.get("genres") or [], alb=t.get("alb"), sub=ix["bkind"][k], src=ix["bsrc"][k],
                     r=RAT["a"].get(t.get("alb")))
            if k in vm:
                e["name"] = e["album"] = _grp_core(plan["rx"], t["album"])
                e["vers"] = _grp_vers(ix, vm[k], {m_: orig[m_][1] for m_ in vm[k]})
        else:
            e.update(name=t["artist"], artist=t["artist"], nalb=len(g[6]))
            # Jahre aktiv (frueheste/spaeteste Release-Jahre) und letzte Veroeffentlichung (Release aus dem aktuellsten Jahr, bei Gleichstand das zuletzt hinzugefuegte; auch Singles)
            ys, best = [], None
            for b_ in g[6]:
                mem = ix["by_b"][b_]
                y_ = next((lib[q].get("year") for q in mem if lib[q].get("year")), None)
                ad_ = min([lib[q].get("added") for q in mem if lib[q].get("added")] or [0])
                if y_:
                    ys.append(int(y_))
                key_ = (int(y_ or 0), ad_)
                if best is None or key_ > best[0]:
                    best = (key_, b_, y_)
            e["y0"], e["y1"] = (min(ys), max(ys)) if ys else (None, None)
            if best is not None:
                f_ = lib[ix["by_b"][best[1]][0]]
                e["lat"] = {"bid": best[1], "album": f_["album"], "year": best[2], "alb": f_.get("alb")}
        items.append(e)
    return {"total": len(groups), "ntracks": len(idx), "base": base, "items": items}


def lib_tracks(body):
    """Alle Titel eines Albums oder Artists (nach Ausblendregeln), in Albumreihenfolge."""
    ix = ensure_index()
    hid = _hidden(ix, body.get("hide"))
    view = body.get("view")
    ak = None
    if view == "art":
        k = body.get("key") if body.get("key") is not None else ix["aidx"].get(body.get("name"))
        if k is None and body.get("artid") is not None:        # Artist ueber seine Plex-ID (Klick auf ein Artist-Bild)
            a0 = int(body["artid"])
            k = next((ix["AID"][i] for i, x in enumerate(ix["lib"]) if x.get("art") == a0), None)
        k, mname, links = _merge_main(ix, k, body.get("name"))      # zusammengefuehrte Artists: Klick auf einen zugeordneten Namen fuehrt zur Hauptseite
        src = ix["by_a"][k] if k is not None and 0 <= k < len(ix["by_a"]) else []
        if links:
            src = sorted(set(src).union(*(ix["by_a"][a] for a in links)))
        if not src and body.get("name"):        # Interpret nur auf Titel-Ebene (z. B. Sampler): Titel dieses Interpreten
            nm = _lc(body["name"])
            src = [i for i, x in enumerate(ix["lib"]) if _lc(x.get("tartist")) == nm]
        else:
            ak = k
            if mname != body.get("name") or links:
                body = dict(body, name=mname)
    else:
        k = body.get("key") if body.get("key") is not None else ix["bidx"].get((body.get("album"), body.get("artist")))
        if k is None and body.get("albid") is not None:        # Album ueber seine Plex-ID (Klick auf ein Cover)
            k = _balb(ix).get(int(body["albid"]))
        if k is None and body.get("rk") is not None:        # Album ueber einen seiner Titel (z. B. aus dem Player)
            rk0 = int(body["rk"])
            k = next((ix["BID"][i] for i, x in enumerate(ix["lib"]) if x["rk"] == rk0), None)
        src = ix["by_b"][k] if k is not None and 0 <= k < len(ix["by_b"]) else []
    if not isinstance(hid, range):
        keep = set(hid)
        src = [i for i in src if i in keep]
    lib, bnorm, BID, RT = ix["lib"], ix["bnorm"], ix["BID"], ix["RT"]
    src = sorted(src, key=lambda i: (lib[i].get("year") or 0, bnorm[BID[i]], lib[i].get("disc") or 1, lib[i].get("ix") or 0, RT[i]))
    out = {"tracks": [_trow(ix, i) for i in src]}
    if view == "art":
        out.update(_artist_page(ix, ak, body.get("name"), src, hid, links if ak is not None else ()))
        if ak is not None and 0 <= ak < len(ix["anames"]):
            ba = ix["by_a"][ak]
            out["main"] = {"name": ix["anames"][ak], "art": lib[ba[0]].get("art") if ba else None}
            out["links"] = _merge_links(ix, ak)
            out["aliases"] = [a for a, m in _alias_pairs() if _lc(m) == _lc(ix["anames"][ak])]
            out["nosplit"] = _nosplit_names(ix, ak)
    else:
        out["part"] = _album_part(ix, src)
    return out


def _album_part(ix, src):
    """Beteiligte Artists eines Releases neben dem Album-Artist (Track-Artist, feat. im Titel; nur bekannte Artists), meistgespielte zuerst (Plays des Artists in der ganzen Bibliothek)."""
    pi = _pidx(ix)
    lib, pk, kn = ix["lib"], pi["pk"], pi["kn"]
    ns = _nosplit_set()
    own = set()
    for i in src:
        la_ = _lc(lib[i]["artist"])
        own.update({la_} & set(kn) if la_ in ns else _who(kn, lib[i]["artist"]))
    found = {}
    for i in src:
        tg_ = _lc(lib[i].get("tartist") or lib[i]["artist"])
        for nm in ({tg_} & set(kn) if tg_ in ns else pk[i]):
            if nm not in own:
                found[nm] = found.get(nm, 0) + 1
    out = []
    for nm, n in found.items():
        a = kn[nm]
        idx = ix["by_a"][a]
        out.append({"name": ix["anames"][a], "art": lib[idx[0]].get("art") if idx else None, "n": n, "plays": sum(ix["PLY"][i] for i in idx)})
    out.sort(key=lambda e: (-e["plays"], e["name"].lower()))
    lm, a2m, memo, unk = _merge_link_main(), {_lc(a): m for a, m in _alias_pairs()}, {}, {}
    for i in src:      # Beteiligte ohne Eintrag in der Bibliothek: am Ende der Liste (Klick = Suche nach neuen Releases)
        alb_a = _lc(lib[i]["artist"])
        for nm in _np_names(lib[i], kn, lm, a2m, memo, ns):
            l = _lc(nm)
            if l and l not in kn and l not in VI_NAMES and l != alb_a and l not in _parts(alb_a):
                e = unk.setdefault(l, {"name": nm, "art": None, "n": 0, "plays": 0, "inlib": False})
                e["n"] += 1
    out += sorted(unk.values(), key=lambda e: (-e["n"], e["name"].lower()))
    return out


# ---------------------------------------------------------------- Beteiligte je Titel (Track-Artist, feat. im Titel), Erscheint auf, Kollaborationen
VI_NAMES = ("verschiedene interpreten", "various artists")


def _feat_part(title):
    """Namen hinter feat./ft./featuring/with (in runden oder eckigen Klammern) im Titel-Tag; sonst ''."""
    t = _lc(title)
    if "feat" not in t and "ft" not in t and "with" not in t and "mit" not in t:
        return ""
    for rx in _FEAT_RE:
        m = rx.search(t)
        if m:
            return m.group(1)
    return ""


def _who(kn, s):
    """Bekannte Artists (kleingeschrieben) in einem Artist-Text: der ganze Text, wenn er selbst ein bekannter Artist ist, und alle bekannten Teile von 'A & B', 'A feat. B' usw."""
    s = _lc(s)
    if not s:
        return frozenset()
    out = {s} if s in kn else set()
    out.update(p for p in _parts(s) if p in kn)
    return frozenset(out)


def _pidx(ix):
    """Beteiligte Artists je Titel, nur bekannte Artists (eigene Artistseite), ohne 'Verschiedene Interpreten'. Zwischengespeichert bis zum naechsten Neuaufbau des Index.
    pk[i]: Beteiligte als Tupel kleingeschriebener Namen; byname: Name -> Titelindizes; byexact: ungeteilter Artist-Text -> Titelindizes (nur fuer Plays/Ranglisten; die Aufteilung dient ausschliesslich 'Erscheint auf' und Kollaborationen)."""
    pi = ix.get("pidx")
    if pi is not None:
        return pi
    gen = ix.get("gen")
    lib, anames, by_a = ix["lib"], ix["anames"], ix["by_a"]
    kn = {}
    for a, nm in enumerate(anames):
        l = _lc(nm)
        if l and l not in VI_NAMES and l not in kn:
            kn[l] = a
    pk = [()] * len(lib)
    byname, byexact, memo = {}, {}, {}
    for i, t in enumerate(lib):
        ta = t.get("tartist") or t["artist"]
        names = memo.get(ta)
        if names is None:
            names = memo[ta] = _who(kn, ta)
        byexact.setdefault(_lc(ta), []).append(i)      # ungeteilter Artist-Text: fuer Plays und Ranglisten
        fp = _feat_part(t["title"])
        if fp:
            names = names | _who(kn, fp)
        if names:
            tup = tuple(sorted(names))
            pk[i] = tup
            for nm in tup:
                byname.setdefault(nm, []).append(i)
    by_art = {}
    for a, idxs in enumerate(by_a):
        ar = lib[idxs[0]].get("art") if idxs else None
        if ar is not None:
            by_art.setdefault(ar, a)
    pi = {"kn": kn, "pk": pk, "byname": byname, "byexact": byexact, "by_art": by_art, "tl": None, "blc": None}
    if ix.get("gen") == gen:
        ix["pidx"] = pi
    return pi


def track_merge():
    """Titelzuordnung fuer die Statistik (gleiche Titel zusammengefasst, nicht mehr vorhandene Titel, Track-Artists). Das Ergebnis haengt nur am Stand von Bibliothek und Verlauf
    und wird bis zur naechsten Aenderung (Signatur des Index) wiederverwendet; die Titelgruppen kommen aus demselben Speicher wie bei den Artistseiten."""
    ix = ensure_index()
    sig0 = ix["sig"]
    c = ix.get("mrg")
    if c is not None and c[0] == sig0:
        return c[1]
    m = {}
    for cl in _played_clusters(ix):
        if len(cl) > 1:
            for i in cl[1:]:
                m[str(ix["lib"][i]["rk"])] = ix["lib"][cl[0]]["rk"]
    ts = _all_tsd(ix)
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
    miss = sorted({r["rk"] for r in list(STATE["rows"]) + list(LIVE) if r.get("rk") and r["rk"] not in rki}) if ix["n"] else []
    res = {"missing": miss, "map": m, "tart": {str(ix["lib"][i]["rk"]): ix["lib"][i]["tartist"] for i in ts if ix["lib"][i].get("tartist")}}
    ix["mrg"] = (sig0, res)
    return res


def _played_clusters(ix):
    if ix.get("clu_sig") != ix["sig"] or ix.get("clu") is None:
        sig0 = ix["sig"]      # Stand zu Beginn merken: aendert sich die Bibliothek waehrend der Berechnung, gilt das Ergebnis nicht als aktuell
        cls = _clusters(ix, _all_tsd(ix))
        ix["clu"], ix["clmap"], ix["clu_sig"] = cls, {i: k for k, m in enumerate(cls) for i in m}, sig0
    return ix["clu"]


def _art_plays(ix, vis=None):
    """Plays je Artist (kleingeschriebener Name) nach Track-Artist: jede Titelgruppe (gleiche Titel zusammengefasst, gleiche Zeitpunkte einmal) zaehlt fuer alle bekannten
    Beteiligten; ohne bekannte Beteiligte fuer den Artist-Text selbst. vis: nur diese Titelindizes beruecksichtigen (Filter/Ausblendregeln)."""
    if vis is None and ix.get("apl_sig") == ix["sig"] and ix.get("apl") is not None:
        return ix["apl"]
    sig0 = ix["sig"]
    lib, ts = ix["lib"], _all_tsd(ix)
    out = {}
    for cl in _played_clusters(ix):
        mem = cl if vis is None else [i for i in cl if i in vis]
        if not mem:
            continue
        n = len(set().union(*(ts[i] for i in mem)))
        t0 = lib[mem[0]]
        names = {_lc(t0.get("tartist") or t0["artist"])}      # keine Aufteilung: Plays gehen nur an den Artist-Text des Haupttitels
        for nm in names:
            out[nm] = out.get(nm, 0) + n
    if vis is None:
        ix["apl"], ix["apl_sig"] = out, sig0
    return out


def _art_plays_since(ix, since):
    """Plays je Artist (kleingeschriebener Name, wie _art_plays) seit dem Zeitpunkt 'since' (ISO-Text)."""
    lib, ts = ix["lib"], _all_tsd(ix)
    out = {}
    for cl in _played_clusters(ix):
        n = sum(1 for x in set().union(*(ts[i] for i in cl)) if x >= since)
        if n:
            t0 = lib[cl[0]]
            nm = _lc(t0.get("tartist") or t0["artist"])
            out[nm] = out.get(nm, 0) + n
    return out


def _prefs_read():
    try:
        d = json.loads(PREFS.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _prefs_write(d):
    DATA.mkdir(exist_ok=True)
    PREFS.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")


PLAYER_STATE = DATA / "Spieler.json"        # Warteschlange, laufender Titel und Position (seit 1.5.7), damit es nach dem Beenden dort weitergeht


def player_state_read():
    try:
        d = json.loads(PLAYER_STATE.read_text(encoding="utf-8"))
    except Exception:
        return None
    return d if isinstance(d, dict) and d.get("q") else None


def player_state_write(body):
    """Speichert (oder loescht bei leerer Warteschlange) den Spielerzustand; nimmt nur bekannte Felder an."""
    q = []
    for x in (body.get("q") or [])[:400]:
        if isinstance(x, dict) and x.get("rk") is not None:
            e = {"rk": x["rk"], "title": str(x.get("title") or "")[:300], "artist": str(x.get("artist") or "")[:300]}
            for k in ("dur", "alb", "r"):
                if isinstance(x.get(k), (int, float)) and not isinstance(x.get(k), bool):
                    e[k] = x[k]
            q.append(e)
    try:
        if not q:
            if PLAYER_STATE.exists():
                PLAYER_STATE.unlink()
            return True
        i = int(body.get("i") or 0)
        d = {"q": q, "i": min(max(i, 0), len(q) - 1), "pos": max(0.0, float(body.get("pos") or 0)), "sc": bool(body.get("sc"))}
        DATA.mkdir(exist_ok=True)
        tmp = PLAYER_STATE.with_suffix(".tmp"); tmp.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8"); tmp.replace(PLAYER_STATE)
        return True
    except Exception:
        return False


def _appears_prefs(nm):
    ap = _prefs_read().get("appears")
    e = ap.get(nm) if isinstance(ap, dict) else None
    e = e if isinstance(e, dict) else {}
    return {"hide": {str(x) for x in e.get("hide") or []}, "add": {str(x) for x in e.get("add") or []}}


def _rel_item(ix, b, mem):
    members = ix["by_b"][b]
    t = ix["lib"][members[0]]
    return {"bid": b, "alb": t.get("alb"), "album": t["album"], "artist": t["artist"], "year": t.get("year"), "sub": ix["bkind"][b],
            "n": len(members), "nx": len(mem), "plays": sum(ix["PLY"][i] for i in (mem or members)), "ra": RAT["a"].get(t.get("alb"))}


def _same_track(lib, pk, x, y):
    """Gleicher Titel fuer 'Erscheint auf' und Kollaborationen (ohne Einfluss auf andere Regeln): identischer Titel-Text und gleicher Track-Artist-Text (feat., Dauer, Jahr egal)
    oder gleiche Beteiligte, gleicher Titel ohne feat.-Zusatz und Dauer bis 10 s Unterschied."""
    if lib[x]["title"] == lib[y]["title"] and (lib[x].get("tartist") or lib[x]["artist"]) == (lib[y].get("tartist") or lib[y]["artist"]):
        return True
    return _solo(pk[x]) == _solo(pk[y]) and _tkey(lib[x]["title"]) == _tkey(lib[y]["title"]) and abs((lib[x].get("dur") or 0) - (lib[y].get("dur") or 0)) <= 10000


_SOLO = {}


def _solo(t):
    """Beteiligte ohne Duo-Eintraege: 'Ben & Anna' als eigener Artist neben Ben und Anna zaehlt nicht als weiterer Beteiligter (sonst waeren Single vom Duo und Album mit feat. verschieden)."""
    r = _SOLO.get(t)
    if r is None:
        r = _SOLO[t] = frozenset(p for p in t if not (len(_parts(p)) > 1 and any(q in t for q in _parts(p))))
    return r


def _appears(ix, nm, P, own=None):
    """Kategorie 'Erscheint auf': Releases anderer Album-Artists (Singles anderer Artists eingeschlossen), auf denen der Artist Titel hat (Track-Artist oder feat. im Titel),
    plus von Hand hinzugefuegte Releases. Ausgeblendete Eintraege bleiben in der Liste (hidden=True), damit sie sich wieder einblenden lassen."""
    lib, BID = ix["lib"], ix["BID"]
    own = own or {nm}      # Seite eines mit anderen Artists zusammengefuehrten Artists: alle Namen gelten als "eigen"
    pr = _appears_prefs(nm)
    fo = [i for i in P if _lc(lib[i]["artist"]) not in own]
    drop = set()          # Duplikate: derselbe Titel auf mehreren Releases. Ist er auch auf einem Release eines anderen Typs als Single, bleibt nur das zuerst hinzugefuegte davon (alle Singles
                          # mit diesem Titel entfallen); gibt es nur Singles, bleiben alle Singles stehen (bis das Album erscheint)
    pk, bkind = _pidx(ix)["pk"], ix["bkind"]
    grp = {}
    for i in fo:
        grp.setdefault(_tkey(lib[i]["title"]), []).append(i)

    def same(x, y):      # eigene, grosszuegigere Regel nur fuer diese Kategorie
        return BID[x] != BID[y] and _same_track(lib, pk, x, y)
    for mem in grp.values():
        if len(mem) < 2:
            continue
        par = {i: i for i in mem}

        def find(x):
            while par[x] != x:
                par[x] = par[par[x]]; x = par[x]
            return x
        for a_ in range(len(mem)):
            for b_ in range(a_ + 1, len(mem)):
                if same(mem[a_], mem[b_]):
                    par[find(mem[a_])] = find(mem[b_])
        comp = {}
        for i in mem:
            comp.setdefault(find(i), []).append(i)
        for cl in comp.values():
            if len({BID[i] for i in cl}) < 2:
                continue
            full = [i for i in cl if bkind[BID[i]] != "Single"]
            if not full:
                continue
            first = min(full, key=lambda i: (lib[i].get("added") or 10 ** 12, lib[i]["rk"]))
            drop.update(i for i in cl if BID[i] != BID[first])
    rel = {}
    for i in fo:
        if i not in drop:
            rel.setdefault(BID[i], []).append(i)
    items, seen = [], set()
    for b, mem in rel.items():
        e = _rel_item(ix, b, mem)
        e["man"], e["hidden"] = False, str(e["alb"]) in pr["hide"]
        items.append(e); seen.add(b)
    balb = _balb(ix)
    for rid in pr["add"]:
        b = balb.get(int(rid)) if rid.isdigit() else None
        if b is None or b in seen or _lc(ix["bmeta"][b][1]) in own:
            continue
        e = _rel_item(ix, b, [])
        e["man"], e["hidden"] = True, False
        items.append(e); seen.add(b)
    items.sort(key=lambda e: (-(e["year"] or 0), ix["bnorm"][e["bid"]], e["bid"]))
    return items


def _bytitle(ix):
    """Titelindizes nach Titelschluessel (ohne feat.-Zusatz); haengt am Beteiligten-Index und wird mit ihm bei jedem Neuaufbau der Bibliothek erneuert."""
    pi = _pidx(ix)
    if pi.get("bytitle") is None:
        bt = {}
        for i, x in enumerate(ix["lib"]):
            bt.setdefault(_tkey(x["title"]), []).append(i)
        pi["bytitle"] = bt
    return pi["bytitle"]


_WARM_LOCK = threading.Lock()


_WARM_PART1 = (lambda x: _pidx(x), lambda x: _all_tsd(x), lambda x: _played_clusters(x), lambda x: _year_artists(x, datetime.now().year), lambda x: _art_plays(x), lambda x: _bytitle(x), lambda x: track_merge())
WARM_P1 = {"on": False}      # True, solange der erste Teil des Vorwaermens (alles, was Startseite und Statistik brauchen) laeuft


def wait_warm(maxs=120):
    """Anfragen, die dieselben Zwischenspeicher brauchen, warten auf das laufende Vorwaermen, statt sie parallel ein zweites Mal zu berechnen (das haette beide verdoppelt).
    Es wird nur gewartet, nie etwas uebersprungen: danach laeuft der normale Weg (Zwischenspeicher vorhanden oder frisch berechnet)."""
    end = time.time() + maxs
    while WARM_P1["on"] and time.time() < end:
        time.sleep(0.03)


def warm_caches():
    """Zwischenspeicher fuer Artist-/Albumseiten und Artistliste direkt nach dem Start im Hintergrund vorbereiten (statt erst beim ersten Aufruf). Bricht ab, wenn sich die Bibliothek
    waehrend der Berechnung aendert; alles wird ohnehin bei Aenderungen ueber die Signatur des Index erneuert und beim naechsten Zugriff frisch gebaut.
    Teil 1: was Startseite und Statistik brauchen (Anfragen warten darauf); Teil 2: der Rest (Artist-/Albumseiten, Artistliste)."""
    if not STATE["lib"] or not _WARM_LOCK.acquire(blocking=False):
        return
    old_si = sys.getswitchinterval()
    WARM_P1["on"] = True
    try:
        sys.setswitchinterval(0.001)      # waehrend des Vorwaermens wechseln die Threads oefter, damit Anfragen des Fensters schneller drankommen
        ix = ensure_index()
        sig0 = ix["sig"]
        part1 = _WARM_PART1
        part2 = (_balb, lambda x: _feat_cases(x), _alb_groups, _art_groups)
        for n, fn in enumerate(part1 + part2):
            if n == len(part1):
                WARM_P1["on"] = False
            if ix["sig"] != sig0:
                break
            fn(ix)
            time.sleep(0.05 if n >= len(part1) else 0)      # nach Teil 1 kurze Pause zwischen den Schritten
    except Exception:
        pass
    finally:
        WARM_P1["on"] = False
        sys.setswitchinterval(old_si)
        _WARM_LOCK.release()


def warm_at_start():
    """Gleich beim Programmstart (waehrend das kleine Anmeldefenster noch offen ist) Index und Zwischenspeicher aus den gespeicherten Daten vorbereiten."""
    try:
        if STATE["lib"]:
            ensure_index()
            warm_caches()
    except Exception:
        pass


def _alinks_prefs(alb, key0="alinks"):
    """Manuelle Zuordnungen eines Releases (Ausblenden/Hinzufuegen). Gespiegelt: was auf der Seite eines anderen Releases fuer dieses gesetzt wurde, gilt auch hier."""
    ap = _prefs_read().get(key0)
    ap = ap if isinstance(ap, dict) else {}
    me = str(alb)
    out = {"hide": set(), "add": set()}
    for k, e in ap.items():
        if not isinstance(e, dict):
            continue
        for key in ("hide", "add"):
            ids = {str(x) for x in e.get(key) or []}
            if k == me:
                out[key] |= ids
            elif me in ids:
                out[key].add(k)
    return out


def alinks_set(body):
    """Zuordnung Single <-> Album von Hand korrigieren: Eintraege aus-/einblenden, Releases hinzufuegen/entfernen. Gespeichert je Release in den Ansichts-Einstellungen,
    wirkt aber in beide Richtungen (die Gegenseite spiegelt die Eintraege beim Anzeigen; Entfernen und Einblenden raeumen beide Seiten auf)."""
    alb = body.get("alb")
    if alb is None:
        raise ValueError("Release missing")
    me = str(int(alb))
    ids = lambda k: {str(int(x)) for x in (body.get(k) or [])}
    key0 = "rlinks" if body.get("kind") == "r" else "alinks"      # rlinks: zugehoerige Veroeffentlichungen (Album <-> EP), alinks: Single <-> Album
    d = _prefs_read()
    ap = d.get(key0) if isinstance(d.get(key0), dict) else {}

    def get(k):
        e = ap.get(k) if isinstance(ap.get(k), dict) else {}
        return {"hide": {str(x) for x in e.get("hide") or []}, "add": {str(x) for x in e.get("add") or []}}
    cur = get(me)
    cur["hide"] |= ids("hide"); cur["add"] |= ids("add")
    for key, rem in (("hide", ids("unhide")), ("add", ids("remove"))):
        cur[key] -= rem
        for o in rem:                      # Gegenseite: Eintrag fuer dieses Release dort ebenfalls loeschen
            oc = get(o); oc[key].discard(me); ap[o] = oc
    ap[me] = cur
    ap = {k: {"hide": sorted(v["hide"]), "add": sorted(v["add"])} for k, v in ((k, get(k) if k not in (me,) else cur) for k in ap) if v["hide"] or v["add"]}
    d[key0] = ap
    _prefs_write(d)
    return {"ok": True}


def alinks_search(body):
    """Suche fuer die manuelle Zuordnung: Releases der jeweils anderen Seite (zu einem Album Singles, zu einer Single Nicht-Singles) nach Album oder Artist; die mit dem geringsten
    Abstand zum Erscheinungsjahr stehen oben; hoechstens 20 Treffer."""
    ix = ensure_index()
    b = _balb(ix).get(int(body.get("alb"))) if body.get("alb") is not None else None
    words = (body.get("q") or "").strip().lower().split()
    if b is None or not words:
        return {"items": []}
    lib, bkind, by_b, S = ix["lib"], ix["bkind"], ix["by_b"], ix["S"]
    single = bkind[b] == "Single"
    rel = body.get("kind") == "r"
    if rel and bkind[b] == "Single":
        return {"items": []}
    yr = next((int(lib[q]["year"]) for q in by_b[b] if lib[q].get("year")), None)
    al_ = _album_links(ix, body.get("alb"))
    excl = {e["bid"] for e in (al_["related"] if rel else al_["items"])} | {b}
    cand = []
    for b2, mem in enumerate(by_b):
        if b2 in excl or lib[mem[0]].get("alb") is None:
            continue
        if rel:       # zugehoerige Veroeffentlichungen: alle Typen ausser Single
            if bkind[b2] == "Single":
                continue
        elif (bkind[b2] == "Single") == single:
            continue
        txt = S[mem[0]][2]
        if not all(w in txt for w in words):
            continue
        y2 = next((int(lib[q]["year"]) for q in mem if lib[q].get("year")), None)
        dist = abs(y2 - yr) if (y2 is not None and yr is not None) else 10 ** 4
        cand.append((dist, ix["bnorm"][b2], b2))
    cand.sort()
    out = []
    for dist, _n, b2 in cand[:20]:
        e = _rel_item(ix, b2, [])
        e["dist"] = None if dist >= 10 ** 4 else dist
        out.append(e)
    return {"items": out}


def _album_links(ix, alb, hid=None):
    """Album-Ansicht: fuer Releases anderer Typen als Single die Singles, deren Titel Nr. 1 ein Titel des Albums ist; fuer eine Single die Releases (ausser Singles), die den Titel Nr. 1 der Single enthalten.
    Gleicher Titel = dieselbe Regel wie beim Zusammenfassen doppelter Titel (_clusters)."""
    b = _balb(ix).get(int(alb)) if alb is not None else None
    if b is None:
        return {"mode": "", "items": [], "related": [], "rel_ok": False}
    lib, BID, bkind, by_b = ix["lib"], ix["BID"], ix["bkind"], ix["by_b"]
    bt = _bytitle(ix)
    keep = None if hid is None or isinstance(hid, range) else set(hid)
    first = lambda j: min(by_b[BID[j]], key=lambda q: (lib[q].get("disc") or 1, lib[q].get("ix") or 0, q)) == j
    single = bkind[b] == "Single"
    refs = [min(by_b[b], key=lambda q: (lib[q].get("disc") or 1, lib[q].get("ix") or 0, q))] if single else list(by_b[b])
    found = {}
    for i in refs:
        cands = [j for j in bt.get(_tkey(lib[i]["title"]), ()) if BID[j] != b and (keep is None or j in keep)
                 and ((bkind[BID[j]] != "Single") if single else (bkind[BID[j]] == "Single" and first(j)))]
        if not cands:
            continue
        mine = set(next((cl for cl in _clusters(ix, [i] + cands) if i in cl), []))
        ta = lib[i].get("tartist") or lib[i]["artist"]
        mine.update(j for j in cands if lib[j]["title"] == lib[i]["title"] and (lib[j].get("tartist") or lib[j]["artist"]) == ta)      # identischer Titel-Text und gleiche Track-Artist-Tags: feat. und Dauer/Jahr spielen keine Rolle
        for j in mine:
            if j != i and j in cands and BID[j] not in found:
                found[BID[j]] = (lib[j].get("added") or 0, lib[j]["title"])
    items = []
    pr = _alinks_prefs(alb)
    for bj, (ad, title) in sorted(found.items(), key=lambda kv: (kv[1][0], kv[0])):
        e = _rel_item(ix, bj, [])
        e["track"] = title
        e["man"], e["hidden"] = False, str(e["alb"]) in pr["hide"]
        items.append(e)
    balb, seen = _balb(ix), set(found)
    for rid in sorted(pr["add"]):      # von Hand hinzugefuegte Zuordnungen
        bj = balb.get(int(rid)) if rid.isdigit() else None
        if bj is None or bj == b or bj in seen or (bkind[bj] == "Single") == single:
            continue
        e = _rel_item(ix, bj, [])
        e["track"], e["man"], e["hidden"] = "", True, False
        items.append(e); seen.add(bj)
    return {"mode": "single" if single else "album", "items": items, "related": _related_all(ix, alb, b), "rel_ok": bkind[b] != "Single"}


# Zusaetze, die aus einem Titel eine zugehoerige Veroeffentlichung machen ('Album (Deluxe Edition)', 'Album (Live)', 'Album Promo', 'Album (Demo)' ...)
_REL_WORDS = re.compile(r"\b(ep|deluxe|editions?|expanded|extended|bonus|live|promo|demos?|remaster(?:ed)?|remix(?:es)?|anniversary|reissue|re-issue|versions?|instrumentals?|acoustic|unplugged|special|collector'?s|super)\b")
_REL_KIND_WORD = ("Live", "Demo", "Remix")      # Typ der laengeren Veroeffentlichung gilt wie ein Zusatzwort im Titel


def _related_all(ix, alb, b):
    """Zugehoerige Veroeffentlichungen samt manueller Korrektur (Ausblenden/Hinzufuegen, in beide Richtungen wirksam wie bei Single <-> Album)."""
    bkind = ix["bkind"]
    if bkind[b] == "Single":
        return []
    pr = _alinks_prefs(alb, "rlinks")
    items, seen = [], {b}
    for e in _related_releases(ix, b):
        e["man"], e["hidden"] = False, str(e["alb"]) in pr["hide"]
        items.append(e); seen.add(e["bid"])
    balb = _balb(ix)
    for rid in sorted(pr["add"]):
        bj = balb.get(int(rid)) if rid.isdigit() else None
        if bj is None or bj in seen or bkind[bj] == "Single":
            continue
        e = _rel_item(ix, bj, [])
        e["man"], e["hidden"] = True, False
        items.append(e); seen.add(bj)
    return items


def _related_releases(ix, b):
    """Zugehoerige Veroeffentlichungen: alle Typen ausser Single, gleicher Album-Artist. Ein Titel steht vollstaendig am Anfang des anderen (danach kein Buchstabe/keine Ziffer mehr), und der
    Rest ist ein Zusatz wie 'Deluxe Edition', 'Live', 'Promo', 'Demo', 'Bonus EP' (_REL_WORDS) - oder die laengere Veroeffentlichung ist selbst vom Typ Live, Demo oder Remix. Gleicher Titel
    bei anderem Typ (z. B. Album und Live-Album) gehoert ebenfalls dazu."""
    kind = ix["bkind"][b]
    if kind == "Single":
        return []
    lib, bmeta, bkind = ix["lib"], ix["bmeta"], ix["bkind"]
    me = _norm(bmeta[b][0]).strip()
    artist = _lc(bmeta[b][1])
    a = ix["AID"][ix["by_b"][b][0]]
    others = {ix["BID"][i] for i in ix["by_a"][a]} - {b}
    out = []
    for bj in others:
        if bkind[bj] == "Single" or _lc(bmeta[bj][1]) != artist:
            continue
        ot = _norm(bmeta[bj][0]).strip()
        if not me or not ot:
            continue
        if me == ot:
            if bkind[bj] != kind:
                out.append(bj)
            continue
        (short, lng), lk = ((me, ot), bkind[bj]) if ot.startswith(me) else ((ot, me), kind) if me.startswith(ot) else ((None, None), None)
        if short is None or lng[len(short)].isalnum():
            continue
        if _REL_WORDS.search(lng[len(short):]) or lk in _REL_KIND_WORD:
            out.append(bj)
    res = []
    for bj in sorted(out, key=lambda x: (ix["lib"][ix["by_b"][x][0]].get("year") or 0, x)):
        res.append(_rel_item(ix, bj, []))
    return res


def _collab(ix, nm, P, allts, own=None):
    """Haeufige Kollaborationen: Artists (nur bekannte), die auf demselben Titel erscheinen. Doppelte Titel (Album + Single usw.) zaehlen als Titelgruppe nur einmal;
    mindestens 2 gemeinsame Titel; Rangfolge nach Titelzahl, dann gemeinsamen Plays; hoechstens 10."""
    pi = _pidx(ix)
    pk, kn = pi["pk"], pi["kn"]
    own = set(own or ()) | {nm}
    cnt, ply, shared = {}, {}, {}
    lib = ix["lib"]
    cls = _clusters(ix, P)
    par = list(range(len(cls)))      # Titelgruppen, die nach _same_track dasselbe Stueck sind (z. B. Single und Album mit leicht anderer Dauer), zaehlen als ein Titel

    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    byk = {}
    for k, cl in enumerate(cls):
        byk.setdefault(_tkey(lib[cl[0]]["title"]), []).append(k)
    for ks in byk.values():
        for a_ in range(len(ks)):
            for b_ in range(a_ + 1, len(ks)):
                if find(ks[a_]) != find(ks[b_]) and any(_same_track(lib, pk, x, y) for x in cls[ks[a_]] for y in cls[ks[b_]]):
                    par[find(ks[a_])] = find(ks[b_])
    comp = {}
    for k, cl in enumerate(cls):
        comp.setdefault(find(k), []).extend(cl)
    for cl in comp.values():
        people = set()
        for i in cl:
            people.update(pk[i])
            al = _lc(ix["lib"][i]["artist"])      # Duo als Album Artist ('Mia & Noa'), auch wenn der Track-Artist-Text mit feat. weitergeht
            if al in kn and al not in VI_NAMES and len(_parts(al)) > 1:
                people.add(al)
        people -= own
        for o_ in own:
            people -= _parts(o_) - {o_}      # Seite eines Duos/Trios ('A & B'): die eigenen Mitglieder A und B sind keine Kollaboration
        # Zusammengesetzter Eintrag ('A & B', 'A x B'): nur die einzelnen bekannten Artists zaehlen, nicht zusaetzlich der Duo-Eintrag selbst (gilt nur hier, nicht bei aehnlichen Artists)
        multi = {p: {q for q in _parts(p) if q in kn} for p in people if len(_parts(p)) > 1}
        multi = {p: qs for p, qs in multi.items() if qs}
        people = {p for p in people if not (p in multi and own & multi[p])}      # Duo-Eintrag, in dem der Artist selbst vorkommt: nur die Partner zaehlen
        for p, qs in multi.items():          # Duo-Eintrag ohne den Artist ('A & B' auf der Seite von Z): die Einzelartists A und B zaehlen auf diesem Titel nicht zusaetzlich
            if p in people:
                people -= qs
        if not people:
            continue
        n = len(set().union(*(allts.get(i, ()) for i in cl)))
        rep = min(cl, key=lambda i: (lib[i].get("added") or 0, i))      # die zuerst zur Bibliothek hinzugefuegte Fassung steht fuer den Titel
        for p in people:
            cnt[p] = cnt.get(p, 0) + 1
            ply[p] = ply.get(p, 0) + n
            shared.setdefault(p, []).append((rep, n))
    rows = sorted(((p, c) for p, c in cnt.items() if c >= 2), key=lambda x: (-x[1], -ply[x[0]], x[0]))
    out = []
    for p, c in rows[:10]:
        a = kn[p]
        trs = []
        for rep, n in sorted(shared.get(p, ()), key=lambda x: (-x[1], lib[x[0]]["title"].lower(), x[0])):      # gemeinsame Titel, meistgespielte zuerst (Klick auf die Anzahl)
            t = lib[rep]
            trs.append({"rk": t["rk"], "title": t["title"], "artist": t.get("tartist") or t["artist"], "dur": t.get("dur") or 0, "alb": t.get("alb"),
                        "album": t["album"], "bid": ix["BID"][rep], "plays": n, "r": RAT["t"].get(t["rk"])})
        out.append({"name": ix["anames"][a], "art": ix["lib"][ix["by_a"][a][0]].get("art"), "n": c, "plays": ply[p], "tracks": trs})
    return out


def _merge_pairs():
    """Von Hand zusammengefuehrte Artists (nur in CrateLens): Liste (zugeordneter Name, Haupt-Artist)."""
    out = []
    for e in (_prefs_read().get("artmerge") or []):
        if isinstance(e, (list, tuple)) and len(e) == 2 and all(isinstance(x, str) and x.strip() for x in e):
            out.append((e[0].strip(), e[1].strip()))
    return out


def _alias_pairs():
    """Aliase (ab 2.0.0): weitere Namen eines Artists, die nicht als eigener Artist in der Bibliothek stehen muessen. Liste (Alias, Haupt-Artist)."""
    out = []
    for e in (_prefs_read().get("artalias") or []):
        if isinstance(e, (list, tuple)) and len(e) == 2 and all(isinstance(x, str) and x.strip() for x in e):
            out.append((e[0].strip(), e[1].strip()))
    return out


def _name_groups(norm):
    """Name (mit norm normalisiert) -> alle gleichgestellten Namen: Hauptartist, seine Aliase und die von Hand zugeordneten Artists."""
    mains = {}
    for nm, mn in list(_alias_pairs()) + list(_merge_pairs()):
        mains.setdefault(norm(mn), {norm(mn)}).add(norm(nm))
    by = {}
    for names in mains.values():
        for n in names:
            by.setdefault(n, set()).update(names)
    return by


def _alias_map():
    """Alias (klein) -> Haupt-Artist (klein)."""
    return {_lc(a): _lc(m) for a, m in _alias_pairs()}


def _merge_link_main():
    """Zugeordneter Artist-Name (klein) -> Name (klein) der Hauptseite, aus den von Hand zusammengefuehrten Artists."""
    return {_lc(l): _lc(m) for l, m in _merge_pairs()}


def _merge_main(ix, k, name):
    """Haupt-Artist (Index, Name) und zugeordnete Artists (Indizes) zu einem Artist; ohne Zuordnung (k, name, [])."""
    pairs = _merge_pairs()
    if not pairs:
        return k, name, []
    kn = _pidx(ix)["kn"]
    nm = _lc(ix["anames"][k]) if k is not None and 0 <= k < len(ix["anames"]) else _lc(name)
    main = next((m for l, m in pairs if _lc(l) == nm), None)      # dieser Artist ist selbst zugeordnet: weiter zur Hauptseite
    mk = kn.get(_lc(main)) if main else None
    if main and mk is not None:
        k, nm = mk, _lc(main)
    elif main:
        return k, name, []
    links = [kn[_lc(l)] for l, m in pairs if _lc(m) == nm and _lc(l) in kn and kn[_lc(l)] != k]
    return k, (ix["anames"][k] if k is not None and 0 <= k < len(ix["anames"]) else name), links


def artmerge_set(body):
    """Artists von Hand zusammenfuehren (nur in CrateLens, Plex bleibt unberuehrt): 'add'/'remove' = Namen, die der Seite des Artists 'name' zugeordnet bzw. wieder geloest werden.
    Keine Ketten: ein Artist gehoert hoechstens zu einer Hauptseite, und ein Haupt-Artist kann nicht selbst zugeordnet sein."""
    ix = ensure_index()
    kn = _pidx(ix)["kn"]
    main = (body.get("name") or "").strip()
    mk = kn.get(_lc(main))
    if mk is None:
        raise ValueError("Artist nicht gefunden")
    main = ix["anames"][mk]
    pairs = _merge_pairs()
    if any(_lc(l) == _lc(main) for l, _ in pairs):
        raise ValueError("Dieser Artist ist selbst einem anderen zugeordnet")
    for nm in (body.get("remove") or []):
        pairs = [(l, m) for l, m in pairs if not (_lc(l) == _lc(str(nm)) and _lc(m) == _lc(main))]
    for nm in (body.get("add") or []):
        k = kn.get(_lc(str(nm)))
        if k is None or k == mk:
            continue
        name = ix["anames"][k]
        if any(_lc(m) == _lc(name) for _, m in pairs) or any(_lc(l) == _lc(name) for l, _ in pairs):
            continue      # Haupt-Artist mit eigenen Zuordnungen oder schon zugeordnet (keine Ketten)
        pairs.append((name, main))
    ap = _alias_pairs()      # Aliase (ab 2.0.0): weitere Namen des Haupt-Artists, ohne eigenen Artist in der Bibliothek
    for nm in (body.get("alias_remove") or []):
        ap = [(a, m) for a, m in ap if not (_lc(a) == _lc(str(nm)) and _lc(m) == _lc(main))]
    for nm in (body.get("alias_add") or []):
        nm = re.sub(r"\s+", " ", str(nm)).strip()[:80]
        if not nm or _lc(nm) == _lc(main) or any(_lc(a) == _lc(nm) for a, _ in ap) or sum(1 for _, m in ap if _lc(m) == _lc(main)) >= 20:
            continue
        ap.append((nm, main))
    d = _prefs_read()
    nsl = [x for x in (d.get("nosplit") or []) if isinstance(x, str)]
    for nm in (body.get("nosplit_remove") or []):
        nsl = [x for x in nsl if _lc(x) != _lc(str(nm))]
    for nm in (body.get("nosplit_add") or []):
        nm = re.sub(r"\s+", " ", str(nm)).strip()[:120]
        if nm and all(_lc(x) != _lc(nm) for x in nsl):
            nsl.append(nm)
    if nsl:
        d["nosplit"] = nsl[-2000:]
    else:
        d.pop("nosplit", None)
    if pairs:
        d["artmerge"] = [[l, m] for l, m in pairs[:2000]]
    else:
        d.pop("artmerge", None)
    if ap:
        d["artalias"] = [[a, m] for a, m in ap[:2000]]
    else:
        d.pop("artalias", None)
    _prefs_write(d)
    for k_ in ("clu", "clmap", "clu_sig", "feat_ref", "feat_sig", "feat_cases", "mrg", "albgrp", "artgrp", "m3ugrp"):
        ix[k_] = None        # Titelgruppen berücksichtigen die Zuordnung
    ix["pmiss"] = None
    return {"ok": True, "links": _merge_links(ix, mk), "aliases": [a for a, m in ap if _lc(m) == _lc(main)], "nosplit": _nosplit_names(ix, mk)}


def _nosplit_names(ix, mk):
    """Namen dieser Artistseite (Haupt-Artist und zugeordnete), fuer die 'nie aufteilen' eingestellt ist."""
    ns = _nosplit_set()
    names = [ix["anames"][mk]] + [x["name"] for x in _merge_links(ix, mk)]
    return [n for n in names if _lc(n) in ns]


def _merge_links(ix, mk):
    kn = _pidx(ix)["kn"]
    nm = _lc(ix["anames"][mk])
    out = []
    for l, m in _merge_pairs():
        k = kn.get(_lc(l))
        if _lc(m) == nm and k is not None:
            idx = ix["by_a"][k]
            out.append({"name": ix["anames"][k], "art": ix["lib"][idx[0]].get("art") if idx else None, "n": len(idx)})
    return out


def artmerge_search(body):
    """Artist-Suche fuer das Zusammenfuehren: bekannte Artists, deren Name alle Suchwoerter enthaelt (Wortanfaenge zuerst), ohne den Artist selbst, schon zugeordnete und Haupt-Artists mit Zuordnungen; hoechstens 10."""
    ix = ensure_index()
    kn = _pidx(ix)["kn"]
    words = (body.get("q") or "").strip().lower().split()
    main = _lc(body.get("name"))
    if not words:
        return {"items": []}
    pairs = _merge_pairs()
    taken = {_lc(l) for l, _ in pairs} | {_lc(m) for _, m in pairs}
    out = []
    for nm, k in kn.items():
        if nm == main or nm in taken or not all(w in nm for w in words):
            continue
        idx = ix["by_a"][k]
        out.append((0 if nm.startswith(words[0]) else 1, -sum(ix["PLY"][i] for i in idx), nm, k))
    out.sort()
    return {"items": [{"name": ix["anames"][k], "art": ix["lib"][ix["by_a"][k][0]].get("art") if ix["by_a"][k] else None, "n": len(ix["by_a"][k]), "plays": -pl} for _, pl, _, k in out[:10]]}


def _artist_page(ix, k, name, src, hid, links=()):
    """Zusatzdaten der Artistseite: Meistgespielte Titel und Plays nach Track-Artist, 'Erscheint auf', Kollaborationen."""
    known = k is not None and 0 <= k < len(ix["anames"])
    nm = _lc(ix["anames"][k]) if known else _lc(name)
    vi = nm in VI_NAMES
    keep = None
    own = {nm} | {_lc(ix["anames"][a]) for a in links}      # Hauptseite eines zusammengefuehrten Artists: Titel aller zugeordneten Artists zaehlen mit
    if vi or not known:
        P = list(src)
    else:
        keep = None if isinstance(hid, range) else set(hid)
        P = sorted({i for n_ in own for i in _pidx(ix)["byname"].get(n_, ()) if keep is None or i in keep})
    allts = _all_tsd(ix)
    PE = list(src) if vi or not known else sorted({i for n_ in own for i in _pidx(ix)["byexact"].get(n_, ()) if keep is None or i in keep})      # Titel/Plays: ungeteilter Track-Artist
    sub = {i: allts[i] for i in PE if i in allts}
    cls = _clusters(ix, sub) if sub else []
    res = {"top": _top_tracks(ix, sub, 10, cls=cls),
           "plays": sum(len(set().union(*(sub[i] for i in cl))) for cl in cls)}      # Artist-Plays ohne Doppelzaehlung
    res["feat"], res["collab"] = ([], []) if vi else (_appears(ix, nm, P, own), _collab(ix, nm, P, allts, own))
    return res


def appears_set(body):
    """'Erscheint auf' bearbeiten: Eintraege aus-/einblenden, Releases von Hand hinzufuegen/entfernen (gespeichert je Artist in den Ansichts-Einstellungen)."""
    nm = _lc(body.get("name"))
    if not nm:
        raise ValueError("Artist missing")
    ids = lambda k: {str(int(x)) for x in (body.get(k) or [])}
    d = _prefs_read()
    ap = d.get("appears") if isinstance(d.get("appears"), dict) else {}
    cur = _appears_prefs(nm)
    hide, add = (cur["hide"] | ids("hide")) - ids("unhide"), (cur["add"] | ids("add")) - ids("remove")
    if hide or add:
        ap[nm] = {"hide": sorted(hide), "add": sorted(add)}
    else:
        ap.pop(nm, None)
    d["appears"] = ap
    _prefs_write(d)
    return {"ok": True}


# ---------------------------------------------------------------- m3u-Import (ab 1.5.9): Zeilen nach Muster zerlegen und in der Bibliothek suchen
M3U_EXT = ("mp3", "flac", "m4a", "m4b", "aac", "ogg", "oga", "opus", "wav", "wma", "alac", "aif", "aiff", "ape", "wv", "mpc", "mp2", "mka")
M3U_FIELDS = ("artist", "albumartist", "title", "album", "track", "dauer", "pfad")


def _m3u_rx(pat):
    """Muster mit {artist} {albumartist} {title} {album} {track} {dauer} {pfad} {*} in einen regulaeren Ausdruck umwandeln. Eine Dateiendung am Ende des Musters wird ignoriert (auch '.*'),
    Trennstriche '\\' und '/' gelten gleich. Gibt (Ausdruck, Feldnamen) zurueck."""
    pat = (pat or "").strip().replace("\\", "/")
    pat = re.sub(r"\.(\*|[A-Za-z0-9]{2,5})$", "", pat)
    if not pat:
        raise RuntimeError("Please enter a pattern.")
    rx, fields = "", []
    cls = "[^/]+?" if "/" in pat else ".+?"      # bei Ordnerpfaden gehoert ein Feld immer zu genau einem Ordner- oder Dateinamen
    for piece in re.split(r"(\{[^{}]*\})", pat):
        m = re.fullmatch(r"\{([^{}]*)\}", piece)
        if m:
            f = m.group(1).strip().lower()
            f = {"duration": "dauer", "path": "pfad", "album artist": "albumartist", "album_artist": "albumartist", "albumkünstler": "albumartist"}.get(f, f)       # englische Namen gelten auch
            if f == "*":
                rx += ".*?"
            elif f in M3U_FIELDS:
                if f in fields:          # ab 2.0.0: jeder Platzhalter darf mehrfach vorkommen, der Text muss dann an allen Stellen gleich sein
                    rx += "(?P=" + f + ")"
                else:
                    fields.append(f)
                    rx += "(?P<" + f + ">" + cls + ")"
            else:
                raise RuntimeError(f"Unknown placeholder {{{f}}}. Possible: {{artist}} {{albumartist}} {{title}} {{album}} {{track}} {{duration}} {{path}} {{*}}")
        else:
            rx += re.escape(piece).replace(r"\*", ".*?")
    if not fields:
        raise RuntimeError("The pattern needs at least {artist} or {title}.")
    return re.compile("^" + rx + "$", re.I | re.S), fields


def _m3u_parse(text, name=""):
    """Eintraege einer Playlist-Datei: [(Rohzeile, (Dauer_s, Text) oder None, Felder oder None)].
    m3u/m3u8/Textliste: Zeilen (mit #EXTINF); pls: File/Title/Length; xspf und wpl: Felder stehen schon in der Datei."""
    s = (text or "").lstrip("\ufeff")
    head = s.lstrip()[:400].lower()
    if head.startswith("<"):
        if re.search(r"<!(doctype|entity)", s, re.I):
            raise RuntimeError("This XML file contains disallowed declarations (DOCTYPE/ENTITY).")
        import xml.etree.ElementTree as ET
        try:
            root = ET.fromstring(s)
        except Exception:
            raise RuntimeError("The file is not a valid xspf or wpl file.")
        out = []
        for el in root.iter():
            ln = el.tag.rsplit("}", 1)[-1].lower()
            if ln == "track":
                d = {c.tag.rsplit("}", 1)[-1].lower(): (c.text or "").strip() for c in el}
                f = {"artist": d.get("creator", ""), "title": d.get("title", ""), "album": d.get("album", ""), "track": d.get("tracknum", "")}
                if d.get("duration", "").isdigit():
                    f["dauer"] = str(int(d["duration"]) // 1000)
                out.append((d.get("location") or (f["artist"] + " - " + f["title"]), None, {k: v for k, v in f.items() if v}))
            elif ln == "media" and el.get("src"):
                f = {"artist": el.get("trackArtist") or "", "title": el.get("trackTitle") or "", "album": el.get("albumTitle") or ""}
                out.append((el.get("src"), None, {k: v for k, v in f.items() if v} or None))
        return out
    lines = [x.strip() for x in s.splitlines()]
    if head.startswith("[playlist]"):
        kv = {}
        for ln in lines:
            m = re.match(r"(file|title|length)(\d+)\s*=(.*)$", ln, re.I)
            if m:
                kv.setdefault(int(m.group(2)), {})[m.group(1).lower()] = m.group(3).strip()
        out = []
        for n in sorted(kv):
            e = kv[n]
            if e.get("file"):
                try:
                    le = float(e.get("length") or 0)
                except Exception:
                    le = 0
                out.append((e["file"], (le, e.get("title", "")), None))
        return out
    out, pend = [], None
    for ln in lines:
        if not ln:
            continue
        if ln.startswith("#"):
            m = re.match(r"#EXTINF:\s*(-?\d+(?:\.\d+)?)\s*(?:,(.*))?$", ln, re.I)
            if m:
                pend = (float(m.group(1)), (m.group(2) or "").strip())
            continue
        out.append((ln, pend, None))
        pend = None
    return out


def _m3u_secs(v):
    v = str(v or "").strip()
    m = re.fullmatch(r"(\d+):(\d{1,2})(?::(\d{1,2}))?", v)
    if m:
        a = [int(x) for x in m.groups() if x is not None]
        return a[0] * 60 + a[1] if len(a) == 2 else a[0] * 3600 + a[1] * 60 + a[2]
    try:
        return float(v.replace(",", "."))
    except Exception:
        return None


def _m3u_index(ix):
    mi = ix.get("m3u")
    if mi is None:
        mi = {}
        for i, t in enumerate(ix["lib"]):
            mi.setdefault(_tkey(t["title"]), []).append(i)
        ix["m3u"] = mi
    return mi


def _m3u_match(ix, e):
    """Besten Bibliothekstitel zu einem Eintrag {artist,title,album,track,dur} suchen: (Status, [Titelindizes])."""
    lib = ix["lib"]
    tk = _tkey(e.get("title"))
    if not tk:
        return "no", []
    cands = _m3u_index(ix).get(tk, [])
    ak, alk, aak = _tkey(e.get("artist")), _tkey(e.get("album")), _tkey(e.get("albumartist"))
    aks = {ak}
    if ak:      # Aliase und von Hand zugeordnete Artists: alle Namen einer Hauptseite gelten gleich (Haupt-Artist, Aliase, zugeordnete Artists)
        grp = ix.get("m3ugrp")
        if grp is None or grp[0] != ix.get("sig"):
            by = _name_groups(_tkey)
            grp = ix["m3ugrp"] = (ix.get("sig"), by)
        aks |= grp[1].get(ak, set())
    tn = e.get("track")
    sc = []
    for i in cands:
        t = lib[i]
        s = 0
        if ak:
            names = {_tkey(t["artist"]), _tkey(t.get("tartist"))}
            names.update(_tkey(x) for x in _parts(_lc(t.get("tartist") or t["artist"])))
            if not (aks & names):
                continue
            s += 4
        if aak:         # Album-Artist getrennt vom Track-Artist: muss zum Album-Artist des Titels passen
            if aak != _tkey(t["artist"]):
                continue
            s += 2
        if alk:
            tk2 = _tkey(t["album"])
            s += 2 if tk2 == alk else (1 if alk in tk2 or tk2 in alk else 0)
        if tn and str(t.get("ix")) == str(tn):
            s += 1
        if e.get("dur") and t.get("dur") and abs(t["dur"] - e["dur"] * 1000) <= 3000:
            s += 1
        sc.append((s, i))
    if not sc:
        return "no", []
    top = max(s for s, _ in sc)
    best = [i for s, i in sc if s == top]
    if len(best) > 1 and len({(_tkey(lib[i]["album"]), _tkey(lib[i].get("tartist") or lib[i]["artist"])) for i in best}) == 1:
        best = best[:1]      # gleicher Titel doppelt im selben Album: kein Grund zur Rueckfrage
    return ("ok" if len(best) == 1 else "mb"), best[:8]


def m3u_preview(body):
    """Vorschau eines m3u-Imports: jede Eintragszeile nach dem Muster zerlegen und in der Bibliothek suchen."""
    ix = ensure_index()
    lib = ix["lib"]
    ents = _m3u_parse(body.get("text"), body.get("name") or "")
    extinf = bool(body.get("extinf"))
    pat = (body.get("pattern") or "").strip()
    rx = None
    if pat:
        rx = _m3u_rx(pat)[0]
    elif not extinf and any(d is None or not d.get("title") for _, _, d in ents):
        raise RuntimeError("Please enter a pattern.")
    rows, cnt = [], {"ok": 0, "mb": 0, "no": 0, "bad": 0}
    pr = _prefs_read()
    picks = pr.get("m3upick") or {}
    mapped = {k: str(v) for k, v in (pr.get("m3umap") or {}).items()}
    rkix = {str(x["rk"]): i for i, x in enumerate(lib)} if mapped else {}
    for raw, ext, direct in ents:
        line = raw.replace("\\", "/")
        m3 = re.search(r"\.([A-Za-z0-9]{2,5})$", line)
        if m3 and m3.group(1).lower() in M3U_EXT:
            line = line[:m3.start()]
        e = dict(direct) if direct else {}
        if rx is not None and not e.get("title"):
            m = rx.match(line)
            if m:
                e.update({k: v.strip() for k, v in m.groupdict().items() if v})
        if extinf and ext:
            if ext[0] and ext[0] > 0 and not e.get("dauer"):
                e["dauer"] = str(int(ext[0]))
            if ext[1]:
                a, sep, ti = ext[1].partition(" - ")
                if sep:
                    e.setdefault("artist", a.strip())
                    e.setdefault("title", ti.strip())
                else:
                    e.setdefault("title", ext[1])
        e.pop("pfad", None)
        if not e.get("title"):
            st, idx = "bad", []
        else:
            e["dur"] = _m3u_secs(e.get("dauer"))
            st, idx = _m3u_match(ix, e)
        pk = (_tkey(e.get("artist") or e.get("albumartist")) + "|" + _tkey(e.get("title"))) if e.get("title") else ""
        if st == "no" and pk and pk in mapped and mapped[pk] in rkix:       # von Hand zugeordneter Titel aus einem frueheren Import
            st, idx = "ok", [rkix[mapped[pk]]]
        cnt[st] += 1
        cands = [{"rk": lib[i]["rk"], "title": lib[i]["title"], "artist": lib[i].get("tartist") or lib[i]["artist"], "album": lib[i]["album"], "year": lib[i].get("year")} for i in idx]
        row = {"raw": raw, "artist": e.get("artist", "") or e.get("albumartist", ""), "title": e.get("title", ""), "album": e.get("album", ""), "st": st, "cands": cands}
        if pk:
            row["mkey"] = pk
            if pk in mapped and st == "ok" and cands and str(cands[0]["rk"]) == mapped[pk]:
                row["saved"] = True
        if st == "mb":      # fuer diesen Artist und Titel frueher getroffene Auswahl (Album oder '-' = ueberspringen)
            row["pkey"] = _tkey(e.get("artist") or cands[0]["artist"]) + "|" + _tkey(e.get("title"))
            v = picks.get(row["pkey"])
            if v == "-":
                row["pick"] = -1
            elif v:
                for k, c in enumerate(cands):
                    if _tkey(c["album"]) == v:
                        row["pick"] = k
                        break
        rows.append(row)
    return {"entries": len(ents), "counts": cnt, "rows": rows, "direct": bool(ents) and all(d and d.get("title") for _, _, d in ents)}



def _nosplit_set():
    """Namen (klein), die nie in mehrere Beteiligte aufgeteilt werden (feste Duos, im Dialog Artists zusammenfuehren eingestellt)."""
    return frozenset(_lc(x) for x in (_prefs_read().get("nosplit") or []) if isinstance(x, str) and x.strip())


_NP_SPLIT = re.compile(r"\s*(?:&|,|;|\bund\b|\band\b|\+|\bfeat\.?|\bft\.?|\bfeaturing\b|\bmit\b)\s*|\s+[xX]\s+", re.I)


def _np_names(t, kn, lm, a2m, memo=None, ns=frozenset()):
    """Beteiligte eines Titels in Originalschreibung: Artist-Tag (ggf. mehrere durch &, feat. usw. getrennt), danach Namen aus feat. im Titel; Aliase werden durch den Namen des
    Haupt-Artists ersetzt. Ist der ganze Tag ein bekannter Artist, bleibt er ein Eintrag ("Simon & Garfunkel") - ausser er ist von Hand einem Haupt-Artist zugeordnet und dieser
    (oder ein Alias von ihm) kommt im Namen vor ("A & B" bei A zugeordnet): dann werden die Namensteile einzeln gezeigt. memo: Zwischenspeicher je Tag fuer Massenabfragen."""
    tag = t.get("tartist") or t["artist"]
    names = memo.get(tag) if memo is not None else None
    if names is None:
        names = [n.strip() for n in _NP_SPLIT.split(tag or "") if n and n.strip()]
        if _lc(tag) in ns:      # fester Duo-Name: nie aufteilen
            names = [tag.strip()] if tag and tag.strip() else []
        elif _lc(tag) in kn and len(names) > 1:
            main = lm.get(_lc(tag))
            if not (main and any(_lc(n) == main or _lc(a2m.get(_lc(n), "")) == main for n in names)):
                names = [tag.strip()]
        names = [a2m.get(_lc(n), n) for n in names]
        if memo is not None:
            memo[tag] = names
    if _feat_part(t["title"]):
        for rx in _FEAT_RE:        # feat.-Namen aus dem Titel in der Originalschreibung (_feat_part liefert nur Kleinbuchstaben)
            m = re.search(rx.pattern, t["title"], re.I)
            if m:
                names = names + [a2m.get(_lc(n), n) for n in (n.strip() for n in _split_ns(m.group(1), ns)) if n]
                break
    return names


def _split_ns(txt, ns):
    """Wie _NP_SPLIT.split, aber Namen aus 'nie aufteilen' (ns, klein) bleiben auch innerhalb einer feat.-Angabe ein Eintrag (nur an Namensgrenzen)."""
    if ns:
        low = txt.lower()
        hits = []
        for n in sorted(ns, key=len, reverse=True):
            st = 0
            while n:
                i = low.find(n, st)
                if i < 0:
                    break
                j = i + len(n)
                if (i == 0 or not low[i - 1].isalnum()) and (j == len(low) or not low[j].isalnum()) and not any(i < b and a < j for a, b in hits):
                    hits.append((i, j))
                st = j
        if hits:
            hits.sort()
            out, pos = [], 0
            for a, b in hits:
                out += _NP_SPLIT.split(txt[pos:a])
                out.append(txt[a:b])
                pos = b
            out += _NP_SPLIT.split(txt[pos:])
            return [x for x in out if x and x.strip()]
    return _NP_SPLIT.split(txt)


def np_info(rk):
    """Now-Playing: Beteiligte Kuenstler*innen eines Titels. Zuerst der Artist aus dem Artist-Tag (ggf. mehrere durch &, feat. usw. getrennt), danach Namen aus feat. im Titel.
    Rolle 'Artist' fuer den ersten, 'Feature' fuer alle weiteren. Mit Artist-ID, wenn der Name eine eigene Artistseite hat; 'inlib' = Artist steht in der Bibliothek."""
    ix = ensure_index()
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
    i = rki.get(int(rk))
    if i is None:
        return {"people": []}
    t = ix["lib"][i]
    kn = _pidx(ix)["kn"]
    tag = t.get("tartist") or t["artist"]
    names = _np_names(t, kn, _merge_link_main(), {_lc(a): m for a, m in _alias_pairs()}, None, _nosplit_set())
    out, seen = [], set()
    for n in names:
        l = _lc(n)
        if l in seen or l in VI_NAMES:
            continue
        seen.add(l)
        a = kn.get(l)
        idx = ix["by_a"][a] if a is not None else []
        out.append({"name": ix["anames"][a] if a is not None else n, "role": "Artist" if not out else "Feature", "art": ix["lib"][idx[0]].get("art") if idx else None, "inlib": a is not None})
    return {"people": out, "tag": tag, "album": t["album"], "year": t.get("year"), "ix": t.get("ix") or 0, "alb": t.get("alb")}


def np_search(q, limit=20):
    """Now-Playing: Titel der Bibliothek nach Titel, Artist oder Album durchsuchen (Suchtexte werden einmal je Indexstand aufgebaut)."""
    ix = ensure_index()
    with LIBX["lock"]:
        if ix.get("npq_sig") != ix["sig"]:
            ix["npq"] = [(_lc(x["title"]) + "\t" + _lc(x.get("tartist") or x["artist"]) + "\t" + _lc(x["album"])) for x in ix["lib"]]
            ix["npq_sig"] = ix["sig"]
        npq = ix["npq"]
    words = [w for w in _lc(q).split() if w]
    if not words:
        return []
    lib, ply = ix["lib"], ix["PLY"]
    hit = []
    for i, s in enumerate(npq):
        if all(w in s for w in words):
            hit.append(i)
            if len(hit) >= 3000:
                break
    q0 = _lc(q)
    hit.sort(key=lambda i: (0 if npq[i].split("\t")[0].startswith(q0) else 1, -ply[i]))
    return [{"rk": lib[i]["rk"], "title": lib[i]["title"], "artist": lib[i].get("tartist") or lib[i]["artist"], "alb": lib[i].get("alb"),
             "album": lib[i]["album"], "dur": lib[i].get("dur") or 0, "r": RAT["t"].get(lib[i]["rk"])} for i in hit[:limit]]


# ---- 2.0.0: Neue Releases (Discovery) ----
MB_BASE = "https://musicbrainz.org/ws/2/"
DEEZER_BASE = "https://api.deezer.com/"
IT_BASE = "https://itunes.apple.com/"
MB_GAP = 1.5                  # MusicBrainz erlaubt etwa eine Anfrage pro Sekunde; mit Reserve, damit ein ausgelasteter Dienst seltener mit 503 antwortet
DZ_GAP = 0.25                 # Deezer: hoechstens etwa 4 Anfragen pro Sekunde (Dienstgrenze liegt bei 50 je 5 s)
IT_GAP = 3.1                  # iTunes-Suche: etwa 20 Anfragen pro Minute
_MB_LAST = [0.0]
_MB_LOCK = threading.Lock()
_DZ_LAST = [0.0]
_DZ_LOCK = threading.Lock()
_DZ_BLOCK = [0.0]             # bis zu diesem Zeitpunkt wird Deezer ausgelassen (nach Quota-Meldung)
_IT_LAST = [0.0]
_IT_LOCK = threading.Lock()
_IT_BLOCK = [0.0]
_DISC_LOCK = threading.Lock()
DISC_FILE = DATA / "Neue_Releases.json"       # zwischengespeicherte Dienstdaten je Artist (7 Tage)
DISC_TTL = 7 * 86400


class _HttpErr(RuntimeError):
    def __init__(self, code, msg=""):
        super().__init__(msg or f"HTTP {code}")
        self.code = code


def _http_json(url, timeout=15):
    try:
        raw = urllib.request.urlopen(urllib.request.Request(url, headers=_UA), timeout=timeout).read()
    except urllib.error.HTTPError as e:
        msg = ""
        try:
            d = json.loads(e.read())
            if isinstance(d, dict) and d.get("message"):
                msg = str(d["message"])
        except Exception:
            pass
        raise _HttpErr(e.code, msg)
    return json.loads(raw)

# -- neue Releases --
_DISC_ADD = {"deluxe", "single", "ep", "edition", "version", "expanded", "special", "bonus", "remastered", "remaster", "explicit", "standard", "digital", "limited", "ltd"}


def _disc_base(title):
    """Albumtitel ohne Zusaetze wie Deluxe, Single, EP (live, Remix und Zahlen bleiben erhalten)."""
    s = _lc(title)

    def grp(m):
        w = re.findall(r"[^\W_]+", m.group(1))
        return "" if w and all(x in _DISC_ADD for x in w) else m.group(0)
    s = re.sub(r"[\(\[]([^\)\]]*)[\)\]]", grp, s)
    s = re.sub(r"\s[-–—]\s+([^-–—]*)$", grp, s)
    s = re.sub(r"(?:\s[-–—]|[-–—]\s?)([^-–—\s][^-–—]*)$", lambda m: "" if (re.fullmatch(r"(?:" + "|".join(sorted(_DISC_ADD)) + r")(?:\s+(?:" + "|".join(sorted(_DISC_ADD)) + r"))*", m.group(1).strip()) and m.start() > 0) else m.group(0), s)
    s = re.sub(r"(?:\s+(?:" + "|".join(sorted(_DISC_ADD)) + r"))+$", "", s)
    return re.sub(r"[\W_]+", "", _norm(s))


def _disc_libalb(ix):
    """Alben der Bibliothek: (Basistitel, voller Titel normalisiert, Artistnamen klein, Titelanzahl)."""
    if ix.get("disc_sig") == ix["sig"] and ix.get("disc_la") is not None:
        return ix["disc_la"]
    acc = {}
    for t in ix["lib"]:
        k = t.get("alb") if t.get("alb") is not None else (t["album"], t["artist"])
        e = acc.get(k)
        if e is None:
            e = acc[k] = [t["album"], set(), 0]
        e[2] += 1
        for nm in (t["artist"], t.get("tartist")):
            if nm and _lc(nm) not in VI_NAMES:
                e[1].update(_parts(nm))
                e[1].add(_lc(nm))
    out = [(_disc_base(a), _tkey(a), arts, n) for a, arts, n in acc.values()]
    ix["disc_la"], ix["disc_sig"] = out, ix["sig"]
    return out


def _disc_cache_read():
    try:
        d = json.loads(DISC_FILE.read_text(encoding="utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}

def _disc_cache_write(d):
    DATA.mkdir(exist_ok=True)
    DISC_FILE.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")

def _mb_get(path, **q):
    """MusicBrainz-Anfrage mit Abstand zwischen den Anfragen; bei 503 (Dienst ausgelastet) bis zu dreimal mit wachsender Pause wiederholen."""
    q["fmt"] = "json"
    url = MB_BASE + path + "?" + urllib.parse.urlencode(q)
    for k, pause in enumerate((0, 3, 8, 15)):
        if pause:
            time.sleep(pause)
        with _MB_LOCK:
            w = MB_GAP - (time.time() - _MB_LAST[0])
            if w > 0:
                time.sleep(w)
            try:
                return _http_json(url)
            except _HttpErr as e:
                if e.code not in (429, 502, 503, 504) or k == 3:
                    raise
            finally:
                _MB_LAST[0] = time.time()

def _src_musicbrainz(name):
    d = _mb_get("artist/", query='artist:"' + name.replace('"', " ") + '"', limit=5)
    hit = next((a for a in d.get("artists", []) if _lc(a.get("name")) == _lc(name) and int(a.get("score") or 0) >= 85), None)
    if not hit:
        return []
    out = []
    for off in (0, 100, 200):
        r = _mb_get("release-group", artist=hit["id"], type="album|ep|single", limit=100, offset=off, inc="artist-credits")
        lst = r.get("release-groups", [])
        for g in lst:
            ac = [(x.get("artist") or {}).get("name") or x.get("name") for x in g.get("artist-credit", []) if isinstance(x, dict)]
            out.append({"title": g.get("title") or "", "kind": (g.get("primary-type") or "Album"), "sec": g.get("secondary-types") or [], "date": g.get("first-release-date") or "",
                        "artists": [a for a in ac if a] or [name], "url": "https://musicbrainz.org/release-group/" + str(g.get("id")), "src": "MusicBrainz", "n": None})
        if len(lst) < 100:
            break
    return out


def _dz_get(url):
    """Deezer-Anfrage mit globalem Abstand (hoechstens etwa 4 pro Sekunde). Bei der Quota-Meldung ca. 6 s warten und einmal wiederholen, sonst Deezer fuer 60 s auslassen."""
    for att in (0, 1):
        if time.time() < _DZ_BLOCK[0]:
            raise RuntimeError("Limit reached")
        quota, d = False, None
        with _DZ_LOCK:
            w = DZ_GAP - (time.time() - _DZ_LAST[0])
            if w > 0:
                time.sleep(w)
            try:
                d = _http_json(url)
            except _HttpErr as e:
                if e.code == 429 or "quota" in str(e).lower():
                    quota = True
                else:
                    raise
            finally:
                _DZ_LAST[0] = time.time()
        er = d.get("error") if isinstance(d, dict) else None
        if isinstance(er, dict) and (er.get("code") == 4 or "quota" in str(er.get("message") or "").lower()):
            quota = True
        if not quota:
            return d
        if att == 0:
            time.sleep(6)
            continue
        _DZ_BLOCK[0] = time.time() + 60
        raise RuntimeError("Limit reached")


def _src_deezer(name):
    d = _dz_get(DEEZER_BASE + "search/artist?" + urllib.parse.urlencode({"q": name, "limit": 5}))
    hit = next((a for a in d.get("data", []) if _lc(a.get("name")) == _lc(name)), None)
    if not hit:
        return []
    out, url, pages = [], DEEZER_BASE + f"artist/{hit['id']}/albums?limit=100", 0
    while url and pages < 3:
        r = _dz_get(url)
        for a in r.get("data", []):
            rt = _lc(a.get("record_type"))
            out.append({"title": a.get("title") or "", "kind": {"album": "Album", "ep": "EP", "single": "Single"}.get(rt, "Album"), "sec": ["Compilation"] if rt == "compile" else [],
                        "date": a.get("release_date") or "", "artists": [name], "url": a.get("link") or "", "src": "Deezer", "n": None, "did": a.get("id")})
        url = r.get("next")
        pages += 1
    return out


def _it_get(url):
    """iTunes-Suche: etwa 20 Anfragen pro Minute; bei Sperre (403/429) wird die Quelle kurz ausgelassen."""
    if time.time() < _IT_BLOCK[0]:
        raise RuntimeError("Limit reached")
    with _IT_LOCK:
        w = IT_GAP - (time.time() - _IT_LAST[0])
        if w > 0:
            time.sleep(w)
        try:
            return _http_json(url)
        except _HttpErr as e:
            if e.code in (403, 429):
                _IT_BLOCK[0] = time.time() + 90
                raise RuntimeError("Limit reached")
            raise
        finally:
            _IT_LAST[0] = time.time()


def _src_it(name):
    d = _it_get(IT_BASE + "search?" + urllib.parse.urlencode({"term": name, "media": "music", "entity": "album", "attribute": "artistTerm", "limit": 200}))
    out, nm = [], _lc(name)
    for a in d.get("results", []):
        an = a.get("artistName") or ""
        t = a.get("collectionName") or ""
        if not t or (_lc(an) != nm and nm not in _parts(an)):
            continue
        kind = "Album"
        m = re.search(r"\s+-\s+(Single|EP)$", t)
        if m:
            kind, t = m.group(1), t[:m.start()]
        n = a.get("trackCount")
        out.append({"title": t, "kind": kind, "sec": [], "date": (a.get("releaseDate") or "")[:10], "artists": [an], "url": a.get("collectionViewUrl") or "", "src": "iTunes",
                    "n": n if isinstance(n, int) and n > 0 else None})
    return out

def _disc_fetch(name, force=False):
    """Dienstdaten zu einem Artist, je Dienst 7 Tage zwischengespeichert (die Dienste laufen parallel). Ein ausgefallener Dienst wird uebersprungen und nicht
    zwischengespeichert; Fehler stehen in 'err'."""
    now = time.time()
    cache = _disc_cache_read()
    rel, err, todo = [], [], []
    for label, fn in (("MusicBrainz", _src_musicbrainz), ("Deezer", _src_deezer), ("iTunes", _src_it)):
        e = cache.get(_lc(name) + "|" + label)
        if e and not force and now - e.get("ts", 0) < DISC_TTL:
            rel += e["rel"]
        else:
            todo.append((label, fn))
    if todo:
        res = {}

        def run(label, fn):
            try:
                res[label] = (True, fn(name))
            except Exception as ex:
                res[label] = (False, str(ex))
        ths = [threading.Thread(target=run, args=(l, f), daemon=True) for l, f in todo]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        fresh = {}
        for label, _ in todo:
            ok, v = res.get(label, (False, "Error"))
            if ok:
                rel += v
                fresh[_lc(name) + "|" + label] = {"ts": now, "rel": v}
            else:
                err.append(f"{label}: {v}")
        if fresh:
            with _DISC_LOCK:
                cache = _disc_cache_read()
                cache.update(fresh)
                if len(cache) > 9000 or any("|" not in k for k in cache):
                    cache = {k: v for k, v in cache.items() if "|" in k}
                    for k_ in sorted(cache, key=lambda k: cache[k].get("ts", 0))[:max(0, len(cache) - 8000)]:
                        cache.pop(k_, None)
                _disc_cache_write(cache)
    return rel, err

def _disc_deezer_count(did, cc, newc):
    """Titelanzahl eines Deezer-Albums (30 Tage zwischengespeichert; cc = gelesene Zwischenspeicherdaten, newc = neu hinzugekommene Eintraege)."""
    k = "dzn|" + str(did)
    e = cc.get(k)
    if e and time.time() - e.get("ts", 0) < 30 * 86400:
        return e.get("n")
    try:
        n = int(_dz_get(DEEZER_BASE + f"album/{did}").get("nb_tracks") or 0) or None
    except Exception:
        return None
    if n:
        newc[k] = {"ts": time.time(), "n": n}
    return n

def _disc_compare(ix, rel):
    """Dienst-Releases, die nicht in der Bibliothek stehen. Artist: Namensteile muessen sich ueberschneiden (A findet A & B und umgekehrt; Aliase gelten als der Hauptartist).
    Albumtag: Zusaetze wie Deluxe/Single/EP werden ignoriert, solange die Titelanzahl gleich ist (nur wenn der Dienst sie liefert); live, Remix und Zahlen zaehlen mit.
    Singles: keine Titelzahl-Abfrage, sie gelten als vorhanden, sobald der Basistitel in der Bibliothek passt. Bei abweichender Titelzahl steht 'tdiff' am Treffer."""
    la = _disc_libalb(ix)
    amap = _alias_map()
    grp = _name_groups(_lc)
    cc, newc = _disc_cache_read(), {}
    merged = {}
    for r in rel:
        base = _disc_base(r["title"])
        if not base:
            continue
        arts = set()
        for a in r.get("artists") or []:
            arts.update(_parts(a))
            arts.add(_lc(a))
        arts |= {amap[x] for x in list(arts) if x in amap}
        marts = set(arts)      # zum Abgleich: alle Namen der Gruppe (Hauptartist, Aliase, zugeordnete Artists) gelten gleich, in beide Richtungen; der Schluessel unten bleibt unveraendert
        for x in list(arts):
            marts |= grp.get(x, set())
        full = _tkey(r["title"])
        same = [(lb, lf, n) for lb, lf, la_arts, n in la if lb == base and (la_arts & marts)]
        found, diff = False, None
        if r["kind"] == "Single":
            found = bool(same)
        else:
            for lb, lf, n in same:
                if lf == full:
                    found = True
                    break
                cnt = r.get("n")
                if cnt is None and r.get("did"):
                    cnt = r["n"] = _disc_deezer_count(r["did"], cc, newc)
                if cnt is None or cnt == n:
                    found = True
                    break
                if diff is None:
                    diff = {"lib": n, "n": cnt, "src": r["src"]}
        if found:
            continue
        k = (base, r["kind"], _lc(sorted(arts)[0]) if arts else "")
        m = merged.get(k)
        if m is None:
            merged[k] = m = {"title": r["title"], "kind": r["kind"], "sec": r.get("sec") or [], "date": r.get("date") or "", "artists": r.get("artists") or [], "links": [], "tdiff": diff,
                             "key": base + "|" + (_lc(sorted(arts)[0]) if arts else "")}
        else:
            if r.get("date") and (not m["date"] or r["date"] < m["date"]):
                m["date"] = r["date"]
            if diff and not m["tdiff"]:
                m["tdiff"] = diff
        if r.get("url") and not any(l["src"] == r["src"] for l in m["links"]):
            m["links"].append({"src": r["src"], "url": r["url"]})
    if newc:
        with _DISC_LOCK:
            c = _disc_cache_read()
            c.update(newc)
            _disc_cache_write(c)
    out = sorted(merged.values(), key=lambda x: x["date"] or "0000", reverse=True)
    lim = (datetime.now() - timedelta(days=365)).strftime("%Y-%m-%d")
    for x in out:
        x["new"] = bool(x["date"]) and x["date"][:10].ljust(10, "9") >= lim
    return out

def _disc_names(ix, name):
    """Namen eines Artists plus die von Hand zugeordneten (zusammengefuehrten) Artists und seine Aliase."""
    nm = _lc(name)
    names = [name]
    for pairs in (_merge_pairs(), _alias_pairs()):
        for l, m in pairs:
            if _lc(m) == nm and all(_lc(l) != _lc(x) for x in names):
                names.append(l)
    return names[:8]

def _disc_artist(ix, name, force=False):
    rel, err = [], []
    for n in _disc_names(ix, name):
        r, e = _disc_fetch(n, force)
        rel += r
        err += [x for x in e if x not in err]
    ign = set(_prefs_read().get("discign") or [])
    items = _disc_compare(ix, rel)
    shown = [x for x in items if x["key"] not in ign]
    return shown, len(items) - len(shown), err

def disc_artist(body):
    ix = ensure_index()
    name = (body.get("name") or "").strip()
    if not name:
        raise ValueError("Artist missing")
    items, ign, err = _disc_artist(ix, name, bool(body.get("force")))
    ca = _disc_cache_read()
    tss = [ca[k]["ts"] for k in (_lc(name) + "|" + l for l in ("MusicBrainz", "Deezer", "iTunes")) if k in ca]
    return {"name": name, "items": items, "ignored": ign, "err": err, "ts": min(tss) if tss else None}

def disc_ignore(body):
    d = _prefs_read()
    lst = list(d.get("discign") or [])
    if body.get("reset"):
        lst = []
    elif body.get("key") and str(body["key"]) not in lst:
        lst.append(str(body["key"])[:300])
    d["discign"] = lst[-3000:]
    _prefs_write(d)
    return {"ok": True, "n": len(d["discign"])}


def pmiss_list(body):
    """Beteiligte ohne eigenen Eintrag in der Bibliothek (aus Artist-Tags und feat. im Titel, Aliase und Zuordnungen beruecksichtigt) mit der Zahl der Releases, auf denen sie beteiligt sind;
    nur Namen mit mindestens 2 Releases, meiste zuerst. Die Schwelle (mehr als N) waehlt die Oberflaeche. 'ign' = von Hand ignoriert."""
    ix = ensure_index()
    sig = (ix["sig"], json.dumps([_merge_pairs(), _alias_pairs(), sorted(_nosplit_set())]))
    c = ix.get("pmiss")
    if not c or c[0] != sig:
        kn = _pidx(ix)["kn"]
        lm, a2m, memo, pmemo, acc = _merge_link_main(), {_lc(a): m for a, m in _alias_pairs()}, {}, {}, {}
        ns = _nosplit_set()
        for t in ix["lib"]:
            aa = t["artist"]
            ps = pmemo.get(aa)
            if ps is None:
                ps = pmemo[aa] = {_lc(aa)} | set(_parts(aa))
            alb = t.get("alb") if t.get("alb") is not None else (t["album"], aa)
            for nm in _np_names(t, kn, lm, a2m, memo, ns):
                l = _lc(nm)
                if l and l not in kn and l not in VI_NAMES and l not in ps:
                    e = acc.get(l)
                    if e is None:
                        e = acc[l] = [nm, set()]
                    e[1].add(alb)
        items = sorted(({"name": e[0], "n": len(e[1])} for e in acc.values() if len(e[1]) >= 2), key=lambda x: (-x["n"], x["name"].lower()))[:3000]
        c = ix["pmiss"] = (sig, items)
    ign = {_lc(x) for x in (_prefs_read().get("partign") or [])}
    return {"items": [dict(x, ign=_lc(x["name"]) in ign) for x in c[1]]}


def pmiss_ignore(body):
    d = _prefs_read()
    lst = list(d.get("partign") or [])
    if body.get("reset"):
        lst = []
    else:
        have = {_lc(x) for x in lst}
        for nm in body.get("names") or []:
            nm = str(nm).strip()[:120]
            if not nm:
                continue
            if body.get("on", True):
                if _lc(nm) not in have:
                    lst.append(nm)
                    have.add(_lc(nm))
            else:
                lst = [x for x in lst if _lc(x) != _lc(nm)]
                have.discard(_lc(nm))
    d["partign"] = lst[-5000:]
    _prefs_write(d)
    return {"ok": True, "n": len(d["partign"])}


DISC_SCAN = {"busy": False, "done": 0, "total": 0, "items": [], "incomplete": [], "errc": {}, "kinds": None, "stop": False}


def _disc_scan_run(names, kinds):
    ix = ensure_index()
    try:
        for n in names:
            if DISC_SCAN["stop"]:
                break
            try:
                items, _, err = _disc_artist(ix, n)
                for x in items:
                    if kinds is None or x["kind"] in kinds:
                        DISC_SCAN["items"].append(dict(x, artist=n))
                msgs = err
            except Exception as ex:
                msgs = [str(ex)]
            if msgs:      # dieser Artist ist unvollstaendig (ein Dienst war nicht erreichbar): merken, damit er einzeln erneut geprueft werden kann
                DISC_SCAN["incomplete"].append(n)
                for m_ in msgs:
                    DISC_SCAN["errc"][m_] = DISC_SCAN["errc"].get(m_, 0) + 1
            DISC_SCAN["done"] += 1
    finally:
        DISC_SCAN["busy"] = False

def disc_scan_start(body):
    """Release-Pruefung fuer mehrere Artists: 'top' = die meistgespielten N, 'r20' = mindestens 20 Plays in den letzten 2 Monaten, 'names' = ausdrueckliche Liste;
    'retry' = nur diese Artists erneut pruefen (die bisherigen Treffer der anderen bleiben stehen)."""
    if DISC_SCAN["busy"]:
        return DISC_SCAN_state()
    ix = ensure_index()
    if isinstance(body.get("names"), list):
        names = []
        for x in body["names"]:
            x = str(x).strip()
            if x and x not in names:
                names.append(x)
        names = names[:300]
    else:
        linked = {_lc(l) for l, _ in _merge_pairs()}
        mode = body.get("top")
        if mode == "r20":
            ap = _art_plays_since(ix, (datetime.now() - timedelta(days=61)).isoformat())
        else:
            ap = _art_plays(ix)
        rank = sorted(((ap.get(_lc(nm), 0), nm) for nm in ix["anames"] if _lc(nm) not in VI_NAMES and _lc(nm) not in linked), key=lambda x: -x[0])
        if mode == "r20":
            names = [n for p, n in rank if p >= 20][:500]
        else:
            names = [n for _, n in rank[:max(1, min(1000, int(mode or 50)))]]
    retry = bool(body.get("retry"))
    kinds = DISC_SCAN.get("kinds") if retry else ({"Album", "EP"} if body.get("albums_only") else None)
    keep = [x for x in DISC_SCAN["items"] if x.get("artist") not in set(names)] if retry else []
    DISC_SCAN.update(busy=True, done=0, total=len(names), items=keep, incomplete=[], errc={}, stop=False, kinds=kinds)
    threading.Thread(target=_disc_scan_run, args=(names, kinds), daemon=True).start()
    return DISC_SCAN_state()

def DISC_SCAN_state():
    items = sorted(DISC_SCAN["items"], key=lambda x: x.get("date") or "", reverse=True)      # nach Veroeffentlichung: neueste zuerst, ohne Datum am Ende
    ec = sorted(DISC_SCAN["errc"].items(), key=lambda x: -x[1])
    return {"busy": DISC_SCAN["busy"], "done": DISC_SCAN["done"], "total": DISC_SCAN["total"], "items": items[:500],
            "err": [m if n < 2 else f"{m} ×{n}" for m, n in ec[:5]], "incomplete": list(DISC_SCAN["incomplete"][:300]),
            "inc_src": sorted({m.split(":")[0] for m, _ in ec if ":" in m})}

def disc_scan_stop(body):
    DISC_SCAN["stop"] = True
    return DISC_SCAN_state()


def appears_search(body):
    """Release-Suche fuer 'Erscheint auf': die 10 besten Treffer in Album-Tag oder Titel-Tag; Treffer nur im Artist-Tag stehen dahinter und nur, wenn noch Platz ist."""
    ix = ensure_index()
    pi = _pidx(ix)
    words = (body.get("q") or "").strip().lower().split()
    nm = _lc(body.get("name"))
    if not words:
        return {"items": []}
    lib, BID, S, PLY = ix["lib"], ix["BID"], ix["S"], ix["PLY"]
    if pi["tl"] is None:
        pi["tl"] = [x["title"].lower() for x in lib]
        pi["blc"] = [(al or "").lower() for al, _ in ix["bmeta"]]
    tl, blc = pi["tl"], pi["blc"]
    score = {}
    for b, al in enumerate(blc):
        if all(w in al for w in words):
            score[b] = 3
    for i in range(len(lib)):
        b = BID[i]
        if score.get(b, 0) >= 2:
            continue
        if all(w in tl[i] for w in words):
            score[b] = 2
        elif score.get(b, 0) < 1 and all(w in S[i][0] for w in words):
            score[b] = 1
    own = {nm} | {_lc(ix["anames"][a]) for a in _merge_main(ix, pi["kn"].get(nm), body.get("name"))[2]}
    excl = {e["bid"] for e in _appears(ix, nm, sorted({i for n_ in own for i in pi["byname"].get(n_, ())}), own)}
    cand = []
    for b, sc in score.items():
        if b in excl or _lc(ix["bmeta"][b][1]) in own or ix["lib"][ix["by_b"][b][0]].get("alb") is None:
            continue
        cand.append((-sc, -sum(PLY[i] for i in ix["by_b"][b]), ix["bnorm"][b], b))
    cand.sort()
    top = [c for c in cand if c[0] <= -2][:10]
    if len(top) < 10:
        top += [c for c in cand if c[0] == -1][:10 - len(top)]
    return {"items": [{**_rel_item(ix, c[3], []), "via": "artist" if c[0] == -1 else "title" if c[0] == -2 else "album"} for c in top]}


def lib_similar_artists(body):
    """Aehnliche Kuenstler*innen ueber die Plex-Aehnlichkeit (Plex-Funktion 'similar'); nur Artists mit eigener Artistseite, hoechstens 10."""
    ix = ensure_index()
    pi = _pidx(ix)
    try:
        art = int(body.get("art"))
    except Exception:
        art = None
        a0 = pi["kn"].get(_lc(body.get("name") or "")) if body.get("name") else None      # Rechtsklick auf einen Artistnamen: ueber den Namen
        if a0 is not None:
            try:
                art = int(ix["lib"][ix["by_a"][a0][0]].get("art"))
            except Exception:
                art = None
        if art is None:
            return {"items": []}
    b, t = conn()

    def fetch():
        got = []
        try:
            got = api(b, t, f"/library/metadata/{art}/similar", count=40).get("Metadata") or []
        except Exception:
            pass
        if not got:
            try:
                for h in api(b, t, f"/hubs/metadata/{art}/related").get("Hub") or []:
                    if "similar" in (str(h.get("hubIdentifier") or "") + str(h.get("title") or "")).lower() and h.get("Metadata"):
                        got = h["Metadata"]; break
            except Exception:
                pass
        return [(m.get("ratingKey"), m.get("title")) for m in got]
    found = _ttl(("simart", art), 600, fetch)
    hid = _hidden(ix, body.get("hide"))
    vis = None if isinstance(hid, range) else {ix["AID"][i] for i in hid}
    own = pi["by_art"].get(art)
    items, seen = [], set()
    for rk, title in found:
        try:
            a = pi["by_art"].get(int(rk))
        except Exception:
            a = None
        if a is None:
            a = pi["kn"].get(_lc(title))
        if a is None or a == own or a in seen or _lc(ix["anames"][a]) in VI_NAMES or (vis is not None and a not in vis):
            continue
        seen.add(a)
        items.append({"name": ix["anames"][a], "art": ix["lib"][ix["by_a"][a][0]].get("art")})
        if len(items) >= 10:
            break
    return {"items": items}


def _balb(ix):
    if ix.get("balb_sig") != ix["sig"]:
        m = {}
        for b, idxs in enumerate(ix["by_b"]):
            for i in idxs:
                a = ix["lib"][i].get("alb")
                if a is not None:
                    m.setdefault(int(a), b)
        ix["balb"], ix["balb_sig"] = m, ix["sig"]
    return ix["balb"]


HOME_COLL = (("neu", "new release"), ("fav", "favorite album"), ("jub", "anniversar"))     # Smart Collections der Startseite (Suchbegriff im Namen)


def _clusters(ix, ref, info=None):
    """Gleiche Titel zusammenfassen: Artist + Titel identisch (Gross-/Kleinschreibung egal), Dauer hoechstens 2 s und Jahr hoechstens 1 Jahr Abstand.
    Gibt Gruppen (Listen von Bibliotheksindizes) zurueck; der Haupttitel ist jeweils der zuerst hinzugefuegte (erstes Element)."""
    lib_ = ix["lib"]
    grp = {}
    for i in ref:
        grp.setdefault((_lc(lib_[i].get("tartist") or lib_[i]["artist"]), _lc(lib_[i]["title"])), []).append(i)

    def compat(a, b):
        ta, tb = lib_[a], lib_[b]
        if abs((ta.get("dur") or 0) - (tb.get("dur") or 0)) > 2000:
            return False
        ya, yb = ta.get("year"), tb.get("year")
        return not (ya and yb and abs(int(ya) - int(yb)) > 1)
    out = []
    for g in grp.values():
        par = {i: i for i in g}

        def find(x):
            while par[x] != x:
                par[x] = par[par[x]]; x = par[x]
            return x
        for a in range(len(g)):
            for b in range(a + 1, len(g)):
                if compat(g[a], g[b]):
                    par[find(g[a])] = find(g[b])
        cl = {}
        for i in g:
            cl.setdefault(find(i), []).append(i)
        for members in cl.values():
            members.sort(key=lambda i: (lib_[i].get("added") or 10 ** 12, lib_[i]["rk"]))
            out.append(members)
    return _merge_feat_forms(lib_, out, compat, info)


_FEAT_RE = (re.compile(r"[\(\[][^\)\]]*?\b(?:feat|ft|featuring|with|mit)\b\.?\s*([^\)\]]*)[\)\]]"),
            re.compile(r"\s(?:feat|ft|featuring)\.?\s+(.*)$"))


def _feat_form(t):
    """('J', Beteiligte) fuer 'A & B - Titel' (Titel ohne feat.), ('F', Beteiligte) fuer 'A - Titel (feat. B)'; sonst None.
    Die Beteiligten sind in beiden Schreibweisen dieselbe Menge, daher lassen sich beide Formen als Dublette erkennen."""
    title, art = _lc(t["title"]), _parts(t.get("tartist") or t["artist"])
    feat = None
    for rx in _FEAT_RE:
        m = rx.search(title)
        if m:
            feat = m.group(1)
            break
    if feat is None:
        return ("J", frozenset(art), (frozenset(art), frozenset())) if len(art) >= 2 else None
    names = _parts(feat)
    return ("F", frozenset(art | names), (frozenset(art), frozenset(names))) if names and len(art | names) >= 2 else None


def _merge_feat_forms(lib_, clusters, compat, info=None):
    """Zusatzregel: Titel mit gleichem Namen und derselben Menge Beteiligter (Haupt-Artists plus feat.-Artists) gelten als Dublette, wenn die Aufteilung
    verschieden geschrieben ist: 'A & B - Titel', 'A - Titel (feat. B)', 'B - Titel (feat. A)' oder bei drei Beteiligten 'A - Titel (feat. B & C)',
    'A & B - Titel (feat. C)', 'A & C - Titel (feat. B)'.
    Abweichend von der Grundregel (Plays an den zuerst hinzugefuegten Titel) geht hier alles an den NEUEREN Eintrag.
    Nur die Zusammenfassung der Anzeige aendert sich, gespeichert wird nichts."""
    link = _merge_link_main()      # von Hand zusammengefuehrte Artists: zugeordneter Name (klein) -> Haupt-Artist (klein)

    def mname(x):
        n = _lc(x.get("tartist") or x["artist"])
        return link.get(n, n)

    def linked(a, b):
        # beide Titel gehoeren (ueber die manuelle Zusammenfuehrung) zum selben Artist, und mindestens einer steht unter einem zugeordneten Namen
        na, nb = (_lc(lib_[clusters[k][0]].get("tartist") or lib_[clusters[k][0]]["artist"]) for k in (a, b))
        return (na in link or nb in link) and mname(lib_[clusters[a][0]]) == mname(lib_[clusters[b][0]])
    cand = {}
    for k, cl in enumerate(clusters):
        f = _feat_form(lib_[cl[0]])
        if f:
            cand.setdefault((_tkey(lib_[cl[0]]["title"]), f[1]), []).append((k, f[2]))
    par = list(range(len(clusters)))

    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    for (tk_, people), grp in cand.items():
        if len({f for _, f in grp}) < 2:        # mindestens zwei verschiedene Schreibweisen muessen vorkommen
            continue
        for a in grp:
            for b in grp:
                if len(people) == 2 and a[1][1] and b[1][1]:      # Ausnahme bei nur zwei Beteiligten: 'A - Titel (feat. B)' und 'B - Titel (feat. A)' sind keine Dubletten
                    continue
                if a[1] != b[1] and (linked(a[0], b[0]) or any(compat(i, j) for i in clusters[a[0]] for j in clusters[b[0]])):
                    par[find(a[0])] = find(b[0])
    comp = {}
    for k in range(len(clusters)):
        comp.setdefault(find(k), []).append(k)
    out = []
    for ks in comp.values():
        if len(ks) == 1:
            out.append(clusters[ks[0]]); continue
        ks.sort(key=lambda k: (lib_[clusters[k][0]].get("added") or 0, lib_[clusters[k][0]]["rk"]), reverse=True)      # neuester Eintrag zuerst = Haupttitel
        if link:
            # bei von Hand zusammengefuehrten Artists bestimmt der Haupt-Artist den Anzeigenamen: Titel unter dem Haupt-Artist-Namen (und dessen Schreibweise) zuerst
            mains = {mname(lib_[clusters[k][0]]) for k in ks}
            if len(mains) == 1:
                m0 = next(iter(mains))
                ks.sort(key=lambda k: _lc(lib_[clusters[k][0]].get("tartist") or lib_[clusters[k][0]]["artist"]) != m0)      # stabil: Reihenfolge sonst wie oben
        out.append([i for k in ks for i in clusters[k]])
        if info is not None:
            info.append((clusters[ks[0]], [clusters[k] for k in ks[1:]]))
    return out


def _feat_cases(ix):
    """Gruppenbildung der Zusatzregel (A & B <-> A feat. B): die aufwendige Berechnung wird bis zur naechsten Aenderung der Bibliothek bzw. des Verlaufs (Signatur) wiederverwendet;
    Bewertungen und Wiedergaben werden in feat_info() bei jedem Aufruf frisch gelesen."""
    sig0 = ix["sig"]
    c = ix.get("feat_cases")
    if c is not None and c[0] == sig0:
        return c[1]
    lib = ix["lib"]
    info = []
    if ix.get("feat_sig") != ix["sig"] or ix.get("feat_ref") is None:      # auch noch nie gespielte Titel in Frage kommender Schreibweisen einbeziehen (z. B. der neue Eintrag)
        ix["feat_ref"] = [i for i, x in enumerate(lib) if _feat_form(x) is not None]; ix["feat_sig"] = ix["sig"]
    ref = set(_all_tsd(ix)) | set(ix["feat_ref"])
    _clusters(ix, ref, info)
    ix["feat_cases"] = (sig0, info)
    return info


def feat_info():
    """Faelle der Zusatzregel (A & B <-> A feat. B) mit den Plays der aelteren Eintraege, die auf den neueren uebertragen werden koennten."""
    ix = ensure_index()
    lib = ix["lib"]
    info = _feat_cases(ix)
    plays = {}
    for r in list(STATE["rows"]) + list(LIVE):
        if r.get("rk"):
            plays.setdefault(r["rk"], []).append(r["ts"])
    items = []
    for new, olds in info:
        h = lib[new[0]]
        ol = []
        for cl in olds:
            for i in cl:
                x = lib[i]
                n = len(plays.get(x["rk"], ()))
                if n:
                    ol.append({"rk": x["rk"], "title": x["title"], "artist": x.get("tartist") or x["artist"], "album": x["album"], "plays": n,
                               "first": min(plays[x["rk"]])[:10], "last": max(plays[x["rk"]])[:10], "r": RAT["t"].get(x["rk"])})
        if ol:
            items.append({"head": {"rk": h["rk"], "title": h["title"], "artist": h.get("tartist") or h["artist"], "album": h["album"],
                                   "plays": len(plays.get(h["rk"], ())), "r": RAT["t"].get(h["rk"])}, "olds": ol, "plays": sum(o["plays"] for o in ol)})
    items.sort(key=lambda e: -e["plays"])
    return {"items": items}


def feat_step(head, old, check=True):
    """Eine Wiedergabe uebertragen: beim neueren Titel in Plex neu zaehlen (Datum = jetzt), danach die aelteste Wiedergabe des alten Titels
    aus dem Verlauf loeschen. Nur Paare, die die Zusatzregel selbst erkennt, sind zulaessig."""
    head, old = int(head), int(old)
    if check:
        ok = any(it["head"]["rk"] == head and any(o["rk"] == old for o in it["olds"]) for it in feat_info()["items"])
        if not ok:
            raise RuntimeError("This pair is no longer recognised by the rule.")
    cand = sorted((r["ts"] for r in list(STATE["rows"]) + list(LIVE) if r.get("rk") == old))
    if not cand:
        return {"ok": True, "remaining": 0}
    ts = cand[0]
    b, t = conn()
    ix = ensure_index()
    hi = next((x for x in ix["lib"] if x["rk"] == head), None)
    dur = (hi or {}).get("dur") or 0
    try:
        api(b, t, "/:/scrobble", identifier="com.plexapp.plugins.library", key=head)
    except Exception as e1:
        try:
            api(b, t, "/:/timeline", ratingKey=head, key=f"/library/metadata/{head}", identifier="com.plexapp.plugins.library",
                state="stopped", time=max(dur, 1), duration=max(dur, 1))
        except Exception as e2:
            raise RuntimeError(f"New play could not be counted: {e1}; {e2}")
    play = live_play(head, dur, force=True)
    time.sleep(1.1)             # verschiedene Sekunden, damit Plex die Eintraege auseinanderhaelt
    row0 = next((r for r in list(STATE["rows"]) + list(LIVE) if r.get("rk") == old and r["ts"] == ts), None)
    ork = ((row0 or {}).get("o") or {}).get("rk") or old
    res = verlauf_delete(old, ork, ts)
    rem = sum(1 for r in list(STATE["rows"]) + list(LIVE) if r.get("rk") == old)
    return {"ok": True, "remaining": rem, "play": play, "deleted": res, "ts": ts}


_NP_LAST = {}
NOWPLAY = {}      # Titelschluessel -> (ratingKey, Zeitpunkt): die Version, die gerade tatsaechlich abgespielt wird (Player oder Plexamp)
PSTART = {}      # Titel-ID -> Plex-Zaehlstand (viewCount) zu Beginn der laufenden Wiedergabe im Player


def _view_count(b, t, rk):
    """Plex-Zaehlstand (viewCount) eines Titels; None, wenn nicht lesbar."""
    try:
        m = (api(b, t, f"/library/metadata/{int(rk)}").get("Metadata") or [{}])[0]
        return int(m.get("viewCount") or 0)
    except Exception:
        return None


def counted_elsewhere(b, t, rk, since):
    """True, wenn waehrend der laufenden Wiedergabe schon jemand anderes (z. B. Plexamp) diesen Titel in Plex gezaehlt hat.
    Pruefung 1: Zaehlstand seit Wiedergabebeginn gestiegen. Pruefung 2: Verlaufseintrag, der nach Wiedergabebeginn entstanden ist."""
    if since:      # schon bekannte Zeilen (Verlauf/Live) mit demselben Titel - auch einer verknuepften Version - seit Wiedergabebeginn?
        try:
            ix = ensure_index()
            lt = next((x for x in ix["lib"] if x["rk"] == rk), None)
            if lt:
                tk = _tkey(lt["title"]); lim = (datetime.now() - timedelta(seconds=float(since) + 5)).isoformat()
                if any(r.get("rk") == rk and r["ts"] >= lim for r in list(STATE["rows"][-300:]) + LIVE):
                    return True
        except Exception:
            pass
    base = PSTART.get(rk)
    if base is not None:
        vc = _view_count(b, t, rk)
        if vc is not None and vc > base:
            return True
    if since:
        try:
            hh = api(b, t, "/status/sessions/history/all", metadataItemID=rk, sort="viewedAt:desc",
                     **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 5}).get("Metadata", [])
            lim = time.time() - float(since) - 5
            if any(int(h["viewedAt"]) >= lim for h in hh if h.get("viewedAt")):
                return True
        except Exception:
            pass
    return False


def _user_rating(b, t, rk):
    """Sternebewertung (Plex userRating 0-10) eines Titels direkt aus Plex lesen; None = unbewertet."""
    m = (api(b, t, f"/library/metadata/{int(rk)}").get("Metadata") or [{}])[0]
    v = m.get("userRating")
    return float(v) if v is not None else None


def feat_rating(head, old):
    """Sternebewertung beim Uebertragen: Hat der alte Titel eine, geht sie auf den neuen ueber; hat er keine, bekommt der neue ab 5 uebertragenen Plays
    5 Sterne, darunter 4 Sterne. Eine vorhandene Bewertung des neuen Titels wird nie ueberschrieben. Fehler stoppen die Play-Uebertragung nicht."""
    try:
        b, t = conn()
        if _user_rating(b, t, head) is not None:
            return False
        ro = _user_rating(b, t, old)
        if ro is None:
            n = sum(1 for r in list(STATE["rows"]) + list(LIVE) if r.get("rk") == old)
            if not n:
                return False
            ro = 10.0 if n >= 5 else 8.0
        rate_item("t", head, ro / 2)
        return True
    except Exception:
        return False


FJOB = {"busy": False, "queue": [], "done": 0, "total": 0, "cur": "", "err": "", "ver": 0}
FJOB_L = threading.Lock()


def _feat_worker():
    while True:
        with FJOB_L:
            if not FJOB["queue"]:
                FJOB["busy"] = False; FJOB["cur"] = ""; FJOB["curh"] = None; FJOB["ver"] += 1
                return
            head, old, label = FJOB["queue"].pop(0)
            FJOB["cur"] = label; FJOB["curh"] = head
        try:
            feat_rating(head, old)
            while True:
                r = feat_step(head, old, check=False)
                with FJOB_L:
                    FJOB["done"] += 1
                if not r.get("remaining"):
                    break
        except Exception as e:
            with FJOB_L:
                FJOB["err"] = f"{label}: {e}"; FJOB["queue"].clear()


def feat_job_add(items):
    """Uebertragungen als Hintergrundauftrag einreihen (Paare werden einmal vorab geprueft; der Auftrag laeuft unabhaengig vom Browser weiter)."""
    conn()
    valid = {(it["head"]["rk"], o["rk"]): (it, o) for it in feat_info()["items"] for o in it["olds"]}
    plays = {}
    for r in list(STATE["rows"]) + list(LIVE):
        if r.get("rk"):
            plays[r["rk"]] = plays.get(r["rk"], 0) + 1
    added = 0
    with FJOB_L:
        if not FJOB["busy"]:
            FJOB.update(done=0, total=0, err="")
        queued = {(h, o) for h, o, _l in FJOB["queue"]}
        for it in items or []:
            for o in it.get("olds") or []:
                k = (int(it["head"]), int(o))
                if k in valid and k not in queued:
                    hh, oo = valid[k]
                    FJOB["queue"].append((k[0], k[1], f"{hh['head']['artist']} – {hh['head']['title']}"))
                    FJOB["total"] += plays.get(k[1], 0); added += 1
        if added and not FJOB["busy"]:
            FJOB["busy"] = True
            threading.Thread(target=_feat_worker, daemon=True).start()
    return feat_job_state(added)


def feat_job_state(added=None):
    with FJOB_L:
        r = {k: FJOB[k] for k in ("busy", "done", "total", "cur", "err", "ver")}
        r["queued"] = [h for h, _o, _l in FJOB["queue"]] + ([FJOB["curh"]] if FJOB["busy"] and FJOB.get("curh") else [])
        if added is not None:
            r["added"] = added
        return r


def _top_tracks(ix, tsd, n=10, ref=None, cls=None):
    """Meistgespielte Titel; gleiche Titel zusammengefasst (Plays aller Versionen gehen an den zuerst hinzugefuegten Titel),
    Wiedergaben zum exakt gleichen Zeitpunkt zaehlen nur einmal. cls: bereits berechnete Titelgruppen (statt neu zu berechnen)."""
    ref = tsd if ref is None else ref      # ref: alle je gespielten Titel, tsd: Wiedergaben im betrachteten Zeitraum
    merged = []
    if cls is None and ref is ix.get("tsd") and ix.get("tsd_sig") == ix["sig"]:
        # Gruppen aller je gespielten Titel bis zur naechsten Aenderung zwischenspeichern; nur Gruppen mit Plays im Zeitraum betrachten
        if ix.get("clu_sig") != ix["sig"] or ix.get("clu") is None:
            cls = _clusters(ix, ref)
            ix["clu"], ix["clmap"], ix["clu_sig"] = cls, {i: k for k, m in enumerate(cls) for i in m}, ix["sig"]
        cls, cmap = ix["clu"], ix["clmap"]
        for k in {cmap[i] for i in tsd if i in cmap}:
            members = cls[k]
            stamps = set().union(*(tsd.get(i, set()) for i in members))
            if stamps:
                merged.append((members[0], len(stamps)))
    else:
        for members in (cls if cls is not None else _clusters(ix, ref)):
            stamps = set().union(*(tsd.get(i, set()) for i in members))
            if stamps:
                merged.append((members[0], len(stamps)))
    merged.sort(key=lambda x: (-x[1], ix["RT"][x[0]]))
    out = []
    for i, c in merged[:n]:
        e = _trow(ix, i); e["plays"] = c; out.append(e)
    return out


def _all_tsd(ix):
    """Zeitstempel aller Wiedergaben je Titel (Index in der Bibliothek), zwischengespeichert bis sich Bibliothek oder Verlauf aendern."""
    with LIBX["lock"]:
        if ix.get("tsd_sig") == ix["sig"] and ix.get("tsd") is not None:
            return ix["tsd"]
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
        sig_s = ix["sig"]
        rows_s = list(STATE["rows"]) + list(LIVE)
    d = {}      # die aufwendige Berechnung laeuft ausserhalb der Sperre, damit andere Anfragen (z. B. beim Vorwaermen) nicht warten
    for r in rows_s:
        i = rki.get(r.get("rk")) if r.get("rk") else None
        if i is not None:
            d.setdefault(i, set()).add(r["ts"])
    with LIBX["lock"]:
        if ix["sig"] == sig_s:
            ix["tsd"], ix["tsd_sig"] = d, sig_s
    return d


_TTL = {}


def _ttl(key, secs, fn):
    """Ergebnis einer Plex-Abfrage kurz zwischenspeichern (Collections aendern sich selten; spart Wartezeit beim Wechsel zur Startseite)."""
    e = _TTL.get(key)
    if e and time.time() - e[0] < secs:
        return e[1]
    v = fn()
    _TTL[key] = (time.time(), v)
    return v


def _recent_rows(rows, iso_min):
    """Verlaufszeilen von neu nach alt (danach die nur im Speicher gefuehrten LIVE-Zeilen). Der Verlauf ist nach Zeit sortiert; sobald 5000 Zeilen hintereinander aelter als die Grenze sind,
    wird abgebrochen (spart bei sehr grossen Verlaeufen das Durchlaufen alter Zeilen; die Toleranz faengt eine leicht unsortierte Stelle ab)."""
    old = 0
    for r in reversed(rows):
        if r.get("ts", "") < iso_min:
            old += 1
            if old >= 5000:
                break
            continue
        old = 0
        yield r
    yield from LIVE


def _year_artists(ix, yr):
    """Artists (Index), die mindestens einen Titel mit Erscheinungsjahr yr haben; bis zur naechsten Aenderung der Bibliothek zwischengespeichert (zaehlt je Jahr neu)."""
    sig0 = ix["sig"]
    c = ix.get("yra")
    if c is not None and c[0] == sig0 and c[1] == yr:
        return c[2]
    ystr, AID = str(yr), ix["AID"]
    s = {AID[i] for i, x in enumerate(ix["lib"]) if str(x.get("year") or "")[:4] == ystr}
    ix["yra"] = (sig0, yr, s)
    return s


HOME_PRE_TTL = 1800      # Sekunden: Collection-Reihen und Playlist-Liste der Startseite gelten so lange, bis sie nach dem naechsten Trackende (oder beim Start) im Hintergrund neu geholt werden
HOME_PRE = {"pl": None, "busy": False}


def pl_sorted():
    pls = pl_list()
    try:
        order = [str(x) for x in json.loads(PL_ORDER.read_text(encoding="utf-8")).get("order", [])]
    except Exception:
        order = []
    pos = {x: i for i, x in enumerate(order)}
    pls.sort(key=lambda q: pos.get(q["id"], len(pos)))      # eigene Reihenfolge zuerst, neue Playlists danach (Plex-Reihenfolge)
    return pls


def home_prefetch():
    """Die Plex-Teile der Startseite (Wiedergabelisten, Collection-Reihen) im Hintergrund neu holen, damit die Startseite beim naechsten Besuch sofort bereitsteht.
    Aufruf beim Start und nach jedem gezaehlten Titel; Fehler werden still ignoriert (dann fragt die Startseite wie bisher selbst bei Plex nach)."""
    if HOME_PRE["busy"] or not STATE.get("token") or not STATE.get("section"):
        return
    HOME_PRE["busy"] = True
    try:
        b_, t_ = conn()
        key = STATE["section"]
        pls = pl_sorted()
        found = api(b_, t_, f"/library/sections/{key}/collections").get("Metadata", [])
        fresh = {("colls", key): found}
        for name, needle in HOME_COLL:
            c = next((x for x in found if needle in _lc(x.get("title"))), None)
            if c is not None:
                fresh[("kids", int(c["ratingKey"]))] = api(b_, t_, f"/library/collections/{int(c['ratingKey'])}/children",
                                                           **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 60}).get("Metadata", [])
        now = time.time()
        _TTL.update({k: (now, v) for k, v in fresh.items()})
        HOME_PRE["pl"] = (now, pls)
    except Exception:
        pass
    finally:
        HOME_PRE["busy"] = False


def home_prefetch_async():
    threading.Thread(target=home_prefetch, daemon=True).start()


TOD_BUCKETS = (("Morning", 5, 11), ("Midday", 11, 14), ("Afternoon", 14, 18), ("Evening", 18, 22), ("Night", 22, 5))
SEASONS = (("Spring", 320), ("Summer", 621), ("Autumn", 922), ("Winter", 1221))      # kalendarische (astronomische) Jahreszeiten: Beginn als Monat*100+Tag (20.3., 21.6., 22.9., 21.12.)
TOD_MIX_POOL, TOD_MIX_N = 500, 50       # Zufallsmix: 50 Titel aus den 500 meistgespielten Titeln der aktuellen Tageszeit bzw. Jahreszeit (beides in den Einstellungen aenderbar)
MIX_POOL_LIM, MIX_N_LIM = (20, 1000), (1, 200)
ROT_POOL, ROT_SHOW = 100, 9             # Albenreihe: 9 zufaellige Alben aus den 100 meistgespielten der aktuellen Tageszeit bzw. Jahreszeit
MIX_KINDS = {"tod": "todmix", "season": "seasonmix"}       # Art -> Schluessel in den Ansichts-Einstellungen
ROT_STATE = {}                           # Art -> {"key": Stunden-Schluessel, "n": Mischzaehler}: die Albenauswahl bleibt eine Stunde stabil, der Mischen-Knopf zaehlt hoch


def _tod_in(hr, x):
    return (x[1] <= hr < x[2]) if x[1] < x[2] else (hr >= x[1] or hr < x[2])


def _tod_bucket(hr):
    return next(x for x in TOD_BUCKETS if _tod_in(hr, x))


def _season_of(md):
    """Jahreszeit zu Monat*100+Tag (z. B. 1224 = 24.12.)."""
    for lab, st in reversed(SEASONS[:3]):
        if md >= st:
            return lab if md < SEASONS[3][1] else SEASONS[3][0]
    return SEASONS[3][0]


def _season_md(ts):
    try:
        return int(ts[5:7]) * 100 + int(ts[8:10])
    except Exception:
        return None


def _mix_kind(k):
    return k if k in MIX_KINDS else "tod"


def _mix_int(v, lim, dflt):
    """Ganzzahl-Einstellung: fehlend/ungueltig -> Standard, sonst in die Grenzen geklemmt."""
    try:
        v = int(v)
    except Exception:
        return dflt
    return max(lim[0], min(lim[1], v))


def tod_mix_opts(kind="tod"):
    """Einstellungen des Zufallmixes (gespeichert in den Ansichts-Einstellungen) und alle Titel-Genres der Bibliothek."""
    kind = _mix_kind(kind)
    ix = ensure_index()
    d = _prefs_read()
    m = d.get(MIX_KINDS[kind]) if isinstance(d.get(MIX_KINDS[kind]), dict) else {}
    pool = _mix_int(m.get("pool"), MIX_POOL_LIM, TOD_MIX_POOL)
    return {"genres": list(ix.get("genres") or []), "sel": [str(g) for g in (m.get("genres") or [])][:500], "minr": _mix_minr(m.get("minr")),
            "pool": pool, "n": min(pool, _mix_int(m.get("n"), MIX_N_LIM, TOD_MIX_N)), "lim": {"pool": list(MIX_POOL_LIM), "n": list(MIX_N_LIM)}}


def _mix_minr(v):
    """Mindestbewertung in Plex-Skala 0-10 (2 = 1 Stern); 0 = kein Filter."""
    try:
        v = int(v or 0)
    except Exception:
        return 0
    return v if 0 <= v <= 10 else 0


def tod_mix_set(body):
    kind = _mix_kind(body.get("kind"))
    d = _prefs_read()
    pool = _mix_int(body.get("pool"), MIX_POOL_LIM, TOD_MIX_POOL)
    d[MIX_KINDS[kind]] = {"genres": [str(g) for g in (body.get("genres") or [])][:500], "minr": _mix_minr(body.get("minr")),
                          "pool": pool, "n": min(pool, _mix_int(body.get("n"), MIX_N_LIM, TOD_MIX_N))}
    _prefs_write(d)
    return {"ok": True}


def _season_now(body):
    """Aktuelle Jahreszeit; body["day"] = "MM-DD" erlaubt eine feste Vorgabe (Tests)."""
    day = body.get("day")
    try:
        md = int(day[:2]) * 100 + int(day[3:5]) if isinstance(day, str) else None
    except Exception:
        md = None
    if md is None:
        n = datetime.now()
        md = n.month * 100 + n.day
    return _season_of(md)


MIXW = {"tod": None, "season": None, "hide": None, "dirty": False}      # vorbereitete Zufallsmixe der beiden festen Kacheln: {"key": ..., "res": ...}; kommen in den Snapshot
_MIXW_BUSY = {"tod": False, "season": False}
MIXW_DELAY = 300      # Sekunden nach dem Programmstart, bis fehlende Mixe vorbereitet werden


def _mix_hk(hide):
    return json.dumps(hide, sort_keys=True) if hide and hide.get("on") else None


def tod_mix(body):
    """Zufallsmix: n zufaellige Titel aus den `pool` meistgespielten Titeln der aktuellen Tageszeit (kind "tod") bzw. Jahreszeit (kind "season", aus dem ganzen
    Verlauf), die zu den gewaehlten Genres und der Mindestbewertung passen. Ein vorbereiteter Mix (Snapshot oder Hintergrund, passend zu Tageszeit/Jahreszeit,
    Einstellungen und Ausblendregeln) wird sofort geliefert und danach im Hintergrund neu vorbereitet; sonst wird beim Klick frisch berechnet."""
    kind = _mix_kind(body.get("kind"))
    test = "hour" in body or "day" in body       # feste Vorgabe (Tests): nie den vorbereiteten Mix benutzen
    if not test:
        MIXW["hide"] = body.get("hide") or None
    res, key = _mix_build(kind, body)
    if not test:
        w = MIXW.get(kind)
        if w and w["key"] == key:
            res = w["res"]
        MIXW[kind] = None
        MIXW["dirty"] = True
        threading.Thread(target=mix_prepare, args=(kind,), daemon=True).start()
    return res


def mix_prepare(kind, only_missing=False):
    """Mix der Kachel im Hintergrund vorbereiten (nach dem Klick oder fuenf Minuten nach dem Start, wenn noch keiner vorhanden ist)."""
    if _MIXW_BUSY[kind] or not STATE.get("lib"):
        return
    _MIXW_BUSY[kind] = True
    try:
        body = {"hide": MIXW.get("hide")}
        if only_missing:
            w = MIXW.get(kind)
            if w:
                m = tod_mix_opts(kind)
                key = _mix_key(kind, body, m)
                if w["key"] == key:
                    return
        res, key = _mix_build(kind, body)
        MIXW[kind] = {"key": key, "res": res}
        MIXW["dirty"] = True
    except Exception:
        pass
    finally:
        _MIXW_BUSY[kind] = False


def mix_prepare_all():
    for k in ("tod", "season"):
        mix_prepare(k, only_missing=True)


def _mix_key(kind, body, m):
    lab = _season_now(body) if kind == "season" else _tod_bucket(datetime.now().hour)[0]
    return (kind, lab, tuple(sorted(m["sel"])), m["minr"], m["pool"], m["n"], _mix_hk(body.get("hide")))


def _mix_build(kind, body):
    ix = ensure_index()
    ratings_refresh()
    m = tod_mix_opts(kind)
    key = _mix_key(kind, body, m)
    sel, minr, POOL, NN = set(m["sel"]), m["minr"], m["pool"], m["n"]
    hid = _hidden(ix, body.get("hide"))
    vis = None if isinstance(hid, range) else set(hid)
    if kind == "season":
        cur = _season_now(body)
        inb = lambda r: _season_of(_season_md(r["ts"]) or 0) == cur
        lab = cur
    else:
        now = body.get("hour")
        cur = _tod_bucket(int(now) if isinstance(now, int) and 0 <= now < 24 else datetime.now().hour)
        lab = cur[0]

        def inb(r):
            try:
                return _tod_in(int(r["ts"][11:13]), cur)
            except Exception:
                return False
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
    ck = (ix["sig"], kind, lab)
    cached = ix.get("todt")
    if cached and cached[0] == ck:
        cnt = cached[1]
    else:
        cnt = {}
        for r in itertools.chain(list(STATE["rows"]), LIVE):
            if inb(r):
                rk = r.get("rk")
                if rk is not None:
                    cnt[rk] = cnt.get(rk, 0) + 1
        ix["todt"] = (ck, cnt)
    lib = ix["lib"]
    cand = []
    for rk, n in cnt.items():
        i = rki.get(rk)
        if i is None or (vis is not None and i not in vis):
            continue
        t = lib[i]
        if sel and not (set(t.get("genres") or []) & sel):
            continue
        if minr and (RAT["t"].get(rk) or 0) < minr:
            continue
        cand.append((-n, t["title"].lower(), rk, i))
    cand.sort()
    pool = cand[:POOL]
    random.shuffle(pool)
    out, seen = [], set()
    for _, _, rk, i in pool:
        t = lib[i]
        sk = (_tkey(t["title"]), _lc(t.get("tartist") or t["artist"]))      # dieselbe Fassung (z. B. auf Single und Album) nur einmal
        if sk in seen:
            continue
        seen.add(sk)
        out.append({"rk": rk, "title": t["title"], "artist": t.get("tartist") or t["artist"], "dur": t.get("dur") or 0, "alb": t.get("alb"), "r": RAT["t"].get(rk)})
        if len(out) >= NN:
            break
    return {"label": lab, "tracks": out, "pool": len(pool)}, key


def _rot_albums(ix, rki, vis, rows, kind, body):
    """Albenreihe einer Rotation (kind "tod" oder "season"): 9 zufaellige Alben (ohne Singles) aus den 100 meistgespielten der aktuellen Tageszeit bzw. Jahreszeit
    (ganze Historie). Die Auswahl bleibt pro Stunde stabil; body["shuffle"] mischt neu."""
    now = datetime.now()
    if kind == "season":
        lab = _season_now(body)
        inb = lambda r: _season_of(_season_md(r["ts"]) or 0) == lab
        info = {"label": lab}
    else:
        cur = _tod_bucket(now.hour)
        lab = cur[0]
        info = {"label": lab, "from": cur[1], "to": cur[2]}

        def inb(r):
            try:
                return _tod_in(int(r["ts"][11:13]), cur)
            except Exception:
                return False
    tkey_c = (ix["sig"], kind, lab, None if vis is None else (len(vis), hash(frozenset(vis))))
    rc = ix.get("rotc") or {}
    cnt = rc[kind][1] if kind in rc and rc[kind][0] == tkey_c else None
    if cnt is None:
        cnt = {}
        for r in itertools.chain(rows, LIVE):
            if not inb(r):
                continue
            rk = r.get("rk")
            i = rki.get(rk) if rk else None
            if i is not None and (vis is None or i in vis) and not ix["sing"][ix["BID"][i]]:
                cnt[ix["BID"][i]] = cnt.get(ix["BID"][i], 0) + 1
        rc[kind] = (tkey_c, cnt)
        ix["rotc"] = rc
    hk = (now.strftime("%Y-%m-%d %H"), lab)
    st = ROT_STATE.get(kind)
    if st is None or st["key"] != hk:
        st = ROT_STATE[kind] = {"key": hk, "n": 0}
    if body.get("shuffle"):
        st["n"] += 1
    top = sorted(cnt, key=lambda b: (-cnt[b], ix["bnorm"][b]))[:ROT_POOL]
    pick = random.Random(f"{kind}|{hk}|{st['n']}").sample(top, min(ROT_SHOW, len(top)))
    items = []
    for b in pick:
        t = ix["lib"][ix["by_b"][b][0]]
        items.append({"bid": b, "alb": t.get("alb"), "album": t["album"], "artist": t["artist"], "year": t.get("year"), "plays": cnt[b]})
    info["items"] = items
    return info


def power_off(body):
    """Rechner herunterfahren (Sleep-Timer); wartet 60 Sekunden, damit man es abbrechen kann (cancel=True). Nur auf ausdrueckliche Anfrage des Browsers."""
    try:
        if sys.platform == "win32":
            cmd = ["shutdown", "/a"] if body.get("cancel") else ["shutdown", "/s", "/t", "60"]
        elif sys.platform == "darwin":
            cmd = None if body.get("cancel") else ["osascript", "-e", 'tell application "System Events" to shut down']      # sofort, ohne Wartezeit und ohne Abbruchmoeglichkeit
        else:
            cmd = ["shutdown", "-c"] if body.get("cancel") else ["shutdown", "-h", "+1"]
        if cmd is None:
            return {"ok": False, "err": "Cancelling is not supported on this system."}
        r = subprocess.run(cmd, capture_output=True, timeout=20)
        if r.returncode != 0 and not body.get("cancel") and sys.platform not in ("win32", "darwin"):
            r = subprocess.run(["systemctl", "poweroff"], capture_output=True, timeout=20)
        return {"ok": r.returncode == 0, "err": "" if r.returncode == 0 else (r.stderr or r.stdout or b"").decode("utf-8", "replace").strip()[:200]}
    except Exception as e:
        return {"ok": False, "err": str(e)[:200]}


def home_data(body):
    """Startseite: meistgespielte Titel (14 Tage) und Alben ohne Singles (28 Tage) sowie die Albenreihen der Smart Collections."""
    ix = ensure_index()
    ratings_refresh()
    hid = _hidden(ix, body.get("hide"))
    vis = None if isinstance(hid, range) else set(hid)
    with LIBX["lock"]:
        rki = ix.get("rki")
        if rki is None or ix.get("rki_sig") != ix["sig"]:
            rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
            ix["rki_sig"] = ix["sig"]
    rows = list(STATE["rows"])
    part = body.get("part")      # None = alles; sonst nur ein Teil der Startseite (coll, heavy, artists, tod), damit das Fenster die Reihen nacheinander aufbauen kann
    W = lambda p_: part is None or part == p_
    tracks, albums, artists, colls = [], [], [], {}
    home_y = None
    kn, lib0 = (_pidx(ix)["kn"] if W("artists") else None), ix["lib"]

    # Ein Durchlauf fuer beide Zeitfenster (14 und 28 Tage) statt zwei vollstaendiger Durchlaeufe ueber den Verlauf
    iso14 = (datetime.now() - timedelta(days=14)).isoformat()
    iso28 = (datetime.now() - timedelta(days=28)).isoformat()
    iso56 = (datetime.now() - timedelta(days=56)).isoformat()
    tsd, c14, c28, per, ca = {}, {}, {}, {}, {}
    for r in (_recent_rows(rows, iso56) if (W("heavy") or W("artists")) else ()):
        ts = r.get("ts", "")
        if ts < iso56:
            continue
        rk = r.get("rk")
        i = rki.get(rk) if rk else None
        if i is None or (vis is not None and i not in vis):
            continue
        nm_ = _lc(lib0[i].get("tartist") or lib0[i]["artist"])      # Top Artists: letzte 8 Wochen, nach Track-Artist (ungeteilt)
        ca[nm_] = ca.get(nm_, 0) + 1
        if ts < iso28:
            continue
        c28[i] = c28.get(i, 0) + 1
        if ts >= iso14:
            c14[i] = c14.get(i, 0) + 1
            tsd.setdefault(i, set()).add(ts)
    if W("heavy"):
        tracks = _top_tracks(ix, tsd, 10, ref=_all_tsd(ix))
        for i, n in c28.items():
            b = ix["BID"][i]
            if not ix["sing"][b]:
                per[b] = per.get(b, 0) + n
        gplan = _grp_plan(body)
        albums = [_grp_album_row(ix, b, n, mem, per, gplan) for b, n, mem in _grp_rank(ix, per, gplan, 10)]
        # Dieselben Zeitfenster, aber nur Releases des aktuellen Kalenderjahres (Jahresbutton der Startseite)
        cy = datetime.now().year
        yr_of = lambda i: ix["lib"][i].get("year")
        in_cy = lambda i: str(yr_of(i) or "").strip()[:4] == str(cy)
        tracks_y = _top_tracks(ix, {i: v for i, v in tsd.items() if in_cy(i)}, 10, ref=_all_tsd(ix))
        per_y = {b: n for b, n in per.items() if in_cy(ix["by_b"][b][0])}
        albums_y = [_grp_album_row(ix, b, n, mem, per_y, gplan) for b, n, mem in _grp_rank(ix, per_y, gplan, 10)]
        home_y = {"year": cy, "tracks": tracks_y, "albums": albums_y}
    if W("artists"):
        artists, yr = [], datetime.now().year      # nur Artists mit mindestens einem Release im aktuellen Jahr
        for nm_ in sorted(ca, key=lambda x: (-ca[x], x)):
            if len(artists) >= 20:
                break
            a_ = kn.get(nm_)
            if a_ is None:
                continue
            idx = ix["by_a"][a_]
            if a_ not in _year_artists(ix, yr):
                continue
            artists.append({"name": ix["anames"][a_], "art": ix["lib"][idx[0]].get("art"), "plays": ca[nm_]})
    tod_info = _rot_albums(ix, rki, vis, rows, "tod", body) if W("tod") else None
    season_info = _rot_albums(ix, rki, vis, rows, "season", body) if W("season") else None
    if W("coll"):
        try:
            b_, t_ = conn()
            key = STATE["section"]
            balb = _balb(ix)
            found = _ttl(("colls", key), HOME_PRE_TTL, lambda: api(b_, t_, f"/library/sections/{key}/collections").get("Metadata", []))
            shuf_c = body.get("coll") if body.get("shuffle") else None      # nur eine Reihe neu mischen (Knopf an der Reihe)
            for name, needle in HOME_COLL:
                if shuf_c and name != shuf_c:
                    continue
                c = next((x for x in found if needle in _lc(x.get("title"))), None)
                if c is None:
                    colls[name] = {"title": None, "items": []}
                    continue
                kids = _ttl(("kids", int(c["ratingKey"])), HOME_PRE_TTL, lambda c=c: api(b_, t_, f"/library/collections/{int(c['ratingKey'])}/children",
                            **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 60}).get("Metadata", []))
                seen, items = set(), []
                for k in kids:
                    try:
                        rk = int(k.get("ratingKey"))
                    except Exception:
                        continue
                    bi = balb.get(rk) if k.get("type", "album") == "album" else (ix["BID"][rki[rk]] if rk in rki else None)
                    if bi is None or bi in seen or (vis is not None and not any(j in vis for j in ix["by_b"][bi][:1])):
                        continue
                    seen.add(bi)
                    t = ix["lib"][ix["by_b"][bi][0]]
                    items.append({"bid": bi, "alb": t.get("alb"), "album": t["album"], "artist": t["artist"], "year": t.get("year")})
                    if len(items) >= 8 and not shuf_c:
                        break
                if shuf_c and len(items) > 8:
                    items = random.sample(items, 8)
                try:
                    web_ = plexweb_url("collection", int(c["ratingKey"]))
                except Exception:
                    web_ = ""
                colls[name] = {"title": c.get("title"), "items": items, "web": web_}
        except Exception as e:
            colls["err"] = str(e)
    return {"tracks": tracks, "albums": albums, "yr": home_y, "artists": artists, "coll": colls, "tod": tod_info, "season": season_info}


# ---------------------------------------------------------------- Titel-Zuordnung (Plays eines alten Titels auf den neuen uebertragen)
ALIAS_FILE = DATA / "titel_zuordnung.json"
ALIAS = {}       # alte Titel-ID -> neue Titel-ID
try:
    ALIAS.update({int(k): int(v) for k, v in json.loads(ALIAS_FILE.read_text(encoding="utf-8")).items()})
except Exception:
    pass


def aliases_apply():
    """Wiedergaben alter Titel auf die zugeordneten neuen Titel umschreiben (Original bleibt in r['o'] erhalten, Aufheben stellt es wieder her)."""
    lib = STATE["lib"]
    if not lib:
        return 0
    by = {x["rk"]: x for x in lib}
    n = 0
    for r in STATE["rows"]:
        o = r.get("o")
        rk0 = o["rk"] if o else r.get("rk")
        tgt = ALIAS.get(rk0) if rk0 else None
        t = by.get(tgt) if tgt else None
        if t is not None:
            if o and r.get("rk") == t["rk"]:
                continue
            if not o:
                r["o"] = {k: r.get(k) for k in ("rk", "artist", "album", "track", "year", "genres", "dur")}
            r.update(rk=t["rk"], artist=t["artist"], album=t["album"], track=t["title"], year=t.get("year"),
                     genres=t.get("genres") or [], dur=t.get("dur") or 0)
            n += 1
        elif o:
            r.update(o); del r["o"]
    return n


def _tkey(s):
    s = _lc(s)
    s = re.sub(r"\s*[\(\[][^\)\]]*\b(feat|ft|featuring|with|mit)\b[^\)\]]*[\)\]]", "", s)
    s = re.sub(r"\s+(feat|ft|featuring)\.?\s.*$", "", s)
    return re.sub(r"[\W_]+", "", _norm(s))


def _parts(s):
    # " x " (gross oder klein) trennt nur mit Leerzeichen davor und danach, sonst wuerden z. B. Namen mit x zerschnitten
    return {x for x in re.split(r"(?:\s*(?:&|,|;|\bund\b|\band\b|\+|\bfeat\.?|\bft\.?|\bfeaturing\b|\bmit\b)\s*|\s+x\s+)", _lc(s)) if x}


GONE = {}   # rk -> True/False: Ergebnis der Pruefung, ob der Titel in Plex noch existiert


def prune_gone():
    """Titel, die in der App noch stehen (Teil-Aktualisierung erkennt Loeschungen nicht), aber einen gleichnamigen neueren Titel haben,
    bei Plex nachfragen; in Plex nicht mehr vorhandene (HTTP 404) aus der Bibliothek der App entfernen."""
    ix = ensure_index()
    lib = ix["lib"]
    tk = {}
    for i, x in enumerate(lib):
        tk.setdefault(_tkey(x["title"]), []).append(i)
    sus = {}
    for ids in tk.values():
        if len(ids) < 2 or len(ids) > 60:        # sehr haeufige Titel ("Intro" ...) sind keine Umtag-Kandidaten
            continue
        for i in ids:
            o = lib[i]
            if not ix["PLY"][i] or GONE.get(o["rk"]) is False:
                continue
            for j in ids:
                n = lib[j]
                if j == i or (n.get("added") or 0) < (o.get("added") or 0):
                    continue
                if o.get("dur") and n.get("dur") and abs(o["dur"] - n["dur"]) > 4000:
                    continue
                if not (_parts(o.get("tartist") or o["artist"]) & (_parts(n.get("tartist")) | _parts(n["artist"]))):
                    continue
                if _lc(o["title"]) == _lc(n["title"]) and _lc(o.get("tartist") or o["artist"]) == _lc(n.get("tartist") or n["artist"]):
                    continue        # gleicher Titel und Artist: reine Dublette, dafuer gibt es das automatische Zusammenfassen
                sus[o["rk"]] = ix["PLY"][i]; break
    if not sus:
        return 0
    b, t = conn()
    gone = set()
    for rk in sorted(sus, key=lambda r: -sus[r])[:60]:
        if rk in GONE and GONE[rk] is not None:
            if GONE[rk]:
                gone.add(rk)
            continue
        try:
            api(b, t, f"/library/metadata/{rk}")
            GONE[rk] = False
        except Exception as e:
            if "HTTP 404" in str(e):
                GONE[rk] = True; gone.add(rk)
    if not gone:
        return 0
    c = load_json(OUT_LIB)
    if isinstance(c, dict) and isinstance(c.get("tracks"), dict):
        for rk in gone:
            c["tracks"].pop(str(rk), None)
        OUT_LIB.write_text(json.dumps(c, ensure_ascii=False), encoding="utf-8")
    with LIBX["lock"]:
        STATE["lib"] = [x for x in STATE["lib"] if x["rk"] not in gone]
        LIBX["sig"] = None
    return len(gone)


def alias_info():
    ix = ensure_index()
    lib, rows = ix["lib"], STATE["rows"]
    try:
        prune_gone()
    except Exception:
        pass
    ix = ensure_index()
    lib, rows = ix["lib"], STATE["rows"]
    have = {x["rk"] for x in lib}
    if ix.get("tk_sig") != ix["sig"]:
        tk = {}
        for i, x in enumerate(lib):
            tk.setdefault(_tkey(x["title"]), []).append(i)
        ix["tk"], ix["tk_sig"] = tk, ix["sig"]
    miss = {}
    for r in rows:
        rk = r.get("rk")
        if rk and not r.get("o") and rk not in have:
            e = miss.get(rk)
            if e is None:
                e = miss[rk] = {"rk": rk, "title": r.get("track"), "artist": r.get("artist"), "album": r.get("album"), "dur": r.get("dur") or 0, "plays": 0}
            e["plays"] += 1
    items = []
    for e in sorted(miss.values(), key=lambda e: -e["plays"])[:400]:
        pa = _parts(e["artist"])
        cands = []
        for i in ix["tk"].get(_tkey(e["title"]), []):
            t = lib[i]
            if e["dur"] and t.get("dur") and abs(e["dur"] - t["dur"]) > 4000:
                continue
            if not (pa & (_parts(t.get("tartist")) | _parts(t["artist"]))):
                continue
            cands.append({"rk": t["rk"], "title": t["title"], "artist": t.get("tartist") or t["artist"], "album": t["album"],
                          "year": t.get("year"), "added": t.get("added") or 0})
        if cands:
            cands.sort(key=lambda c: -c["added"])
            items.append({**e, "cands": cands[:4]})
    done, by = {}, {x["rk"]: x for x in lib}
    for r in rows:
        o = r.get("o")
        if o:
            d = done.setdefault(o["rk"], {"old": o["rk"], "title": o.get("track"), "artist": o.get("artist"), "new": r.get("rk"), "plays": 0})
            d["plays"] += 1
    for d in done.values():
        t = by.get(d["new"])
        d["title_new"], d["artist_new"] = (t["title"], t.get("tartist") or t["artist"]) if t else ("?", "")
    return {"items": items, "done": sorted(done.values(), key=lambda d: -d["plays"])}


def alias_change(pairs=None, remove=None):
    for a, b in pairs or []:
        if int(a) != int(b):
            ALIAS[int(a)] = int(b)
    if remove is not None:
        ALIAS.pop(int(remove), None)
    ALIAS_FILE.write_text(json.dumps({str(k): v for k, v in ALIAS.items()}), encoding="utf-8")
    with LIBX["lock"]:
        aliases_apply()
        LIBX["sig"] = None
        snap = list(STATE["rows"])
    threading.Thread(target=lambda: OUT_JSON.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8"), daemon=True).start()


SIM_MAXD = 0.15      # groesste zugelassene Plex-Klangdistanz
SIM_COUNT = 10      # angezeigte Alben


def _alb_from_body(ix, body):
    """Plex-ID eines Albums aus der Anfrage: alb direkt, sonst ueber die Album-ID der App (bid) oder Albumname (+ Artist)."""
    try:
        return int(body.get("alb"))
    except Exception:
        pass
    b = None
    try:
        b = int(body.get("bid"))
        if not (0 <= b < len(ix["by_b"])):
            b = None
    except Exception:
        b = None
    if b is None and body.get("album"):
        al, ar = str(body.get("album")), body.get("artist")
        b = ix["bidx"].get((al, ar)) if ar else None
        if b is None:
            b = next((k for k, (a_, r_) in enumerate(ix["bmeta"]) if a_ == al and (not ar or _lc(r_) == _lc(ar))), None)
    if b is None or not ix["by_b"][b]:
        return None
    a = ix["lib"][ix["by_b"][b][0]].get("alb")
    return int(a) if a is not None else None


def lib_similar(body):
    """Klanglich aehnliche Alben (Plex 'nearest'), nur Alben aus der Bibliothek, ohne Singles, hoechstens 10."""
    ix = ensure_index()
    ratings_refresh()
    alb = _alb_from_body(ix, body)
    if alb is None:
        return {"items": []}
    if ix.get("balb_sig") != ix["sig"]:
        m = {}
        for b, idxs in enumerate(ix["by_b"]):
            for i in idxs:
                a = ix["lib"][i].get("alb")
                if a is not None:
                    m.setdefault(int(a), b)
        ix["balb"], ix["balb_sig"] = m, ix["sig"]
    b, t = conn()
    mc = api(b, t, f"/library/metadata/{alb}/nearest", limit=120, maxDistance=SIM_MAXD)
    got = mc.get("Metadata") or mc.get("Directory") or []
    hid = _hidden(ix, body.get("hide"))
    vis = None if isinstance(hid, range) else {ix["BID"][i] for i in hid}
    cand, seen = [], set()
    for rank, g in enumerate(got):
        try:
            rk = int(g.get("ratingKey"))
        except Exception:
            continue
        bi = ix["balb"].get(rk)
        if bi is None or rk == alb or bi in seen or ix["sing"][bi] or (vis is not None and bi not in vis):
            continue
        if _lc(ix["bmeta"][bi][1]) in ("verschiedene interpreten", "various artists"):
            continue
        seen.add(bi)
        try:
            dist = float(g["distance"]) if g.get("distance") is not None else None
        except Exception:
            dist = None
        first = ix["lib"][ix["by_b"][bi][0]]
        cols = {c.get("tag") for c in (g.get("Collection") or []) if c.get("tag")}
        cand.append({"bid": bi, "alb": rk, "album": ix["bmeta"][bi][0], "artist": ix["bmeta"][bi][1], "year": first.get("year"),
                     "dist": dist, "cols": cols})
        if dist is not None and dist > SIM_MAXD:
            cand.pop()
            continue
        if len(cand) >= 60:
            break
    if not cand:
        return {"items": []}
    # Collections beider Seiten nachladen (eine Abfrage je 20 Alben); Fehler ignorieren -> dann zaehlt nur Klang + Zeit
    own_cols, own_year = set(), None
    ids = [alb] + [c["alb"] for c in cand]
    try:
        for k in range(0, len(ids), 20):
            for m in api(b, t, "/library/metadata/" + ",".join(str(x) for x in ids[k:k + 20])).get("Metadata", []):
                try:
                    rk = int(m.get("ratingKey"))
                except Exception:
                    continue
                tags = {c.get("tag") for c in (m.get("Collection") or []) if c.get("tag")}
                if rk == alb:
                    own_cols |= tags
                else:
                    for c in cand:
                        if c["alb"] == rk:
                            c["cols"] |= tags
    except Exception:
        pass
    bi_own = ix["balb"].get(alb)
    if bi_own is not None:
        own_year = ix["lib"][ix["by_b"][bi_own][0]].get("year")
    # Gewichtung: Klangaehnlichkeit bestimmt die Basis (0,2 ... 1), Collection und Erscheinungsnaehe verstaerken sie multiplikativ.
    # So koennen Collection/Zeitraum klanglich nahe Alben nach vorn schieben, holen aber keine klanglich weit entfernten Alben in die Spitze.
    n = len(cand)
    dists = [c["dist"] for c in cand]
    use_d = all(d is not None for d in dists)
    for r, c in enumerate(cand):
        if use_d:
            sonic = max(0.2, 1 - c["dist"] / SIM_MAXD)      # absolute Skala: Distanz 0 -> 1, Obergrenze -> 0,2
        else:
            sonic = 1 - 0.8 * r / max(n - 1, 1)
        shared = sorted(c["cols"] & own_cols)
        coll = 1.0 if shared else 0.0
        dy = abs(c["year"] - own_year) if c["year"] and own_year else None
        near = max(0.0, 1 - dy / 8) if dy is not None else 0.0     # gleiches Jahr 1, +-4 Jahre 0,5, ab 8 Jahren 0
        ra = RAT["a"].get(c["alb"])
        rb = (0.3 + (min(ra, 10) - 8) * 0.1) if ra is not None and ra > 7 else 0.0   # ueber 3,5 Sterne: 4 -> +0,3, 4,5 -> +0,4, 5 -> +0,5
        c["score"] = sonic * (1 + 0.6 * coll + 0.4 * near + rb)
        c["coll"] = shared[0] if shared else ""
        c["dy"] = dy
    # Pool (alle Kandidaten innerhalb der Distanzgrenze): gewichtete Zufallsauswahl ohne Zuruecklegen (Efraimidis-Spirakis),
    # Gewicht = Punktzahl^2 -> bessere Treffer kommen oefter, aber nicht jedes Mal dieselben 14.
    keyed = sorted(cand, key=lambda c: -(random.random() ** (1.0 / max(c["score"] ** 2, 1e-6))))
    return {"items": [{"bid": c["bid"], "alb": c["alb"], "album": c["album"], "artist": c["artist"], "year": c["year"],
                       "coll": c["coll"], "near": c["dy"] is not None and c["dy"] <= 2} for c in keyed[:SIM_COUNT]]}


TSIM_MAXD = 0.25      # groesste zugelassene Plex-Klangdistanz fuer Titel (wie in Plexamp)
TSIM_COUNT = 15       # angezeigte aehnliche Titel
TSIM_CACHE = {}       # rk -> [(rk, dist), ...] nur im Arbeitsspeicher (Plex-Antwort), nie auf der Platte
TSIM_CACHE_MAX = 300


def lib_similar_tracks(body):
    """Klanglich aehnliche Titel (Plex 'nearest' fuer einen Titel). Erst beim Aufruf berechnet (Rechtsklick auf einen Titel bzw. Albumseite einer Single),
    Plex-Antwort je Titel nur im Arbeitsspeicher gemerkt; Zuordnung zur Bibliothek und Ausblendregeln werden bei jedem Aufruf frisch angewendet."""
    ix = ensure_index()
    ratings_refresh()
    try:
        rk0 = int(body.get("rk"))
    except Exception:
        return {"items": []}
    got = TSIM_CACHE.get(rk0)
    if got is None:
        b, t = conn()
        mc = api(b, t, f"/library/metadata/{rk0}/nearest", limit=100, maxDistance=TSIM_MAXD)
        got = []
        for g in (mc.get("Metadata") or mc.get("Directory") or []):
            try:
                rk = int(g.get("ratingKey"))
            except Exception:
                continue
            try:
                dist = float(g["distance"]) if g.get("distance") is not None else None
            except Exception:
                dist = None
            got.append((rk, dist))
        if len(TSIM_CACHE) >= TSIM_CACHE_MAX:
            TSIM_CACHE.pop(next(iter(TSIM_CACHE)))
        TSIM_CACHE[rk0] = got
    rki = ix.get("rki")
    if rki is None:
        rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
    hid = _hidden(ix, body.get("hide"))
    vis = None if isinstance(hid, range) else set(hid)
    cand, seen = [], set()
    for rk, dist in got:
        i = rki.get(rk)
        if i is None or rk == rk0 or (vis is not None and i not in vis):
            continue
        if dist is not None and dist > TSIM_MAXD:
            continue
        t = ix["lib"][i]
        key = (_lc(t["title"]), _lc(t.get("tartist") or t["artist"]))      # gleicher Titel einer anderen Fassung nur einmal
        if key in seen:
            continue
        seen.add(key)
        cand.append((dist if dist is not None else 9.0, len(cand), i))
    cand.sort()
    # Duplikate nach den bestehenden Regeln entfernen (nur die hoechstens ~100 Kandidaten + der gewaehlte Titel): Titelgruppen wie bei der Statistik (_clusters: gleicher Artist + Titel,
    # Dauer <= 2 s, Jahr <= 1; A & B <-> A feat. B) und die Regel fuer \"Erscheint auf\"/Kollaborationen (_same_track). Behalten wird der naechste Kandidat; Versionen des gewaehlten Titels selbst entfallen.
    i0 = rki.get(rk0)
    idxs = [c[2] for c in cand] + ([i0] if i0 is not None else [])
    par = {i: i for i in idxs}

    def find(x):
        while par[x] != x:
            par[x] = par[par[x]]; x = par[x]
        return x
    for cl in _clusters(ix, idxs):
        for j in cl[1:]:
            par[find(j)] = find(cl[0])
    pk, lib_ = _pidx(ix)["pk"], ix["lib"]
    byk = {}
    for i in idxs:
        byk.setdefault(_tkey(lib_[i]["title"]), []).append(i)
    for mem in byk.values():
        for a in range(len(mem)):
            for b in range(a + 1, len(mem)):
                if find(mem[a]) != find(mem[b]) and ix["BID"][mem[a]] != ix["BID"][mem[b]] and _same_track(lib_, pk, mem[a], mem[b]):
                    par[find(mem[a])] = find(mem[b])
    taken = {find(i0)} if i0 is not None else set()
    out = []
    for _, _, i in cand:
        r = find(i)
        if r in taken:
            continue
        taken.add(r)
        out.append(i)
    return {"items": [_trow(ix, i) for i in out[:TSIM_COUNT]]}


def lib_rks(body):
    ix = ensure_index()
    idx, _ = _filtered(ix, body)
    view, key = body.get("view") or "trk", body.get("sort") or "plays"
    cap = 20000
    lib = ix["lib"]
    if body.get("ids") and view in ("alb", "art"):      # Plex-IDs der Alben bzw. Kuenstler*innen (fuer Collections), ohne Doppelte
        seen, ids = set(), []
        for i in idx:
            if view == "alb" and body.get("nosingle") and ix["sing"][ix["BID"][i]]:
                continue
            k = lib[i].get("alb") if view == "alb" else lib[i].get("art")
            if k is not None and k not in seen:
                seen.add(k); ids.append(k)
        return {"ids": ids[:cap], "total": len(ids), "capped": len(ids) > cap}
    return {"rks": [{"rk": lib[i]["rk"]} for i in list(idx)[:cap]], "total": len(idx), "capped": len(idx) > cap}




# ---------- Snapshot der berechneten Zwischenspeicher (kuerzerer Programmstart) ----------
# Gespeichert wird der Stand von Index und Zwischenspeichern, aber nur mit einem Fingerabdruck der Eingaben (Bibliothek, Verlauf, Zuordnungen, manuelle Typen) und einer
# Kennung des Programmcodes. Passt irgendetwas nicht (Datei fehlt/beschaedigt, andere Daten, anderer Code), wird er ignoriert und alles wie gewohnt vollstaendig neu berechnet.
SNAP_FILE = DATA / "Zwischenspeicher.bin"
SNAP_MAGIC = b"CRATELENS-SNAP1\n"
SNAP_FORMAT = 1
SNAP_BASE = ("n", "S", "PLY", "LST", "LSN", "AID", "BID", "anames", "aidx", "bmeta", "bidx", "sing", "bkind", "bsrc", "bauto", "bautosrc", "bext", "by_a", "by_b",
             "anorm", "bnorm", "RT", "RA", "genres")
SNAP_CACHES = ("tsd", "rki", "pidx", "apl", "clu", "clmap")
SNAP = {"tried": False, "state": None, "last": 0.0, "req": time.time(), "ok": False}
_SNAP_LOCK = threading.Lock()
_SNAP_QUIET = {"/api/bg", "/api/history/refresh", "/api/ratings/status", "/api/feat/job", "/api/recent", "/api/reltype/push", "/api/library/update", "/api/timeline", "/api/player/state"}
_CODE_ID = []


def _canon(o, h):
    """Programmcode in einer Form in den Hash geben, die bei jedem Start gleich ist (marshal ist das nicht: Verweis-Markierungen und Mengen-Reihenfolge schwanken)."""
    if isinstance(o, types.CodeType):
        h.update(b"C"); h.update(o.co_code); h.update(repr(o.co_names).encode("utf-8")); h.update(repr(o.co_varnames).encode("utf-8"))
        for c in o.co_consts:
            _canon(c, h)
    elif isinstance(o, (tuple, list)):
        h.update(b"T%d" % len(o))
        for c in o:
            _canon(c, h)
    elif isinstance(o, (set, frozenset)):
        h.update(b"S"); h.update(repr(sorted(repr(x) for x in o)).encode("utf-8"))
    else:
        h.update(type(o).__name__.encode("utf-8")); h.update(repr(o).encode("utf-8"))


def _snap_code_id():
    if not _CODE_ID:
        h = hashlib.sha256(sys.version.encode("utf-8"))
        for nm, ob in sorted(globals().items()):
            if isinstance(ob, types.FunctionType):
                h.update(nm.encode("utf-8")); _canon(ob.__code__, h)
        _CODE_ID.append(h.hexdigest())
    return _CODE_ID[0]


def _snap_fp(lib, rows_all):
    """Fingerabdruck aller Eingaben des Index: Bibliothek (alle verwendeten Felder), Verlauf (Titel-ID und Zeitpunkt), Zuordnungen alter Titel, manuelle Albumtypen, Programmstand."""
    h = hashlib.blake2b(digest_size=20)
    h.update(f"{SNAP_FORMAT}|{globals().get('APP_VERSION', '')}|{_snap_code_id()}|{len(lib)}|{len(rows_all)}".encode("utf-8"))
    h.update(repr([(t["rk"], t["title"], t["artist"], t.get("tartist"), t["album"], t.get("dur"), t.get("year"), t.get("sub"), t.get("alb"), t.get("art"),
                    t.get("disc"), t.get("ix"), t.get("added"), tuple(t.get("genres") or ())) for t in lib]).encode("utf-8"))
    h.update("\n".join(f"{r.get('rk')}|{r.get('ts')}" for r in rows_all).encode("utf-8"))
    h.update(json.dumps(sorted(ALIAS.items()), default=str).encode("utf-8"))
    h.update(json.dumps(relman_load(), sort_keys=True, default=str).encode("utf-8"))
    return h.hexdigest()


def _snap_restore(lib, rows, sig):
    """Beim ersten Aufbau des Index nach dem Programmstart: gespeicherten Stand uebernehmen, wenn er zu den Eingaben passt. Gibt True zurueck, wenn uebernommen."""
    if SNAP["tried"]:
        return False
    SNAP["tried"] = True
    try:
        if not SNAP_FILE.exists():
            return False
        raw = SNAP_FILE.read_bytes()
        if not raw.startswith(SNAP_MAGIC):
            return False
        o = len(SNAP_MAGIC)
        hl = int.from_bytes(raw[o:o + 4], "big"); o += 4
        head = json.loads(raw[o:o + hl].decode("utf-8")); o += hl
        payload = memoryview(raw)[o:]
        if head.get("format") != SNAP_FORMAT or head.get("len") != len(payload) or hashlib.sha256(payload).hexdigest() != head.get("sha"):
            return False
        rows_all = list(rows) + LIVE
        if head.get("fp") != _snap_fp(lib, rows_all):
            return False
        data = marshal.loads(payload)
        want = set(SNAP_BASE) | set(SNAP_CACHES) | {"mrg", "mixw"}
        n = len(lib)
        if not isinstance(data, dict) or set(data) != want or data["n"] != n or any(len(data[k]) != n for k in ("S", "PLY", "LST", "LSN", "AID", "BID", "RT", "RA")):
            return False
        if len(data["anames"]) != len(data["by_a"]) or len(data["bmeta"]) != len(data["by_b"]) or sum(len(x) for x in data["by_a"]) != n:
            return False
        mrg = data.pop("mrg")
        mw = data.pop("mixw")
        try:
            for k in ("tod", "season"):
                w = mw.get(k)
                MIXW[k] = {"key": tuple(w["key"][:2]) + (tuple(w["key"][2]),) + tuple(w["key"][3:]), "res": w["res"]} if w else None
            MIXW["hide"] = mw.get("hide")
        except Exception:
            MIXW.update(tod=None, season=None, hide=None)
        LIBX.update(sig=sig, lib=lib, fcache=None, hcache=None, adj=None, adj_sig=None, tk=None, tk_sig=None, balb=None, balb_sig=None, feat_cases=None, yra=None, albgrp=None,
                    artgrp=None, feat_ref=None, feat_sig=None, gen=LIBX.get("gen", 0) + 1, rotc=None, **data)
        LIBX.update(tsd_sig=sig, rki_sig=sig, apl_sig=sig, clu_sig=sig, mrg=(sig, mrg))
        SNAP["state"] = (sig, len(LIVE), len(rows))
        SNAP["ok"] = True
        return True
    except Exception:
        return False


def snap_save(why=""):
    """Aktuellen Stand der Zwischenspeicher atomar in den Datenordner schreiben (erst temporaer, geprueft, dann ersetzt). False, wenn jetzt nicht moeglich oder der Stand nicht stabil war."""
    if not _SNAP_LOCK.acquire(blocking=False):
        return False
    try:
        ix, lib, rows = LIBX, STATE["lib"], STATE["rows"]
        if not lib:
            return False
        sig = (id(lib), len(lib), id(rows), len(rows), len(LIVE))
        keys = SNAP_BASE + SNAP_CACHES
        if ix.get("sig") != sig:
            return False
        for fn in _WARM_PART1:          # nach Wiedergaben im Programm sind einzelne Zwischenspeicher nicht mehr aktuell: erst auf den heutigen Stand bringen (rechnet nur Veraltetes neu)
            fn(ix)
            if ix.get("sig") != sig:
                return False
        if ix.get("sig") != sig or any(ix.get(k) is None for k in keys) or any(ix.get(k) != sig for k in ("tsd_sig", "rki_sig", "apl_sig", "clu_sig")) \
                or not ix.get("mrg") or ix["mrg"][0] != sig:
            return False
        n_live, gen = len(LIVE), ix.get("gen")
        fp = _snap_fp(lib, list(rows) + LIVE)
        with LIBX["lock"]:
            if ix.get("sig") != sig or len(LIVE) != n_live or ix.get("gen") != gen or ix.get("clu_sig") != sig or ix.get("tsd_sig") != sig:
                return False        # waehrend der Berechnung des Fingerabdrucks hat sich etwas geaendert: spaeter erneut
            data = {k: ix[k] for k in keys}
            data["mrg"] = ix["mrg"][1]
            mdirty = MIXW["dirty"]
            data["mixw"] = {"tod": MIXW["tod"], "season": MIXW["season"], "hide": MIXW["hide"]}
            payload = marshal.dumps(data)
        head = json.dumps({"format": SNAP_FORMAT, "fp": fp, "len": len(payload), "sha": hashlib.sha256(payload).hexdigest(), "created": datetime.now().isoformat(timespec="seconds"),
                           "version": globals().get("APP_VERSION", "")}).encode("utf-8")
        tmp = SNAP_FILE.with_name(SNAP_FILE.name + ".tmp")
        with open(tmp, "wb") as f:
            f.write(SNAP_MAGIC + len(head).to_bytes(4, "big") + head); f.write(payload); f.flush(); os.fsync(f.fileno())
        if tmp.stat().st_size != len(SNAP_MAGIC) + 4 + len(head) + len(payload):
            tmp.unlink(); return False
        os.replace(tmp, SNAP_FILE)
        SNAP["state"], SNAP["last"] = (sig, n_live, len(rows)), time.time()
        if mdirty:
            MIXW["dirty"] = False
        return True
    except Exception:
        try:
            SNAP_FILE.with_name(SNAP_FILE.name + ".tmp").unlink()
        except Exception:
            pass
        return False
    finally:
        _SNAP_LOCK.release()


def snap_dirty():
    return SNAP["state"] != (LIBX.get("sig"), len(LIVE), len(STATE["rows"])) or MIXW["dirty"]


def snap_loop():
    """Im Hintergrund: ist der Stand neuer als der gespeicherte und das Fenster ruhig (20 s keine Eingaben), den Snapshot erneuern (hoechstens alle 5 Minuten)."""
    while True:
        time.sleep(30)
        try:
            if WARM_P1["on"] or _WARM_LOCK.locked() or time.time() - SNAP["req"] < 20 or not STATE["lib"]:
                continue
            if snap_dirty() and (SNAP["state"] is None or time.time() - SNAP["last"] >= 300):
                snap_save("idle")
        except Exception:
            pass


def snap_on_exit():
    try:
        if STATE["lib"] and snap_dirty():
            snap_save("exit")
    except Exception:
        pass


def handle(method, path, query, body):
    p = [x for x in path.split("/") if x]
    if method != "GET" and p[:2] in (["api", "playlists"], ["api", "playlist-order"], ["api", "pc"]):
        HOME_PRE["pl"] = None      # Playlists geaendert: vorbereitete Liste der Startseite verwerfen
    if WARM_P1["on"] and p[:2] in (["api", "home"], ["api", "track"], ["api", "library"], ["api", "mix"]) and p not in (["api", "library", "update"],):
        wait_warm()
    if method == "GET" and p == ["api", "history"]:
        def _warm():
            if STATE["lib"]:
                ensure_index()
            ratings_refresh()
            warm_caches()
        threading.Thread(target=_warm, daemon=True).start()
        home_prefetch_async()
        with LIBX["lock"]:
            if ALIAS:
                aliases_apply()
        return {"rows": STATE["rows"] + LIVE, "connected": bool(STATE["token"])}
    if method == "GET" and p == ["api", "yir"]:
        return {"now": yir_now(), "years": yir_index()}
    if method == "POST" and p == ["api", "yir", "get"]:
        d = yir_get(body.get("year"))
        return {"data": d}
    if method == "POST" and p == ["api", "yir", "save"]:
        yir_save(body.get("year"), body.get("data"))      # bei ungueltigen Daten ValueError -> Fehlermeldung an den Browser
        return {"ok": True}
    if method == "GET" and p == ["api", "player", "state"]:
        return {"state": player_state_read()}
    if method == "POST" and p == ["api", "player", "state"]:
        return {"ok": player_state_write(body)}
    if method == "GET" and p == ["api", "prefs"]:
        try:
            d = json.loads(PREFS.read_text(encoding="utf-8"))
        except Exception:
            d = {}
        return d if isinstance(d, dict) else {}
    if method == "POST" and p == ["api", "prefs"]:
        try:
            d = json.loads(PREFS.read_text(encoding="utf-8"))
            d = d if isinstance(d, dict) else {}
        except Exception:
            d = {}
        ls = body.get("libsort")
        if isinstance(ls, dict):
            d["libsort"] = {v: {"k": str((ls.get(v) or {}).get("k") or "")[:20], "rev": bool((ls.get(v) or {}).get("rev"))} for v in ("trk", "alb", "art")}
        if "homehide" in body:
            d["homehide"] = bool(body.get("homehide"))
        if isinstance(body.get("m3upick"), dict):      # Auswahl bei mehrdeutigen Titeln: 'Artist|Titel' -> Album (normalisiert) oder '-'
            mp = d.get("m3upick") if isinstance(d.get("m3upick"), dict) else {}
            for k, v in body["m3upick"].items():
                mp[str(k)[:200]] = "-" if v == "-" else _tkey(v)[:200]
            d["m3upick"] = dict(list(mp.items())[-5000:])
        if isinstance(body.get("m3umap"), dict):       # von Hand zugeordnete, nicht gefundene Import-Zeilen: 'Artist|Titel' -> rk des Bibliothekstitels
            mm = d.get("m3umap") if isinstance(d.get("m3umap"), dict) else {}
            for k, v in body["m3umap"].items():
                if str(v).isdigit():
                    mm[str(k)[:200]] = str(v)
            d["m3umap"] = dict(list(mm.items())[-5000:])
        if isinstance(body.get("m3upat"), list):       # zuletzt benutzte Import-Muster (neueste zuerst)
            d["m3upat"] = [str(x)[:300] for x in body["m3upat"] if str(x).strip()][:20]
        if "ytiphide" in body:      # Jahresfilter-Hinweis auf der Startseite: Jahr, fuer das er ausgeblendet wurde
            try:
                d["ytiphide"] = int(body.get("ytiphide") or 0)
            except Exception:
                d["ytiphide"] = 0
        if "clickq" in body:
            d["clickq"] = bool(body.get("clickq"))
        if body.get("npvinyl") in (True, False):      # Now Playing: Cover als drehende Schallplatte
            d["npvinyl"] = bool(body["npvinyl"])
        if body.get("npqm") in ("next", "end"):      # Now Playing: Suchtreffer als Naechstes / ans Ende einreihen
            d["npqm"] = body["npqm"]
        if body.get("clickm") in ("next", "end", "play"):      # Klick auf einen Titel: als Naechstes / ans Ende / sofort
            d["clickm"] = body["clickm"]
        if "closewarn" in body:
            d["closewarn"] = bool(body.get("closewarn"))
        if "theme" in body:         # Design: dunkel (Standard) oder hell
            d["theme"] = "light" if body.get("theme") == "light" else "dark"
        if "artview" in body:       # Artistseite: Release-Kategorien als Liste oder als Kachelreihen
            d["artview"] = "row" if body.get("artview") == "row" else "list"
        if "artgroup" in body:      # Artistseite: Alben mit gleichem Titel und Zusaetzen (Deluxe Edition, Re-Issue ...) gruppieren (Standard: an)
            d["artgroup"] = bool(body.get("artgroup"))
        rg = body.get("relgroups")
        if isinstance(rg, dict):    # von Hand gebildete Releasegruppen (Listen von Album-IDs) und aus der Automatik ausgenommene Releases
            def _ids(l):
                out = []
                for x in (l if isinstance(l, list) else [])[:5000]:
                    try:
                        out.append(int(x))
                    except Exception:
                        pass
                return out
            d["relgroups"] = {"groups": [g for g in (_ids(g0) for g0 in (rg.get("groups") if isinstance(rg.get("groups"), list) else [])[:2000]) if len(g) >= 2],
                              "excl": sorted(set(_ids(rg.get("excl"))))}
        ss = body.get("smartstat")
        if isinstance(ss, dict):       # zuletzt bekannte Titelzahl/Dauer der Smart-Playlists (Plex meldet veraltete Werte)
            cur = d.get("smartstat") if isinstance(d.get("smartstat"), dict) else {}
            for k, v in list(ss.items())[:200]:
                if str(k).isdigit() and isinstance(v, dict):
                    cur[str(k)] = {"count": int(v.get("count") or 0), "duration": int(v.get("duration") or 0)}
            d["smartstat"] = cur
        DATA.mkdir(exist_ok=True)
        PREFS.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        return {"ok": True}
    if method == "GET" and p == ["api", "settings"]:
        try:
            d = json.loads(SETTINGS.read_text(encoding="utf-8"))
        except Exception:
            d = {}
        return {"excluded": d["excluded"] if isinstance(d.get("excluded"), list) else DEFAULT_EXCL,
                "excluded_albums": d.get("excluded_albums") or [], "excluded_tracks": d.get("excluded_tracks") or [],
                **({"excluded_artist_list": d["excluded_artist_list"]} if isinstance(d.get("excluded_artist_list"), list) else {})}
    if method == "POST" and p == ["api", "settings"]:
        d = {"excluded": [str(x).strip() for x in (body.get("excluded") or []) if str(x).strip()],
             "excluded_artist_list": [str(x).strip() for x in (body.get("excluded_artist_list") or []) if str(x).strip()],
             "excluded_albums": [{"album": str(x.get("album", "")), "artist": str(x.get("artist", ""))}
                                 for x in (body.get("excluded_albums") or []) if isinstance(x, dict)],
             "excluded_tracks": [{"track": str(x.get("track", "")), "artist": str(x.get("artist", "")), "rk": x.get("rk")}
                                 for x in (body.get("excluded_tracks") or []) if isinstance(x, dict)]}
        SETTINGS.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        return {"ok": True}
    if method == "GET" and p == ["api", "library", "meta"]:
        ix = ensure_index()
        ratings_refresh()          # im Hintergrund; zuletzt gespeicherte Bewertungen stehen sofort bereit
        return {"n": ix["n"], "genres": ix["genres"], "has_added": any(t.get("added") for t in ix["lib"][:2000]), "rat_err": RAT["err"],
                "rat_pending": RAT["busy"] and not (RAT["t"] or RAT["a"])}
    if method == "GET" and p == ["api", "ratings", "status"]:
        return {"busy": RAT["busy"], "n": len(RAT["t"]) + len(RAT["a"]), "err": RAT["err"]}
    if method == "POST" and p == ["api", "rate"]:
        rate_item(body.get("kind"), body.get("id"), body.get("rating"))
        return {"ok": True}
    if method == "POST" and p == ["api", "reltype"]:
        t = str(body.get("t") or "")
        if t and t not in REL_KINDS:
            raise ValueError("Unknown type")
        alb = body.get("alb")
        album, artist, year = str(body.get("album") or ""), str(body.get("artist") or ""), body.get("year")
        if alb is None and not (album and artist):
            raise ValueError("Release missing")
        d = {}
        try:
            d = json.loads(PREFS.read_text(encoding="utf-8"))
        except Exception:
            pass
        d = d if isinstance(d, dict) else {}
        r = d.get("reltype") if isinstance(d.get("reltype"), dict) else {}
        fk = rel_key(artist, album, year)
        for k_ in [k_ for k_, v in r.items() if k_ == str(alb) or (isinstance(v, dict) and v.get("k") == fk)]:
            r.pop(k_, None)
        if t:
            r[str(alb) if alb is not None else fk] = {"t": t, "k": fk, "ar": artist[:200], "al": album[:200], "y": year}   # Namen/Jahr: damit ein externes Tool die Dateien findet
        d["reltype"] = r
        DATA.mkdir(exist_ok=True)
        PREFS.write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
        res = {"ok": True}      # nach Plex geschrieben wird nur ueber den eigenen Knopf (gebremst), nicht bei der Zuordnung
        if not t and alb is not None and str(alb) in _pushed_read():       # frueher nach Plex uebertragen: Freigabe dort ebenfalls erst ueber den eigenen Knopf (hier nur vormerken)
            _pushed_write({alb: UNLOCK_MARK})
        if not t and alb is not None:          # zurueck auf automatisch: Metadaten dieses Releases neu aus Plex lesen
            try:
                res["reread"] = reread_album(alb, index=False)
            except Exception as ex:
                res["reread_err"] = str(ex)[:200]
        index_update_release(alb=alb, album=album, artist=artist, meta=bool(not t and alb is not None))      # nur dieses Release im Index anpassen
        return res
    if method == "POST" and p == ["api", "reltype", "push"]:
        conn()
        return rel_push_start(body.get("interval"))
    if method == "GET" and p == ["api", "reltype", "push"]:
        return rel_push_status()
    if method == "POST" and p == ["api", "album", "refresh"]:
        if body.get("alb") is None:
            raise ValueError("Release missing")
        return reread_release(body["alb"])
    if method == "GET" and p == ["api", "library", "singles"]:
        ix = ensure_index()
        return {"keys": [_lc(al) + "\x01" + _lc(ar) for (al, ar), f in zip(ix["bmeta"], ix["sing"]) if f]}
    if method == "POST" and p == ["api", "library", "query"]:
        ratings_refresh()
        return lib_query(body)
    if method == "POST" and p == ["api", "library", "tracks"]:
        return lib_tracks(body)
    if method == "POST" and p == ["api", "library", "album-links"]:
        ix = ensure_index()
        return _album_links(ix, body.get("alb"), _hidden(ix, body.get("hide")))
    if method == "POST" and p == ["api", "library", "similar"]:
        return lib_similar(body)
    if method == "POST" and p == ["api", "library", "similar-tracks"]:
        return lib_similar_tracks(body)
    if method == "POST" and p == ["api", "library", "similar-artists"]:
        return lib_similar_artists(body)
    if method == "POST" and p == ["api", "alinks", "set"]:
        return alinks_set(body)
    if method == "POST" and p == ["api", "alinks", "search"]:
        return alinks_search(body)
    if method == "GET" and p == ["api", "artdupes"]:
        return artdupes_list()
    if method == "POST" and p == ["api", "artdupes", "ignore"]:
        return artdupes_ignore(body, True)
    if method == "POST" and p == ["api", "artdupes", "unignore"]:
        return artdupes_ignore(body, False)
    if method == "POST" and p == ["api", "artdupes", "merge"]:
        return artdupes_merge(body)
    if method == "POST" and p == ["api", "appears", "set"]:
        return appears_set(body)
    if method == "POST" and p == ["api", "appears", "search"]:
        return appears_search(body)
    if method == "POST" and p == ["api", "disc", "artist"]:
        return disc_artist(body)
    if method == "POST" and p == ["api", "disc", "ignore"]:
        return disc_ignore(body)
    if method == "POST" and p == ["api", "disc", "scan"]:
        return disc_scan_start(body)
    if method == "POST" and p == ["api", "disc", "stop"]:
        return disc_scan_stop(body)
    if method == "GET" and p == ["api", "disc", "scan"]:
        return DISC_SCAN_state()
    if method == "POST" and p == ["api", "pmiss"]:
        return pmiss_list(body)
    if method == "POST" and p == ["api", "pmiss", "ignore"]:
        return pmiss_ignore(body)
    if method == "POST" and p == ["api", "artmerge", "set"]:
        return artmerge_set(body)
    if method == "POST" and p == ["api", "artmerge", "search"]:
        return artmerge_search(body)
    if method == "POST" and p == ["api", "np", "info"]:
        return np_info(body.get("rk"))
    if method == "POST" and p == ["api", "np", "search"]:
        return {"items": np_search(str(body.get("q") or ""))}
    if method == "POST" and p == ["api", "m3u", "preview"]:
        return m3u_preview(body)
    if method == "POST" and p == ["api", "library", "rks"]:
        return lib_rks(body)
    if method == "GET" and p == ["api", "playlists"]:
        if query.get("menu", [""])[0]:      # Auswahlmenue „+“: schlanke Liste ohne Cover-Abfragen
            return {"playlists": pl_list(covers=False)}
        e = HOME_PRE["pl"]
        if query.get("home", [""])[0] and e and time.time() - e[0] < HOME_PRE_TTL:      # Startseite: im Hintergrund vorbereitete Liste
            return {"playlists": e[1]}
        pls = pl_sorted()
        HOME_PRE["pl"] = (time.time(), pls)
        return {"playlists": pls}
    if method == "POST" and p == ["api", "playlist-order"]:
        PL_ORDER.write_text(json.dumps({"order": [str(x) for x in (body.get("order") or [])]}), encoding="utf-8")
        return {"ok": True}
    if method == "GET" and p == ["api", "search"]:
        return {"tracks": search_tracks(query.get("q", [""])[0])}
    if method == "GET" and len(p) == 3 and p[:2] == ["api", "playlists"]:
        return {"items": pl_items(p[2])}
    if method == "POST" and p == ["api", "track", "ratings"]:
        return {"r": {str(int(rk)): RAT["t"].get(int(rk)) for rk in (body.get("rks") or [])[:500]}}
    if method == "POST" and p == ["api", "track", "albums"]:
        ix = ensure_index()
        with LIBX["lock"]:
            rki = ix.get("rki")
            if rki is None or ix.get("rki_sig") != ix["sig"]:
                rki = ix["rki"] = {x["rk"]: i for i, x in enumerate(ix["lib"])}
                ix["rki_sig"] = ix["sig"]
        out = {}
        for rk in (body.get("rks") or [])[:500]:
            i = rki.get(int(rk))
            if i is not None and ix["lib"][i].get("alb") is not None:
                out[str(rk)] = ix["lib"][i]["alb"]
        return {"albs": out}
    if method == "POST" and p == ["api", "track", "history"]:
        rk0 = int(body["rk"]); res = {"plays": track_history(rk0)}
        try:        # Plex-Zaehlstand des Titels (kann vom Verlauf abweichen: Plex senkt ihn beim Loeschen von Verlaufseintraegen nicht)
            b0, t0 = conn(); res["view"] = int((api(b0, t0, f"/library/metadata/{rk0}").get("Metadata") or [{}])[0].get("viewCount") or 0)
        except Exception:
            res["view"] = None
        return res
    if method == "POST" and p == ["api", "verlauf"]:
        return verlauf_list(body)
    if method == "POST" and p == ["api", "verlauf", "delete"]:
        return verlauf_delete(body["rk"], body.get("ork"), body["ts"])
    if method == "POST" and p == ["api", "track", "delete"]:
        return delete_play(body["rk"], body.get("key"), body["ts"])
    if method == "GET" and p == ["api", "alias"]:
        return alias_info()
    if method == "POST" and p == ["api", "alias", "set"]:
        alias_change(pairs=body.get("pairs") or [])
        return {"ok": True}
    if method == "POST" and p == ["api", "alias", "remove"]:
        alias_change(remove=body.get("old"))
        return {"ok": True}
    if method == "POST" and p == ["api", "track", "merge"]:
        return track_merge()
    if method == "GET" and len(p) == 4 and p[:3] == ["api", "artist", "fb"]:
        return {"fallback": (not STATE["thumbs"].get("artist", {}).get(str(int(p[3])))) and bool(newest_album_of(p[3]))}
    if method == "GET" and len(p) == 4 and p[:3] == ["api", "artist", "images"]:
        return artist_images(int(p[3]))
    if method == "POST" and p == ["api", "artist", "image"]:
        return artist_set_image(body["id"], body.get("key"), body.get("url"), body.get("data"), body.get("alb"))
    if method == "GET" and len(p) == 4 and p[:3] == ["api", "album", "images"]:
        return album_images(int(p[3]))
    if method == "POST" and p == ["api", "album", "image"]:
        return item_set_image("album", body["id"], body.get("key"), body.get("url"), body.get("data"))
    if method == "POST" and p == ["api", "image", "resolve"]:
        return image_resolve(body)
    if method == "POST" and p == ["api", "image", "refresh"]:
        return image_refresh(body.get("kind"), body["id"])
    if method == "GET" and p == ["api", "bg"]:
        return {"ratings": bool(RAT.get("busy")), "warm": _WARM_LOCK.locked(), "thumbs": _TH_BUSY.locked(), "hist": bool(HB.get("busy"))}
    if method == "GET" and p == ["api", "recent"]:
        return recent_get()
    if method == "POST" and p == ["api", "recent"]:
        return recent_mark(body.get("kind"), body.get("id"))
    if method == "GET" and len(p) == 3 and p[:2] == ["api", "collections"] and p[2] in ("album", "artist"):
        return {"collections": coll_list(p[2])}
    if method == "GET" and p == ["api", "collections-all"]:
        return coll_all()
    if method == "GET" and len(p) == 3 and p[:2] == ["api", "collection"]:
        return {"items": coll_items(p[2])}
    if method == "POST" and len(p) == 4 and p[:2] == ["api", "collection"] and p[3] == "remove":
        return coll_remove(p[2], [int(x) for x in body.get("ids") or []])
    if method == "POST" and p == ["api", "collections", "add"]:
        return coll_add(body["id"], [int(x) for x in body.get("rks") or []])
    if method == "POST" and p == ["api", "collections", "create"]:
        r = coll_create("artist" if body.get("kind") == "artist" else "album", body.get("title"), [int(x) for x in body.get("rks") or []])
        if (body.get("summary") or "").strip():
            pc_save("collection", r["id"], None, body["summary"].strip())
        return r
    if method == "GET" and p == ["api", "mix", "opts"]:
        return tod_mix_opts((query.get("kind") or ["tod"])[0] if isinstance(query, dict) else "tod")
    if method == "POST" and p == ["api", "mix", "opts"]:
        return tod_mix_set(body)
    if method == "POST" and p in (["api", "mix", "tod"], ["api", "mix", "season"]):
        return tod_mix(dict(body, kind="season" if p[2] == "season" else "tod"))
    if method == "POST" and p == ["api", "poweroff"]:
        return power_off(body)
    if method == "POST" and p == ["api", "home"]:
        return home_data(body)
    if method == "POST" and p == ["api", "library", "update"]:
        return {"started": library_update()}
    if method == "GET" and p == ["api", "library", "update"]:
        return {k: LUPD[k] for k in ("busy", "msg", "err", "res")}
    if method == "POST" and p == ["api", "thumbs", "refresh"]:
        return refresh_thumbs()
    if method == "POST" and p == ["api", "history", "refresh"]:
        if FJOB["busy"]:       # waehrend einer Uebertragung kein Abgleich (die Zeilen werden gerade veraendert)
            return {"new": []}
        HB["busy"] = True
        try:
            return {"new": history_refresh(body.get("days"))}
        finally:
            HB["busy"] = False
    if method == "POST" and p == ["api", "timeline"]:
        # Live-Status an Plex melden (Sitzung "Jetzt läuft"), damit Plexamp-/Webhook-/Sitzungs-Dienste den Titel erkennen
        st = body.get("state") if body.get("state") in ("playing", "paused", "stopped") else "playing"
        rk = int(body["rk"])
        b, t = conn()
        if body.get("first"):
            PSTART[rk] = _view_count(b, t, rk)
            if st == "playing":
                _NP_LAST["rk"] = rk; rewarm_albums()      # neuer Titel laeuft wirklich (nicht: Scrobbeln eines Albums): Albumliste der Bibliothek frisch vorberechnen
        try:
            _lt = next((x for x in ensure_index()["lib"] if x["rk"] == rk), None)
            if _lt and body.get("state") == "playing":
                NOWPLAY[_tkey(_lt["title"])] = (rk, time.time())
        except Exception:
            pass
        api(b, t, "/:/timeline", ratingKey=rk, key=f"/library/metadata/{rk}", identifier="com.plexapp.plugins.library",
            state=st, time=max(0, int(body.get("time") or 0)), duration=max(1, int(body.get("dur") or 1)), hasMDE=1)
        return {"ok": True}
    if method == "GET" and p == ["api", "feat", "info"]:
        return feat_info()
    if method == "POST" and p == ["api", "feat", "run"]:
        return feat_job_add(body.get("items"))
    if method == "GET" and p == ["api", "feat", "job"]:
        return feat_job_state()
    if method == "POST" and p == ["api", "feat", "step"]:
        return feat_step(body["head"], body["old"])
    if method == "POST" and p == ["api", "scrobble"]:
        b, t = conn()
        rk = int(body["rk"]); dur = int(body.get("dur") or 0)
        nowd = datetime.now()
        for r0 in list(STATE["rows"][-200:]) + LIVE:      # derselbe Titel zaehlt innerhalb von 60 s nur einmal
            if r0.get("rk") == rk and abs((datetime.fromisoformat(r0["ts"]) - nowd).total_seconds()) <= 60:
                return {"ok": True, "play": None, "skipped": True}
        if body.get("guard") and counted_elsewhere(b, t, rk, body.get("since")):      # nur Player: schon von Plexamp/Plex gezaehlt
            return {"ok": True, "play": None, "skipped": True, "external": True}
        try:
            api(b, t, "/:/scrobble", identifier="com.plexapp.plugins.library", key=rk)
        except Exception as e1:
            try:
                hh = api(b, t, "/status/sessions/history/all", metadataItemID=rk, sort="viewedAt:desc",
                         **{"X-Plex-Container-Start": 0, "X-Plex-Container-Size": 5}).get("Metadata", [])
                if any(abs(int(h["viewedAt"]) - time.time()) <= 60 for h in hh if h.get("viewedAt")):
                    home_prefetch_async()
                    return {"ok": True, "play": live_play(rk, dur)}      # Plex hat die Wiedergabe trotz Fehlermeldung gezaehlt
            except Exception:
                pass
            try:     # Ersatzweg: Wiedergabe-Ende melden, Plex wertet das ab ~90 % als gespielt
                api(b, t, "/:/timeline", ratingKey=rk, key=f"/library/metadata/{rk}", identifier="com.plexapp.plugins.library",
                    state="stopped", time=max(dur, 1), duration=max(dur, 1))
            except Exception as e2:
                raise RuntimeError(f"{e1}; Ersatzweg: {e2}")
        home_prefetch_async()      # Startseite fuer den naechsten Besuch im Hintergrund vorbereiten
        return {"ok": True, "play": live_play(rk, dur)}
    if method == "POST" and p == ["api", "playlists", "create"]:
        r = pl_create(body.get("title"), body.get("rks") or [])
        if (body.get("summary") or "").strip():
            pc_save("playlist", r["id"], None, body["summary"].strip())
        return r
    if method == "GET" and p == ["api", "plexweb"]:
        return {"url": plexweb_url()}
    if method == "GET" and p == ["api", "search-items"]:
        return search_items(query.get("q", [""])[0])
    if len(p) >= 4 and p[:2] == ["api", "pc"] and p[2] in _PC_KINDS:
        k, i = p[2], p[3]
        if method == "GET" and len(p) == 4:
            return pc_info(k, i)
        if method == "GET" and len(p) == 5 and p[4] == "images":
            return pc_images(k, i)
        if method == "POST" and len(p) == 5 and p[4] == "save":
            return pc_save(k, i, body.get("title"), body.get("summary"))
        if method == "POST" and len(p) == 5 and p[4] == "image":
            return pc_set_image(k, i, body.get("key"), body.get("url"), body.get("data"))
        if method == "POST" and len(p) == 5 and p[4] == "delete":
            return pc_delete(k, i)
    if method == "POST" and len(p) == 4 and p[:2] == ["api", "playlists"]:
        pid, act = str(int(p[2])), p[3]
        b, t = conn()
        editable(pid)
        bk = ensure_backup()
        if act == "rename":
            title = (body.get("title") or "").strip()
            if not title:
                raise RuntimeError("Leerer Name.")
            api(b, t, f"/playlists/{pid}", method="PUT", title=title)
        elif act == "add":
            pl_add(pid, body.get("rks") or [])
        elif act == "remove":
            api(b, t, f"/playlists/{pid}/items/{int(body['item'])}", method="DELETE")
        elif act == "move":
            kw = {"after": int(body["after"])} if body.get("after") else {}
            api(b, t, f"/playlists/{pid}/items/{int(body['item'])}/move", method="PUT", **kw)
        elif act == "delete":
            api(b, t, f"/playlists/{pid}", method="DELETE")
        else:
            raise RuntimeError("Unknown action.")
        return {"ok": True, "backup": bk}
    raise RuntimeError("Unknown request.")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        if ctype == "text/html":      # nur eigene Quellen; Bilder auch von Deezer/TheAudioDB (Artist-Vorschlaege), keine fremden Skripte, keine Einbettung
            self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                             "img-src 'self' data: blob: https:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; "
                             "form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(b)

    def _host_ok(self):
        return self.headers.get("Host", "").split(":")[0] in ("127.0.0.1", "localhost")

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def route(self, method):
        if self.path.split("?")[0] not in _SNAP_QUIET:
            SNAP["req"] = time.time()
        if not self._host_ok():
            return self._send(403, {"error": "Zugriff verweigert"})
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        if method == "GET" and u.path == "/":
            if not _key_ok(q.get("k", [""])[0]):
                return self._send(403, "Please open CrateLens for Plex from the program window.".encode("utf-8"), "text/plain")
            html = TEMPLATE.replace("/*__SESSION__*/null", json.dumps(STATE["key"]))
            return self._send(200, html.encode("utf-8"), "text/html")
        if method == "GET" and u.path.startswith("/stream/"):
            if not _key_ok(q.get("k", [""])[0]):
                return self._send(403, {"error": "Not authorised"})
            try:
                return self.stream(int(u.path.rsplit("/", 1)[1]), q.get("mode", ["direct"])[0])
            except Exception as e:
                return self._send(500, {"error": str(e)})
        if method == "GET" and u.path.startswith("/img/q/"):
            if not _key_ok(q.get("k", [""])[0]):
                return self._send(403, {"error": "Not authorised"})
            try:        # Bild ueber Namen bzw. Titel-ID (Statistikseite kennt nur Namen)
                kind = u.path.rsplit("/", 1)[1]
                ix = ensure_index(); lib = ix["lib"]
                if kind == "artist":
                    k = ix["aidx"].get(q.get("n", [""])[0])
                    id_ = lib[ix["by_a"][k][0]].get("art") if k is not None else None
                else:
                    if kind == "track":
                        rk0 = int(q.get("rk", ["0"])[0])
                        i = ix.get("rki", {}).get(rk0)
                        if i is None:
                            i = next((j for j, x in enumerate(lib) if x["rk"] == rk0), None)
                        id_ = lib[i].get("alb") if i is not None else None
                    else:
                        k = ix["bidx"].get((q.get("n", [""])[0], q.get("s", [""])[0]))
                        id_ = lib[ix["by_b"][k][0]].get("alb") if k is not None else None
                    kind = "album"
                if id_ is None:
                    raise ValueError("No image")
                return self.image(kind, id_, q.get("w", ["96"])[0])
            except Exception as e:
                return self._send(404, {"error": str(e)})
        if method == "GET" and u.path.startswith("/img/"):
            if not _key_ok(q.get("k", [""])[0]):
                return self._send(403, {"error": "Not authorised"})
            try:
                _, kind, id_ = u.path.strip("/").split("/")
                if kind not in ("album", "artist", "playlist", "collection"):
                    raise ValueError("Art")
                return self.image(kind, id_, q.get("w", ["96"])[0])
            except Exception as e:
                return self._send(404, {"error": str(e)})
        if method == "GET" and u.path == "/imgp":
            if not _key_ok(q.get("k", [""])[0]):
                return self._send(403, {"error": "Not authorised"})
            try:
                pth = q.get("p", [""])[0]
                if not pth.startswith("/") or ".." in pth or "://" in pth.split("?")[0]:
                    raise ValueError("Pfad")
                b_, t_ = conn()
                url = b_.rstrip("/") + "/photo/:/transcode?" + urllib.parse.urlencode({"width": 300, "height": 300, "minSize": 1, "upscale": 1, "url": pth, "X-Plex-Token": t_})
                with urllib.request.urlopen(urllib.request.Request(url, headers={"X-Plex-Client-Identifier": CLIENT_ID}), timeout=10) as r:
                    data, ct = r.read(), r.headers.get("Content-Type", "image/jpeg")
                self.send_response(200); self.send_header("Content-Type", ct); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
                return
            except Exception as e:
                return self._send(404, {"error": str(e)})
        if not _key_ok(self.headers.get("X-Key")) and not (u.path in ("/api/timeline", "/api/player/state") and _key_ok(q.get("k", [""])[0])):
            return self._send(403, {"error": "Not authorised"})
        try:
            n = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(n) or b"{}") if method == "POST" else {}
            self._send(200, handle(method, u.path, q, body))
        except Exception as e:
            self._send(500, {"error": str(e)})


def thumb_path(kind, id_):
    id_ = str(int(id_))
    th = STATE["thumbs"].get(kind, {}).get(id_)
    if th and th.startswith("/") and ".." not in th and "://" not in th:
        return th
    return f"/playlists/{id_}/composite" if kind == "playlist" else f"/library/metadata/{id_}/thumb"


_UA = {"User-Agent": "Mozilla/5.0 (CrateLensForPlex)"}


def artist_name_of(aid):
    for x in ensure_index()["lib"]:
        if x.get("art") == aid:
            return x["artist"]
    return ""


def _http_image(url, limit=15_000_000):
    u = urllib.parse.urlparse(url)
    if u.scheme not in ("http", "https") or not u.hostname:
        raise RuntimeError("Please enter a complete image URL (http/https).")
    with urllib.request.urlopen(urllib.request.Request(url, headers=_UA), timeout=20) as r:
        ct, data = r.headers.get("Content-Type", ""), r.read(limit + 1)
    if len(data) > limit:
        raise RuntimeError("The image is too large (over 15 MB).")
    if not ct.lower().startswith("image/"):
        raise RuntimeError("The address does not return an image (best: right-click the image → “Copy image address”).")
    return data, ct


def _deezer(name):
    """Bildvorschlaege fuer einen Artist (Deezer-Suche, ohne Schluessel); Google-Bildersuche bietet keine freie Schnittstelle."""
    d = json.loads(urllib.request.urlopen(urllib.request.Request(
        "https://api.deezer.com/search/artist?" + urllib.parse.urlencode({"q": name, "limit": 8}), headers=_UA), timeout=8).read())
    out = []
    for x in d.get("data", []):
        url = x.get("picture_xl") or x.get("picture_big")
        if url and "/artist//" not in url:
            out.append({"name": x.get("name", ""), "url": url, "thumb": x.get("picture_medium") or url})
    return out[:6]


AUDIODB_KEY = "123"      # oeffentlicher Test-Schluessel von TheAudioDB (ca. 30 Anfragen/Minute); eigener Schluessel moeglich


def _audiodb(name):
    """Bildvorschlaege fuer einen Artist von TheAudioDB (Thumb, Breitbild, Fanart); gleiche Rolle wie _deezer."""
    d = json.loads(urllib.request.urlopen(urllib.request.Request(
        f"https://www.theaudiodb.com/api/v1/json/{AUDIODB_KEY}/search.php?" + urllib.parse.urlencode({"s": name}), headers=_UA), timeout=8).read())
    out, seen = [], set()
    for a in (d.get("artists") or [])[:3]:
        for k in ("strArtistThumb", "strArtistWideThumb", "strArtistFanart", "strArtistFanart2", "strArtistFanart3", "strArtistFanart4"):
            url = a.get(k)
            if url and url not in seen and url.startswith("https://"):
                seen.add(url)
                out.append({"name": a.get("strArtist") or name, "url": url, "thumb": url})
    return out[:8]




def image_resolve(body):
    """Rechtsklick auf ein Bild (Artist-Bild oder Albumcover) in beliebiger Ansicht: Plex-ID und Name des Eintrags bestimmen (Bilder tragen je nach Ansicht die ID oder nur Namen bzw. eine Titel-ID)."""
    kind = body.get("kind")
    ix = ensure_index(); lib = ix["lib"]
    if kind == "artist":
        if body.get("id") is not None:
            aid = int(body["id"])
        else:
            k = ix["aidx"].get(body.get("n"))
            aid = lib[ix["by_a"][k][0]].get("art") if k is not None else None
        if aid is None:
            return {"id": None}
        return {"kind": "artist", "id": int(aid), "name": artist_name_of(int(aid))}
    alb = None
    if kind == "album" and body.get("id") is not None:
        alb = int(body["id"])
    elif kind == "album":
        k = ix["bidx"].get((body.get("n"), body.get("s")))
        alb = lib[ix["by_b"][k][0]].get("alb") if k is not None else None
    elif kind == "track" and body.get("rk") is not None:
        rk0 = int(body["rk"])
        i = next((j for j, x in enumerate(lib) if x["rk"] == rk0), None)
        alb = lib[i].get("alb") if i is not None else None
    if alb is None:
        return {"id": None}
    name = next((x.get("album") or "" for x in lib if x.get("alb") == alb), "")
    return {"kind": "album", "id": int(alb), "name": name}


def artist_images(aid):
    b, t = conn()
    name, plex, err = artist_name_of(aid), [], None
    try:
        mc = api(b, t, f"/library/metadata/{aid}/posters")
        for x in mc.get("Metadata") or mc.get("Directory") or []:
            key = str(x.get("ratingKey") or x.get("key") or "")
            th = x.get("thumb") or (x.get("key") if str(x.get("key") or "").startswith("/") else None)
            plex.append({"key": key, "thumb": th, "selected": str(x.get("selected", "0")).lower() in ("1", "true")})
    except Exception as e:
        err = str(e)
    deez, derr = [], None
    if name:
        try:
            deez = _deezer(name)
        except Exception as e:
            derr = str(e)
    adb, aerr = [], None
    if name:
        try:
            adb = _audiodb(name)
        except Exception as e:
            aerr = str(e)
    nb, nname = newest_album_of(aid), ""
    if nb:
        for x in ensure_index()["lib"]:
            if x.get("alb") == nb:
                nname = x["album"]
                break
    res = {"name": name, "plex": plex, "plex_err": err, "deezer": deez, "deezer_err": derr, "audiodb": adb, "audiodb_err": aerr,
           "newest": {"id": nb, "name": nname} if nb else None}
    return res


def _poster_put(b, t, aid, key=None, url=None, data_b64=None, alb=None):
    """Poster eines Eintrags in Plex setzen: Plex-Vorschlag (key), Cover eines Albums, Bildadresse (url) oder hochgeladene Datei (data_b64)."""
    aid = int(aid)
    if key:
        api(b, t, f"/library/metadata/{aid}/poster", method="PUT", url=key)
    else:
        if alb:
            data, ct = fetch_image("album", int(alb), 600)
        elif url:
            data, ct = _http_image(url)
        else:
            data, ct = base64.b64decode(data_b64 or ""), "image/jpeg"
            if not data:
                raise RuntimeError("No image data received.")
        req = urllib.request.Request(b.rstrip("/") + f"/library/metadata/{aid}/posters?" + urllib.parse.urlencode({"X-Plex-Token": t}),
                                     data=data, method="POST", headers={"Content-Type": ct, "X-Plex-Client-Identifier": CLIENT_ID})
        try:
            urllib.request.urlopen(req, timeout=60).read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"Plex did not accept the image (HTTP {e.code}).")
        try:       # hochgeladenes Bild ausdruecklich auswaehlen, falls Plex es nicht selbst tut
            ps = api(b, t, f"/library/metadata/{aid}/posters").get("Metadata") or []
            if not any(str(p.get("selected", "0")).lower() in ("1", "true") and "upload" in str(p.get("ratingKey") or p.get("key")) for p in ps):
                up = [p for p in ps if "upload" in str(p.get("ratingKey") or p.get("key"))]
                if up:
                    api(b, t, f"/library/metadata/{aid}/poster", method="PUT", url=str(up[-1].get("ratingKey") or up[-1].get("key")))
        except Exception:
            pass


def item_set_image(kind, aid, key=None, url=None, data_b64=None, alb=None):
    """Bild eines Artists oder Albums in Plex setzen (Plex-Vorschlag, Adresse, Datei oder Cover eines Albums als Artist-Bild)."""
    b, t = conn()
    aid = int(aid)
    _poster_put(b, t, aid, key, url, data_b64, alb)
    try:
        for f in IMG_DIR.glob(f"{kind}_{aid}_*.bin"):
            f.unlink()
    except Exception:
        pass
    IMG_FAIL.pop((kind, aid), None)
    old_th = STATE["thumbs"].get(kind, {}).get(str(aid))
    new_th = None
    for _ in range(8):       # echten neuen Bildpfad von Plex abwarten (Plex braucht einen Moment); sonst koennte das alte Bild unter neuem Namen zwischengespeichert werden
        try:
            th = (api(b, t, f"/library/metadata/{aid}").get("Metadata") or [{}])[0].get("thumb")
            if th and th != old_th:
                new_th = th; break
        except Exception:
            pass
        time.sleep(0.6)
    new_th = new_th or f"/library/metadata/{aid}/thumb/{int(time.time())}"
    _THUMB_BASE.setdefault((kind, aid), old_th or None)
    STATE["thumbs"].setdefault(kind, {})[str(aid)] = new_th
    _img_meta_set(kind, aid, new_th)
    _THUMB_CHK[(kind, aid)] = time.time(); _NEWEST.clear()
    return {"ok": True, "v": int(time.time())}


def artist_set_image(aid, key=None, url=None, data_b64=None, alb=None):
    return item_set_image("artist", aid, key, url, data_b64, alb)


# Suchbegriff fuer Albumcover: "Album Artist"; Zusaetze wie "(Single)", "- EP" oder "EP" am Ende des Titels werden ignoriert
_ALB_SUFFIX = re.compile(r"\s*(?:[\(\[]\s*(?:single|ep|e\.p\.)\s*[\)\]]|[-\u2013\u2014:]\s*(?:single|ep)|\s(?:single|ep))\s*$", re.I)


def album_query_title(title):
    t0 = (title or "").strip()
    t = t0
    for _ in range(4):
        n = _ALB_SUFFIX.sub("", t).strip()
        if n == t:
            break
        t = n
    return t or t0


def _deezer_album(q):
    d = json.loads(urllib.request.urlopen(urllib.request.Request(
        "https://api.deezer.com/search/album?" + urllib.parse.urlencode({"q": q, "limit": 8}), headers=_UA), timeout=8).read())
    out = []
    for x in d.get("data", []):
        url = x.get("cover_xl") or x.get("cover_big")
        if url and "/cover//" not in url:
            out.append({"name": f"{(x.get('artist') or {}).get('name', '')} – {x.get('title', '')}".strip(" –"), "url": url, "thumb": x.get("cover_medium") or url})
    return out[:6]


def _audiodb_album(artist, album):
    d = json.loads(urllib.request.urlopen(urllib.request.Request(
        f"https://www.theaudiodb.com/api/v1/json/{AUDIODB_KEY}/searchalbum.php?" + urllib.parse.urlencode({"s": artist, "a": album}), headers=_UA), timeout=8).read())
    out, seen = [], set()
    for a in (d.get("album") or [])[:3]:
        for k in ("strAlbumThumbHQ", "strAlbumThumb", "strAlbum3DFlat", "strAlbumCDart"):
            url = a.get(k)
            if url and url not in seen and url.startswith("https://"):
                seen.add(url)
                out.append({"name": f"{a.get('strArtist') or artist} – {a.get('strAlbum') or album}", "url": url, "thumb": url})
    return out[:8]




def album_images(alb):
    """Cover-Vorschlaege fuer ein Album: Plex, Deezer, TheAudioDB (in der privaten Fassung zusaetzlich ein weiterer Dienst)."""
    b, t = conn()
    name = artist = ""
    for x in ensure_index()["lib"]:
        if x.get("alb") == alb:
            name, artist = x.get("album") or "", x.get("aartist") or x.get("artist") or ""
            break
    clean = album_query_title(name)
    q = f"{clean} {artist}".strip()
    plex, err = [], None
    try:
        mc = api(b, t, f"/library/metadata/{alb}/posters")
        for x in mc.get("Metadata") or mc.get("Directory") or []:
            key = str(x.get("ratingKey") or x.get("key") or "")
            th = x.get("thumb") or (x.get("key") if str(x.get("key") or "").startswith("/") else None)
            plex.append({"key": key, "thumb": th, "selected": str(x.get("selected", "0")).lower() in ("1", "true")})
    except Exception as e:
        err = str(e)
    res = {"name": name, "query": q, "plex": plex, "plex_err": err, "deezer": [], "deezer_err": None, "audiodb": [], "audiodb_err": None, "newest": None}
    if q:
        try:
            res["deezer"] = _deezer_album(q)
        except Exception as e:
            res["deezer_err"] = str(e)
        try:
            res["audiodb"] = _audiodb_album(artist, clean)
        except Exception as e:
            res["audiodb_err"] = str(e)
    return res


_TH_BUSY = threading.Lock()
def refresh_thumbs():
    """Liest die aktuellen Bildverweise aller Artists und Alben aus Plex (die inkrementelle Synchronisierung erfasst Bildaenderungen aelterer Eintraege nicht)."""
    if not _TH_BUSY.acquire(blocking=False):
        return {"artists": 0, "albums": 0, "busy": True}
    try:
        b, t = conn(); key = STATE["section"]
        if not key:
            return {"artists": 0, "albums": 0}
        na = {str(a["ratingKey"]): a.get("thumb") for a in paged(b, t, f"/library/sections/{key}/all", lambda m: None, "Artists", type=8)}
        nb = {str(a["ratingKey"]): a.get("thumb") for a in paged(b, t, f"/library/sections/{key}/all", lambda m: None, "albums", type=9)}
        ta, tb = STATE["thumbs"].get("artist", {}), STATE["thumbs"].get("album", {})
        ca = sum(1 for k, v in na.items() if (v or None) != (ta.get(k) or None)) if na else 0
        cb = sum(1 for k, v in nb.items() if (v or None) != (tb.get(k) or None)) if nb else 0
        for kind, new, old in (("artist", na, ta), ("album", nb, tb)):      # geaenderte Pfade merken, damit sie nach einem Neustart nicht verloren gehen
            for k, v in new.items():
                if (v or None) != (old.get(k) or None):
                    _THUMB_BASE.setdefault((kind, int(k)), old.get(k) or None)
                    _img_meta_set(kind, k, v or None)
        if na:
            STATE["thumbs"]["artist"] = {k: v for k, v in na.items() if v}
        if nb:
            STATE["thumbs"]["album"] = {k: v for k, v in nb.items() if v}
        _NEWEST.clear(); IMG_FAIL.clear()
        return {"artists": ca, "albums": cb}
    finally:
        _TH_BUSY.release()


IMG_SEM = threading.Semaphore(4)
IMG_FAIL = {}          # (kind, id) -> Zeitpunkt des Fehlschlags; kurz nicht erneut versuchen
IMG_DIR = DATA / "Bilder"


_NEWEST = {}


def newest_album_of(aid):
    """Neuestes Album (nach Jahr) eines Artists mit Cover; Ersatz, solange der Artist kein eigenes Bild hat."""
    lib = STATE.get("lib") or []
    key = (id(lib), len(lib), len(STATE["thumbs"].get("album", {})))
    if _NEWEST.get("k") != key:
        _NEWEST.clear(); _NEWEST["k"] = key
        best, th = {}, STATE["thumbs"].get("album", {})
        for r in lib:
            a_, b_ = r.get("art"), r.get("alb")
            if a_ is None or b_ is None or not th.get(str(b_)):
                continue
            c = (r.get("year") or 0, int(b_))
            if a_ not in best or c > best[a_][0]:
                best[a_] = (c, int(b_))
        _NEWEST["m"] = {k: v[1] for k, v in best.items()}
    return _NEWEST["m"].get(int(aid))


IMG_FRESH_DAYS = 30      # ab diesem Alter wird ein angezeigtes Bild einmal einzeln in Plex geprueft (eine kleine Anfrage), ob sich der Bildpfad geaendert hat
IMG_MAX_DAYS = 365       # Hoechstdauer eines Bildes im Bilder-Ordner; danach wird es neu aus Plex geholt
_IMG_META = {"d": None, "lock": threading.Lock(), "dirty": False, "timer": None}
_THUMB_BASE = {}         # (Art, ID) -> Bildpfad laut Bibliotheksdaten, bevor eine Einzelpruefung ihn ersetzt hat
_THUMB_CHK = {}          # (Art, ID) -> Zeitpunkt der letzten Einzelpruefung in dieser Sitzung


def _img_meta():
    """Geaenderte Bildpfade (nur Eintraege, die sich seit den Bibliotheksdaten geaendert haben): Datei Bilder/pfade.json."""
    with _IMG_META["lock"]:
        if _IMG_META["d"] is None:
            try:
                d = json.loads((IMG_DIR / "pfade.json").read_text(encoding="utf-8"))
                _IMG_META["d"] = d if isinstance(d, dict) else {}
            except Exception:
                _IMG_META["d"] = {}
        return _IMG_META["d"]


def _img_meta_flush():
    with _IMG_META["lock"]:
        _IMG_META["timer"] = None
        if not _IMG_META["dirty"]:
            return
        _IMG_META["dirty"] = False
        d = dict(_IMG_META["d"] or {})
    try:
        IMG_DIR.mkdir(exist_ok=True)
        (IMG_DIR / "pfade.json").write_text(json.dumps(d, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def _img_meta_set(kind, id_, path):
    d = _img_meta()
    with _IMG_META["lock"]:
        d[f"{kind}:{int(id_)}"] = [path, _THUMB_BASE.get((kind, int(id_)))]
        _IMG_META["dirty"] = True
        if _IMG_META["timer"] is None:
            tm = threading.Timer(3.0, _img_meta_flush); tm.daemon = True; _IMG_META["timer"] = tm; tm.start()


def _thumb_overrides_apply():
    """Nach dem Laden der Bibliotheksdaten: einzeln geprueft geaenderte Bildpfade uebernehmen, solange die Bibliothek fuer diesen Eintrag nichts Neueres kennt."""
    d = _img_meta()
    drop = []
    for key, v in list(d.items()):
        try:
            kind, sid = key.split(":", 1)
            new, base = v[0], v[1]
        except Exception:
            drop.append(key); continue
        cur = STATE["thumbs"].get(kind, {}).get(sid) or None
        if cur != (base or None):
            drop.append(key); continue          # die Bibliothek hat inzwischen einen anderen Pfad: ihr Stand gilt
        _THUMB_BASE[(kind, int(sid))] = base
        if new:
            STATE["thumbs"].setdefault(kind, {})[sid] = new
        else:
            STATE["thumbs"].get(kind, {}).pop(sid, None)
    if drop:
        with _IMG_META["lock"]:
            for k in drop:
                d.pop(k, None)
            _IMG_META["dirty"] = True
        _img_meta_flush()


def thumb_check(kind, id_, timeout=4):
    """Liest den aktuellen Bildpfad dieses einen Eintrags aus Plex. True, wenn er sich geaendert hat (der Bildpfad wird dann ersetzt und gemerkt)."""
    id_ = int(id_)
    b, t = conn()
    th = ((api(b, t, f"/library/metadata/{id_}", _timeout=timeout).get("Metadata") or [{}])[0].get("thumb")) or None
    cur = STATE["thumbs"].get(kind, {}).get(str(id_)) or None
    if th == cur:
        return False
    _THUMB_BASE.setdefault((kind, id_), cur)
    if th:
        STATE["thumbs"].setdefault(kind, {})[str(id_)] = th
    else:
        STATE["thumbs"].get(kind, {}).pop(str(id_), None)
    _img_meta_set(kind, id_, th)
    _NEWEST.clear()
    return True


def _img_file(kind, id_, w, path):
    import zlib      # Pfad (mit Plex-Zeitstempel) im Dateinamen: geaendertes Bild -> neue Datei, nie ein altes Bild aus dem Zwischenspeicher
    return IMG_DIR / f"{kind}_{int(id_)}_{w}_{zlib.crc32(path.encode()):08x}.bin"


def _img_pack(data, ct):
    return (b"\x03" if "png" in ct else b"\x02") + int(time.time()).to_bytes(4, "big") + data      # Typ, Zeitpunkt des Abrufs, Bild


def _img_unpack(cf):
    """(Bild, Typ, Abrufzeit, letzte Pruefung); Dateien aus aelteren Fassungen (Typbyte 0/1) gelten ab ihrer Aenderungszeit als abgerufen."""
    raw = cf.read_bytes()
    if len(raw) <= 16:
        raise ValueError("leer")
    mt = cf.stat().st_mtime
    if raw[0] in (2, 3):
        return raw[5:], ("image/png" if raw[0] == 3 else "image/jpeg"), int.from_bytes(raw[1:5], "big"), mt
    return raw[1:], {0: "image/jpeg", 1: "image/png"}.get(raw[0], "image/jpeg"), mt, mt


def fetch_image(kind, id_, w):
    """Bild eines Artists/Albums/einer Playlist: sofort aus dem Bilder-Ordner, sonst sofort aus Plex (und dann abgelegt). Ein Bild, das aelter als IMG_FRESH_DAYS ist, wird beim Anzeigen
    einmal einzeln in Plex geprueft (geaenderter Pfad -> neu laden); nach IMG_MAX_DAYS wird es in jedem Fall neu geholt."""
    id_ = int(id_)
    if kind == "artist" and not STATE["thumbs"].get("artist", {}).get(str(id_)):
        fb = newest_album_of(id_)
        if fb:
            return fetch_image("album", fb, w)
    b, t = conn()
    path, w, last = thumb_path(kind, id_), max(24, min(int(w), 600)), None
    w = 64 if w <= 64 else 128 if w <= 128 else 256 if w <= 256 else 600     # wenige feste Groessen -> besser zwischenspeicherbar
    cf = _img_file(kind, id_, w, path)
    now = time.time()
    try:
        if cf.exists():
            data, ct, fetched, checked = _img_unpack(cf)
            if now - fetched <= IMG_MAX_DAYS * 86400:
                if kind in ("artist", "album") and now - checked > IMG_FRESH_DAYS * 86400 and now - _THUMB_CHK.get((kind, id_), 0) > 3600:
                    _THUMB_CHK[(kind, id_)] = now
                    try:
                        changed = thumb_check(kind, id_)
                    except Exception:
                        changed = None            # Plex nicht erreichbar: vorhandenes Bild zeigen, spaeter erneut pruefen
                    if changed:
                        path = thumb_path(kind, id_); cf = _img_file(kind, id_, w, path)
                        data = None
                    elif changed is False:
                        import zlib
                        crc = f"{zlib.crc32(path.encode()):08x}"
                        for f in IMG_DIR.glob(f"{kind}_{id_}_*_{crc}.bin"):      # alle Groessen dieses Bildes als geprueft markieren
                            try: os.utime(f, None)
                            except Exception: pass
                if data is not None:
                    return data, ct
    except Exception:
        pass
    if time.time() - IMG_FAIL.get((kind, id_), 0) < 300:
        raise RuntimeError("Image not available")
    tries = [b.rstrip("/") + "/photo/:/transcode?" + urllib.parse.urlencode(
                 {"width": w, "height": w, "minSize": 1, "upscale": 1, "url": path, "X-Plex-Token": t}),
             b.rstrip("/") + path + "?" + urllib.parse.urlencode({"X-Plex-Token": t})]
    with IMG_SEM:
        for u in tries:
            try:
                with urllib.request.urlopen(urllib.request.Request(u, headers={"X-Plex-Client-Identifier": CLIENT_ID}), timeout=8) as r:
                    data, ct = r.read(), r.headers.get("Content-Type", "image/jpeg")
                try:
                    IMG_DIR.mkdir(exist_ok=True)
                    cf.write_bytes(_img_pack(data, ct))
                    for old in IMG_DIR.glob(f"{kind}_{id_}_{w}*.bin"):      # veraltete Fassungen desselben Bildes entfernen
                        if old != cf:
                            try: old.unlink()
                            except Exception: pass
                except Exception:
                    pass
                return data, ct
            except Exception as e:
                last = e
    IMG_FAIL[(kind, id_)] = time.time()
    raise RuntimeError(f"Image not available: {last}")


def image_refresh(kind, id_):
    """Einzelner Eintrag: aktuellen Bildpfad aus Plex lesen und das Bild im Bilder-Ordner neu holen (Rechtsklick auf Artist-Bild/Cover)."""
    if kind not in ("artist", "album"):
        raise ValueError("Art")
    id_ = int(id_)
    changed = thumb_check(kind, id_, timeout=8)
    for f in list(IMG_DIR.glob(f"{kind}_{id_}_*.bin")):
        try: f.unlink()
        except Exception: pass
    IMG_FAIL.pop((kind, id_), None); _THUMB_CHK[(kind, id_)] = time.time()
    return {"ok": True, "changed": changed, "v": int(time.time())}


def _image(self, kind, id_, w):
    data, ctype = fetch_image(kind, id_, w)
    if kind in ("artist", "album", "playlist", "collection"):        # Bilder koennen sich aendern: Browser prueft jedes Mal kurz nach (ETag), statt eine Stunde das alte Bild zu zeigen
        import zlib
        etag = '"%08x-%d"' % (zlib.crc32(data), len(data))
        if self.headers.get("If-None-Match") == etag:
            self.send_response(304); self.send_header("ETag", etag); self.send_header("Cache-Control", "private, no-cache"); self.end_headers()
            return
        self.send_response(200)
        self.send_header("ETag", etag)
        self.send_header("Cache-Control", "private, no-cache")
    else:
        self.send_response(200)
        self.send_header("Cache-Control", "private, max-age=3600")
    self.send_header("Content-Type", ctype)
    self.send_header("Content-Length", str(len(data)))
    self.end_headers()
    self.wfile.write(data)


def _stream(self, rk, mode):
    """Reicht den Audio-Stream des Plex-Servers durch (inkl. Spulen), ohne den Token an den Browser zu geben."""
    b, t = conn()
    if mode == "transcode":
        url = b.rstrip("/") + "/music/:/transcode/universal/start.mp3?" + urllib.parse.urlencode(
            {"path": f"/library/metadata/{rk}", "mediaIndex": 0, "partIndex": 0, "protocol": "http", "directPlay": 0,
             "directStream": 0, "maxAudioBitrate": 320, "X-Plex-Token": t, "X-Plex-Client-Identifier": CLIENT_ID,
             "X-Plex-Product": "CrateLens for Plex"})
    else:
        url = b.rstrip("/") + part_key(rk) + "?" + urllib.parse.urlencode({"X-Plex-Token": t})
    h = {"X-Plex-Client-Identifier": CLIENT_ID}
    if self.headers.get("Range") and mode != "transcode":
        h["Range"] = self.headers["Range"]
    try:
        resp = urllib.request.urlopen(urllib.request.Request(url, headers=h), timeout=30)
    except urllib.error.HTTPError as e:
        return self._send(e.code, {"error": f"Plex HTTP {e.code}"})
    self.send_response(resp.status)
    for hn in ("Content-Type", "Content-Length", "Content-Range", "Accept-Ranges"):
        v = resp.headers.get(hn)
        if v:
            self.send_header(hn, v)
    self.send_header("Cache-Control", "no-store")
    self.end_headers()
    try:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            self.wfile.write(chunk)
    except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
        pass
    finally:
        resp.close()


Handler.stream = _stream
Handler.image = _image


def start_server():
    if not STATE["srv"]:
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        STATE["srv"], STATE["port"] = srv, srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    return f"http://127.0.0.1:{STATE['port']}/?k={STATE['key']}"


def open_app_window(url):
    """Open CrateLens maximized in its own browser window without tabs and address bar (Chrome/Edge/Chromium in app mode; window controls and taskbar stay visible).
    Without a suitable browser (e.g. only Firefox) a normal new browser window is opened."""
    cands = []
    if sys.platform == "win32":
        for env in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"):
            base = os.environ.get(env)
            if base:
                cands += [os.path.join(base, r"Google\Chrome\Application\chrome.exe"), os.path.join(base, r"Microsoft\Edge\Application\msedge.exe"),
                          os.path.join(base, r"Chromium\Application\chrome.exe"), os.path.join(base, r"BraveSoftware\Brave-Browser\Application\brave.exe")]
    elif sys.platform == "darwin":
        cands += ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  "/Applications/Chromium.app/Contents/MacOS/Chromium", "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"]
    for n in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "microsoft-edge-stable", "brave-browser"):
        w = shutil.which(n)
        if w:
            cands.append(w)
    for exe in cands:
        if exe and os.path.exists(exe):
            try:
                subprocess.Popen([exe, f"--app={url}", "--start-maximized"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
            except Exception:
                continue
    webbrowser.open_new(url)
    return False


# ---------------- Fenster ----------------
class App:
    def __init__(self, root):
        self.root, self.q, self.libs = root, queue.Queue(), []
        root.title("CrateLens for Plex")
        root.protocol("WM_DELETE_WINDOW", self.on_close)
        try:        # Fenster- und Taskleisten-Symbol (gleiches Bild wie das Browser-Icon)
            self._icon = tk.PhotoImage(data="iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAAMhklEQVR4XuVbSYwc1Rn+3qult9lsj8GywR6vjBEKJggFEYgJJlIUlCCCUCJFJBzCJVJOEdfckgvHROIQ5RAFRUiIQxQpC1GAYckhESKxHewYL+MxtmHGHs9Mb9VdVe9F319dM+PxjF3V3cPifFZp2l3d1e/fv/e/9xRWhwZgO5fevmv/V5Wy34RSD8GaMUBtXON7nzLsLJSehLVvWav+MHX62OsADADVufj6KvDGSjgAYr45tmv8B1arHyvgXqUUrLVyfZbBcS6OFXhXGfuLydPHf9MZ86JsKa5WwMGDLiYmom279u91FX6lHX3QGgotiqNSUk2uprjPAlKv5V9HKQ2lFUxsJiKLZ8+fPvZBKuO1CugIv2PHHQ8rT7+ilNpo4jgCnwIJic8jDK2nHce11s7a0Dx59ux/31iuhNSSFNCMjY0fhKv+CKBsjaHw7udR6mtgbaS0piwNRPYbk5PHJzpGNVSAJLzt2/eNKd95TwHD1lq6O+PlZkKslHIsMG/b8T1TUycmGdKLrq08/Vut1LBY/uYTnnAoG2WkrKllxfW379n/Pe04X+7E/M3h9qtBKZcyUlbKTNk1nnrKgbXPWWOt1I+bHUopkdXa5yi72r5r3yNKO3/rFPh1U0DCH3gldVou/pwCeIul9urP0BLrN5xEEfEhV0E9oZWCSYp9XxNfSpq0duB5Hhw3ufh/RzuwsIjpeBSVRjEGTEFRGCKMWohj5mKOte9V2GilHAP1hGuhHuwMtG/qpi5pYc8vwC+U4XkFaE0h+BOJwEEcoeC4GHI8tI1BYCKEOkZsNRy/gAEMAlGEoNVAux10ntk3RShhtVAPulCW3L4v/pZa3PdLKJYG4Hq+CL3cvflLTRPhwNAWfP/2Ayg7LtomRjVqYzZs4mxjDifqszjTuII5a+BXhlEuD6HZrCIIGpKh+pCqEmMrO6Z27B7vC7mnkI7joVQZgu8X5fmrzRs6HBU/338ItxWH0IhDOEqTt8qloRHaGNOtOt6du4A3Lk/iTGNevEXHEWq1OURRu29h0ZeSR+Hp6uXKsMR3Z+5wDah2Y4Wkw1MOIiY+ec8gNJa8VRIi74/6ZXxryzgObd6Fv8+ew+8/Oo7zpobhkc2o1+cRNGt9UULPHkArl8qDciUTxes7FBMurf6VjTvwzPYDTL7yjYrjwddJDmZItEwk77tKo+L4mI8CvPThUfxl5hRKrocwaIg39BoOPSmAwpcrQyiWKPw1U+01IUnQRGJlTztSCUbcIrYVB7FvYBP2D45iW3EIsTVoxpF4BpVTcjy8NnMav556D4aVqxWgWp3tSQldK4ACl8pDcuURfpGCKoXQxIv+QiVQYGLYLeDA8BZ8bfNu3Dm4OakQJrk34hXw3vxHeP7kO4gVEAdN1GpXug6HrhSQxvzA4IaeGiTL625KiojU8rT6w5vG8N1td2HILaAehxJifP3vhY9FCVYpBPUFqRLd8IXchZVuz2xfqQx3Yr57LO9e0M2ZD4SRQ2HA9eEpjT9Pn8RPj7+OE/XL8h7L6kLUwj3DW/DsjnsRRKGEoesVujJGbgUQ/EElCasvFXRVpMlx2Cvio1YNPzvxJo4sfIzBjhLmwhYeHh3DY7fuRS0OMVgZ6SoX5FJA4vpFeH6xq7jvBgyHouNKyaTLv1+dkYpB1KM2vrPtLowVhxE5GsViJfe4cimAJadYHOhGjlWRNhhvBHoDq0XLxPjlmX/gStiEr0mYDMqOhye33ikJtViqdDwzOzIrgLHvekWht710hik0iQ7/MvNHnS4zq0Ly7tohwTJ4sVXFix8ehq9daCjU4zbuG9mK8comtAEUC6VcXpBZAYz3QqHU0xSVQtKVmcT4t+L6EtNMgNWohbaN5TNrgeEw6BTw9uw5/Gv+IsquJ0pktSBj5P1CoZxrjJmpMHuKifWzE57loGD1KMTmQhnfHt2Ju4ZuxSavJGE1FwY4Vp3Ba5fOYKo5jwEnUcpacUMPZHW4e2iLeAF5AqvCLX4Fc2ETrushisJMSTGTAsT9/WQe3437U/ha1Mb9G27DD3d8URggY5ZeQGzwirhjYBMe2bwTL547jL/OnBL6u5oSmA+YFI9WZ3C6cQVj5RGh1iNeCeMDm/Dm7Dn4XkEmTFkaKhlDwMKVzJu/ZZBansL/ZPcDYt35MBCrUQG8yPv5ngONH+28D1+/ZQ9qcXvNcGAOacRtHF74WCZVTCMc2R0DoxKq9ICsyKgAJeQnb93noEhh6fa0PGOUEx1OfzloTn3T1/xrYMRTnr79buypbJSmyWqJUabU0DhRuyzPpJKZC7aXh5MJleNmZoWZFMA4ZQsrL/i9wIQ4NLpT3J6W5mA5/yu7PiIboxVHkgylP4NEkKJ2xQvoHavlRCqPs8SLQVXoMT2Cn2UolbXHjkmm+Ccy5QBpYOpkcTQP+PmCdiXh0fKd3qMI/89Lk3jh+JtoxxGe2fsAHt06jkaUuD0/Oz4wimG3KLVfXxN5VlpsrCYLUYDNhQoiQ07gC0mqRy1opRHJ4tb1wzaTB0iE5eyY82dZ4wfdAkb90uJMT+I3aonwU7VZXGrV8MLxCUwHC0J2GGa0JinwRr+I2MbXhEHSW04CMulwJ2vgnDswQcr9jOPNqIDukbC9jhUkWSVu3o5juFrDVU5SEYyRe6mTXfW9FZCndZyRHuZKh0nLW6TH1+MSK7FuCkh7f0xqpK50SY6c1h3yinhm7/2ouAUZ7NN7voSt5RG0Oy5LLyExusLKIJ3gq0NPnq2VVIqXLhyVyRCf+8qF9zHdbkh+yMpWMuUA6eoaA+3m4wFSAuM2jlUvYV9lFIGNFkvYo1v34wsbtgmf31YeQRCHi9ncdzycrM8KqWGCpJuvBN8raRdvXT4rz6cXcNZIj2CPkePNEgaZPIDJzBjZNJILkgSVKwyvGrfE5dNsz4S3oVDBraUheZ16NRMeBXh1+tQNXZlq4fyAipppN+S17A4xsi0g01gzKYAuyL0SeYkQB+g7jtBbMjxm6DQHcKAsg6HswUjyAn+Hmf+Vi8dwpDotAq1m/eXgfbo8c0DyWSVjzaqATCFAkFt3Aw6K7I/0lrFNkkNFsLwJFVacHWoUHDZHDX53/ghevvAf+cyNhE+xMkASGpwNmRTAXhsfahkGGcvLVVaClVj+0/RJfFCfFZIjdd4riMU4GTpZv4xXZ07hyMK0CJ+PcSyBlk+MlY22Z26KMp4HBjfCzznfXg4mRdLbtM6TuXE2RwUklUJlcvu1IGEVtlFduJzN/FmZYAKLdrspCugWdGlm6aLi4keE880FeRRDgB5CZHX71aFyL6RmCgGCYRC2A8RRW5a469LipXhNmBuTIbs6qXJ7EzwBl9bbrWbmiRCRsQp0hmkNgqCeOb5uBJbE5F/voIFaQUOUkAe5FCA/0mogCluZSMYnBSmjcYigWc9l/dweILBAoz7fdQisFxr1hcy1fzlyeUCSC5SURP5gN0tR/QbH0GzWELYZ+9lKX08KSJTAeKsjCPqzRt8tOA5WpmYPxsjtASmo7UZtHu1WA0r2/3yykKoUBqhXuTKc3/Ipeho5f7hWvYJWn3ZrZAUVTsvXFmZz9ylXIjMPWAtUQr02JxOQUnlYmHK3HOFGSC3dbFQ7bi8BeaOvXRc9KyDNCdyzQw7OfUKusLp+Hq5ImpwsdYx3Wr9fCdi1sHNa6RGbmK1rdcqEiTx8/hIKxTIKxQE4DvXbvSISiyvpRbDGU8kcZh+Et0opZayZc2HVJBQOLO5j7QGpi3KgrVZTtstx9xgXKpYGnVDh1dYYUoHlLhdOo1CoLa/k+ILuKeEtQ2JsqyZdBfu2UvpAxwP6AhHWWimVpKecO3iuD4fbZR1P+oNssy93ONLsODYwnC1GobDNtLGRCN5Tvl4JegB96+1PZLP00ibohEMkm6WXrJkcxko2S6/cVL1OWNwsrafuvXvCWnu4o+H8jb8MWBI4saL0GFNLR2HH0smUaKVy1gExZaXMlF3j5ZdjKPW8kjWrnEs/vSDdMp9jGasvsNaKrEo9T9kZiNJ437F7/C2t9c19asRanhZxjTHvnD11/KGrzgzZ0DxtrJ3vnK5al1D4lBFTNspIWdOxyJkhamJq6sQZFdnHebSMp6uorU95wP0Dj81RJsoW2ccpa6cEmbS2GB4m5Hk6G5rHAMzSVTpKyLbC8NkES4u4PWWibHJmkIdEE8MvmwxNTES8wZOVocH9xtgJ7bquWprqMSz4pX50sNYLsmCcnn3m2CkDZaFMK0+NStVZZST/x4enl5AuyVKjN/Xx+f8BXfGvi1dWva4AAAAASUVORK5CYII=")
            root.iconphoto(True, self._icon)
        except Exception:
            pass
        root.geometry("580x560")
        f = ttk.Frame(root, padding=16); f.pack(fill="both", expand=True)
        cfg = {}
        if CFG.exists():
            try: cfg = json.loads(CFG.read_text())
            except Exception: pass
        self.cfg = cfg
        self.b_login = ttk.Button(f, text="Sign in with Plex (recommended)", command=self.login)
        self.b_login.grid(row=0, column=0, columnspan=2, sticky="we", pady=(0, 4))
        ttk.Label(f, text="Your browser will open. Sign in to Plex there and confirm; the program finds the token and server by itself.", wraplength=530, foreground="#666").grid(row=1, column=0, columnspan=2, sticky="w", pady=(0, 10))
        ttk.Label(f, text="Or manually: server address").grid(row=2, column=0, sticky="w")
        self.url = tk.StringVar(value=cfg.get("url", "http://localhost:32400"))
        ttk.Entry(f, textvariable=self.url, width=56).grid(row=3, column=0, columnspan=2, sticky="we", pady=(0, 6))
        ttk.Label(f, text="Plex-Token").grid(row=4, column=0, sticky="w")
        tok0, self.tok_warn = cfg_from_disk(cfg)
        self.tok = tk.StringVar(value=tok0)
        ttk.Entry(f, textvariable=self.tok, width=56, show="•").grid(row=5, column=0, columnspan=2, sticky="we", pady=(0, 6))
        self.remember = tk.BooleanVar(value=cfg.get("remember", True))
        ttk.Checkbutton(f, text=("Stay signed in (token is stored encrypted with your Windows account)" if sys.platform == "win32" else "Stay signed in (token is stored as plain text in the data folder)"), variable=self.remember).grid(row=6, column=0, columnspan=2, sticky="w")
        ttk.Label(f, text="Music library").grid(row=7, column=0, sticky="w", pady=(8, 0))
        self.lib = ttk.Combobox(f, state="readonly", width=30); self.lib.grid(row=8, column=0, sticky="w")
        self.lib.bind("<<ComboboxSelected>>", lambda e: self.sync())
        self.b1 = ttk.Button(f, text="Reconnect", command=self.connect); self.b1.grid(row=8, column=1, sticky="e")
        self.b_open = ttk.Button(f, text="Open CrateLens for Plex (saved data)", command=self.open_dash)
        self.b_open.grid(row=9, column=0, columnspan=2, sticky="we", pady=(14, 4))
        self.b2 = ttk.Button(f, text="Load new plays and tracks & open CrateLens for Plex", command=lambda: self.run(False), state="disabled")
        self.b2.grid(row=10, column=0, columnspan=2, sticky="we", pady=4)
        self.b3 = ttk.Button(f, text="Reload everything (also detect deleted tracks)", command=lambda: self.run(True), state="disabled")
        self.b3.grid(row=11, column=0, columnspan=2, sticky="we", pady=4)
        self.status = tk.StringVar()
        ttk.Label(f, textvariable=self.status, wraplength=530, foreground="#555").grid(row=12, column=0, columnspan=2, sticky="w", pady=(8, 0))
        ttk.Label(f, text=f"All data of this program is stored here: {DATA}", wraplength=530, foreground="#888").grid(row=13, column=0, columnspan=2, sticky="w", pady=(6, 0))
        ttk.Label(f, text="CrateLens runs only locally on this computer while this window is open.\nUnofficial community tool, not affiliated with, endorsed by or sponsored by Plex Inc.", foreground="#888").grid(row=14, column=0, columnspan=2, sticky="w", pady=(4, 0))
        f.columnconfigure(0, weight=1)
        STATE["rows"] = load_json(OUT_JSON); LIVE.clear()
        c = load_json(OUT_LIB)
        STATE["lib"] = build_lib(c["tracks"], c["albums"], c["artists"]) if isinstance(c, dict) and c.get("v") in (2, 3) else (c if isinstance(c, list) else [])
        if isinstance(c, dict):
            set_thumbs(c.get("albums"), c.get("athumb"))
        threading.Thread(target=warm_at_start, daemon=True).start()
        _t = threading.Timer(MIXW_DELAY, mix_prepare_all); _t.daemon = True; _t.start()
        threading.Thread(target=snap_loop, daemon=True).start()
        self.info()
        self.poll()
        if self.tok.get().strip():
            self.connect()

    def on_close(self):
        """Programmfenster schliessen: laeuft im Hintergrund noch ein Vorgang und ist die Warnung eingeschaltet (Schalter in der Kopfzeile), wird nachgefragt."""
        try:
            warn = bool(_prefs_read().get("closewarn")) and bg_busy()
        except Exception:
            warn = False
        if warn and not messagebox.askyesno("Task still running", "A task is still running in the background (e.g. an update or transfer).\n\nQuit anyway?", default="no"):
            return
        self.root.destroy()

    def info(self):
        n = len(STATE["rows"])
        self.status.set(self.tok_warn or (f"{n} plays saved locally." if n else "No data loaded yet. Sign in with Plex or enter address and token."))

    def sync(self):
        STATE["base"], STATE["token"] = self.url.get().strip(), self.tok.get().strip()
        if self.libs and self.lib.current() >= 0:
            STATE["section"] = self.libs[self.lib.current()][0]
        self.save_cfg()

    def busy(self, b):
        self.b1["state"] = self.b_login["state"] = "disabled" if b else "normal"
        self.b2["state"] = self.b3["state"] = "disabled" if (b or not self.libs) else "normal"

    def poll(self):
        try:
            while True:
                kind, val = self.q.get_nowait()
                if kind == "log": self.status.set(val)
                elif kind == "libs":
                    self.libs = val; titles = [t for _, t in val]; self.lib["values"] = titles
                    want = self.cfg.get("library"); self.lib.current(titles.index(want) if want in titles else 0)
                    self.sync(); self.busy(False)
                elif kind == "login":
                    tok, servers = val
                    self.tok.set(tok); self.url.set(servers[0][1]); self.busy(False)
                    extra = f" (others found: {', '.join(n for n, _ in servers[1:])}; change the address above if needed)" if len(servers) > 1 else ""
                    self.status.set(f"Signed in. Server “{servers[0][0]}” found{extra}."); self.connect()
                elif kind == "done": self.busy(False); self.status.set(val); open_app_window(start_server())
                elif kind == "err": self.busy(False); self.status.set("Error: " + val); messagebox.showerror("Error", val)
        except queue.Empty:
            pass
        self.root.after(150, self.poll)

    def save_cfg(self):
        if self.remember.get():
            self.cfg, warn = cfg_to_disk(self.url.get(), self.tok.get(), True, self.lib.get() or self.cfg.get("library"))
            CFG.write_text(json.dumps(self.cfg))
            if warn:
                self.status.set(warn)
        elif CFG.exists():
            CFG.unlink()

    def worker(self, fn):
        def run():
            try: fn()
            except Exception as e: self.q.put(("err", f"{type(e).__name__}: {e}"))
        threading.Thread(target=run, daemon=True).start()

    def open_dash(self):
        self.sync(); open_app_window(start_server())

    def login(self):
        self.busy(True); self.status.set("Starting sign-in ...")
        def job():
            tok = pin_login(lambda m: self.q.put(("log", m)), webbrowser.open)
            self.q.put(("log", "Signed in. Looking for your server ..."))
            servers = find_servers(tok)
            if not servers:
                raise RuntimeError("Signed in, but no reachable server was found. Please enter the server address manually (the token has been kept).")
            self.q.put(("login", (tok, servers)))
        self.worker(job)

    def connect(self):
        self.sync(); self.busy(True); self.status.set("Connecting ...")
        base, tok = self.url.get().strip(), self.tok.get().strip()
        def job():
            libs = list_music_libraries(base, tok)
            if not libs: raise RuntimeError("Connected, but no music library found.")
            self.q.put(("libs", libs)); self.q.put(("log", f"Connected. {len(libs)} music librar(ies) found."))
        self.worker(job)

    def run(self, full):
        self.sync(); self.busy(True)
        base, tok, key = STATE["base"], STATE["token"], STATE["section"]
        old = [] if full else load_json(OUT_JSON)
        if old and "rk" not in old[0]:   # altes Datenformat ohne Titel-IDs/Dauer
            old = []
        since = int(datetime.fromisoformat(old[-1]["ts"]).timestamp()) - 86400 if old else None
        cache = None if full else load_json(OUT_LIB)
        if not isinstance(cache, dict):
            cache = None
        def job():
            new, lib, newcache, n_new, inc = export(base, tok, key, lambda m: self.q.put(("log", m)), since=since, cache=cache)
            rows = merge_rows(old, new)
            OUT_JSON.write_text(json.dumps(rows, ensure_ascii=False), encoding="utf-8")
            OUT_LIB.write_text(json.dumps(newcache, ensure_ascii=False), encoding="utf-8")
            STATE["rows"], STATE["lib"] = rows, lib; LIVE.clear()
            set_thumbs(newcache["albums"], newcache.get("athumb"))
            noy = sum(1 for r in rows if not r["year"])
            libtxt = f"{n_new} new tracks (library: {len(lib)})" if inc else f"Library fully read: {len(lib)} tracks"
            self.q.put(("done", f"Done: {len(rows)} plays ({len(rows)-len(old)} new), {noy} without release year. {libtxt}."))
        self.worker(job)


if __name__ == "__main__":
    try:        # eigene Windows-Programmkennung: Taskleiste zeigt das eigene Symbol statt "Python" und gruppiert das Fenster getrennt
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("CrateLensForPlex.App")
    except Exception:
        pass
    root = tk.Tk(); App(root); root.mainloop()
    snap_on_exit()
