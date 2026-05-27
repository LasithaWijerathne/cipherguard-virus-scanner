import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import requests
import hashlib
import threading
import time
import json
import os
from datetime import datetime
import base64

# ── CONFIG ──────────────────────────────────────────────
API_KEY      = "b6f727af7d6b5f6613a76020c9e353d238691f8901d896a469ea8a2c6c3436c5"
VT_BASE      = "https://www.virustotal.com/api/v3"
HEADERS      = {"x-apikey": API_KEY}
HISTORY_FILE = "scan_history.json"

# Free VirusTotal allows 4 requests/minute — we pace accordingly
REQUEST_DELAY = 16   # seconds between uploads

# Extensions considered high-risk (prioritised in PC scan)
HIGH_RISK_EXT = {
    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js",
    ".jar", ".msi", ".scr", ".pif", ".com", ".hta", ".wsf",
    ".reg", ".inf", ".sys", ".drv"
}

# Folders to skip during full PC scan
SKIP_DIRS = {
    "windows", "system32", "syswow64", "winsxs", "servicing",
    "$recycle.bin", "recovery", "perflogs"
}

# ── COLORS ──────────────────────────────────────────────
BG     = "#050a0e"
PANEL  = "#0a1520"
BORDER = "#0d2137"
ACCENT = "#00d4ff"
GREEN  = "#00ff9d"
RED    = "#ff3b3b"
YELLOW = "#ffd600"
TEXT   = "#c8dde8"
MUTED  = "#4a6a7a"
WHITE  = "#ffffff"

# ── HISTORY ─────────────────────────────────────────────
def load_history():
    if os.path.exists(HISTORY_FILE):
        try:
            with open(HISTORY_FILE, "r") as f:
                return json.load(f)
        except Exception:
            return []
    return []

def save_history(entry):
    history = load_history()
    history.insert(0, entry)
    history = history[:100]
    with open(HISTORY_FILE, "w") as f:
        json.dump(history, f, indent=2)

# ── HASH HELPER ─────────────────────────────────────────
def file_sha256(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return None

# ── VIRUSTOTAL API ───────────────────────────────────────
def check_hash_vt(sha256, name):
    """Check hash against VT (no upload, instant, free-friendly)."""
    try:
        r = requests.get(f"{VT_BASE}/files/{sha256}", headers=HEADERS, timeout=15)
        if r.status_code == 200:
            return parse_result(r.json(), name, "file")
        return None   # not in VT database
    except Exception:
        return None

def upload_file_vt(filepath, name):
    """Upload unknown file to VT and wait for result."""
    try:
        with open(filepath, "rb") as f:
            up = requests.post(
                f"{VT_BASE}/files", headers=HEADERS,
                files={"file": (name, f)}, timeout=30
            )
        if up.status_code != 200:
            return {"error": f"Upload failed ({up.status_code})"}

        aid = up.json()["data"]["id"]
        for _ in range(20):
            time.sleep(3)
            res = requests.get(f"{VT_BASE}/analyses/{aid}",
                               headers=HEADERS, timeout=15).json()
            if res.get("data", {}).get("attributes", {}).get("status") == "completed":
                sha = file_sha256(filepath)
                r2  = requests.get(f"{VT_BASE}/files/{sha}",
                                   headers=HEADERS, timeout=15)
                if r2.status_code == 200:
                    return parse_result(r2.json(), name, "file")
        return {"error": "Timed out"}
    except requests.exceptions.ConnectionError:
        return {"error": "No internet connection"}
    except Exception as e:
        return {"error": str(e)}

def scan_url_vt(url):
    try:
        encoded = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        r = requests.get(f"{VT_BASE}/urls/{encoded}", headers=HEADERS, timeout=15)
        if r.status_code == 200:
            return parse_result(r.json(), url, "url")

        sub = requests.post(f"{VT_BASE}/urls", headers=HEADERS,
                            data={"url": url}, timeout=15)
        if sub.status_code != 200:
            return {"error": f"Submission failed ({sub.status_code})"}

        aid = sub.json()["data"]["id"]
        for _ in range(20):
            time.sleep(3)
            res = requests.get(f"{VT_BASE}/analyses/{aid}",
                               headers=HEADERS, timeout=15).json()
            if res.get("data", {}).get("attributes", {}).get("status") == "completed":
                r2 = requests.get(f"{VT_BASE}/urls/{encoded}",
                                  headers=HEADERS, timeout=15)
                if r2.status_code == 200:
                    return parse_result(r2.json(), url, "url")
        return {"error": "Timed out"}
    except requests.exceptions.ConnectionError:
        return {"error": "No internet connection"}
    except Exception as e:
        return {"error": str(e)}

def parse_result(data, name, scan_type):
    try:
        attrs   = data["data"]["attributes"]
        stats   = attrs["last_analysis_stats"]
        results = attrs.get("last_analysis_results", {})

        malicious  = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless   = stats.get("harmless", 0) + stats.get("undetected", 0)
        total      = malicious + suspicious + harmless + stats.get("timeout", 0)

        threats = [
            f"{eng}: {res.get('result','?')}"
            for eng, res in results.items()
            if res.get("category") in ("malicious", "suspicious")
            and res.get("result") not in (None, "None", "")
        ][:10]

        verdict = "DANGEROUS" if malicious > 0 else "SUSPICIOUS" if suspicious > 0 else "CLEAN"
        color   = "red"       if malicious > 0 else "yellow"    if suspicious > 0 else "green"

        return {
            "name": name, "type": scan_type,
            "verdict": verdict, "color": color,
            "malicious": malicious, "suspicious": suspicious,
            "harmless": harmless, "total": total,
            "threats": threats,
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        }
    except Exception as e:
        return {"error": f"Parse error: {e}"}

# ── COLLECT FILES FOR PC SCAN ────────────────────────────
def collect_files(root_path, high_risk_only=True, max_size_mb=50):
    """Walk directory tree and return list of file paths."""
    files = []
    max_bytes = max_size_mb * 1024 * 1024
    for dirpath, dirnames, filenames in os.walk(root_path, topdown=True):
        # Skip system/junk folders
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in SKIP_DIRS and not d.startswith(".")
        ]
        for fname in filenames:
            ext = os.path.splitext(fname)[1].lower()
            if high_risk_only and ext not in HIGH_RISK_EXT:
                continue
            fpath = os.path.join(dirpath, fname)
            try:
                if os.path.getsize(fpath) <= max_bytes:
                    files.append(fpath)
            except Exception:
                pass
    return files


# ══════════════════════════════════════════════════════════
#  GUI
# ══════════════════════════════════════════════════════════
class VirusGuard:
    def __init__(self, root):
        self.root     = root
        self.root.title("CipherGuard — Virus Scanner")
        self.root.geometry("960x720")
        self.root.configure(bg=BG)
        self.root.resizable(True, True)

        self.scanning      = False
        self.stop_scan     = False
        self.scan_results  = []   # results from PC scan

        self._build_ui()

    # ── BUILD UI ─────────────────────────────────────────
    def _build_ui(self):
        self._build_header()
        self._build_tabs()
        self._build_file_tab()
        self._build_url_tab()
        self._build_pcscan_tab()
        self._build_history_tab()
        self._build_statusbar()
        self._show_tab("pcscan")

    # HEADER
    def _build_header(self):
        hdr = tk.Frame(self.root, bg=PANEL, height=62)
        hdr.pack(fill="x"); hdr.pack_propagate(False)
        inner = tk.Frame(hdr, bg=PANEL)
        inner.pack(fill="both", expand=True, padx=24, pady=10)
        lf = tk.Frame(inner, bg=PANEL); lf.pack(side="left")
        tk.Label(lf, text="🛡️", font=("Segoe UI Emoji", 20), bg=PANEL, fg=ACCENT).pack(side="left", padx=(0,10))
        tf = tk.Frame(lf, bg=PANEL); tf.pack(side="left")
        tk.Label(tf, text="CIPHER", font=("Courier New",15,"bold"), bg=PANEL, fg=WHITE).pack(side="left")
        tk.Label(tf, text="GUARD",  font=("Courier New",15,"bold"), bg=PANEL, fg=ACCENT).pack(side="left")
        tk.Label(inner, text="● SYSTEM ACTIVE", font=("Courier New",8), bg=PANEL, fg=GREEN).pack(side="right")
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

    # TABS
    def _build_tabs(self):
        bar = tk.Frame(self.root, bg=PANEL); bar.pack(fill="x")
        self._tab_btns = {}
        tabs = [
            ("pcscan",  "🖥️  PC SCANNER"),
            ("file",    "📁  FILE SCANNER"),
            ("url",     "🌐  URL SCANNER"),
            ("history", "📋  HISTORY"),
        ]
        for key, label in tabs:
            b = tk.Button(bar, text=label, font=("Courier New",8,"bold"),
                          bg=PANEL, fg=MUTED, bd=0, padx=18, pady=11,
                          cursor="hand2", activebackground=PANEL,
                          command=lambda k=key: self._show_tab(k))
            b.pack(side="left")
            self._tab_btns[key] = b
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x")

    # ── PC SCANNER TAB ───────────────────────────────────
    def _build_pcscan_tab(self):
        self._pc_frame = tk.Frame(self.root, bg=BG)
        inner = tk.Frame(self._pc_frame, bg=BG)
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        self._lbl(inner, "> FULL PC / DRIVE / FOLDER SCANNER", ACCENT).pack(anchor="w", pady=(0,14))

        # ── Scan target buttons ──
        tgt = tk.Frame(inner, bg=BG); tgt.pack(fill="x", pady=(0,12))

        self._pc_path    = tk.StringVar(value="")
        self._hr_only    = tk.BooleanVar(value=True)
        self._scan_depth = tk.StringVar(value="High-risk files only (.exe .dll .bat …)")

        btn_style = dict(font=("Courier New",9,"bold"), bd=0, pady=10, padx=14, cursor="hand2")

        tk.Button(tgt, text="🖥️  SCAN ENTIRE C:\\",
                  bg=ACCENT, fg=BG, activebackground=GREEN,
                  command=lambda: self._set_pc_target("C:\\"),
                  **btn_style).pack(side="left", padx=(0,8))

        tk.Button(tgt, text="📁  CHOOSE FOLDER",
                  bg=PANEL, fg=ACCENT, activebackground=BORDER,
                  command=self._choose_folder,
                  **btn_style).pack(side="left", padx=(0,8))

        tk.Button(tgt, text="💾  CHOOSE DRIVE",
                  bg=PANEL, fg=ACCENT, activebackground=BORDER,
                  command=self._choose_drive,
                  **btn_style).pack(side="left")

        # Selected path display
        self._pc_path_lbl = tk.Label(inner, textvariable=self._pc_path,
                                     font=("Courier New",8), bg=BG, fg=MUTED,
                                     anchor="w")
        self._pc_path_lbl.pack(fill="x", pady=(4,10))

        # Options row
        opt = tk.Frame(inner, bg=BG); opt.pack(fill="x", pady=(0,14))
        tk.Checkbutton(opt, text="High-risk files only (faster, recommended)",
                       variable=self._hr_only,
                       font=("Courier New",8), bg=BG, fg=TEXT,
                       selectcolor=PANEL, activebackground=BG,
                       command=self._update_depth_label).pack(side="left")

        self._depth_lbl = tk.Label(opt, text="Mode: High-risk files only",
                                   font=("Courier New",8), bg=BG, fg=MUTED)
        self._depth_lbl.pack(side="right")

        # Start / Stop buttons
        btn_row = tk.Frame(inner, bg=BG); btn_row.pack(fill="x", pady=(0,14))

        self._pc_start_btn = tk.Button(btn_row, text="🔍  START SCAN",
                                       font=("Courier New",11,"bold"),
                                       bg=GREEN, fg=BG, bd=0, pady=11, padx=28,
                                       cursor="hand2", activebackground=ACCENT,
                                       command=self._start_pc_scan)
        self._pc_start_btn.pack(side="left", padx=(0,10))

        self._pc_stop_btn = tk.Button(btn_row, text="⏹  STOP",
                                      font=("Courier New",10,"bold"),
                                      bg=RED, fg=WHITE, bd=0, pady=11, padx=20,
                                      cursor="hand2", state="disabled",
                                      command=self._stop_pc_scan)
        self._pc_stop_btn.pack(side="left")

        # Progress info
        self._pc_prog_lbl = tk.Label(inner, text="",
                                     font=("Courier New",8), bg=BG, fg=MUTED)
        self._pc_prog_lbl.pack(anchor="w")

        self._pc_bar = ttk.Progressbar(inner, mode="determinate", length=860)

        # Stats row
        self._pc_stats_frame = tk.Frame(inner, bg=BG)
        self._pc_stats_frame.pack(fill="x", pady=(10,0))

        self._stat_total    = tk.StringVar(value="0")
        self._stat_scanned  = tk.StringVar(value="0")
        self._stat_danger   = tk.StringVar(value="0")
        self._stat_suspect  = tk.StringVar(value="0")
        self._stat_clean    = tk.StringVar(value="0")
        self._stat_skipped  = tk.StringVar(value="0")

        stat_defs = [
            ("FILES FOUND",    self._stat_total,   ACCENT),
            ("SCANNED",        self._stat_scanned, TEXT),
            ("🚨 DANGEROUS",   self._stat_danger,  RED),
            ("⚠️ SUSPICIOUS",  self._stat_suspect, YELLOW),
            ("✅ CLEAN",       self._stat_clean,   GREEN),
            ("⏭ SKIPPED",     self._stat_skipped, MUTED),
        ]
        for label, var, col in stat_defs:
            b = tk.Frame(self._pc_stats_frame, bg=PANEL)
            b.pack(side="left", fill="x", expand=True, padx=3)
            tk.Label(b, textvariable=var,
                     font=("Courier New",18,"bold"), bg=PANEL, fg=col).pack(pady=(10,2))
            tk.Label(b, text=label,
                     font=("Courier New",6), bg=PANEL, fg=MUTED).pack(pady=(0,10))

        # Threats list (scrollable)
        tk.Label(inner, text="THREATS DETECTED",
                 font=("Courier New",7,"bold"), bg=BG, fg=RED).pack(anchor="w", pady=(14,4))

        list_frame = tk.Frame(inner, bg=BG); list_frame.pack(fill="both", expand=True)

        self._threat_canvas = tk.Canvas(list_frame, bg=BG, highlightthickness=0, height=160)
        sb = ttk.Scrollbar(list_frame, orient="vertical", command=self._threat_canvas.yview)
        self._threat_inner  = tk.Frame(self._threat_canvas, bg=BG)
        self._threat_inner.bind("<Configure>",
            lambda e: self._threat_canvas.configure(
                scrollregion=self._threat_canvas.bbox("all")))
        self._threat_canvas.create_window((0,0), window=self._threat_inner, anchor="nw")
        self._threat_canvas.configure(yscrollcommand=sb.set)
        self._threat_canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

        self._threat_placeholder = tk.Label(
            self._threat_inner, text="No threats found yet",
            font=("Courier New",8), bg=BG, fg=MUTED)
        self._threat_placeholder.pack(pady=16)

    def _update_depth_label(self):
        if self._hr_only.get():
            self._depth_lbl.config(text="Mode: High-risk files only")
        else:
            self._depth_lbl.config(text="Mode: All files (very slow)")

    def _set_pc_target(self, path):
        self._pc_path.set(f"Target: {path}")
        self._pc_path_lbl.config(fg=ACCENT)
        self._target_path = path

    def _choose_folder(self):
        p = filedialog.askdirectory(title="Select folder to scan")
        if p:
            self._set_pc_target(p)

    def _choose_drive(self):
        # List available drives on Windows
        drives = []
        for letter in "CDEFGHIJKLMNOPQRSTUVWXYZ":
            d = f"{letter}:\\"
            if os.path.exists(d):
                drives.append(d)

        win = tk.Toplevel(self.root)
        win.title("Choose Drive")
        win.configure(bg=PANEL)
        win.geometry("280x" + str(50 + len(drives)*44))
        win.resizable(False, False)

        tk.Label(win, text="SELECT DRIVE", font=("Courier New",9,"bold"),
                 bg=PANEL, fg=ACCENT).pack(pady=(14,10))

        for d in drives:
            try:
                total = round(os.statvfs(d).f_blocks * os.statvfs(d).f_frsize / 1e9, 1) if hasattr(os, "statvfs") else "?"
            except Exception:
                total = "?"
            tk.Button(win, text=f"  {d}  ({total} GB)",
                      font=("Courier New",10,"bold"),
                      bg=BG, fg=TEXT, bd=0, pady=8,
                      cursor="hand2",
                      command=lambda dr=d, w=win: (self._set_pc_target(dr), w.destroy())
                      ).pack(fill="x", padx=16, pady=3)

    def _start_pc_scan(self):
        if not hasattr(self, "_target_path") or not self._target_path:
            messagebox.showwarning("No Target", "Please select a folder or drive first.")
            return
        if self.scanning:
            return

        self.scanning   = True
        self.stop_scan  = False
        self.scan_results = []

        # Reset stats
        for v in (self._stat_total, self._stat_scanned, self._stat_danger,
                  self._stat_suspect, self._stat_clean, self._stat_skipped):
            v.set("0")

        # Clear threats
        for w in self._threat_inner.winfo_children():
            w.destroy()
        self._threat_placeholder = tk.Label(
            self._threat_inner, text="Scanning…",
            font=("Courier New",8), bg=BG, fg=MUTED)
        self._threat_placeholder.pack(pady=16)

        self._pc_start_btn.config(state="disabled", text="SCANNING…")
        self._pc_stop_btn.config(state="normal")
        self._pc_bar.config(value=0)
        self._pc_bar.pack(fill="x", pady=6)
        self._pc_prog_lbl.config(text="Collecting files…")
        self.status_var.set("PC scan running…")

        threading.Thread(target=self._pc_scan_thread, daemon=True).start()

    def _stop_pc_scan(self):
        self.stop_scan = True
        self._pc_stop_btn.config(state="disabled", text="STOPPING…")
        self.status_var.set("Stopping scan…")

    def _pc_scan_thread(self):
        path      = self._target_path
        hr_only   = self._hr_only.get()

        # 1. Collect files
        self.root.after(0, lambda: self._pc_prog_lbl.config(text="Collecting files — please wait…"))
        files = collect_files(path, high_risk_only=hr_only)
        total = len(files)
        self.root.after(0, lambda: self._stat_total.set(str(total)))

        if total == 0:
            self.root.after(0, lambda: self._finish_pc_scan(0, 0, 0, 0))
            return

        self.root.after(0, lambda: self._pc_bar.config(maximum=total))

        scanned = danger = suspect = clean = skipped = 0
        last_req = 0  # rate-limit tracker

        for i, fpath in enumerate(files):
            if self.stop_scan:
                break

            fname = os.path.basename(fpath)
            self.root.after(0, lambda n=fname, idx=i:
                self._pc_prog_lbl.config(
                    text=f"[{idx+1}/{total}]  {n[:70]}"))
            self.root.after(0, lambda v=i+1: self._pc_bar.config(value=v))

            sha = file_sha256(fpath)
            if not sha:
                skipped += 1
                self.root.after(0, lambda s=skipped: self._stat_skipped.set(str(s)))
                continue

            # Try hash lookup first (no rate-limit cost)
            result = check_hash_vt(sha, fname)

            if result is None:
                # Unknown file — upload (rate-limited)
                elapsed = time.time() - last_req
                if elapsed < REQUEST_DELAY:
                    time.sleep(REQUEST_DELAY - elapsed)
                if self.stop_scan:
                    break
                result   = upload_file_vt(fpath, fname)
                last_req = time.time()

            if not result or "error" in result:
                skipped += 1
                self.root.after(0, lambda s=skipped: self._stat_skipped.set(str(s)))
                continue

            scanned += 1
            result["path"] = fpath
            self.scan_results.append(result)
            save_history(result)

            v = result["verdict"]
            if v == "DANGEROUS":
                danger  += 1
                self.root.after(0, lambda r=result: self._add_threat_row(r))
            elif v == "SUSPICIOUS":
                suspect += 1
                self.root.after(0, lambda r=result: self._add_threat_row(r))
            else:
                clean   += 1

            self.root.after(0, lambda sc=scanned, d=danger, su=suspect, cl=clean, sk=skipped: (
                self._stat_scanned.set(str(sc)),
                self._stat_danger.set(str(d)),
                self._stat_suspect.set(str(su)),
                self._stat_clean.set(str(cl)),
                self._stat_skipped.set(str(sk)),
            ))

        self.root.after(0, lambda: self._finish_pc_scan(scanned, danger, suspect, clean))

    def _add_threat_row(self, result):
        # Remove placeholder
        if self._threat_placeholder and self._threat_placeholder.winfo_exists():
            self._threat_placeholder.destroy()

        color_map = {"DANGEROUS": RED, "SUSPICIOUS": YELLOW}
        color = color_map.get(result["verdict"], MUTED)
        icon  = "🚨" if result["verdict"] == "DANGEROUS" else "⚠️"

        row = tk.Frame(self._threat_inner, bg=PANEL)
        row.pack(fill="x", pady=2, padx=2)
        tk.Frame(row, bg=color, width=4).pack(side="left", fill="y")

        info = tk.Frame(row, bg=PANEL)
        info.pack(side="left", fill="x", expand=True, padx=10, pady=8)

        top = tk.Frame(info, bg=PANEL); top.pack(fill="x")
        name = result.get("name","?")
        if len(name) > 55: name = name[:52]+"..."
        tk.Label(top, text=f"{icon}  {name}",
                 font=("Courier New",8,"bold"), bg=PANEL, fg=color).pack(side="left")
        tk.Label(top, text=result["verdict"],
                 font=("Courier New",7,"bold"), bg=PANEL, fg=color).pack(side="right")

        path = result.get("path","")
        if len(path) > 80: path = "…"+path[-77:]
        tk.Label(info, text=path, font=("Courier New",6), bg=PANEL, fg=MUTED,
                 anchor="w").pack(fill="x")

        mal = result.get("malicious",0)
        tot = result.get("total",0)
        tk.Label(info, text=f"{mal}/{tot} engines flagged",
                 font=("Courier New",6), bg=PANEL, fg=MUTED).pack(anchor="w")

        self._threat_canvas.update_idletasks()
        self._threat_canvas.yview_moveto(1.0)

    def _finish_pc_scan(self, scanned, danger, suspect, clean):
        self.scanning = False
        self.stop_scan = False
        self._pc_bar.pack_forget()
        self._pc_start_btn.config(state="normal", text="🔍  START SCAN")
        self._pc_stop_btn.config(state="disabled", text="⏹  STOP")

        if danger > 0:
            msg = f"⚠ Scan complete — {danger} DANGEROUS file(s) found!"
            self._pc_prog_lbl.config(text=msg, fg=RED)
            self.status_var.set(msg)
        elif suspect > 0:
            msg = f"Scan complete — {suspect} suspicious file(s) found."
            self._pc_prog_lbl.config(text=msg, fg=YELLOW)
            self.status_var.set(msg)
        else:
            msg = f"✅ Scan complete — {scanned} files scanned, all clean!"
            self._pc_prog_lbl.config(text=msg, fg=GREEN)
            self.status_var.set(msg)

        if not self.scan_results and self._threat_placeholder.winfo_exists():
            self._threat_placeholder.config(text="✅ No threats detected")

    # ── FILE TAB ─────────────────────────────────────────
    def _build_file_tab(self):
        self._file_frame = tk.Frame(self.root, bg=BG)
        inner = tk.Frame(self._file_frame, bg=BG)
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        self._lbl(inner, "> SINGLE FILE SCANNER", ACCENT).pack(anchor="w", pady=(0,12))

        drop = tk.Frame(inner, bg=PANEL); drop.pack(fill="x", pady=(0,14))
        tk.Label(drop, text="🗂️", font=("Segoe UI Emoji",26), bg=PANEL, fg=MUTED).pack(pady=(18,6))
        self._file_lbl = tk.Label(drop, text="No file selected",
                                  font=("Courier New",9), bg=PANEL, fg=MUTED)
        self._file_lbl.pack(pady=(0,10))
        tk.Button(drop, text="  BROWSE FILE  ",
                  font=("Courier New",9,"bold"), bg=ACCENT, fg=BG, bd=0,
                  pady=8, padx=14, cursor="hand2",
                  command=self._browse_file).pack(pady=(0,18))

        self._file_scan_btn = tk.Button(inner, text="🔍  SCAN FILE",
                                        font=("Courier New",11,"bold"),
                                        bg=GREEN, fg=BG, bd=0, pady=11, padx=28,
                                        cursor="hand2", state="disabled",
                                        command=self._start_file_scan)
        self._file_scan_btn.pack(pady=(0,16))

        self._file_prog_lbl = tk.Label(inner, text="", font=("Courier New",8), bg=BG, fg=MUTED)
        self._file_prog_lbl.pack()
        self._file_bar = ttk.Progressbar(inner, mode="indeterminate", length=400)
        self._file_result = tk.Frame(inner, bg=BG)
        self._file_result.pack(fill="both", expand=True, pady=(14,0))
        self._sel_file = None

    def _browse_file(self):
        p = filedialog.askopenfilename(title="Select file to scan",
            filetypes=[("All Files","*.*"),("Executables","*.exe *.dll *.bat"),
                       ("Documents","*.pdf *.doc *.docx"),("Archives","*.zip *.rar")])
        if p:
            self._sel_file = p
            sz = os.path.getsize(p)
            sz_str = f"{sz/1024:.1f} KB" if sz < 1048576 else f"{sz/1048576:.1f} MB"
            self._file_lbl.config(text=f"{os.path.basename(p)}  ({sz_str})", fg=TEXT)
            self._file_scan_btn.config(state="normal")

    def _start_file_scan(self):
        if not self._sel_file or self.scanning: return
        self.scanning = True
        self._file_scan_btn.config(state="disabled", text="SCANNING…")
        self._clear(self._file_result)
        self._file_prog_lbl.config(text="Uploading to VirusTotal…")
        self._file_bar.pack(pady=6); self._file_bar.start(10)
        self.status_var.set(f"Scanning {os.path.basename(self._sel_file)}")
        threading.Thread(target=self._file_scan_thread, daemon=True).start()

    def _file_scan_thread(self):
        sha = file_sha256(self._sel_file)
        result = check_hash_vt(sha, os.path.basename(self._sel_file)) if sha else None
        if result is None:
            result = upload_file_vt(self._sel_file, os.path.basename(self._sel_file))
        self.root.after(0, lambda: self._finish_file_scan(result))

    def _finish_file_scan(self, result):
        self.scanning = False
        self._file_bar.stop(); self._file_bar.pack_forget()
        self._file_prog_lbl.config(text="")
        self._file_scan_btn.config(state="normal", text="🔍  SCAN FILE")
        if "error" in result:
            self._show_error(self._file_result, result["error"])
            self.status_var.set("Scan failed")
        else:
            save_history(result)
            self._show_result(self._file_result, result)
            self.status_var.set(f"Scan complete — {result['verdict']}")

    # ── URL TAB ──────────────────────────────────────────
    def _build_url_tab(self):
        self._url_frame = tk.Frame(self.root, bg=BG)
        inner = tk.Frame(self._url_frame, bg=BG)
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        self._lbl(inner, "> URL SCANNER", ACCENT).pack(anchor="w", pady=(0,12))

        row = tk.Frame(inner, bg=PANEL); row.pack(fill="x", pady=(0,14))
        tk.Label(row, text="🌐", font=("Segoe UI Emoji",13), bg=PANEL, fg=MUTED).pack(side="left", padx=(12,8), pady=14)
        self._url_entry = tk.Entry(row, font=("Courier New",10), bg=PANEL, fg=WHITE,
                                   insertbackground=ACCENT, relief="flat", bd=0)
        self._url_entry.pack(side="left", fill="x", expand=True, pady=14)
        self._url_entry.insert(0, "https://")
        tk.Button(row, text=" CLEAR ", font=("Courier New",8), bg=BORDER, fg=MUTED,
                  bd=0, padx=8, cursor="hand2",
                  command=lambda: (self._url_entry.delete(0,"end"),
                                   self._url_entry.insert(0,"https://"))
                  ).pack(side="right", padx=10, pady=10)

        self._url_scan_btn = tk.Button(inner, text="🔍  SCAN URL",
                                       font=("Courier New",11,"bold"),
                                       bg=GREEN, fg=BG, bd=0, pady=11, padx=28,
                                       cursor="hand2", command=self._start_url_scan)
        self._url_scan_btn.pack(pady=(0,16))

        self._url_prog_lbl = tk.Label(inner, text="", font=("Courier New",8), bg=BG, fg=MUTED)
        self._url_prog_lbl.pack()
        self._url_bar = ttk.Progressbar(inner, mode="indeterminate", length=400)
        self._url_result = tk.Frame(inner, bg=BG)
        self._url_result.pack(fill="both", expand=True, pady=(14,0))

    def _start_url_scan(self):
        url = self._url_entry.get().strip()
        if not url or url == "https://" or self.scanning: return
        if not url.startswith(("http://","https://")):
            messagebox.showwarning("Invalid URL","Must start with http:// or https://")
            return
        self.scanning = True
        self._url_scan_btn.config(state="disabled", text="SCANNING…")
        self._clear(self._url_result)
        self._url_prog_lbl.config(text="Analyzing URL…")
        self._url_bar.pack(pady=6); self._url_bar.start(10)
        self.status_var.set(f"Scanning URL: {url[:50]}")
        threading.Thread(target=lambda: self.root.after(0,
            lambda: self._finish_url_scan(scan_url_vt(url))), daemon=True).start()

    def _finish_url_scan(self, result):
        self.scanning = False
        self._url_bar.stop(); self._url_bar.pack_forget()
        self._url_prog_lbl.config(text="")
        self._url_scan_btn.config(state="normal", text="🔍  SCAN URL")
        if "error" in result:
            self._show_error(self._url_result, result["error"])
            self.status_var.set("Scan failed")
        else:
            save_history(result)
            self._show_result(self._url_result, result)
            self.status_var.set(f"Scan complete — {result['verdict']}")

    # ── HISTORY TAB ──────────────────────────────────────
    def _build_history_tab(self):
        self._hist_frame = tk.Frame(self.root, bg=BG)
        inner = tk.Frame(self._hist_frame, bg=BG)
        inner.pack(fill="both", expand=True, padx=28, pady=22)

        top = tk.Frame(inner, bg=BG); top.pack(fill="x", pady=(0,14))
        self._lbl(top, "> SCAN HISTORY", ACCENT).pack(side="left")
        tk.Button(top, text=" CLEAR ", font=("Courier New",8,"bold"),
                  bg=RED, fg=WHITE, bd=0, padx=10, pady=6, cursor="hand2",
                  command=self._clear_history).pack(side="right")

        cf = tk.Frame(inner, bg=BG); cf.pack(fill="both", expand=True)
        self._hist_canvas = tk.Canvas(cf, bg=BG, highlightthickness=0)
        sb = ttk.Scrollbar(cf, orient="vertical", command=self._hist_canvas.yview)
        self._hist_inner  = tk.Frame(self._hist_canvas, bg=BG)
        self._hist_inner.bind("<Configure>",
            lambda e: self._hist_canvas.configure(
                scrollregion=self._hist_canvas.bbox("all")))
        self._hist_canvas.create_window((0,0), window=self._hist_inner, anchor="nw")
        self._hist_canvas.configure(yscrollcommand=sb.set)
        self._hist_canvas.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")

    def _refresh_history(self):
        for w in self._hist_inner.winfo_children(): w.destroy()
        history = load_history()
        if not history:
            tk.Label(self._hist_inner, text="No scans yet",
                     font=("Courier New",10), bg=BG, fg=MUTED).pack(pady=40)
            return
        cmap = {"DANGEROUS": RED, "SUSPICIOUS": YELLOW, "CLEAN": GREEN}
        imap = {"DANGEROUS": "🚨", "SUSPICIOUS": "⚠️", "CLEAN": "✅"}
        for e in history:
            v = e.get("verdict","?")
            c = cmap.get(v, MUTED); ic = imap.get(v,"🔍")
            row = tk.Frame(self._hist_inner, bg=PANEL); row.pack(fill="x", pady=2, padx=2)
            tk.Frame(row, bg=c, width=4).pack(side="left", fill="y")
            info = tk.Frame(row, bg=PANEL); info.pack(side="left", fill="x", expand=True, padx=12, pady=8)
            tr = tk.Frame(info, bg=PANEL); tr.pack(fill="x")
            name = e.get("name","?"); name = name[:55] if len(name)<=55 else name[:52]+"..."
            tk.Label(tr, text=f"{ic}  {name}", font=("Courier New",8,"bold"), bg=PANEL, fg=WHITE).pack(side="left")
            tk.Label(tr, text=v, font=("Courier New",7,"bold"), bg=PANEL, fg=c).pack(side="right")
            br = tk.Frame(info, bg=PANEL); br.pack(fill="x")
            tk.Label(br, text=f"{e.get('type','').upper()}  |  {e.get('malicious',0)}/{e.get('total',0)} engines  |  {e.get('timestamp','')}",
                     font=("Courier New",6), bg=PANEL, fg=MUTED).pack(side="left")

    def _clear_history(self):
        if messagebox.askyesno("Clear History","Delete all scan history?"):
            if os.path.exists(HISTORY_FILE): os.remove(HISTORY_FILE)
            self._refresh_history()

    # ── STATUS BAR ───────────────────────────────────────
    def _build_statusbar(self):
        tk.Frame(self.root, bg=BORDER, height=1).pack(fill="x", side="bottom")
        bar = tk.Frame(self.root, bg=PANEL, height=26); bar.pack(fill="x", side="bottom"); bar.pack_propagate(False)
        self.status_var = tk.StringVar(value="Ready")
        tk.Label(bar, textvariable=self.status_var, font=("Courier New",7), bg=PANEL, fg=MUTED).pack(side="left", padx=14)
        tk.Label(bar, text="VirusTotal API  |  70+ Engines  |  Rate limit: 4 req/min",
                 font=("Courier New",7), bg=PANEL, fg=MUTED).pack(side="right", padx=14)

    # ── SHARED RESULT WIDGETS ────────────────────────────
    def _show_result(self, frame, result):
        self._clear(frame)
        v  = result["verdict"]
        cm = {"DANGEROUS": RED, "SUSPICIOUS": YELLOW, "CLEAN": GREEN}
        im = {"DANGEROUS": "🚨", "SUSPICIOUS": "⚠️", "CLEAN": "✅"}
        c  = cm.get(v, TEXT); ic = im.get(v, "🔍")

        vbox = tk.Frame(frame, bg=PANEL); vbox.pack(fill="x", pady=(0,10))
        tk.Frame(vbox, bg=c, height=3).pack(fill="x")
        vi = tk.Frame(vbox, bg=PANEL); vi.pack(fill="x", padx=18, pady=14)
        tk.Label(vi, text=ic, font=("Segoe UI Emoji",26), bg=PANEL).pack(side="left", padx=(0,14))
        vt = tk.Frame(vi, bg=PANEL); vt.pack(side="left")
        tk.Label(vt, text=v, font=("Courier New",16,"bold"), bg=PANEL, fg=c).pack(anchor="w")
        name = result.get("name","")[:60]
        tk.Label(vt, text=name, font=("Courier New",8), bg=PANEL, fg=MUTED).pack(anchor="w")

        sf = tk.Frame(frame, bg=BG); sf.pack(fill="x", pady=(0,10))
        for label, val, col in [
            ("🔴 MALICIOUS",  str(result["malicious"]),  RED),
            ("🟡 SUSPICIOUS", str(result["suspicious"]), YELLOW),
            ("🟢 CLEAN",      str(result["harmless"]),   GREEN),
            ("📊 TOTAL",      str(result["total"]),      ACCENT),
        ]:
            b = tk.Frame(sf, bg=PANEL); b.pack(side="left", fill="x", expand=True, padx=3)
            tk.Label(b, text=val, font=("Courier New",18,"bold"), bg=PANEL, fg=col).pack(pady=(10,2))
            tk.Label(b, text=label, font=("Courier New",6), bg=PANEL, fg=MUTED).pack(pady=(0,10))

        if result["threats"]:
            tk.Label(frame, text="DETECTED THREATS", font=("Courier New",7,"bold"), bg=BG, fg=RED).pack(anchor="w", pady=(4,6))
            tb = tk.Frame(frame, bg=PANEL); tb.pack(fill="x")
            for t in result["threats"]:
                tk.Label(tb, text=f"  ⚠  {t}", font=("Courier New",7), bg=PANEL, fg=YELLOW, anchor="w").pack(fill="x", padx=10, pady=2)
            tk.Frame(tb, bg=BG, height=6).pack()

        tk.Label(frame, text=f"Scanned: {result['timestamp']}", font=("Courier New",7), bg=BG, fg=MUTED).pack(anchor="w", pady=(8,0))

    def _show_error(self, frame, msg):
        self._clear(frame)
        b = tk.Frame(frame, bg=PANEL); b.pack(fill="x", pady=8)
        tk.Label(b, text="⚠  ERROR", font=("Courier New",10,"bold"), bg=PANEL, fg=RED).pack(pady=(12,4))
        tk.Label(b, text=msg, font=("Courier New",9), bg=PANEL, fg=TEXT, wraplength=500).pack(pady=(0,12))

    def _clear(self, frame):
        for w in frame.winfo_children(): w.destroy()

    def _lbl(self, parent, text, fg):
        return tk.Label(parent, text=text, font=("Courier New",8,"bold"),
                        bg=parent.cget("bg"), fg=fg)

    # ── TAB SWITCH ───────────────────────────────────────
    def _show_tab(self, tab):
        for f in (self._pc_frame, self._file_frame, self._url_frame, self._hist_frame):
            f.pack_forget()
        for k, b in self._tab_btns.items():
            b.config(fg=ACCENT if k == tab else MUTED)
        frames = {"pcscan": self._pc_frame, "file": self._file_frame,
                  "url": self._url_frame,   "history": self._hist_frame}
        frames[tab].pack(fill="both", expand=True)
        if tab == "history":
            self._refresh_history()


# ── STYLES ───────────────────────────────────────────────
def _style():
    s = ttk.Style(); s.theme_use("default")
    s.configure("Horizontal.TProgressbar", troughcolor=PANEL, background=ACCENT, thickness=4)
    s.configure("Vertical.TScrollbar",     background=BORDER, troughcolor=BG, arrowcolor=MUTED)

if __name__ == "__main__":
    root = tk.Tk()
    _style()
    VirusGuard(root)
    root.mainloop()
