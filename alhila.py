import hashlib
import json
import math
import os
import queue
import shutil
import string
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import customtkinter as ctk

ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# ============================================================
#  الإعدادات العامة
# ============================================================
APP_NAME = "درع الهيلا — HilaShield Pro"
APP_VERSION = "2.0"

CONFIG_FILE = Path(__file__).with_name("hila_shield_config.json")
QUARANTINE_DIR = Path.home() / "BawabatAlHila_Quarantine"
QUARANTINE_MANIFEST = QUARANTINE_DIR / "_manifest.json"

# امتدادات مزدوجة مشبوهة
SUSPICIOUS_DOUBLE_EXT = (
    ".pdf.exe", ".jpg.exe", ".png.exe", ".txt.exe", ".docx.exe", ".zip.exe",
    ".mp4.exe", ".mp3.exe", ".xlsx.exe", ".pptx.exe", ".rar.exe", ".7z.exe",
    ".pdf.scr", ".jpg.scr", ".doc.scr", ".pdf.bat", ".jpg.cmd", ".pdf.js",
    ".pdf.vbs", ".txt.bat", ".docx.vbs", ".png.pif",
)

# بصمات معروفة (يمكن التوسعة)
KNOWN_HASHES = {
    "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "EICAR-Test-File",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR (MD5 legacy)",
}

# امتدادات تنفيذية خطيرة إذا وجدت في مجلدات غير متوقعة
EXECUTABLE_EXTS = {".exe", ".scr", ".pif", ".com", ".bat", ".cmd", ".vbs", ".js", ".jse",
                   ".wsf", ".wsh", ".ps1", ".msi", ".hta", ".cpl", ".jar"}

# مجلدات مشبوهة (ملفات تنفيذية فيها = خطر مرتفع)
SUSPICIOUS_DIRS = {"temp", "tmp", "startup", "appdata", "downloads", "public"}

# أنماط محتوى خبيثة داخل الملفات (نصية/سكربتات)
MALICIOUS_PATTERNS = [
    (b"Invoke-Expression", "PowerShell مخفي (IEX)"),
    (b"-EncodedCommand", "PowerShell مشفر"),
    (b"FromBase64String", "فك تشفير Base64 مشبوه"),
    (b"DownloadString", "تحميل كود من الإنترنت"),
    (b"DownloadFile", "تنزيل ملف من الإنترنت"),
    (b"WScript.Shell", "تشغيل أوامر عبر WScript"),
    (b"cmd.exe /c", "تشغيل أوامر CMD مخفي"),
    (b"powershell -w hidden", "PowerShell مخفي"),
    (b"AutoOpen", "ماكرو فتح تلقائي (Office)"),
    (b"Document_Open", "ماكرو Document_Open"),
    (b"Workbook_Open", "ماكرو Workbook_Open"),
    (b"GetAsyncKeyState", "اعتراض لوحة المفاتيح (Keylogger)"),
    (b"vssadmin delete shadows", "محو نقاط الاستعادة"),
    (b"bcdedit /set", "تعديل إقلاع النظام"),
    (b"cipher /w", "محو بيانات"),
    (b"README_DECRYPT", "ملاحظة فدية محتملة"),
    (b"YOUR_FILES_ARE_ENCRYPTED", "تشفير فدية"),
    (b"bitcoin", "طلب فدية (Bitcoin)"),
    (b"wallet address", "طلب محفظة فدية"),
    (b"mimikatz", "أداة سرقة بيانات الاعتماد"),
]

# أسماء ملفات فدية شائعة
RANSOM_NOTE_NAMES = {
    "readme_decrypt.txt", "how_to_decrypt.txt", "decrypt_files.html",
    "restore_files.txt", "your_files_are_encrypted.txt", "readme.txt.locked",
    "help_decrypt.txt", "!!!readme!!!.txt",
}

# مجلدات يجب تخطيها (نظامية/ضخمة/غير مفيدة)
SKIP_DIRS = {
    "$recycle.bin", "system volume information", "windows", "winsxs",
    "recovery", "boot", "perflogs", "node_modules", ".git", "__pycache__",
    "site-packages", "venv", ".venv", "dist-packages",
}

# مجلدات فحص سريع (شخصية)
USER_SCAN_TARGETS = [
    Path.home() / "Desktop",
    Path.home() / "Downloads",
    Path.home() / "Documents",
    Path.home() / "Pictures",
    Path.home() / "Videos",
    Path.home() / "Music",
    Path.home() / "AppData" / "Local" / "Temp",
    Path.home() / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
]


# ============================================================
#  دوال مساعدة
# ============================================================
def load_saved_config() -> dict:
    default_cfg = {"last_folder": str(Path.home() / "Downloads"), "auto_quarantine": True}
    if CONFIG_FILE.exists():
        try:
            loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                default_cfg.update(loaded)
        except Exception:
            pass
    return default_cfg


def save_config(cfg: dict):
    try:
        CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def get_sha256(file_path: Path) -> str | None:
    try:
        digest = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                digest.update(chunk)
        return digest.hexdigest()
    except (OSError, PermissionError):
        return None


def shannon_entropy(data: bytes) -> float:
    """حساب الإنتروبيا — قيم قريبة من 8 تعني ملف مشفر/مضغوط."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


def load_manifest() -> dict:
    if QUARANTINE_MANIFEST.exists():
        try:
            return json.loads(QUARANTINE_MANIFEST.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {}


def save_manifest(manifest: dict):
    try:
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        QUARANTINE_MANIFEST.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
    except Exception:
        pass


def quarantine_file(file_path: Path, reason: str) -> Path | None:
    try:
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        manifest = load_manifest()
        target = QUARANTINE_DIR / f"{int(time.time() * 1000)}_{file_path.name}.quarantined"
        shutil.move(str(file_path), str(target))
        manifest[target.name] = {
            "original_path": str(file_path),
            "reason": reason,
            "date": time.strftime("%Y-%m-%d %H:%M:%S"),
            "size": target.stat().st_size if target.exists() else 0,
        }
        save_manifest(manifest)
        return target
    except OSError:
        return None


def restore_quarantined(name: str) -> tuple[bool, str]:
    manifest = load_manifest()
    info = manifest.get(name)
    if not info:
        return False, "لا توجد بيانات استعادة."
    src = QUARANTINE_DIR / name
    dst = Path(info["original_path"])
    try:
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        del manifest[name]
        save_manifest(manifest)
        return True, f"أُعيد إلى: {dst}"
    except Exception as exc:
        return False, str(exc)


# ============================================================
#  محرك الفحص
# ============================================================
class ScanEngine:
    def __init__(self, event_queue: queue.Queue, auto_quarantine: bool = True):
        self.event_queue = event_queue
        self.auto_quarantine = auto_quarantine
        self.stop_flag = threading.Event()
        self.pause_flag = threading.Event()
        self._scanned = 0
        self._threats = 0
        self._lock = threading.Lock()

    def reset_stop(self):
        self.stop_flag.clear()

    def analyze(self, path: Path) -> dict | None:
        """يعيد dict يحتوي على التهديد إن وجد، أو None إذا آمن."""
        if not path.is_file():
            return None
        if QUARANTINE_DIR in path.parents or path.parent == QUARANTINE_DIR:
            return None

        name_lower = path.name.lower()
        reason = None
        severity = "low"

        # 1) الامتداد المزدوج
        if name_lower.endswith(SUSPICIOUS_DOUBLE_EXT):
            reason, severity = "امتداد مزدوج مشبوه", "high"

        # 2) أسماء ملفات فدية
        if not reason and name_lower in RANSOM_NOTE_NAMES:
            reason, severity = "ملاحظة فدية محتملة", "high"

        # 3) بصمة معروفة
        if not reason:
            h = get_sha256(path)
            if h and h in KNOWN_HASHES:
                reason, severity = f"بصمة معروفة ({KNOWN_HASHES[h]})", "critical"
            elif h:
                # 4) محتوى + إنتروبيا (فقط للملفات الصغيرة < 5MB لسرعة الأداء)
                try:
                    size = path.stat().st_size
                    if 0 < size < 5 * 1024 * 1024:
                        with open(path, "rb") as f:
                            data = f.read()
                        for pattern, label in MALICIOUS_PATTERNS:
                            if pattern.lower() in data.lower():
                                reason, severity = label, "high"
                                break
                        # إنتروبيا عالية + امتداد تنفيذي = مشبوه
                        if not reason and path.suffix.lower() in EXECUTABLE_EXTS:
                            ent = shannon_entropy(data[:8192])
                            if ent > 7.5:
                                reason, severity = "إنتروبيا عالية (مشفر/معبأ)", "medium"
                except (OSError, MemoryError):
                    pass

        # 5) تنفيذي في مجلد مشبوه
        if not reason and path.suffix.lower() in EXECUTABLE_EXTS:
            if any(p.lower() in SUSPICIOUS_DIRS for p in path.parts):
                if "windows" not in str(path).lower() and "program files" not in str(path).lower():
                    reason, severity = "تنفيذي في مجلد مشبوه", "medium"

        if reason:
            return {"path": path, "reason": reason, "severity": severity}
        return None

    def inspect_file(self, path: Path):
        """فحص ملف واحد مع الأتمتة الكاملة (حجر + إبلاغ الواجهة)."""
        if self.stop_flag.is_set():
            return
        while self.pause_flag.is_set():
            time.sleep(0.2)
            if self.stop_flag.is_set():
                return

        threat = self.analyze(path)

        with self._lock:
            self._scanned += 1
            if threat:
                self._threats += 1
            scanned, threats = self._scanned, self._threats

        if threat:
            isolated = None
            if self.auto_quarantine:
                isolated = quarantine_file(path, threat["reason"])
            self.event_queue.put({
                "type": "threat",
                "file": path.name,
                "path": str(path),
                "reason": threat["reason"],
                "severity": threat["severity"],
                "isolated": isolated is not None,
                "quarantine_name": isolated.name if isolated else None,
                "scanned": scanned,
                "threats": threats,
            })
        else:
            self.event_queue.put({
                "type": "scanned",
                "file": path.name,
                "path": str(path),
                "scanned": scanned,
                "threats": threats,
            })

    # ---------- مسح مجلد (خلفية) ----------
    def scan_folder(self, root: Path, recursive: bool = True, max_workers: int = 8):
        self.reset_stop()
        files = self._collect_files(root, recursive)
        total = len(files)
        self.event_queue.put({"type": "scan_start", "total": total, "root": str(root)})

        done = 0
        start = time.time()
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = {pool.submit(self.inspect_file, f): f for f in files}
            for fut in as_completed(futures):
                if self.stop_flag.is_set():
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                done += 1
                elapsed = max(time.time() - start, 0.001)
                self.event_queue.put({
                    "type": "progress",
                    "done": done,
                    "total": total,
                    "rate": done / elapsed,
                    "current": futures[fut].name,
                })

        self.event_queue.put({
            "type": "scan_finished",
            "total": total,
            "done": done,
            "scanned": self._scanned,
            "threats": self._threats,
            "elapsed": time.time() - start,
        })

    def _collect_files(self, root: Path, recursive: bool) -> list[Path]:
        files = []
        if recursive:
            for dirpath, dirnames, filenames in os.walk(root, topdown=True):
                # تخطي مجلدات نظامية
                dirnames[:] = [d for d in dirnames if d.lower() not in SKIP_DIRS]
                for fn in filenames:
                    files.append(Path(dirpath) / fn)
                if len(files) > 200000:  # حماية من الانفجار
                    break
        else:
            try:
                for item in root.iterdir():
                    if item.is_file():
                        files.append(item)
            except OSError:
                pass
        return files


# ============================================================
#  الواجهة
# ============================================================
class HilaShieldProApp(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title(f"{APP_NAME} v{APP_VERSION}  |  بوابة الهيلا")
        self.geometry("1000x720")
        self.minsize(920, 640)

        self.cfg = load_saved_config()
        self.event_queue: queue.Queue = queue.Queue()
        self.engine = ScanEngine(self.event_queue, auto_quarantine=self.cfg.get("auto_quarantine", True))
        self.scan_thread: threading.Thread | None = None
        self.scan_start_time = 0.0

        self.scanned_count = 0
        self.threats_count = 0
        self.anim_phase = 0.0
        self.alert_flash_ticks = 0

        self.threats_list: list[dict] = []  # لعرض التهديدات

        self._build_ui()
        self._refresh_quarantine_list()
        self.after(50, self._animate_shield)
        self.after(150, self._poll_events)

    # ---------- بناء الواجهة ----------
    def _build_ui(self):
        # ===== الهيدر =====
        top_banner = ctk.CTkFrame(self, fg_color="#0B1220", corner_radius=16)
        top_banner.pack(fill="x", padx=16, pady=(14, 8))

        left_title = ctk.CTkFrame(top_banner, fg_color="transparent")
        left_title.pack(side="left", padx=20, pady=14)

        ctk.CTkLabel(left_title, text="درع الهيلا  •  HILASHIELD PRO",
                     font=ctk.CTkFont(size=23, weight="bold"),
                     text_color="#F8FAFC").pack(anchor="w")
        ctk.CTkLabel(left_title, text=f"منظومة حماية شاملة — إصدار {APP_VERSION}",
                     font=ctk.CTkFont(size=12), text_color="#94A3B8").pack(anchor="w")

        right_status = ctk.CTkFrame(top_banner, fg_color="#0F172A", corner_radius=14)
        right_status.pack(side="right", padx=20, pady=14)

        self.pulse_canvas = ctk.CTkCanvas(right_status, width=38, height=38,
                                          bg="#0F172A", highlightthickness=0)
        self.pulse_canvas.pack(side="left", padx=(12, 8), pady=8)

        status_text_col = ctk.CTkFrame(right_status, fg_color="transparent")
        status_text_col.pack(side="left", padx=(0, 16), pady=8)

        self.active_badge = ctk.CTkLabel(status_text_col, text="STANDBY",
                                         font=ctk.CTkFont(size=13, weight="bold"),
                                         text_color="#94A3B8")
        self.active_badge.pack(anchor="w")
        self.sub_status_lbl = ctk.CTkLabel(status_text_col, text="جاهز للفحص",
                                           font=ctk.CTkFont(size=11), text_color="#64748B")
        self.sub_status_lbl.pack(anchor="w")

        # ===== شريط التحكم =====
        control_card = ctk.CTkFrame(self, fg_color="#0B1220", corner_radius=16)
        control_card.pack(fill="x", padx=16, pady=6)

        # الصف الأول: اختيار مجلد + فحص
        row1 = ctk.CTkFrame(control_card, fg_color="transparent")
        row1.pack(fill="x", padx=12, pady=(12, 4))

        ctk.CTkLabel(row1, text="المجلد:", font=ctk.CTkFont(size=12, weight="bold")).pack(side="left", padx=(0, 6))
        self.folder_entry = ctk.CTkEntry(row1, height=36, font=ctk.CTkFont(size=12))
        self.folder_entry.insert(0, self.cfg["last_folder"])
        self.folder_entry.pack(side="left", padx=(0, 8), fill="x", expand=True)

        ctk.CTkButton(row1, text="استعراض", height=36, width=90, fg_color="#1E293B",
                      hover_color="#334155", command=self._browse_folder).pack(side="left", padx=3)
        ctk.CTkButton(row1, text="فحص المجلد", height=36, width=110, fg_color="#2563EB",
                      hover_color="#1D4ED8", command=lambda: self._start_scan(mode="folder")).pack(side="left", padx=3)
        ctk.CTkButton(row1, text="فحص سريع", height=36, width=100, fg_color="#7C3AED",
                      hover_color="#6D28D9", command=lambda: self._start_scan(mode="quick")).pack(side="left", padx=3)
        ctk.CTkButton(row1, text="فحص كامل للكمبيوتر", height=36, width=160, fg_color="#DC2626",
                      hover_color="#B91C1C",
                      font=ctk.CTkFont(weight="bold"),
                      command=lambda: self._start_scan(mode="full")).pack(side="left", padx=3)
        self.stop_btn = ctk.CTkButton(row1, text="إيقاف", height=36, width=80, fg_color="#475569",
                                      hover_color="#334155", state="disabled", command=self._stop_scan)
        self.stop_btn.pack(side="left", padx=3)

        # الصف الثاني: خيارات + شريط تقدم
        row2 = ctk.CTkFrame(control_card, fg_color="transparent")
        row2.pack(fill="x", padx=12, pady=(4, 12))

        self.auto_quarantine_var = ctk.BooleanVar(value=self.cfg.get("auto_quarantine", True))
        ctk.CTkCheckBox(row2, text="عزل تلقائي للتهديدات", variable=self.auto_quarantine_var,
                        font=ctk.CTkFont(size=12),
                        command=self._toggle_auto_quarantine).pack(side="left", padx=(0, 14))

        self.recursive_var = ctk.BooleanVar(value=True)
        ctk.CTkCheckBox(row2, text="فحص المجلدات الفرعية", variable=self.recursive_var,
                        font=ctk.CTkFont(size=12)).pack(side="left", padx=(0, 14))

        self.progress = ctk.CTkProgressBar(row2, height=14)
        self.progress.set(0)
        self.progress.pack(side="left", fill="x", expand=True, padx=(0, 12))

        self.progress_lbl = ctk.CTkLabel(row2, text="0 / 0", font=ctk.CTkFont(size=11),
                                         text_color="#94A3B8", width=120)
        self.progress_lbl.pack(side="left")

        # ===== بطاقات الإحصاء =====
        stats_row = ctk.CTkFrame(self, fg_color="transparent")
        stats_row.pack(fill="x", padx=16, pady=6)
        stats_row.grid_columnconfigure((0, 1, 2, 3), weight=1)

        self.card_scanned_val = self._stat_card(stats_row, 0, "الملفات المفحوصة", "0", "#38BDF8")
        self.card_threats_val = self._stat_card(stats_row, 1, "التهديدات المكتشفة", "0", "#F87171")
        self.card_rate_val = self._stat_card(stats_row, 2, "سرعة الفحص (ملف/ث)", "0", "#FBBF24")
        self.card_status_val = self._stat_card(stats_row, 3, "حالة المحرك", "READY", "#34D399")

        # ===== التبويبات =====
        tabs = ctk.CTkTabview(self, fg_color="#0B1220", corner_radius=16)
        tabs.pack(fill="both", expand=True, padx=16, pady=(6, 14))

        tab_logs = tabs.add("سجل النشاط")
        tab_threats = tabs.add("التهديدات")
        tab_quarantine = tabs.add("الحجر الصحي")
        tab_settings = tabs.add("الإعدادات")

        # --- سجل النشاط ---
        log_top = ctk.CTkFrame(tab_logs, fg_color="transparent")
        log_top.pack(fill="x", padx=6, pady=(6, 4))
        ctk.CTkButton(log_top, text="مسح السجل", width=100, fg_color="#1E293B",
                      hover_color="#334155", command=self._clear_log).pack(side="left", padx=3)
        self.show_safe_var = ctk.BooleanVar(value=False)
        ctk.CTkCheckBox(log_top, text="إظهار الملفات الآمنة أيضاً", variable=self.show_safe_var,
                        font=ctk.CTkFont(size=12)).pack(side="left", padx=10)

        self.log_box = ctk.CTkTextbox(tab_logs, wrap="word",
                                      font=ctk.CTkFont(family="Consolas", size=12))
        self.log_box.pack(fill="both", expand=True, padx=6, pady=(0, 6))
        self.log_box.configure(state="disabled")

        # --- التهديدات ---
        threats_top = ctk.CTkFrame(tab_threats, fg_color="transparent")
        threats_top.pack(fill="x", padx=6, pady=(6, 4))
        ctk.CTkLabel(threats_top, text="التهديدات المكتشفة (انقر للتفاصيل):",
                     font=ctk.CTkFont(size=12, weight="bold")).pack(side="left")
        ctk.CTkButton(threats_top, text="مسح القائمة", width=100, fg_color="#1E293B",
                      hover_color="#334155", command=self._clear_threats).pack(side="right", padx=3)

        self.threats_box = ctk.CTkTextbox(tab_threats, wrap="none",
                                          font=ctk.CTkFont(family="Consolas", size=12))
        self.threats_box.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        # --- الحجر الصحي ---
        q_top = ctk.CTkFrame(tab_quarantine, fg_color="transparent")
        q_top.pack(fill="x", padx=6, pady=(6, 4))
        ctk.CTkButton(q_top, text="تحديث", width=100, fg_color="#1E293B",
                      hover_color="#334155", command=self._refresh_quarantine_list).pack(side="left", padx=3)
        ctk.CTkButton(q_top, text="استعادة المحدد", width=140, fg_color="#059669",
                      hover_color="#047857", command=self._restore_selected).pack(side="left", padx=3)
        ctk.CTkButton(q_top, text="حذف المحدد نهائياً", width=150, fg_color="#DC2626",
                      hover_color="#B91C1C", command=self._delete_selected_quarantined).pack(side="left", padx=3)

        self.quarantine_listbox = ctk.CTkTextbox(tab_quarantine, wrap="none",
                                                 font=ctk.CTkFont(family="Consolas", size=12))
        self.quarantine_listbox.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        # --- الإعدادات ---
        settings_box = ctk.CTkFrame(tab_settings, fg_color="#0F172A", corner_radius=12)
        settings_box.pack(fill="x", padx=10, pady=12)
        ctk.CTkLabel(settings_box, text="إعدادات المحرك",
                     font=ctk.CTkFont(size=14, weight="bold")).pack(anchor="w", padx=14, pady=(12, 6))
        ctk.CTkLabel(settings_box, text="• عدد خيوط الفحص: 8 (تلقائي)\n"
                                        "• حد حجم تحليل المحتوى: 5 ميجابايت\n"
                                        "• تخطي مجلدات النظام الضخمة: Windows, WinSxS, node_modules…\n"
                                        "• كشف: الامتدادات المزدوجة، البصمات، الأنماط الخبيثة، الإنتروبيا، ملفات الفدية",
                     justify="left", font=ctk.CTkFont(size=12),
                     text_color="#CBD5E1").pack(anchor="w", padx=14, pady=(0, 10))

        ctk.CTkLabel(settings_box, text=f"مجلد الحجر الصحي: {QUARANTINE_DIR}",
                     font=ctk.CTkFont(size=12), text_color="#94A3B8").pack(anchor="w", padx=14, pady=(0, 12))

    def _stat_card(self, parent, col: int, title: str, initial: str, accent: str):
        card = ctk.CTkFrame(parent, fg_color="#0B1220", corner_radius=14)
        pad_x = (0, 5) if col == 0 else ((5, 5) if col < 3 else (5, 0))
        card.grid(row=0, column=col, sticky="ew", padx=pad_x)
        ctk.CTkLabel(card, text=title, font=ctk.CTkFont(size=12),
                     text_color="#94A3B8").pack(anchor="w", padx=14, pady=(10, 2))
        val = ctk.CTkLabel(card, text=initial, font=ctk.CTkFont(size=20, weight="bold"),
                           text_color=accent)
        val.pack(anchor="w", padx=14, pady=(0, 10))
        return val

    # ---------- أدوات ----------
    def _append_log(self, text: str, tag: str = ""):
        stamp = time.strftime("%H:%M:%S")
        self.log_box.configure(state="normal")
        self.log_box.insert("end", f"[{stamp}] {text}\n")
        self.log_box.see("end")
        self.log_box.configure(state="disabled")

    def _clear_log(self):
        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")

    def _clear_threats(self):
        self.threats_list.clear()
        self.threats_box.delete("1.0", "end")

    def _toggle_auto_quarantine(self):
        val = self.auto_quarantine_var.get()
        self.engine.auto_quarantine = val
        self.cfg["auto_quarantine"] = val
        save_config(self.cfg)

    def _browse_folder(self):
        selected = ctk.filedialog.askdirectory(initialdir=self.folder_entry.get() or str(Path.home()))
        if selected:
            self.folder_entry.delete(0, "end")
            self.folder_entry.insert(0, selected)
            self.cfg["last_folder"] = selected
            save_config(self.cfg)

    # ---------- بدء / إيقاف الفحص ----------
    def _start_scan(self, mode: str = "folder"):
        if self.scan_thread and self.scan_thread.is_alive():
            self._append_log("فحص قيد التشغيل بالفعل.")
            return

        if mode == "folder":
            root = Path(self.folder_entry.get().strip())
            if not root.exists() or not root.is_dir():
                self._append_log("خطأ: المجلد المحدد غير موجود.")
                return
            targets = [root]
            recursive = self.recursive_var.get()
        elif mode == "quick":
            targets = [t for t in USER_SCAN_TARGETS if t.exists() and t.is_dir()]
            recursive = True
            self._append_log("بدء الفحص السريع (المجلدات الشخصية + Temp + Startup)…")
        else:  # full
            targets = []
            if os.name == "nt":
                for drive_letter in string.ascii_uppercase:
                    drive = Path(f"{drive_letter}:\\")
                    if drive.exists():
                        targets.append(drive)
            else:
                targets = [Path("/")]
            recursive = True
            self._append_log("بدء الفحص الكامل للكمبيوتر (قد يستغرق وقتاً)…")

        self.scanned_count = 0
        self.threats_count = 0
        self.threats_list.clear()
        self.threats_box.delete("1.0", "end")
        self.card_scanned_val.configure(text="0")
        self.card_threats_val.configure(text="0")
        self.card_status_val.configure(text="SCANNING", text_color="#38BDF8")
        self.progress.set(0)
        self.progress_lbl.configure(text="0 / 0")
        self.active_badge.configure(text="SCANNING", text_color="#38BDF8")
        self.sub_status_lbl.configure(text="جاري الفحص…", text_color="#7DD3FC")
        self.stop_btn.configure(state="normal")
        self.scan_start_time = time.time()

        self.engine.reset_stop()
        self.scan_thread = threading.Thread(target=self._scan_worker, args=(targets, recursive), daemon=True)
        self.scan_thread.start()

    def _scan_worker(self, targets: list[Path], recursive: bool):
        all_files = []
        for t in targets:
            if self.engine.stop_flag.is_set():
                break
            all_files.extend(self.engine._collect_files(t, recursive))
        total = len(all_files)
        self.event_queue.put({"type": "scan_start", "total": total, "root": f"{len(targets)} هدف"})

        done = 0
        start = time.time()
        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = {pool.submit(self.engine.inspect_file, f): f for f in all_files}
            for fut in as_completed(futures):
                if self.engine.stop_flag.is_set():
                    pool.shutdown(wait=False, cancel_futures=True)
                    break
                done += 1
                elapsed = max(time.time() - start, 0.001)
                self.event_queue.put({
                    "type": "progress", "done": done, "total": total,
                    "rate": done / elapsed, "current": futures[fut].name,
                })

        self.event_queue.put({
            "type": "scan_finished", "total": total, "done": done,
            "scanned": self.scanned_count, "threats": self.threats_count,
            "elapsed": time.time() - start,
        })

    def _stop_scan(self):
        self.engine.stop_flag.set()
        self._append_log("تم طلب إيقاف الفحص…")
        self.stop_btn.configure(state="disabled")

    # ---------- تحديث الحجر ----------
    def _refresh_quarantine_list(self):
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        manifest = load_manifest()
        names = sorted([p.name for p in QUARANTINE_DIR.iterdir() if p.is_file() and p.name != "_manifest.json"])
        self.quarantine_listbox.delete("1.0", "end")
        if not names:
            self.quarantine_listbox.insert("1.0", "لا توجد ملفات معزولة حالياً.")
            return
        lines = []
        for n in names:
            info = manifest.get(n, {})
            lines.append(f"{n}\n    ↳ السبب: {info.get('reason', '—')} | التاريخ: {info.get('date', '—')}")
        self.quarantine_listbox.insert("1.0", "\n".join(lines))

    def _selected_quarantine_name(self) -> str | None:
        try:
            line = self.quarantine_listbox.get("sel.first linestart", "sel.last lineend")
        except Exception:
            return None
        line = line.strip().split("\n")[0].strip()
        if not line or line.startswith("↳") or line == "لا توجد ملفات معزولة حالياً.":
            return None
        return line

    def _restore_selected(self):
        name = self._selected_quarantine_name()
        if not name:
            self._append_log("حدد ملفاً من قائمة الحجر أولاً.")
            return
        ok, info = restore_quarantined(name)
        if ok:
            self._append_log(f"[RESTORE] {info}")
        else:
            self._append_log(f"[RESTORE FAIL] {info}")
        self._refresh_quarantine_list()

    def _delete_selected_quarantined(self):
        name = self._selected_quarantine_name()
        if not name:
            self._append_log("حدد ملفاً من قائمة الحجر أولاً.")
            return
        target = QUARANTINE_DIR / name
        if target.exists():
            try:
                target.unlink()
                manifest = load_manifest()
                manifest.pop(name, None)
                save_manifest(manifest)
                self._append_log(f"حُذف نهائياً: {name}")
            except OSError as exc:
                self._append_log(f"فشل الحذف: {exc}")
        self._refresh_quarantine_list()

    # ---------- معالجة الأحداث ----------
    def _poll_events(self):
        try:
            while True:
                item = self.event_queue.get_nowait()
                self._handle_event(item)
        except queue.Empty:
            pass
        self.after(150, self._poll_events)

    def _handle_event(self, item: dict):
        kind = item.get("type")

        if kind == "scan_start":
            self._append_log(f"بدء الفحص — {item['total']} ملف في {item['root']}")
            self.progress.set(0)
            self.progress_lbl.configure(text=f"0 / {item['total']}")

        elif kind == "progress":
            total = max(item["total"], 1)
            self.progress.set(item["done"] / total)
            self.progress_lbl.configure(text=f"{item['done']} / {item['total']}")
            self.card_rate_val.configure(text=f"{item['rate']:.0f}")

        elif kind == "scanned":
            self.scanned_count = item["scanned"]
            self.threats_count = item["threats"]
            self.card_scanned_val.configure(text=str(self.scanned_count))
            if self.show_safe_var.get():
                self._append_log(f"[SAFE] {item['file']}")

        elif kind == "threat":
            self.scanned_count = item["scanned"]
            self.threats_count = item["threats"]
            self.alert_flash_ticks = 40
            self.card_scanned_val.configure(text=str(self.scanned_count))
            self.card_threats_val.configure(text=str(self.threats_count))
            self.threats_list.append(item)
            sev_color = {"critical": "🔴", "high": "🟠", "medium": "🟡"}.get(item["severity"], "⚪")
            status = "تم العزل" if item["isolated"] else "لم يُعزل"
            self._append_log(
                f"[THREAT {item['severity'].upper()}] {item['file']} — {item['reason']} — {status}"
            )
            self.threats_box.insert(
                "end",
                f"{sev_color} [{item['severity'].upper()}] {item['file']}\n"
                f"    المسار: {item['path']}\n"
                f"    السبب: {item['reason']}\n"
                f"    الحالة: {status}\n"
                f"    {'─' * 60}\n",
            )
            self.threats_box.see("end")
            if item["isolated"]:
                self._refresh_quarantine_list()

        elif kind == "scan_finished":
            self.progress.set(1.0)
            self.progress_lbl.configure(text=f"{item['done']} / {item['total']}")
            self.card_status_val.configure(text="READY", text_color="#34D399")
            self.active_badge.configure(text="STANDBY", text_color="#94A3B8")
            self.sub_status_lbl.configure(text="جاهز للفحص", text_color="#64748B")
            self.stop_btn.configure(state="disabled")
            self._append_log(
                f"اكتمل الفحص — {item['done']} ملف، {self.threats_count} تهديد، "
                f"المدة: {item['elapsed']:.1f} ثانية"
            )

    # ---------- الرسوم المتحركة ----------
    def _animate_shield(self):
        self.anim_phase += 0.14
        self.pulse_canvas.delete("all")

        scanning = self.scan_thread and self.scan_thread.is_alive()
        if self.alert_flash_ticks > 0:
            self.alert_flash_ticks -= 1
            color = "#EF4444"
            wave = (math.sin(self.anim_phase * 2.4) + 1) * 0.5
        elif scanning:
            color = "#38BDF8"
            wave = (math.sin(self.anim_phase * 1.6) + 1) * 0.5
        else:
            color = "#10B981"
            wave = (math.sin(self.anim_phase * 0.7) + 1) * 0.5 * 0.5

        cx, cy = 19, 19
        outer_r = 7 + wave * 8
        self.pulse_canvas.create_oval(cx - outer_r, cy - outer_r, cx + outer_r, cy + outer_r,
                                      outline=color, width=2)
        self.pulse_canvas.create_oval(cx - 6, cy - 6, cx + 6, cy + 6, fill=color, outline="")
        self.after(50, self._animate_shield)

    def on_closing(self):
        self.engine.stop_flag.set()
        if self.scan_thread and self.scan_thread.is_alive():
            self.scan_thread.join(timeout=2)
        save_config(self.cfg)
        self.destroy()


if __name__ == "__main__":
    app = HilaShieldProApp()
    app.protocol("WM_DELETE_WINDOW", app.on_closing)
    app.mainloop()