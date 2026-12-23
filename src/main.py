"""
مختبر خليفة الأمني (Khalifa Security Lab)
أداة تعليمية لفحص وتقييم الأمان: منافذ، رؤوس HTTP، شهادات TLS، DNS، مسارات حساسة.
لا تحتوي على أي كود استغلال (exploit) أو تنفيذ هجمات فعلية - فحص وتقييم فقط.
تصميم: خليفة الحمادي
"""
import hashlib
import hmac
import os
import random
import re
import socket
import sqlite3
import ssl
import string
import time
import urllib.error
import urllib.request
from datetime import datetime

import flet as ft

APP_NAME = "مختبر خليفة الأمني"
DESIGNER = "خليفة الحمادي"
ITERATIONS = 200_000
MAX_ATTEMPTS = 5
LOCK_SECONDS = 60
DB_PATH = os.path.join(os.getenv("FLET_APP_STORAGE_DATA", "."), "khalifa_lab.db")

GREEN = "#00ff66"
GREEN_DIM = "#0a3d1f"
BG = "#000000"
PANEL = "#060b06"
DANGER = "#ff3b3b"
WARN = "#ffb300"
OK = "#00ff66"

COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
    27017: "MongoDB",
}

SENSITIVE_PATHS = [
    "/.env", "/.git/config", "/.git/HEAD", "/wp-login.php", "/admin",
    "/.well-known/security.txt", "/phpinfo.php", "/backup.zip",
    "/.htaccess", "/config.php.bak", "/server-status", "/.DS_Store",
]


# ==================== قاعدة البيانات ====================
def db():
    con = sqlite3.connect(DB_PATH)
    con.execute("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, salt BLOB NOT NULL, hash BLOB NOT NULL,
        created REAL NOT NULL, failed INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)""")
    con.execute("""CREATE TABLE IF NOT EXISTS consents(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, target TEXT,
        accepted_at REAL NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS scans(
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT, tool TEXT,
        target TEXT, summary TEXT, report TEXT, risk TEXT, created_at REAL NOT NULL)""")
    return con


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def password_ok(pw):
    return len(pw) >= 8 and re.search(r"[A-Za-z]", pw) and re.search(r"\d", pw)


def create_user(username, password):
    import secrets
    salt = secrets.token_bytes(16)
    try:
        with db() as con:
            con.execute("INSERT INTO users(username, salt, hash, created) VALUES(?,?,?,?)",
                        (username.lower(), salt, hash_password(password, salt), time.time()))
        return True
    except sqlite3.IntegrityError:
        return False


def authenticate(username, password):
    username = username.lower()
    with db() as con:
        row = con.execute("SELECT salt, hash, failed, locked_until FROM users WHERE username=?",
                          (username,)).fetchone()
        if row is None:
            hash_password(password, b"0" * 16)
            return "bad", None
        salt, stored, failed, locked_until = row
        now = time.time()
        if locked_until > now:
            return "locked", int(locked_until - now) + 1
        if hmac.compare_digest(stored, hash_password(password, salt)):
            con.execute("UPDATE users SET failed=0, locked_until=0 WHERE username=?", (username,))
            return "ok", None
        failed += 1
        if failed >= MAX_ATTEMPTS:
            con.execute("UPDATE users SET failed=0, locked_until=? WHERE username=?",
                        (now + LOCK_SECONDS, username))
            return "locked", LOCK_SECONDS
        con.execute("UPDATE users SET failed=? WHERE username=?", (failed, username))
        return "bad", MAX_ATTEMPTS - failed


def save_consent(username, target):
    with db() as con:
        con.execute("INSERT INTO consents(username, target, accepted_at) VALUES(?,?,?)",
                    (username, target, time.time()))


def save_scan(username, tool, target, summary, report, risk):
    with db() as con:
        con.execute("""INSERT INTO scans(username, tool, target, summary, report, risk, created_at)
                      VALUES(?,?,?,?,?,?,?)""",
                    (username, tool, target, summary, report, risk, time.time()))


def list_scans(username):
    with db() as con:
        return con.execute("""SELECT tool, target, summary, risk, created_at, report FROM scans
                              WHERE username=? ORDER BY created_at DESC LIMIT 100""",
                           (username,)).fetchall()


# ==================== أدوات الفحص (استطلاع وتقييم فقط) ====================
def normalize_host(target):
    t = target.strip()
    t = re.sub(r"^https?://", "", t)
    t = t.split("/")[0].split(":")[0]
    return t


def scan_ports(host, ports=None, timeout=0.6):
    ports = ports or sorted(COMMON_PORTS)
    results = []
    for p in ports:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            code = s.connect_ex((host, p))
            open_ = (code == 0)
        except socket.error:
            open_ = False
        finally:
            s.close()
        if open_:
            results.append({"port": p, "service": COMMON_PORTS.get(p, "غير معروف")})
    return results


def risk_for_port(p):
    high = {21, 23, 445, 3389, 3306, 5432, 6379, 27017}
    return "عالٍ" if p in high else ("متوسط" if p in (22, 25, 3306) else "منخفض")


def scan_headers(url):
    if not url.startswith("http"):
        url = "http://" + url
    req = urllib.request.Request(url, headers={"User-Agent": "KhalifaLab/1.0"})
    findings = []
    headers = {}
    try:
        with urllib.request.urlopen(req, timeout=6) as resp:
            headers = {k: v for k, v in resp.getheaders()}
    except urllib.error.HTTPError as e:
        headers = {k: v for k, v in e.headers.items()} if e.headers else {}
    except Exception as e:
        return {"error": str(e)}, []

    checks = [
        ("Strict-Transport-Security", "عدم تفعيل HSTS يسمح بهجمات تخفيض الاتصال إلى HTTP", "عالٍ"),
        ("Content-Security-Policy", "غياب CSP يزيد خطر هجمات XSS", "عالٍ"),
        ("X-Frame-Options", "غياب الحماية من هجمات Clickjacking", "متوسط"),
        ("X-Content-Type-Options", "قد يسمح بتخمين نوع المحتوى (MIME sniffing)", "منخفض"),
        ("Referrer-Policy", "قد يُسرّب الرابط الكامل إلى مواقع أخرى", "منخفض"),
    ]
    for name, desc, risk in checks:
        if name not in headers:
            findings.append({"item": f"رأس مفقود: {name}", "desc": desc, "risk": risk})
    server = headers.get("Server")
    if server:
        findings.append({"item": f"كشف معلومات الخادم: {server}",
                         "desc": "يساعد المهاجم على معرفة نسخة البرنامج المستهدف", "risk": "منخفض"})
    cookies = headers.get("Set-Cookie", "")
    if cookies and "Secure" not in cookies:
        findings.append({"item": "كوكيز بدون علامة Secure",
                         "desc": "يمكن إرسال الكوكيز عبر اتصال غير مشفر", "risk": "متوسط"})
    if cookies and "HttpOnly" not in cookies:
        findings.append({"item": "كوكيز بدون علامة HttpOnly",
                         "desc": "يمكن لجافاسكريبت قراءة الكوكيز، ما يزيد خطر XSS", "risk": "متوسط"})
    return headers, findings


def scan_tls(host, port=443):
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
    except Exception as e:
        return {"error": str(e)}, []

    findings = []
    not_after = cert.get("notAfter")
    days_left = None
    if not_after:
        try:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.utcnow()).days
            if days_left < 0:
                findings.append({"item": "الشهادة منتهية الصلاحية", "desc": f"انتهت منذ {-days_left} يوماً", "risk": "عالٍ"})
            elif days_left < 15:
                findings.append({"item": "الشهادة قاربت على الانتهاء", "desc": f"متبقٍ {days_left} يوماً", "risk": "متوسط"})
        except ValueError:
            pass
    weak_ciphers = ("RC4", "DES", "MD5", "NULL", "EXPORT")
    if cipher and any(w in cipher[0] for w in weak_ciphers):
        findings.append({"item": f"خوارزمية تشفير ضعيفة: {cipher[0]}",
                         "desc": "يمكن كسرها بسهولة نسبية", "risk": "عالٍ"})
    info = {"issuer": cert.get("issuer"), "subject": cert.get("subject"),
           "not_after": not_after, "days_left": days_left, "cipher": cipher}
    return info, findings


def scan_dns(host):
    info = {}
    try:
        info["ip"] = socket.gethostbyname(host)
    except socket.gaierror as e:
        return {"error": str(e)}
    try:
        name, aliases, ips = socket.gethostbyname_ex(host)
        info["aliases"] = aliases
        info["all_ips"] = ips
    except socket.gaierror:
        pass
    return info


def scan_sensitive_paths(url):
    if not url.startswith("http"):
        url = "http://" + url
    results = []
    for path in SENSITIVE_PATHS:
        full = url.rstrip("/") + path
        req = urllib.request.Request(full, method="HEAD", headers={"User-Agent": "KhalifaLab/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=4) as resp:
                code = resp.status
        except urllib.error.HTTPError as e:
            code = e.code
        except Exception:
            code = None
        if code is not None and code < 400:
            risk = "عالٍ" if path in (".env", "/.git/config", "/.git/HEAD", "/backup.zip") else "متوسط"
            results.append({"path": path, "status": code, "risk": risk})
    return results


# ==================== الواجهة ====================
def main(page: ft.Page):
    page.title = APP_NAME
    page.theme_mode = ft.ThemeMode.DARK
    page.bgcolor = BG
    page.padding = 0
    page.scroll = ft.ScrollMode.AUTO
    page.fonts = {}
    session = {"user": None, "consented_targets": set()}

    def mono(text, size=14, color=GREEN, weight=None, align=ft.TextAlign.RIGHT):
        return ft.Text(text, size=size, color=color, font_family="monospace",
                       weight=weight, text_align=align, rtl=True)

    def body(*controls, scroll=True):
        page.clean()
        col = ft.Column(list(controls), spacing=14, horizontal_alignment=ft.CrossAxisAlignment.STRETCH,
                        scroll=ft.ScrollMode.AUTO if scroll else None)
        page.add(ft.Container(col, bgcolor=BG, padding=20, expand=True))
        page.update()

    def field(label, password=False, **kw):
        return ft.TextField(label=label, password=password, can_reveal_password=password,
                            color=GREEN, label_style=ft.TextStyle(color="#4caf7d"),
                            border_color=GREEN_DIM, focused_border_color=GREEN,
                            cursor_color=GREEN, bgcolor=PANEL,
                            text_align=ft.TextAlign.RIGHT, **kw)

    def panel(*controls):
        return ft.Container(ft.Column(list(controls), spacing=10), bgcolor=PANEL,
                            border=ft.border.all(1, GREEN_DIM), border_radius=10, padding=16)

    def header(title):
        return ft.Column([
            ft.Row([ft.Icon(ft.Icons.LOCK, color=GREEN, size=40)], alignment=ft.MainAxisAlignment.CENTER),
            mono(title, 22, GREEN, ft.FontWeight.BOLD, ft.TextAlign.CENTER),
            mono(f"تصميم: {DESIGNER}", 12, "#4caf7d", align=ft.TextAlign.CENTER),
        ], horizontal_alignment=ft.CrossAxisAlignment.CENTER)

    # ---------- شاشة المطر الرقمي (البداية) ----------
    def splash():
        page.clean()
        chars = string.ascii_uppercase + "01"
        cols = 10
        texts = [ft.Text("", font_family="monospace", color=GREEN, size=16) for _ in range(cols)]
        rows = ft.Row([ft.Column([t], alignment=ft.MainAxisAlignment.START) for t in texts],
                      alignment=ft.MainAxisAlignment.SPACE_EVENLY)
        title_txt = mono(APP_NAME, 24, GREEN, ft.FontWeight.BOLD, ft.TextAlign.CENTER)
        sub_txt = mono(f"تصميم: {DESIGNER}", 13, "#4caf7d", align=ft.TextAlign.CENTER)
        page.add(ft.Container(ft.Column([rows, ft.Container(height=30), title_txt, sub_txt],
                                        horizontal_alignment=ft.CrossAxisAlignment.CENTER),
                              bgcolor=BG, padding=24, expand=True,
                              alignment=getattr(getattr(ft, "alignment", None), "center", None)
                              or ft.Alignment(0, 0)))
        page.update()

        async def animate():
            for _ in range(18):
                for t in texts:
                    t.value = "\n".join(random.choice(chars) for _ in range(8))
                page.update()
                import asyncio
                await asyncio.sleep(0.12)
            login_screen()

        page.run_task(animate)

    # ---------- تسجيل الدخول ----------
    def login_screen(note="", good=False):
        user = field("اسم المستخدم", autofocus=True)
        pw = field("كلمة المرور", True)
        msg = mono(note, 12, OK if good else DANGER, align=ft.TextAlign.CENTER)

        async def submit(e):
            u = (user.value or "").strip()
            if not u or not pw.value:
                msg.value = "يرجى ملء جميع الحقول"
            else:
                status, val = authenticate(u, pw.value)
                if status == "ok":
                    session["user"] = u.lower()
                    return consent_gate()
                if status == "locked":
                    msg.value = f"الحساب مقفل مؤقتاً. حاول بعد {val} ثانية"
                elif val is None:
                    msg.value = "بيانات الدخول غير صحيحة"
                else:
                    msg.value = f"بيانات غير صحيحة. المحاولات المتبقية: {val}"
            pw.value = ""
            page.update()

        body(header("تسجيل الدخول"), panel(user, pw, msg,
             ft.ElevatedButton("دخول", on_click=submit, color=BG, bgcolor=GREEN,
                               style=ft.ButtonStyle(text_style=ft.TextStyle(weight=ft.FontWeight.BOLD))),
             ft.TextButton("ليس لديك حساب؟ أنشئ واحداً", on_click=lambda e: register_screen(),
                          style=ft.ButtonStyle(color=GREEN))))

    def register_screen():
        user = field("اسم المستخدم (حروف إنجليزية وأرقام)", autofocus=True)
        pw = field("كلمة المرور", True)
        pw2 = field("تأكيد كلمة المرور", True)
        msg = mono("", 12, DANGER, align=ft.TextAlign.CENTER)

        async def submit(e):
            u, p, p2 = (user.value or "").strip(), pw.value or "", pw2.value or ""
            if not (u and p and p2):
                msg.value = "يرجى ملء جميع الحقول"
            elif not re.fullmatch(r"\w{3,20}", u, re.ASCII):
                msg.value = "اسم المستخدم: 3-20 حرفاً (حروف إنجليزية وأرقام و _)"
            elif not password_ok(p):
                msg.value = "كلمة المرور ضعيفة (8 أحرف على الأقل مع أرقام وحروف)"
            elif p != p2:
                msg.value = "كلمتا المرور غير متطابقتين"
            elif not create_user(u, p):
                msg.value = "اسم المستخدم مستخدم مسبقاً"
            else:
                return login_screen("تم إنشاء الحساب، سجّل الدخول الآن", good=True)
            page.update()

        body(header("إنشاء حساب"), panel(user, pw, pw2, msg,
             ft.ElevatedButton("إنشاء حساب", on_click=submit, color=BG, bgcolor=GREEN),
             ft.TextButton("لديك حساب؟ سجّل الدخول", on_click=lambda e: login_screen(),
                          style=ft.ButtonStyle(color=GREEN))))

    # ---------- بوابة الإقرار القانوني ----------
    def consent_gate():
        agree = ft.Checkbox(label="أقرّ بأنني أملك هذا النظام أو لديّ إذن كتابي صريح لفحصه، "
                                 "وأتحمّل كامل المسؤولية القانونية عن استخدامي لهذه الأداة.",
                           label_style=ft.TextStyle(color=GREEN, size=12), check_color=BG, active_color=GREEN)
        confirm = field("اكتب كلمة (أوافق) للمتابعة")
        msg = mono("", 12, DANGER, align=ft.TextAlign.CENTER)

        def submit(e):
            if not agree.value:
                msg.value = "يجب الموافقة على الإقرار أولاً"
            elif (confirm.value or "").strip() != "أوافق":
                msg.value = "اكتب كلمة (أوافق) بالضبط للمتابعة"
            else:
                return dashboard()
            page.update()

        body(header("إقرار الاستخدام المسؤول"),
            panel(mono("هذه الأداة للأغراض التعليمية ولفحص الأنظمة التي تملكها أو "
                     "لديك إذن كتابي صريح لفحصها فقط. لا تستخدمها ضد أي نظام لا تملكه.",
                     13, "#4caf7d"),
                 agree, confirm, msg,
                 ft.ElevatedButton("متابعة", on_click=submit, color=BG, bgcolor=GREEN)))

    # ---------- لوحة التحكم ----------
    def dashboard():
        tools = [
            ("فحص المنافذ المفتوحة", ft.Icons.LAN, tool_ports),
            ("فحص رؤوس أمان HTTP", ft.Icons.HTTP, tool_headers),
            ("فحص شهادة TLS/SSL", ft.Icons.VERIFIED_USER, tool_tls),
            ("فحص DNS", ft.Icons.DNS, tool_dns),
            ("فحص مسارات حساسة", ft.Icons.FOLDER_OPEN, tool_paths),
            ("سجل التقارير", ft.Icons.HISTORY, reports_screen),
        ]
        buttons = [ft.ElevatedButton(name, icon=icon, on_click=lambda e, f=fn: f(),
                                     color=GREEN, bgcolor=PANEL, width=1000,
                                     style=ft.ButtonStyle(side=ft.BorderSide(1, GREEN_DIM)))
                  for name, icon, fn in tools]
        body(header("لوحة التحكم"),
            mono(f"المستخدم: {session['user']}", 12, "#4caf7d", align=ft.TextAlign.CENTER),
            *buttons,
            ft.TextButton("تسجيل الخروج", on_click=lambda e: (session.update(user=None), login_screen()),
                         style=ft.ButtonStyle(color=DANGER)))

    def target_input_screen(title, on_run):
        target = field("الهدف (IP أو نطاق، مثال: 127.0.0.1)", autofocus=True)
        status = mono("", 12, "#4caf7d", align=ft.TextAlign.CENTER)
        progress = ft.ProgressRing(color=GREEN, visible=False, width=24, height=24)

        async def run(e):
            t = normalize_host(target.value or "")
            if not t:
                status.value = "أدخل هدفاً صالحاً"
                page.update()
                return
            if t not in session["consented_targets"]:
                save_consent(session["user"], t)
                session["consented_targets"].add(t)
            progress.visible = True
            status.value = "جارٍ الفحص..."
            page.update()
            await on_run(t, status, progress)

        body(header(title),
            panel(target, status, progress,
                 ft.ElevatedButton("ابدأ الفحص", on_click=run, color=BG, bgcolor=GREEN)),
            ft.TextButton("رجوع", on_click=lambda e: dashboard(), style=ft.ButtonStyle(color=GREEN)))

    def show_report(tool, target, summary, lines, risk_overall):
        text = "\n".join(lines)
        save_scan(session["user"], tool, target, summary, text, risk_overall)
        risk_color = {"عالٍ": DANGER, "متوسط": WARN, "منخفض": OK, "لا توجد ملاحظات": OK}.get(risk_overall, GREEN)
        report_box = ft.TextField(value=text, multiline=True, read_only=True, min_lines=10, max_lines=20,
                                  color=GREEN, bgcolor=PANEL, border_color=GREEN_DIM, text_align=ft.TextAlign.RIGHT)
        body(header(tool),
            panel(mono(f"الهدف: {target}", 13, "#4caf7d"),
                 mono(f"التقييم العام: {risk_overall}", 14, risk_color, ft.FontWeight.BOLD),
                 mono(summary, 13, GREEN), report_box,
                 ft.ElevatedButton("نسخ التقرير", icon=ft.Icons.COPY,
                                  on_click=lambda e: page.set_clipboard(text),
                                  color=BG, bgcolor=GREEN)),
            ft.TextButton("رجوع للوحة التحكم", on_click=lambda e: dashboard(), style=ft.ButtonStyle(color=GREEN)))

    # ----- أداة فحص المنافذ -----
    def tool_ports():
        async def run(t, status, progress):
            import asyncio
            results = await asyncio.to_thread(scan_ports, t)
            progress.visible = False
            if not results:
                show_report("فحص المنافذ", t, "لم يُعثر على منافذ مفتوحة من القائمة الشائعة.",
                           ["لا توجد منافذ مفتوحة من بين المنافذ الشائعة المفحوصة."], "لا توجد ملاحظات")
                return
            lines = [f"[منفذ {r['port']}] مفتوح - الخدمة المتوقعة: {r['service']} - "
                    f"الخطورة: {risk_for_port(r['port'])}" for r in results]
            overall = "عالٍ" if any(risk_for_port(r["port"]) == "عالٍ" for r in results) else "متوسط"
            show_report("فحص المنافذ", t, f"تم العثور على {len(results)} منفذ مفتوح.", lines, overall)

        target_input_screen("فحص المنافذ المفتوحة", run)

    # ----- أداة فحص رؤوس HTTP -----
    def tool_headers():
        async def run(t, status, progress):
            import asyncio
            headers, findings = await asyncio.to_thread(scan_headers, t)
            progress.visible = False
            if isinstance(headers, dict) and headers.get("error"):
                show_report("فحص رؤوس HTTP", t, "تعذر الاتصال بالهدف.", [f"خطأ: {headers['error']}"], "غير محدد")
                return
            if not findings:
                show_report("فحص رؤوس HTTP", t, "لم تُلاحظ مشكلات في رؤوس الأمان.",
                           ["جميع رؤوس الأمان الأساسية موجودة."], "لا توجد ملاحظات")
                return
            lines = [f"[{f['risk']}] {f['item']} — {f['desc']}" for f in findings]
            overall = "عالٍ" if any(f["risk"] == "عالٍ" for f in findings) else "متوسط"
            show_report("فحص رؤوس HTTP", t, f"تم رصد {len(findings)} ملاحظة أمنية.", lines, overall)

        target_input_screen("فحص رؤوس أمان HTTP", run)

    # ----- أداة فحص TLS -----
    def tool_tls():
        async def run(t, status, progress):
            import asyncio
            info, findings = await asyncio.to_thread(scan_tls, t)
            progress.visible = False
            if info.get("error"):
                show_report("فحص شهادة TLS", t, "تعذر الاتصال الآمن بالهدف (قد لا يدعم HTTPS).",
                           [f"خطأ: {info['error']}"], "غير محدد")
                return
            lines = [f"الجهة المصدرة: {info.get('issuer')}",
                    f"تنتهي في: {info.get('not_after')} (متبقٍ {info.get('days_left')} يوماً)",
                    f"خوارزمية التشفير: {info.get('cipher')}"]
            lines += [f"[{f['risk']}] {f['item']} — {f['desc']}" for f in findings]
            overall = "عالٍ" if any(f["risk"] == "عالٍ" for f in findings) else \
                     ("متوسط" if findings else "لا توجد ملاحظات")
            show_report("فحص شهادة TLS", t, f"تم تحليل الشهادة، {len(findings)} ملاحظة.", lines, overall)

        target_input_screen("فحص شهادة TLS/SSL", run)

    # ----- أداة فحص DNS -----
    def tool_dns():
        async def run(t, status, progress):
            import asyncio
            info = await asyncio.to_thread(scan_dns, t)
            progress.visible = False
            if info.get("error"):
                show_report("فحص DNS", t, "تعذر تحليل اسم النطاق.", [f"خطأ: {info['error']}"], "غير محدد")
                return
            lines = [f"العنوان الأساسي: {info.get('ip')}"]
            if info.get("all_ips"):
                lines.append(f"كل العناوين: {', '.join(info['all_ips'])}")
            if info.get("aliases"):
                lines.append(f"أسماء بديلة: {', '.join(info['aliases'])}")
            show_report("فحص DNS", t, "تم استخراج معلومات DNS العامة.", lines, "لا توجد ملاحظات")

        target_input_screen("فحص DNS", run)

    # ----- أداة فحص المسارات الحساسة -----
    def tool_paths():
        async def run(t, status, progress):
            import asyncio
            results = await asyncio.to_thread(scan_sensitive_paths, t)
            progress.visible = False
            if not results:
                show_report("فحص المسارات الحساسة", t, "لم تُعثر على مسارات حساسة مكشوفة.",
                           ["كل المسارات المفحوصة من القائمة الشائعة غير متاحة."], "لا توجد ملاحظات")
                return
            lines = [f"[{r['risk']}] {r['path']} متاح (رمز الاستجابة {r['status']})" for r in results]
            overall = "عالٍ" if any(r["risk"] == "عالٍ" for r in results) else "متوسط"
            show_report("فحص المسارات الحساسة", t, f"تم العثور على {len(results)} مسار مكشوف.", lines, overall)

        target_input_screen("فحص مسارات حساسة مكشوفة", run)

    # ----- سجل التقارير -----
    def reports_screen():
        rows = list_scans(session["user"])
        if not rows:
            items = [mono("لا توجد تقارير محفوظة بعد.", 13, "#4caf7d", align=ft.TextAlign.CENTER)]
        else:
            items = []
            for tool, target, summary, risk, created_at, report in rows:
                when = datetime.fromtimestamp(created_at).strftime("%Y-%m-%d %H:%M")
                risk_color = {"عالٍ": DANGER, "متوسط": WARN, "منخفض": OK}.get(risk, "#4caf7d")
                items.append(panel(
                    mono(f"{tool} — {target}", 14, GREEN, ft.FontWeight.BOLD),
                    mono(f"{when} | التقييم: {risk}", 12, risk_color),
                    mono(summary, 12, "#4caf7d"),
                ))
        body(header("سجل التقارير"), *items,
            ft.TextButton("رجوع للوحة التحكم", on_click=lambda e: dashboard(), style=ft.ButtonStyle(color=GREEN)))

    splash()


(getattr(ft, "run", None) or ft.app)(main)
