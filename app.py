"""واجهة CyberShield AI العربية لمراقبة الأحداث الأمنية - Tkinter فقط."""
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path
from collections import Counter
from src.siem_monitor import load_events, detect_suspicious_activity, write_outputs

ROOT = Path(__file__).resolve().parent

# ألوان الهوية: أخضر زمردي مع لمسات ذهبية وخلفية عاجية.
BG = "#f4f7f2"
DARK = "#123b32"
DARK2 = "#1b5144"
GREEN = "#24765e"
GOLD = "#d5a642"
TEXT = "#20332d"
MUTED = "#687a70"
WHITE = "#ffffff"
BORDER = "#dce6dd"

class CyberShieldApp:
    def __init__(self, root):
        self.root = root
        root.title("CyberShield AI | نظام الدرع الذكي للأمن السيبراني")
        root.geometry("1180x760")
        root.minsize(900, 620)
        root.configure(bg=BG)
        self.input_path = ROOT / "data" / "sample_auth_logs.csv"
        self.events, self.alerts = [], []
        self._style()
        self._build()
        self.analyze()

    def _style(self):
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview", rowheight=34, font=("Segoe UI", 10), background=WHITE,
                    fieldbackground=WHITE, foreground=TEXT, borderwidth=0)
        s.configure("Treeview.Heading", font=("Segoe UI", 10, "bold"),
                    background="#e7efe8", foreground=DARK, padding=9)
        s.map("Treeview", background=[("selected", "#d8eadf")], foreground=[("selected", DARK)])
        s.configure("TButton", font=("Segoe UI", 10, "bold"), padding=(12, 9),
                    background=GREEN, foreground=WHITE, borderwidth=0)
        s.map("TButton", background=[("active", DARK2), ("pressed", DARK)])
        s.configure("TLabel", background=BG, foreground=TEXT, font=("Segoe UI", 10))
        s.configure("TEntry", padding=6, font=("Segoe UI", 10))

    def _build(self):
        header = tk.Frame(self.root, bg=DARK, height=112)
        header.pack(fill="x")
        header.pack_propagate(False)
        tk.Label(header, text="🛡  CyberShield AI | الدرع الذكي", bg=DARK, fg=WHITE,
                 font=("Segoe UI", 23, "bold"), anchor="e").pack(fill="x", padx=26, pady=(15, 0))
        tk.Label(header, text="نظام تعليمي لتحليل الأحداث الأمنية واكتشاف الأنشطة المشبوهة",
                 bg=DARK, fg="#d4e6d9", font=("Segoe UI", 11), anchor="e").pack(fill="x", padx=30, pady=(4, 13))

        toolbar = tk.Frame(self.root, bg=BG)
        toolbar.pack(fill="x", padx=22, pady=(16, 10))
        ttk.Button(toolbar, text="📂  اختيار ملف السجلات", command=self.choose_file).pack(side="right", padx=(7, 0))
        ttk.Button(toolbar, text="▶  تحليل البيانات", command=self.analyze).pack(side="right", padx=7)
        ttk.Button(toolbar, text="💾  تصدير التقارير", command=self.export).pack(side="right", padx=7)
        self.file_label = tk.Label(toolbar, text=f"الملف الحالي: {self.input_path.name}",
                                   bg=BG, fg=MUTED, font=("Segoe UI", 9), anchor="e")
        self.file_label.pack(side="right", padx=12, fill="x", expand=True)

        settings = tk.Frame(self.root, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)
        settings.pack(fill="x", padx=22, pady=(0, 10))
        tk.Label(settings, text="إعدادات التحليل", bg=WHITE, fg=DARK,
                 font=("Segoe UI", 11, "bold")).pack(side="right", padx=(18, 8), pady=12)
        tk.Label(settings, text="عدد محاولات الدخول الفاشلة قبل التنبيه:", bg=WHITE,
                 fg=TEXT, font=("Segoe UI", 9)).pack(side="right", padx=5)
        self.threshold = tk.StringVar(value="5")
        ttk.Entry(settings, textvariable=self.threshold, width=5, justify="center").pack(side="right", padx=5)
        tk.Label(settings, text="الفترة الزمنية (بالدقائق):", bg=WHITE,
                 fg=TEXT, font=("Segoe UI", 9)).pack(side="right", padx=(18, 5))
        self.window = tk.StringVar(value="10")
        ttk.Entry(settings, textvariable=self.window, width=5, justify="center").pack(side="right", padx=5)

        cards = tk.Frame(self.root, bg=BG)
        cards.pack(fill="x", padx=18, pady=10)
        self.metrics = {}
        metric_items = [
            ("events", "الأحداث التي تم فحصها", GREEN),
            ("alerts", "إجمالي التنبيهات", DARK2),
            ("critical", "حرج جدًا", "#a83245"),
            ("high", "مرتفع", "#bd6a25"),
            ("medium", "متوسط", "#a17a1d"),
        ]
        for key, label, accent in metric_items:
            card = tk.Frame(cards, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)
            card.pack(side="right", fill="both", expand=True, padx=4)
            tk.Frame(card, bg=accent, height=4).pack(fill="x")
            tk.Label(card, text=label, bg=WHITE, fg=MUTED,
                     font=("Segoe UI", 9, "bold")).pack(pady=(10, 2))
            val = tk.Label(card, text="0", bg=WHITE, fg=accent,
                           font=("Segoe UI", 24, "bold"))
            val.pack(pady=(0, 10))
            self.metrics[key] = val

        panel = tk.Frame(self.root, bg=WHITE, highlightbackground=BORDER, highlightthickness=1)
        panel.pack(fill="both", expand=True, padx=22, pady=(3, 10))
        titlebar = tk.Frame(panel, bg=WHITE)
        titlebar.pack(fill="x", padx=15, pady=(12, 5))
        tk.Label(titlebar, text="نتائج اكتشاف الأنشطة المشبوهة", bg=WHITE, fg=DARK,
                 font=("Segoe UI", 13, "bold"), anchor="e").pack(side="right")
        tk.Label(titlebar, text="تفاصيل التنبيهات الأمنية", bg=WHITE, fg=MUTED,
                 font=("Segoe UI", 9), anchor="w").pack(side="left")

        cols = ("evidence", "ip", "user", "time", "rule", "risk", "severity")
        self.table = ttk.Treeview(panel, columns=cols, show="headings")
        headings = [
            ("severity", "مستوى الخطورة", 105), ("risk", "درجة المخاطر", 85),
            ("rule", "قاعدة الكشف", 190), ("time", "التاريخ والوقت", 145),
            ("user", "اسم المستخدم", 105), ("ip", "عنوان المصدر", 120),
            ("evidence", "سبب التنبيه / الدليل", 310),
        ]
        for col, title, width in headings:
            self.table.heading(col, text=title)
            self.table.column(col, width=width, minwidth=65, anchor="center")
        self.table.pack(fill="both", expand=True, padx=12, pady=(3, 12))
        self.table.tag_configure("CRITICAL", foreground="#a83245")
        self.table.tag_configure("HIGH", foreground="#bd6a25")
        self.table.tag_configure("MEDIUM", foreground="#8b6b19")
        self.table.tag_configure("INFO", foreground=GREEN)

        footer = tk.Frame(self.root, bg=DARK)
        footer.pack(fill="x", side="bottom")
        tk.Label(footer, text="إعداد الطالبتين: شذى البتول وعبير العلوي  |  مشروع تعليمي — يجب التحقق البشري من التنبيهات",
                 bg=DARK, fg="#e1eee5", font=("Segoe UI", 9), anchor="center").pack(fill="x", padx=8, pady=8)

    def choose_file(self):
        path = filedialog.askopenfilename(title="اختاري ملف سجلات الدخول",
            filetypes=[("ملفات CSV", "*.csv"), ("كل الملفات", "*.*")])
        if path:
            self.input_path = Path(path)
            self.file_label.config(text=f"الملف الحالي: {self.input_path.name}")
            self.analyze()

    def analyze(self):
        try:
            threshold, window = int(self.threshold.get()), int(self.window.get())
            self.events = load_events(self.input_path)
            self.alerts = detect_suspicious_activity(self.events,
                failed_login_threshold=threshold, window_minutes=window)
            counts = Counter(a.severity for a in self.alerts)
            for key, value in [("events", len(self.events)), ("alerts", len(self.alerts)),
                ("critical", counts["CRITICAL"]), ("high", counts["HIGH"]),
                ("medium", counts["MEDIUM"])]:
                self.metrics[key].config(text=str(value))
            self.table.delete(*self.table.get_children())
            if self.alerts:
                for a in self.alerts:
                    severity_ar = {"CRITICAL": "حرج جدًا", "HIGH": "مرتفع", "MEDIUM": "متوسط"}.get(a.severity, a.severity)
                    self.table.insert("", "end", values=(a.evidence, a.source_ip, a.username,
                        a.timestamp, f"{a.rule_id} — {a.rule_name}", a.risk_score, severity_ar), tags=(a.severity,))
            else:
                self.table.insert("", "end", values=("لم يتم العثور على نشاط يطابق قواعد الكشف", "", "", "", "لا توجد تنبيهات", "0", "معلومات"), tags=("INFO",))
        except (OSError, ValueError) as exc:
            messagebox.showerror("تعذّر إكمال التحليل", str(exc))

    def export(self):
        if not self.events and not self.alerts:
            messagebox.showwarning("لا توجد بيانات", "شغّلي التحليل أولًا ثم حاولي تصدير التقارير.")
            return
        folder = filedialog.askdirectory(title="اختاري مجلد حفظ التقارير")
        if folder:
            try:
                write_outputs(self.events, self.alerts, Path(folder))
                messagebox.showinfo("تم حفظ التقارير", f"تم إنشاء الملفات التالية:\nalerts.csv\nalerts.json\nincident_report.txt\n\nمجلد الحفظ:\n{folder}")
            except OSError as exc:
                messagebox.showerror("خطأ أثناء التصدير", str(exc))

def main():
    root = tk.Tk()
    CyberShieldApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()
