import sys
import os
import time
import queue
import threading
import asyncio
from datetime import datetime
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from scanner import (
    PortScannerEngine,
    SCAN_PROFILES,
    SCAN_TECHNIQUES,
    TOP_20_PORTS,
    TOP_100_PORTS,
    WEB_PORTS,
    DB_PORTS,
    ADMIN_PORTS,
    UDP_COMMON_PORTS
)
from excel_reporter import generate_excel_report
from license_manager import LicenseManager, LICENSE_FILENAME

def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))

def get_resource_path(relative_path: str) -> str:
    """Get absolute path to resource, works for dev and for PyInstaller"""
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(get_base_dir(), relative_path)

# Comprehensive Port Catalog (TCP & UDP)
PORT_CATALOG = [
    # (Port, Short Name, Description, Categories, Protocol)
    (80, "HTTP", "웹 기본 (HTTP)", ["top20", "top100", "web"], "TCP"),
    (443, "HTTPS", "보안 웹 (HTTPS)", ["top20", "top100", "web"], "TCP"),
    (8080, "Tomcat", "톰캣/프록시 (8080)", ["top20", "top100", "web"], "TCP"),
    (8443, "HTTPS-Alt", "대체 보안웹 (8443)", ["top20", "top100", "web"], "TCP"),
    (8000, "HTTP-Dev", "개발/대체웹 (8000)", ["top100", "web"], "TCP"),
    (8888, "HTTP-Alt", "주피터/대체웹 (8888)", ["top100", "web"], "TCP"),
    (9000, "Sonar/PHP", "소나큐브/PHP (9000)", ["top100", "web"], "TCP"),
    (9090, "Prometheus", "프로메테우스 (9090)", ["top100", "web"], "TCP"),
    (22, "SSH", "원격 보안셸 (SSH)", ["top20", "top100", "admin"], "TCP"),
    (3389, "RDP", "원격 데스크톱 (RDP)", ["top20", "top100", "admin"], "TCP"),
    (21, "FTP", "파일 전송 (FTP)", ["top20", "top100", "admin"], "TCP"),
    (23, "Telnet", "원격 터미널 (Telnet)", ["top20", "top100", "admin"], "TCP"),
    (5900, "VNC", "원격 화면제어 (VNC)", ["top100", "admin"], "TCP"),
    (135, "MS-RPC", "윈도우 RPC (135)", ["top20", "top100", "admin"], "TCP"),
    (139, "NetBIOS", "윈도우 공유 (NetBIOS)", ["top20", "top100"], "TCP"),
    (445, "SMB", "파일/AD공유 (SMB)", ["top20", "top100", "admin"], "TCP"),
    (2049, "NFS", "네트워크 파일 (NFS)", ["top100"], "TCP"),
    (3306, "MySQL", "MySQL / MariaDB", ["top20", "top100", "db"], "TCP"),
    (1433, "MS-SQL", "SQL Server (MSSQL)", ["top20", "top100", "db"], "TCP"),
    (5432, "PostgreSQL", "포스트그레스 (PG)", ["top20", "top100", "db"], "TCP"),
    (1521, "Oracle", "오라클 DB (1521)", ["top20", "top100", "db"], "TCP"),
    (6379, "Redis", "인메모리 DB (Redis)", ["top20", "top100", "db"], "TCP"),
    (27017, "MongoDB", "NoSQL (몽고DB)", ["top100", "db"], "TCP"),
    (9200, "Elastic", "엘라스틱서치 (9200)", ["top100", "db"], "TCP"),
    (25, "SMTP", "메일 발송 (SMTP)", ["top20", "top100"], "TCP"),
    (53, "DNS", "도메인 네임 (DNS)", ["top20", "top100", "udp"], "BOTH"),
    (110, "POP3", "메일 수신 (POP3)", ["top20", "top100"], "TCP"),
    (143, "IMAP", "메일 수신 (IMAP)", ["top20", "top100"], "TCP"),
    (993, "IMAPS", "보안 IMAP (993)", ["top100"], "TCP"),
    (995, "POP3S", "보안 POP3 (995)", ["top100"], "TCP"),
    (67, "DHCP", "DHCP 서버 (UDP 67)", ["top100", "udp"], "UDP"),
    (69, "TFTP", "간이 파일전송 (UDP 69)", ["top100", "udp"], "UDP"),
    (123, "NTP", "네트워크 시간 (UDP 123)", ["top100", "udp"], "UDP"),
    (137, "NetBIOS-NS", "NetBIOS 이름 (UDP 137)", ["top100", "udp"], "UDP"),
    (161, "SNMP", "네트워크 관리 (UDP 161)", ["top100", "udp"], "UDP"),
    (500, "IPsec-IKE", "VPN 터널 (UDP 500)", ["top100", "udp"], "UDP"),
    (514, "Syslog", "시스템 로그 (UDP 514)", ["top100", "udp"], "UDP"),
    (1194, "OpenVPN", "OpenVPN 터널 (UDP 1194)", ["top100", "udp"], "UDP"),
    (51820, "WireGuard", "와이어가드 VPN (51820)", ["top100", "udp"], "UDP"),
    (5672, "RabbitMQ", "메시지 브로커 (5672)", ["top100"], "TCP"),
    (9092, "Kafka", "카프카 브로커 (9092)", ["top100"], "TCP"),
    (11211, "Memcached", "캐시 서버 (11211)", ["top100"], "TCP")
]

class CyberPortScannerGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CyberPort Scanner Enterprise")
        
        # Load window icon if available (default= applies to all child Toplevel/dialogs too)
        ico_path = get_resource_path("app.ico")
        if os.path.exists(ico_path):
            try:
                self.root.iconbitmap(default=ico_path)
            except Exception:
                try:
                    self.root.iconbitmap(ico_path)
                except Exception:
                    pass
        
        # Generous default geometry if restored from maximized
        self.root.geometry("1420x920")
        self.root.minsize(1080, 720)

        # Start maximized so all panels, options, and tables are fully visible at first glance
        try:
            self.root.state("zoomed")
        except Exception:
            pass

        # Scanner engine and background thread queue
        self.scanner = PortScannerEngine()
        self.msg_queue = queue.Queue()
        self.scan_thread = None
        self.scan_loop = None

        # Data store
        self.current_results = {}
        self.subnet_stats = {}
        self.subnet_tab_map = {}  # cidr -> (frame, treeview, count_label)
        self.port_vars = {}        # port_num -> tk.BooleanVar
        self.last_tree_update = 0

        # UI Variables
        self.var_scan_profile = tk.StringVar(value="fast")
        self.var_protocol = tk.StringVar(value="TCP")
        self.var_technique = tk.StringVar(value="connect")
        self.var_host_discovery = tk.BooleanVar(value=True)
        self.var_target_scope = tk.StringVar(value="alive_only")
        self.var_grab_banner = tk.BooleanVar(value=True)

        # License Manager
        self.license_manager = LicenseManager()
        self.license_status = None

        # Styling
        self.setup_theme()

        # Build UI Layout
        self.build_ui()

        # Verify license on startup
        self.root.after(100, lambda: self.check_and_apply_license(show_dialog_if_invalid=True))
        self.root.after(60000, self.periodic_license_check)

        # Start periodic queue polling
        self.root.after(50, self.poll_queue)

    def setup_theme(self):
        """
        Clean, authentic Enterprise Graphite Dark theme.
        Muted, professional colors designed for serious network security tools.
        """
        self.bg_main = "#18181c"        # Charcoal Graphite Base
        self.bg_panel = "#222227"       # Surface panel
        self.bg_subpanel = "#2a2a32"    # Secondary container
        self.bg_input = "#131316"       # Dark input bg
        self.border_color = "#363640"   # Clean 1px border
        
        self.fg_main = "#f3f4f6"        # Neutral crisp white
        self.fg_muted = "#9ca3af"       # Neutral slate gray
        self.fg_dim = "#6b7280"         # Dim gray for secondary hints
        
        self.accent_blue = "#2563eb"    # Royal Enterprise Blue
        self.accent_blue_hover = "#1d4ed8"
        self.accent_green = "#16a34a"   # Natural Emerald Green (Start / Open)
        self.accent_amber = "#d97706"   # Muted Amber (Pause)
        self.accent_red = "#dc2626"     # Muted Crimson (Stop)
        self.accent_cyan = "#0284c7"    # Steel Cyan for highlights

        self.root.configure(bg=self.bg_main)

        style = ttk.Style()
        style.theme_use("clam")

        # Configure common styles
        style.configure("TFrame", background=self.bg_main)
        style.configure("Panel.TFrame", background=self.bg_panel)
        style.configure("Sub.TFrame", background=self.bg_subpanel)
        
        style.configure("TLabel", background=self.bg_main, foreground=self.fg_main, font=("맑은 고딕", 9))
        style.configure("Panel.TLabel", background=self.bg_panel, foreground=self.fg_main, font=("맑은 고딕", 9))
        style.configure("Muted.TLabel", background=self.bg_panel, foreground=self.fg_muted, font=("맑은 고딕", 8))
        style.configure("Header.TLabel", background=self.bg_panel, foreground=self.fg_main, font=("맑은 고딕", 10, "bold"))

        # Combobox styling
        style.configure("TCombobox", fieldbackground=self.bg_input, background=self.bg_panel, foreground="#ffffff", font=("맑은 고딕", 9))
        style.map("TCombobox", fieldbackground=[("readonly", self.bg_input)])

        # Notebook (Tabs) styling
        style.configure("TNotebook", background=self.bg_main, borderwidth=0)
        style.configure("TNotebook.Tab", background="#2a2a32", foreground=self.fg_muted, padding=[14, 6], font=("맑은 고딕", 9, "bold"))
        style.map("TNotebook.Tab",
                  background=[("selected", self.accent_blue), ("active", "#383842")],
                  foreground=[("selected", "#ffffff"), ("active", "#ffffff")])

        # Treeview styling
        style.configure("Treeview",
                        background="#18181c",
                        foreground="#f3f4f6",
                        fieldbackground="#18181c",
                        rowheight=26,
                        font=("맑은 고딕", 9))
        style.configure("Treeview.Heading",
                        background="#222227",
                        foreground="#e5e7eb",
                        font=("맑은 고딕", 9, "bold"),
                        padding=[6, 5])
        style.map("Treeview",
                  background=[("selected", self.accent_blue)],
                  foreground=[("selected", "#ffffff")])
        style.map("Treeview.Heading",
                  background=[("active", "#2d2d35")])

        # Progressbar styling
        style.configure("Horizontal.TProgressbar",
                        troughcolor="#222227",
                        bordercolor=self.bg_main,
                        background=self.accent_blue,
                        lightcolor=self.accent_blue,
                        darkcolor=self.accent_blue)

    def build_ui(self):
        # 1. Top Header Bar
        header_frame = tk.Frame(self.root, bg=self.bg_panel, height=58, padx=18, pady=8, highlightbackground=self.border_color, highlightthickness=1)
        header_frame.pack(fill=tk.X, side=tk.TOP, padx=12, pady=(10, 6))

        # Title & Subtitle
        title_box = tk.Frame(header_frame, bg=self.bg_panel)
        title_box.pack(side=tk.LEFT)
        lbl_title = tk.Label(title_box, text="CyberPort Scanner Enterprise", font=("맑은 고딕", 13, "bold"), fg=self.fg_main, bg=self.bg_panel)
        lbl_title.pack(anchor="w")
        lbl_sub = tk.Label(title_box, text="고성능 분산 다중 대역 네트워크 포트 점검 시스템", font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_panel)
        lbl_sub.pack(anchor="w")

        # Top Right Actions
        actions_box = tk.Frame(header_frame, bg=self.bg_panel)
        actions_box.pack(side=tk.RIGHT)

        self.lbl_license_badge = tk.Label(actions_box, text="라이선스 확인 중...", font=("맑은 고딕", 8, "bold"), fg=self.fg_muted, bg=self.bg_subpanel, padx=10, pady=5, relief="flat")
        self.lbl_license_badge.pack(side=tk.LEFT, padx=(0, 6))

        self.btn_license = tk.Button(actions_box, text="라이선스 관리", font=("맑은 고딕", 8, "bold"),
                                     bg=self.bg_subpanel, fg=self.fg_main, activebackground="#3a3a45", activeforeground="#ffffff",
                                     relief="flat", padx=10, pady=5, cursor="hand2", command=lambda: self.open_license_dialog(force_blocking=False))
        self.btn_license.pack(side=tk.LEFT, padx=(0, 10))

        self.lbl_status = tk.Label(actions_box, text="IDLE (대기 중)", font=("맑은 고딕", 9, "bold"), fg=self.fg_muted, bg=self.bg_subpanel, padx=12, pady=5, relief="flat")
        self.lbl_status.pack(side=tk.LEFT, padx=(0, 10))

        self.btn_export = tk.Button(actions_box, text="엑셀 보고서 저장 (.xlsx)", font=("맑은 고딕", 9, "bold"),
                                    bg=self.accent_blue, fg="#ffffff", activebackground=self.accent_blue_hover, activeforeground="#ffffff",
                                    relief="flat", padx=14, pady=5, cursor="hand2", command=self.export_excel, state=tk.DISABLED)
        self.btn_export.pack(side=tk.LEFT)

        # 2. Main Content PanedWindow
        main_split = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, bg=self.bg_main, bd=0, sashwidth=5, sashrelief="flat")
        main_split.pack(fill=tk.BOTH, expand=True, padx=12, pady=6)

        # Left Config Sidebar
        left_sidebar = tk.Frame(main_split, bg=self.bg_panel, width=400, padx=14, pady=12, highlightbackground=self.border_color, highlightthickness=1)
        main_split.add(left_sidebar, minsize=380, stretch="never")

        # Right Main Monitoring & Tabs Area
        right_main = tk.Frame(main_split, bg=self.bg_main)
        main_split.add(right_main, minsize=650, stretch="always")

        self.build_left_sidebar(left_sidebar)
        self.build_right_main(right_main)

    def build_left_sidebar(self, parent):
        # 1. Target Subnets
        lbl_target = tk.Label(parent, text="점검 대상 대역 (CIDR / IP):", font=("맑은 고딕", 9, "bold"), fg=self.fg_main, bg=self.bg_panel)
        lbl_target.pack(anchor="w")
        lbl_target_help = tk.Label(parent, text="쉼표(,) 또는 줄바꿈으로 복수 대역 입력", font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_panel)
        lbl_target_help.pack(anchor="w", pady=(0, 2))

        self.txt_targets = tk.Text(parent, height=3, font=("Consolas", 9), bg=self.bg_input, fg="#ffffff", insertbackground="#ffffff", relief="flat", bd=3)
        self.txt_targets.pack(fill=tk.X, pady=(0, 4))
        self.txt_targets.insert("1.0", "192.168.0.0/24\n127.0.0.1")

        # Quick Target Presets
        p_frame1 = tk.Frame(parent, bg=self.bg_panel)
        p_frame1.pack(fill=tk.X, pady=(0, 8))
        tk.Button(p_frame1, text="C클래스", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_target_preset("c_class")).pack(side=tk.LEFT, padx=(0, 4))
        tk.Button(p_frame1, text="다중 대역", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_target_preset("multi")).pack(side=tk.LEFT, padx=4)
        tk.Button(p_frame1, text="로컬호스트", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_target_preset("local")).pack(side=tk.LEFT, padx=4)

        # -------------------------------------------------------------
        # 2. Scan Mode & Technique Section
        # -------------------------------------------------------------
        grp_mode = tk.LabelFrame(parent, text="스캔 모드 및 기법", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel, padx=8, pady=6)
        grp_mode.pack(fill=tk.X, pady=(0, 8))

        # Scan Profile Buttons
        p_bar = tk.Frame(grp_mode, bg=self.bg_panel)
        p_bar.pack(fill=tk.X, pady=(0, 4))
        
        profiles = [
            ("초고속", "turbo"),
            ("고속", "fast"),
            ("기본", "normal"),
            ("정밀", "deep"),
            ("사용자", "custom")
        ]
        self.btn_profile_map = {}
        for text, key in profiles:
            btn = tk.Button(
                p_bar,
                text=text,
                font=("맑은 고딕", 8),
                bg=self.accent_blue if key == "fast" else self.bg_subpanel,
                fg="#ffffff",
                relief="flat",
                command=lambda k=key: self.set_scan_profile(k)
            )
            btn.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=1)
            self.btn_profile_map[key] = btn

        self.lbl_profile_desc = tk.Label(
            grp_mode,
            text="[고속 (Fast)] 속도와 정밀도의 최적 균형 모드 (기본 포트 + 버전 수집)\n→ 동시성: 250 | 타임아웃: 0.5초 | 배너 수집: ON (상세 버전 수집)",
            font=("맑은 고딕", 7),
            fg=self.fg_muted,
            bg=self.bg_panel,
            wraplength=380,
            justify=tk.LEFT
        )
        self.lbl_profile_desc.pack(anchor="w", pady=(2, 6))

        # Protocol Selection (TCP / UDP / BOTH)
        proto_row = tk.Frame(grp_mode, bg=self.bg_panel)
        proto_row.pack(fill=tk.X, pady=2)
        tk.Label(proto_row, text="프로토콜:", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel).pack(side=tk.LEFT, padx=(0, 8))
        
        for p_val, p_lbl in [("TCP", "TCP"), ("UDP", "UDP"), ("BOTH", "TCP + UDP")]:
            rb = tk.Radiobutton(
                proto_row,
                text=p_lbl,
                value=p_val,
                variable=self.var_protocol,
                font=("맑은 고딕", 8),
                bg=self.bg_panel,
                fg=self.fg_main,
                selectcolor=self.bg_input,
                activebackground=self.bg_panel,
                activeforeground="#ffffff",
                command=self.on_protocol_change
            )
            rb.pack(side=tk.LEFT, padx=4)

        # Scan Technique Dropdown
        tech_row = tk.Frame(grp_mode, bg=self.bg_panel)
        tech_row.pack(fill=tk.X, pady=(4, 2))
        tk.Label(tech_row, text="스캔 기법:", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel).pack(side=tk.LEFT, padx=(0, 8))
        
        self.cmb_technique = ttk.Combobox(
            tech_row,
            values=[
                "TCP Connect (표준)",
                "TCP SYN (스텔스 반개방)",
                "UDP Service Probe (UDP 서비스)",
                "TCP + UDP (통합 점검)",
                "TCP XMAS / FIN (방화벽 진단)"
            ],
            state="readonly",
            width=26
        )
        self.cmb_technique.current(0)
        self.cmb_technique.pack(side=tk.LEFT, fill=tk.X, expand=True)
        self.cmb_technique.bind("<<ComboboxSelected>>", self.on_technique_change)

        # -------------------------------------------------------------
        # 3. Port Selection & Smart Overlap Deselect Section
        # -------------------------------------------------------------
        lbl_port = tk.Label(parent, text="포트 선택 프리셋:", font=("맑은 고딕", 9, "bold"), fg=self.fg_main, bg=self.bg_panel)
        lbl_port.pack(anchor="w", pady=(4, 0))

        p_frame2 = tk.Frame(parent, bg=self.bg_panel)
        p_frame2.pack(fill=tk.X, pady=(2, 6))
        tk.Button(p_frame2, text="Top 20", font=("맑은 고딕", 8, "bold"), bg=self.accent_blue, fg="#ffffff", relief="flat", command=lambda: self.set_port_preset("top20")).pack(side=tk.LEFT, padx=(0, 2))
        tk.Button(p_frame2, text="Top 100", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_port_preset("top100")).pack(side=tk.LEFT, padx=2)
        tk.Button(p_frame2, text="Web", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_port_preset("web")).pack(side=tk.LEFT, padx=2)
        tk.Button(p_frame2, text="DB", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_port_preset("db")).pack(side=tk.LEFT, padx=2)
        tk.Button(p_frame2, text="Admin", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_port_preset("admin")).pack(side=tk.LEFT, padx=2)
        tk.Button(p_frame2, text="UDP 주요", font=("맑은 고딕", 8), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", command=lambda: self.set_port_preset("udp")).pack(side=tk.LEFT, padx=2)

        # Port Checklist & Direct Customization
        chk_group = tk.LabelFrame(
            parent,
            text="포트 목록 (체크박스 선택 및 직접 확인)",
            font=("맑은 고딕", 8, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
            padx=8,
            pady=6
        )
        chk_group.pack(fill=tk.X, pady=(0, 8))

        sub_bar = tk.Frame(chk_group, bg=self.bg_panel)
        sub_bar.pack(fill=tk.X, pady=(0, 4))

        self.lbl_selected_ports_count = tk.Label(
            sub_bar,
            text="선택된 포트: 20개",
            font=("맑은 고딕", 8, "bold"),
            fg=self.accent_green,
            bg=self.bg_panel
        )
        self.lbl_selected_ports_count.pack(side=tk.LEFT)

        tk.Button(
            sub_bar,
            text="전체 해제",
            font=("맑은 고딕", 7),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            relief="flat",
            padx=6,
            command=self.deselect_all_ports
        ).pack(side=tk.RIGHT, padx=2)

        tk.Button(
            sub_bar,
            text="전체 선택",
            font=("맑은 고딕", 7),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            relief="flat",
            padx=6,
            command=self.select_all_ports
        ).pack(side=tk.RIGHT, padx=2)

        # Scrollable Frame for Checkbuttons
        canvas_box = tk.Frame(chk_group, bg=self.bg_input, bd=1, relief="solid")
        canvas_box.pack(fill=tk.X)

        self.port_canvas = tk.Canvas(canvas_box, bg=self.bg_input, height=125, highlightthickness=0)
        port_scroll = tk.Scrollbar(canvas_box, orient="vertical", command=self.port_canvas.yview)
        self.port_canvas.configure(yscrollcommand=port_scroll.set)

        self.port_inner = tk.Frame(self.port_canvas, bg=self.bg_input)
        self.canvas_win = self.port_canvas.create_window((0, 0), window=self.port_inner, anchor="nw")

        def _on_canvas_configure(e):
            self.port_canvas.configure(scrollregion=self.port_canvas.bbox("all"))
        self.port_inner.bind("<Configure>", _on_canvas_configure)

        def _on_mousewheel(e):
            self.port_canvas.yview_scroll(int(-1 * (e.delta / 120)), "units")
        self.port_canvas.bind("<Enter>", lambda _: self.port_canvas.bind_all("<MouseWheel>", _on_mousewheel))
        self.port_canvas.bind("<Leave>", lambda _: self.port_canvas.unbind_all("<MouseWheel>"))

        self.port_canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        port_scroll.pack(side=tk.RIGHT, fill=tk.Y)

        # Generate Checkbuttons (2 Columns)
        for idx, (p_num, short_name, desc, cats, proto) in enumerate(PORT_CATALOG):
            r = idx // 2
            c = idx % 2
            is_init_checked = "top20" in cats
            var = tk.BooleanVar(value=is_init_checked)
            self.port_vars[p_num] = var

            proto_tag = f"({proto})" if proto != "TCP" else ""
            cb = tk.Checkbutton(
                self.port_inner,
                text=f"{p_num}: {short_name} {proto_tag}".strip(),
                variable=var,
                font=("맑은 고딕", 8),
                bg=self.bg_input,
                fg=self.fg_main,
                selectcolor=self.bg_panel,
                activebackground=self.bg_input,
                activeforeground="#ffffff",
                command=self.update_port_count_label
            )
            cb.grid(row=r, column=c, sticky="w", padx=4, pady=1)

        # Extra Manual Port Input with Real-time Auto-Deselect on Overlap
        extra_box = tk.Frame(chk_group, bg=self.bg_panel)
        extra_box.pack(fill=tk.X, pady=(6, 2))

        tk.Label(
            extra_box,
            text="+ 기타 추가 포트 (수동 입력, 예: 1-65535, 8081):",
            font=("맑은 고딕", 8),
            fg=self.fg_muted,
            bg=self.bg_panel
        ).pack(anchor="w")

        self.ent_extra_ports = tk.Entry(
            extra_box,
            font=("Consolas", 8),
            bg=self.bg_input,
            fg="#ffffff",
            insertbackground="#ffffff",
            relief="flat",
            bd=3
        )
        self.ent_extra_ports.pack(fill=tk.X, pady=(2, 0))
        # Bind key release to perform automatic overlap detection and uncheck!
        self.ent_extra_ports.bind("<KeyRelease>", lambda e: self.on_extra_ports_change())

        # -------------------------------------------------------------
        # 4. Target Scope Selection (활성 호스트만 vs 전체 호스트 전수조사)
        # -------------------------------------------------------------
        scope_frame = tk.LabelFrame(parent, text="정밀 점검 대상 범위", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel, padx=8, pady=5)
        scope_frame.pack(fill=tk.X, pady=(0, 8))

        rb_alive = tk.Radiobutton(
            scope_frame,
            text="활성 호스트만 상세점검 (1단계 ICMP+TCP 확인 IP만 점검)",
            value="alive_only",
            variable=self.var_target_scope,
            font=("맑은 고딕", 8),
            bg=self.bg_panel,
            fg=self.fg_main,
            selectcolor=self.bg_input,
            activebackground=self.bg_panel,
            activeforeground="#ffffff",
            command=self.on_scope_changed
        )
        rb_alive.pack(anchor="w", pady=1)

        rb_all = tk.Radiobutton(
            scope_frame,
            text="전체 호스트 상세점검 (1단계 생략 · 대역 내 모든 IP 전수조사)",
            value="all_hosts",
            variable=self.var_target_scope,
            font=("맑은 고딕", 8),
            bg=self.bg_panel,
            fg=self.fg_main,
            selectcolor=self.bg_input,
            activebackground=self.bg_panel,
            activeforeground="#ffffff",
            command=self.on_scope_changed
        )
        rb_all.pack(anchor="w", pady=1)

        # -------------------------------------------------------------
        # 5. Performance Options
        # -------------------------------------------------------------
        opt_frame = tk.LabelFrame(parent, text="성능 세부 옵션", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel, padx=8, pady=6)
        opt_frame.pack(fill=tk.X, pady=(0, 10))

        row1 = tk.Frame(opt_frame, bg=self.bg_panel)
        row1.pack(fill=tk.X, pady=2)
        tk.Label(row1, text="동시 작업 수 (Concurrency):", font=("맑은 고딕", 8), fg=self.fg_main, bg=self.bg_panel).pack(side=tk.LEFT)
        self.spin_concurrency = tk.Spinbox(row1, from_=10, to=1000, increment=20, width=6, font=("Consolas", 8), bg=self.bg_input, fg="#ffffff", insertbackground="#ffffff", relief="flat")
        self.spin_concurrency.pack(side=tk.RIGHT)
        self.spin_concurrency.delete(0, tk.END)
        self.spin_concurrency.insert(0, "250")
        self.spin_concurrency.bind("<KeyRelease>", lambda e: self.on_custom_option_changed())

        row2 = tk.Frame(opt_frame, bg=self.bg_panel)
        row2.pack(fill=tk.X, pady=2)
        tk.Label(row2, text="타임아웃 (초, Timeout):", font=("맑은 고딕", 8), fg=self.fg_main, bg=self.bg_panel).pack(side=tk.LEFT)
        self.ent_timeout = tk.Entry(row2, width=6, font=("Consolas", 8), bg=self.bg_input, fg="#ffffff", insertbackground="#ffffff", relief="flat")
        self.ent_timeout.pack(side=tk.RIGHT)
        self.ent_timeout.insert(0, "0.5")
        self.ent_timeout.bind("<KeyRelease>", lambda e: self.on_custom_option_changed())

        row3 = tk.Frame(opt_frame, bg=self.bg_panel)
        row3.pack(fill=tk.X, pady=(3, 1))
        self.cb_discovery = tk.Checkbutton(
            row3,
            text="활성 호스트 생존 탐색 (1단계 ICMP+TCP, 미응답 IP 건너뛰기)",
            variable=self.var_host_discovery,
            font=("맑은 고딕", 8),
            bg=self.bg_panel,
            fg=self.fg_main,
            selectcolor=self.bg_input,
            activebackground=self.bg_panel,
            activeforeground="#ffffff",
            command=self.on_custom_option_changed
        )
        self.cb_discovery.pack(anchor="w")

        row4 = tk.Frame(opt_frame, bg=self.bg_panel)
        row4.pack(fill=tk.X, pady=(2, 1))
        cb_banner = tk.Checkbutton(
            row4,
            text="서비스 배너/버전 상세 수집 (해제 시 초고속 포트 탐색)",
            variable=self.var_grab_banner,
            font=("맑은 고딕", 8),
            bg=self.bg_panel,
            fg=self.fg_main,
            selectcolor=self.bg_input,
            activebackground=self.bg_panel,
            activeforeground="#ffffff",
            command=self.on_custom_option_changed
        )
        cb_banner.pack(anchor="w")

        # 5. Action Buttons
        self.btn_start = tk.Button(parent, text="▶ 스캔 시작", font=("맑은 고딕", 11, "bold"),
                                   bg=self.accent_green, fg="#ffffff", activebackground="#15803d", activeforeground="#ffffff",
                                   relief="flat", pady=7, cursor="hand2", command=self.start_scan)
        self.btn_start.pack(fill=tk.X, pady=(0, 6))

        ctrl_frame = tk.Frame(parent, bg=self.bg_panel)
        ctrl_frame.pack(fill=tk.X)
        self.btn_pause = tk.Button(ctrl_frame, text="일시 정지", font=("맑은 고딕", 9, "bold"),
                                   bg=self.accent_amber, fg="#ffffff", activebackground="#b45309",
                                   relief="flat", pady=5, cursor="hand2", command=self.toggle_pause, state=tk.DISABLED)
        self.btn_pause.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 4))

        self.btn_stop = tk.Button(ctrl_frame, text="스캔 중지", font=("맑은 고딕", 9, "bold"),
                                  bg=self.accent_red, fg="#ffffff", activebackground="#b91c1c",
                                  relief="flat", pady=5, cursor="hand2", command=self.stop_scan, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.RIGHT, fill=tk.X, expand=True, padx=(4, 0))

    def build_right_main(self, parent):
        # 1. Real-time Monitor Card (Progress & Metrics)
        mon_card = tk.Frame(parent, bg=self.bg_panel, padx=14, pady=12, highlightbackground=self.border_color, highlightthickness=1)
        mon_card.pack(fill=tk.X, pady=(0, 8))

        # Top line: Phase Title & Timer
        t_row = tk.Frame(mon_card, bg=self.bg_panel)
        t_row.pack(fill=tk.X, pady=(0, 4))

        self.lbl_progress_title = tk.Label(t_row, text="전체 진행률: 0.0%", font=("맑은 고딕", 10, "bold"), fg=self.fg_main, bg=self.bg_panel)
        self.lbl_progress_title.pack(side=tk.LEFT)

        self.lbl_timer = tk.Label(t_row, text="소요시간: 00:00.0", font=("Consolas", 10, "bold"), fg=self.fg_muted, bg=self.bg_panel)
        self.lbl_timer.pack(side=tk.RIGHT)

        # Progress bar
        self.progress_bar = ttk.Progressbar(mon_card, style="Horizontal.TProgressbar", orient="horizontal", mode="determinate")
        self.progress_bar.pack(fill=tk.X, pady=(0, 6))

        # Sub info
        self.lbl_task_info = tk.Label(mon_card, text="0 / 0 작업 완료 | 속도: 0 pps | 예상 남은 시간: --", font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_panel)
        self.lbl_task_info.pack(anchor="w", pady=(0, 8))

        # Metrics 5-Box Row
        m_row = tk.Frame(mon_card, bg=self.bg_panel)
        m_row.pack(fill=tk.X)

        self.box_subnets = self.create_metric_widget(m_row, "점검 대역 수", "0", self.fg_main)
        self.box_hosts = self.create_metric_widget(m_row, "활성 호스트", "0", self.accent_blue)
        self.box_ports = self.create_metric_widget(m_row, "발견 오픈 포트", "0", self.accent_green)
        self.box_speed = self.create_metric_widget(m_row, "스캔 속도", "0 pps", self.fg_main)
        self.box_proto = self.create_metric_widget(m_row, "점검 프로토콜", "TCP", self.fg_muted)

        # Live Feed Ticker
        feed_box = tk.LabelFrame(mon_card, text="실시간 오픈 포트 탐지 스트림", font=("맑은 고딕", 8, "bold"), fg=self.fg_main, bg=self.bg_panel, padx=6, pady=4)
        feed_box.pack(fill=tk.X, pady=(8, 0))

        self.feed_list = tk.Listbox(feed_box, height=3, font=("Consolas", 8), bg=self.bg_input, fg=self.accent_green, selectbackground=self.bg_subpanel, relief="flat")
        self.feed_list.pack(fill=tk.X, side=tk.LEFT, expand=True)
        feed_scroll = tk.Scrollbar(feed_box, command=self.feed_list.yview)
        feed_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        self.feed_list.config(yscrollcommand=feed_scroll.set)
        self.feed_list.insert(tk.END, "[대기 중] 스캔이 시작되면 실시간으로 발견된 포트가 여기에 표시됩니다.")

        # 2. Notebook Tabs for Results (Summary + Logs + Subnets)
        results_frame = tk.Frame(parent, bg=self.bg_main)
        results_frame.pack(fill=tk.BOTH, expand=True, pady=(4, 0))

        self.notebook = ttk.Notebook(results_frame)
        self.notebook.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Summary Sheet
        self.summary_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(self.summary_tab, text=" 종합 요약 ")
        self.build_summary_tab(self.summary_tab)

        # Tab 2: Live Log Viewer
        self.logs_tab = ttk.Frame(self.notebook, style="Panel.TFrame")
        self.notebook.add(self.logs_tab, text=" 실시간 로그 ")
        self.build_logs_tab(self.logs_tab)

    def create_metric_widget(self, parent, label_text, init_value, color):
        frame = tk.Frame(parent, bg=self.bg_subpanel, padx=10, pady=6, relief="flat")
        frame.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=3)

        lbl = tk.Label(frame, text=label_text, font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_subpanel)
        lbl.pack(anchor="w")
        val = tk.Label(frame, text=init_value, font=("Consolas", 12, "bold"), fg=color, bg=self.bg_subpanel)
        val.pack(anchor="w")
        return val

    def build_summary_tab(self, parent):
        lbl_head = tk.Label(parent, text="대역별 점검 현황 요약 (보고서 Cover)", font=("맑은 고딕", 10, "bold"), fg=self.fg_main, bg=self.bg_panel)
        lbl_head.pack(anchor="w", padx=12, pady=(10, 6))

        # Summary Treeview
        columns = ("no", "cidr", "total_ips", "alive_hosts", "open_ports", "status")
        self.tree_summary = ttk.Treeview(parent, columns=columns, show="headings", height=8)
        self.tree_summary.heading("no", text="No")
        self.tree_summary.heading("cidr", text="점검 대역 (CIDR)")
        self.tree_summary.heading("total_ips", text="할당 IP 수")
        self.tree_summary.heading("alive_hosts", text="활성 호스트")
        self.tree_summary.heading("open_ports", text="발견된 오픈 포트")
        self.tree_summary.heading("status", text="진행 상태")

        self.tree_summary.column("no", width=45, minwidth=40, anchor="center", stretch=False)
        self.tree_summary.column("cidr", width=220, minwidth=180, anchor="center", stretch=False)
        self.tree_summary.column("total_ips", width=120, minwidth=90, anchor="e", stretch=False)
        self.tree_summary.column("alive_hosts", width=120, minwidth=90, anchor="e", stretch=False)
        self.tree_summary.column("open_ports", width=140, minwidth=100, anchor="e", stretch=False)
        self.tree_summary.column("status", width=160, minwidth=120, anchor="center", stretch=True)

        scroll_y = ttk.Scrollbar(parent, orient="vertical", command=self.tree_summary.yview)
        self.tree_summary.configure(yscrollcommand=scroll_y.set)

        self.tree_summary.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(12, 0), pady=(0, 10))
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 12), pady=(0, 10))

        # Double click to switch to subnet tab
        self.tree_summary.bind("<Double-1>", self.on_summary_row_double_click)

    def build_logs_tab(self, parent):
        t_header = tk.Frame(parent, bg=self.bg_panel, padx=12, pady=8)
        t_header.pack(fill=tk.X)

        lbl_log_title = tk.Label(
            t_header,
            text="실시간 상세 스캔 로그 & 진단 내역 (파일 자동 저장: scanner.log)",
            font=("맑은 고딕", 9, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel
        )
        lbl_log_title.pack(side=tk.LEFT)

        btn_open_file = tk.Button(
            t_header,
            text="scanner.log 파일 열기",
            font=("맑은 고딕", 8, "bold"),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            relief="flat",
            padx=10,
            pady=3,
            cursor="hand2",
            command=self.open_log_file
        )
        btn_open_file.pack(side=tk.RIGHT, padx=4)

        btn_clear_logs = tk.Button(
            t_header,
            text="로그 화면 지우기",
            font=("맑은 고딕", 8),
            bg=self.bg_subpanel,
            fg=self.fg_muted,
            relief="flat",
            padx=8,
            pady=3,
            cursor="hand2",
            command=self.clear_logs
        )
        btn_clear_logs.pack(side=tk.RIGHT, padx=4)

        log_box = tk.Frame(parent, bg=self.bg_input)
        log_box.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 10))

        self.txt_logs = tk.Text(
            log_box,
            font=("Consolas", 9),
            bg=self.bg_input,
            fg="#d1d5db",
            insertbackground="#ffffff",
            relief="flat",
            bd=4,
            wrap=tk.NONE
        )
        scroll_log_y = ttk.Scrollbar(log_box, orient="vertical", command=self.txt_logs.yview)
        scroll_log_x = ttk.Scrollbar(log_box, orient="horizontal", command=self.txt_logs.xview)
        self.txt_logs.configure(yscrollcommand=scroll_log_y.set, xscrollcommand=scroll_log_x.set)

        self.txt_logs.grid(row=0, column=0, sticky="nsew")
        scroll_log_y.grid(row=0, column=1, sticky="ns")
        scroll_log_x.grid(row=1, column=0, sticky="ew")

        log_box.grid_rowconfigure(0, weight=1)
        log_box.grid_columnconfigure(0, weight=1)

        self.txt_logs.insert(tk.END, f"[{datetime.now().strftime('%H:%M:%S')}] [READY] CyberPort Scanner Enterprise 준비 완료 (로그 파일: scanner.log)\n")

    def open_log_file(self):
        log_path = os.path.join(get_base_dir(), "scanner.log")
        if os.path.exists(log_path):
            try:
                os.startfile(log_path)
            except Exception as e:
                messagebox.showerror("오류", f"로그 파일을 열 수 없습니다:\n{e}")
        else:
            messagebox.showinfo("알림", "아직 생성된 scanner.log 파일이 없습니다.")

    def clear_logs(self):
        self.txt_logs.delete("1.0", tk.END)

    def on_summary_row_double_click(self, event):
        item_id = self.tree_summary.focus()
        if not item_id:
            return
        row = self.tree_summary.item(item_id, "values")
        if row and len(row) > 1:
            cidr = row[1]
            if cidr in self.subnet_tab_map:
                frame, _, _ = self.subnet_tab_map[cidr]
                self.notebook.select(frame)

    def ensure_subnet_tab(self, cidr):
        """Creates an independent tab for each CIDR subnet with detailed Treeview."""
        if cidr in self.subnet_tab_map:
            return

        tab_frame = ttk.Frame(self.notebook, style="Panel.TFrame")
        tab_title = f" {cidr} (0) "
        self.notebook.add(tab_frame, text=tab_title)

        # Header in tab
        t_header = tk.Frame(tab_frame, bg=self.bg_panel, padx=10, pady=6)
        t_header.pack(fill=tk.X)
        lbl_sub_title = tk.Label(t_header, text=f"점검 대역: {cidr}", font=("맑은 고딕", 10, "bold"), fg=self.fg_main, bg=self.bg_panel)
        lbl_sub_title.pack(side=tk.LEFT)

        count_label = tk.Label(t_header, text="발견된 오픈 포트: 0건", font=("맑은 고딕", 9, "bold"), fg=self.accent_green, bg=self.bg_panel)
        count_label.pack(side=tk.RIGHT)

        # Detailed Treeview inside container with both Vertical and Horizontal Scrollbars
        t_body = tk.Frame(tab_frame, bg=self.bg_panel)
        t_body.pack(fill=tk.BOTH, expand=True, padx=10, pady=(0, 10))

        cols = ("no", "ip", "hostname", "port", "protocol", "state", "service", "banner", "rtt", "time")
        tree = ttk.Treeview(t_body, columns=cols, show="headings")
        tree.heading("no", text="No")
        tree.heading("ip", text="IP 주소")
        tree.heading("hostname", text="호스트명")
        tree.heading("port", text="포트")
        tree.heading("protocol", text="프로토콜")
        tree.heading("state", text="상태")
        tree.heading("service", text="서비스")
        tree.heading("banner", text="배너 / 응답 상세")
        tree.heading("rtt", text="RTT")
        tree.heading("time", text="점검 일시")

        tree.column("no", width=42, minwidth=35, anchor="center", stretch=False)
        tree.column("ip", width=125, minwidth=110, anchor="center", stretch=False)
        tree.column("hostname", width=135, minwidth=110, anchor="center", stretch=False)
        tree.column("port", width=65, minwidth=55, anchor="center", stretch=False)
        tree.column("protocol", width=75, minwidth=60, anchor="center", stretch=False)
        tree.column("state", width=65, minwidth=55, anchor="center", stretch=False)
        tree.column("service", width=155, minwidth=120, anchor="center", stretch=False)
        tree.column("banner", width=340, minwidth=220, anchor="w", stretch=True)
        tree.column("rtt", width=75, minwidth=60, anchor="e", stretch=False)
        tree.column("time", width=140, minwidth=125, anchor="center", stretch=False)

        tree_scroll_y = ttk.Scrollbar(t_body, orient="vertical", command=tree.yview)
        tree_scroll_x = ttk.Scrollbar(t_body, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=tree_scroll_y.set, xscrollcommand=tree_scroll_x.set)

        tree.grid(row=0, column=0, sticky="nsew")
        tree_scroll_y.grid(row=0, column=1, sticky="ns")
        tree_scroll_x.grid(row=1, column=0, sticky="ew")

        t_body.grid_rowconfigure(0, weight=1)
        t_body.grid_columnconfigure(0, weight=1)

        self.subnet_tab_map[cidr] = (tab_frame, tree, count_label)

    # Preset handlers
    def set_target_preset(self, p_type):
        self.txt_targets.delete("1.0", tk.END)
        if p_type == "c_class":
            self.txt_targets.insert("1.0", "192.168.1.0/24\n192.168.0.0/24")
        elif p_type == "multi":
            self.txt_targets.insert("1.0", "192.168.1.0/24\n10.0.0.0/24\n172.16.1.0/28")
        elif p_type == "local":
            self.txt_targets.insert("1.0", "127.0.0.1")

    def set_scan_profile(self, profile_key):
        if profile_key not in SCAN_PROFILES:
            return
        p = SCAN_PROFILES[profile_key]
        self.var_scan_profile.set(profile_key)

        for k, btn in self.btn_profile_map.items():
            if k == profile_key:
                btn.config(bg=self.accent_blue)
            else:
                btn.config(bg=self.bg_subpanel)

        if profile_key != "custom":
            self.spin_concurrency.delete(0, tk.END)
            self.spin_concurrency.insert(0, str(p["concurrency"]))
            self.ent_timeout.delete(0, tk.END)
            self.ent_timeout.insert(0, str(p["timeout"]))
            if self.var_target_scope.get() == "alive_only":
                self.var_host_discovery.set(p["host_discovery"])
            if "grab_banner" in p:
                self.var_grab_banner.set(p["grab_banner"])

        b_text = "배너 수집: OFF (포트 오픈만 초고속 탐지)" if not p.get("grab_banner", True) else "배너 수집: ON (상세 버전 정보 수집)"
        self.lbl_profile_desc.config(
            text=f"[{p['name']}] {p['desc']}\n→ 동시 작업 수: {p['concurrency']} | 타임아웃: {p['timeout']}초 | {b_text}"
        )

    def on_scope_changed(self):
        if self.var_target_scope.get() == "all_hosts":
            self.var_host_discovery.set(False)
            self.cb_discovery.config(state=tk.DISABLED)
        else:
            self.cb_discovery.config(state=tk.NORMAL)
            self.var_host_discovery.set(True)

    def on_custom_option_changed(self):
        """Called whenever the user manually adjusts any option in the performance panel."""
        self.var_scan_profile.set("custom")
        for k, btn in self.btn_profile_map.items():
            if k == "custom":
                btn.config(bg=self.accent_blue)
            else:
                btn.config(bg=self.bg_subpanel)
        b_state = "ON (상세 버전 수집)" if self.var_grab_banner.get() else "OFF (포트 오픈만 초고속 탐지)"
        try:
            conc = self.spin_concurrency.get().strip() or "200"
            tout = self.ent_timeout.get().strip() or "0.8"
        except Exception:
            conc, tout = "200", "0.8"
        self.lbl_profile_desc.config(
            text=f"[사용자 지정 (Custom)] 사용자가 직접 옵션을 조정했습니다.\n→ 동시성: {conc} | 타임아웃: {tout}초 | 배너 수집: {b_state}"
        )

    def on_protocol_change(self):
        proto = self.var_protocol.get()
        self.box_proto.config(text=proto)
        if proto == "UDP":
            self.cmb_technique.current(2)  # UDP Service Probe
        elif proto == "BOTH":
            self.cmb_technique.current(3)  # TCP + UDP
        else:
            self.cmb_technique.current(0)  # TCP Connect

    def on_technique_change(self, event=None):
        val = self.cmb_technique.get()
        if "UDP" in val and "TCP" not in val:
            self.var_protocol.set("UDP")
            self.box_proto.config(text="UDP")
        elif "TCP + UDP" in val or "통합" in val:
            self.var_protocol.set("BOTH")
            self.box_proto.config(text="TCP + UDP")
        elif "TCP" in val:
            self.var_protocol.set("TCP")
            self.box_proto.config(text="TCP")

    def set_port_preset(self, preset):
        for p_num, _, _, cats, proto in PORT_CATALOG:
            if preset in cats:
                self.port_vars[p_num].set(True)
            else:
                self.port_vars[p_num].set(False)

        if preset == "udp":
            self.var_protocol.set("UDP")
            self.on_protocol_change()
        elif preset in ["top20", "top100", "web", "db", "admin"]:
            if self.var_protocol.get() == "UDP":
                self.var_protocol.set("TCP")
                self.on_protocol_change()

        self.update_port_count_label()

    def select_all_ports(self):
        for var in self.port_vars.values():
            var.set(True)
        self.update_port_count_label()

    def deselect_all_ports(self):
        for var in self.port_vars.values():
            var.set(False)
        self.update_port_count_label()

    def parse_range_tokens(self, text: str):
        """Parses comma or newline separated string into list of (start, end) tuples."""
        ranges = []
        tokens = [t.strip() for t in text.replace("\n", ",").split(",") if t.strip()]
        for t in tokens:
            if "-" in t:
                parts = t.split("-")
                if len(parts) == 2 and parts[0].isdigit() and parts[1].isdigit():
                    s, e = int(parts[0]), int(parts[1])
                    s = max(1, min(s, 65535))
                    e = max(1, min(e, 65535))
                    if s > e:
                        s, e = e, s
                    ranges.append((s, e))
            elif t.isdigit():
                p = int(t)
                if 1 <= p <= 65535:
                    ranges.append((p, p))
        return ranges

    def on_extra_ports_change(self):
        """
        User Requirement 2:
        If extra ports (e.g. 1-65535 or 80,443) cover any checked catalog port,
        automatically uncheck that catalog checkbox to avoid duplication!
        """
        extra_text = self.ent_extra_ports.get().strip()
        ranges = self.parse_range_tokens(extra_text)

        auto_deselected = 0
        if ranges:
            for p_num, var in self.port_vars.items():
                is_covered = any(s <= p_num <= e for s, e in ranges)
                if is_covered and var.get():
                    var.set(False)
                    auto_deselected += 1

        self.update_port_count_label(auto_deselected=auto_deselected)

    def update_port_count_label(self, auto_deselected=0):
        extra_text = self.ent_extra_ports.get().strip()
        ranges = self.parse_range_tokens(extra_text)

        all_intervals = list(ranges)
        for p_num, var in self.port_vars.items():
            if var.get():
                all_intervals.append((p_num, p_num))

        all_intervals.sort()
        merged = []
        for s, e in all_intervals:
            if not merged:
                merged.append([s, e])
            else:
                last_s, last_e = merged[-1]
                if s <= last_e + 1:
                    merged[-1][1] = max(last_e, e)
                else:
                    merged.append([s, e])

        total_unique = sum(e - s + 1 for s, e in merged)

        if auto_deselected > 0:
            self.lbl_selected_ports_count.config(
                text=f"선택된 포트: {total_unique:,}개 ({auto_deselected}개 중복 포트 자동 해제됨)",
                fg=self.accent_amber
            )
        else:
            self.lbl_selected_ports_count.config(
                text=f"선택된 포트: {total_unique:,}개",
                fg=self.accent_green
            )

    def get_selected_ports(self):
        from scanner import parse_ports
        selected = [p for p, var in self.port_vars.items() if var.get()]
        extra_text = self.ent_extra_ports.get().strip()
        if extra_text:
            try:
                extra_ports = parse_ports(extra_text)
                selected.extend(extra_ports)
            except Exception:
                pass
        return sorted(list(set(selected)))

    # Scan Controls
    def start_scan(self):
        # Always verify license & anti-rollback before starting a scan
        if not self.check_and_apply_license(show_dialog_if_invalid=True):
            return

        targets_text = self.txt_targets.get("1.0", tk.END).strip()
        final_ports = self.get_selected_ports()
        enable_discovery = self.var_host_discovery.get()
        scan_profile = self.var_scan_profile.get()
        protocol = self.var_protocol.get()

        tech_map = {
            0: "connect",
            1: "syn",
            2: "udp",
            3: "both",
            4: "xmas"
        }
        technique = tech_map.get(self.cmb_technique.current(), "connect")

        try:
            concurrency = int(self.spin_concurrency.get())
        except ValueError:
            concurrency = 200
        try:
            timeout = float(self.ent_timeout.get())
        except ValueError:
            timeout = 0.6

        if not targets_text:
            messagebox.showwarning("입력 오류", "점검 대상 CIDR 대역 또는 IP를 입력해주세요.")
            return

        if not final_ports:
            messagebox.showwarning("포트 선택 오류", "스캔할 포트를 최소 1개 이상 선택하거나 입력해주세요.")
            return

        # Reset UI
        self.reset_ui()
        self.update_status("running")

        target_scope = self.var_target_scope.get()
        enable_banner_grab = self.var_grab_banner.get()

        # Start thread
        self.scan_thread = threading.Thread(
            target=self.run_scanner_worker,
            args=(targets_text, final_ports, concurrency, timeout, enable_discovery, scan_profile, technique, protocol, target_scope, enable_banner_grab),
            daemon=True
        )
        self.scan_thread.start()

    def run_scanner_worker(self, targets, ports, concurrency, timeout, enable_discovery, scan_profile, technique, protocol, target_scope, enable_banner_grab):
        self.scan_loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self.scan_loop)

        # Bridge scanner events to self.msg_queue
        async def event_listener():
            while True:
                evt = await self.scanner.event_queue.get()
                self.msg_queue.put(("event", evt))

        async def progress_reporter():
            while self.scanner.state in ["running", "paused"]:
                data = self.scanner.get_progress_data()
                self.msg_queue.put(("progress", data))
                await asyncio.sleep(0.1)
            # Final progress
            self.msg_queue.put(("progress", self.scanner.get_progress_data()))
            self.msg_queue.put(("finished", self.scanner.state))

        async def main():
            t1 = asyncio.create_task(event_listener())
            t2 = asyncio.create_task(progress_reporter())
            await self.scanner.run_scan(
                targets,
                ports,
                concurrency=concurrency,
                timeout=timeout,
                enable_discovery=enable_discovery,
                scan_profile=scan_profile,
                technique=technique,
                protocol=protocol,
                target_scope=target_scope,
                enable_banner_grab=enable_banner_grab
            )
            await asyncio.sleep(0.1)
            t1.cancel()
            t2.cancel()

        try:
            self.scan_loop.run_until_complete(main())
        finally:
            self.scan_loop.close()

    def toggle_pause(self):
        if self.scanner.state == "running":
            self.scanner.pause()
            self.btn_pause.config(text="스캔 재개", bg=self.accent_green)
            self.update_status("paused")
        elif self.scanner.state == "paused":
            self.scanner.resume()
            self.btn_pause.config(text="일시 정지", bg=self.accent_amber)
            self.update_status("running")

    def stop_scan(self):
        if self.scanner.state in ["running", "paused"]:
            self.scanner.stop()
            self.update_status("stopping")

    def update_status(self, state):
        if state == "running":
            self.lbl_status.config(text="RUNNING (점검 진행 중)", fg="#ffffff", bg=self.accent_blue)
            self.btn_start.config(state=tk.DISABLED, bg=self.bg_subpanel)
            self.btn_pause.config(state=tk.NORMAL, text="일시 정지", bg=self.accent_amber)
            self.btn_stop.config(state=tk.NORMAL, bg=self.accent_red)
            self.btn_export.config(state=tk.DISABLED)
        elif state == "paused":
            self.lbl_status.config(text="PAUSED (일시 정지됨)", fg="#ffffff", bg=self.accent_amber)
        elif state == "stopping":
            self.lbl_status.config(text="STOPPING (중지 중...)", fg="#ffffff", bg=self.accent_red)
        elif state in ["completed", "stopped"]:
            status_text = "COMPLETED (점검 완료)" if state == "completed" else "STOPPED (중단됨)"
            status_color = self.accent_green if state == "completed" else self.accent_red
            self.lbl_status.config(text=status_text, fg="#ffffff", bg=status_color)
            self.btn_start.config(state=tk.NORMAL, bg=self.accent_green)
            self.btn_pause.config(state=tk.DISABLED, text="일시 정지", bg=self.bg_subpanel)
            self.btn_stop.config(state=tk.DISABLED, bg=self.bg_subpanel)
            self.btn_export.config(state=tk.NORMAL)

    def reset_ui(self):
        self.progress_bar["value"] = 0
        self.lbl_progress_title.config(text="전체 진행률: 0.0%")
        self.lbl_timer.config(text="소요시간: 00:00.0")
        self.lbl_task_info.config(text="스캔 초기화 중...")
        self.box_subnets.config(text="0")
        self.box_hosts.config(text="0")
        self.box_ports.config(text="0")
        self.box_speed.config(text="0 pps")

        self.feed_list.delete(0, tk.END)
        self.feed_list.insert(tk.END, "[시작] 스캔 작업이 시작되었습니다...")

        # Clear summary tree
        for row in self.tree_summary.get_children():
            self.tree_summary.delete(row)

        # Clear dynamic tabs except summary and logs
        for cidr, (frame, _, _) in list(self.subnet_tab_map.items()):
            self.notebook.forget(frame)
        self.subnet_tab_map.clear()
        self.current_results.clear()

    # Poll Queue for Thread-Safe UI Updates (capped to prevent GUI freezing)
    def poll_queue(self):
        try:
            count = 0
            while count < 25:
                try:
                    msg_type, data = self.msg_queue.get_nowait()
                except queue.Empty:
                    break
                if msg_type == "progress":
                    self.handle_progress(data)
                elif msg_type == "event":
                    self.handle_event(data)
                elif msg_type == "finished":
                    self.update_status(data)
                count += 1
        finally:
            self.root.after(40, self.poll_queue)

    def handle_progress(self, data):
        state = data.get("state", "idle")
        phase_name = data.get("phase_name", "전체 진행률")
        pct = data.get("percentage", 0.0)

        if state == "completed":
            self.progress_bar["value"] = 100.0
            self.lbl_progress_title.config(text="스캔 완료 (100.0%)")
        else:
            self.progress_bar["value"] = pct
            self.lbl_progress_title.config(text=f"{phase_name}: {pct:.1f}%")

        elapsed = data.get("elapsed_seconds", 0)
        mins = int(elapsed // 60)
        secs = elapsed % 60
        self.lbl_timer.config(text=f"소요시간: {mins:02d}:{secs:04.1f}")

        total = data.get("total_tasks", 0)
        completed = data.get("completed_tasks", 0)
        pps = data.get("speed_pps", 0)
        eta = data.get("eta_seconds", 0)
        eta_str = f"{eta}초" if eta > 0 else ("완료" if state == "completed" else "--")
        phase_detail = data.get("phase_detail", "")

        if phase_detail:
            info_text = f"[{phase_name}] 대상: {phase_detail} (총 {total:,}건) | {completed:,} 완료 ({pct:.1f}%) | 속도: {pps} pps | 예상 남은 시간: {eta_str}"
        else:
            info_text = f"[{phase_name}] {completed:,} / {total:,} 작업 완료 ({pct:.1f}%) | 속도: {pps} pps | 예상 남은 시간: {eta_str}"

        self.lbl_task_info.config(text=info_text)

        subnet_stats = data.get("subnet_stats", {})
        self.box_subnets.config(text=str(len(subnet_stats)))
        self.box_hosts.config(text=str(data.get("alive_hosts_count", 0)))
        self.box_ports.config(text=str(data.get("open_ports_count", 0)))
        self.box_speed.config(text=f"{pps} pps")

        # Throttle summary tree updates to keep UI super smooth
        now = time.time()
        if now - self.last_tree_update > 0.25 or data.get("state") in ["completed", "stopped"]:
            self.update_summary_tree(subnet_stats)
            self.last_tree_update = now

    def handle_event(self, evt):
        msg = f"[{evt.get('time', '')}] {evt.get('message', '')}"
        self.feed_list.insert(0, msg)
        if self.feed_list.size() > 100:
            self.feed_list.delete(100, tk.END)

        # Append to Live Logs Tab
        if hasattr(self, "txt_logs"):
            log_line = f"[{evt.get('time', '')}] [{evt.get('type', 'INFO').upper()}] {evt.get('message', '')}\n"
            self.txt_logs.insert(tk.END, log_line)
            self.txt_logs.see(tk.END)

        if evt.get("type") == "port_discovered" and evt.get("data"):
            item = evt["data"]
            cidr = item["subnet"]
            self.ensure_subnet_tab(cidr)
            self.add_subnet_result_row(cidr, item)

    def update_summary_tree(self, stats_map):
        current_rows = {self.tree_summary.item(item, "values")[1]: item for item in self.tree_summary.get_children()}

        for idx, (cidr, s) in enumerate(stats_map.items(), start=1):
            values = (
                idx,
                cidr,
                s.get("total_ips", 0),
                s.get("alive_hosts", 0),
                s.get("open_ports", 0),
                s.get("status", "Scanning")
            )
            if cidr in current_rows:
                self.tree_summary.item(current_rows[cidr], values=values)
            else:
                self.tree_summary.insert("", tk.END, values=values)
            self.ensure_subnet_tab(cidr)

    def add_subnet_result_row(self, cidr, item):
        if cidr not in self.subnet_tab_map:
            self.ensure_subnet_tab(cidr)

        frame, tree, count_label = self.subnet_tab_map[cidr]
        row_count = len(tree.get_children()) + 1

        values = (
            row_count,
            item.get("ip", ""),
            item.get("hostname", "-"),
            item.get("port", ""),
            item.get("protocol", "TCP"),
            item.get("state", "Open"),
            item.get("service", ""),
            item.get("banner", ""),
            f"{item.get('rtt_ms', 0)} ms",
            item.get("timestamp", "")
        )
        tree.insert("", tk.END, values=values)

        count_label.config(text=f"발견된 오픈 포트: {row_count}건")
        self.notebook.tab(frame, text=f" {cidr} ({row_count}) ")

    def export_excel(self):
        if not self.check_and_apply_license(show_dialog_if_invalid=True):
            return

        progress_data = self.scanner.get_progress_data()
        progress_data["results_by_subnet"] = self.scanner.results_by_subnet
        progress_data["subnet_stats"] = self.scanner.subnet_stats

        default_filename = f"PortScan_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx"
        save_path = filedialog.asksaveasfilename(
            defaultextension=".xlsx",
            filetypes=[("Excel Files", "*.xlsx"), ("All Files", "*.*")],
            initialfile=default_filename,
            title="엑셀 보고서 저장 위치 선택"
        )
        if not save_path:
            return

        try:
            wb_bytes = generate_excel_report(progress_data)
            with open(save_path, "wb") as f:
                f.write(wb_bytes.getvalue())
            messagebox.showinfo("저장 완료", f"엑셀 보고서가 성공적으로 저장되었습니다:\n{save_path}")
        except Exception as e:
            messagebox.showerror("저장 실패", f"엑셀 보고서 생성 중 오류가 발생했습니다:\n{e}")

    # ==========================================================================
    # License Enforcement & Management UI
    # ==========================================================================
    def check_and_apply_license(self, show_dialog_if_invalid: bool = False) -> bool:
        status = self.license_manager.verify()
        self.license_status = status

        if status.valid:
            if status.license_type == "INTERNAL":
                self.lbl_license_badge.config(
                    text=f"라이선스: {status.customer} (내부용)",
                    fg="#e0f2fe",
                    bg=self.accent_cyan,
                )
            else:
                self.lbl_license_badge.config(
                    text=f"라이선스: {status.customer} (인증됨)",
                    fg="#ffffff",
                    bg="#166534",
                )
            if self.scanner.state not in ("running", "paused"):
                self.btn_start.config(state=tk.NORMAL, bg=self.accent_green)
            return True
        else:
            short_reason = {
                "MISSING": "라이선스 없음",
                "EXPIRED": "기간 만료됨",
                "CLOCK_ROLLBACK": "시간 조작 감지",
                "CLOCK_TAMPERED": "무결성 변조 감지",
                "INVALID_SIGNATURE": "위변조된 라이선스",
                "REVOKED": "해지된 라이선스",
            }.get(status.code, "라이선스 오류")
            self.lbl_license_badge.config(
                text=f"사용 차단 ({short_reason})",
                fg="#ffffff",
                bg=self.accent_red,
            )
            # Lock scan & export controls
            if self.scanner.state in ("running", "paused"):
                self.scanner.stop()
            self.btn_start.config(state=tk.DISABLED, bg=self.bg_subpanel)
            self.btn_export.config(state=tk.DISABLED)

            if show_dialog_if_invalid:
                self.open_license_dialog(force_blocking=True)
            return False

    def periodic_license_check(self):
        try:
            was_valid = bool(self.license_status and self.license_status.valid)
            is_valid = self.check_and_apply_license(show_dialog_if_invalid=False)
            if was_valid and not is_valid:
                self.open_license_dialog(force_blocking=True)
        finally:
            self.root.after(60000, self.periodic_license_check)

    def open_license_dialog(self, force_blocking: bool = False):
        status = self.license_status or self.license_manager.verify()

        dlg = tk.Toplevel(self.root)
        dlg.title("CyberPort Scanner - 라이선스 인증 및 관리")
        ico_path = get_resource_path("app.ico")
        if os.path.exists(ico_path):
            try:
                dlg.iconbitmap(ico_path)
            except Exception:
                pass
        dlg.minsize(560, 400)
        dlg.resizable(True, True)
        dlg.configure(bg=self.bg_panel)
        dlg.transient(self.root)
        dlg.grab_set()

        # Status Header
        hdr_bg = "#14532d" if status.valid else "#7f1d1d"
        hdr_fg = "#4ade80" if status.valid else "#fecaca"
        hdr_title = "라이선스 인증 완료" if status.valid else "라이선스 인증 필요 / 사용 제한"

        hdr = tk.Frame(dlg, bg=hdr_bg, padx=18, pady=12)
        hdr.pack(fill=tk.X)
        tk.Label(hdr, text=hdr_title, font=("맑은 고딕", 12, "bold"), fg=hdr_fg, bg=hdr_bg).pack(anchor="w")

        # Body
        body = tk.Frame(dlg, bg=self.bg_panel, padx=20, pady=14)
        body.pack(fill=tk.BOTH, expand=True)

        msg_box = tk.Label(
            body,
            text=status.message,
            font=("맑은 고딕", 9),
            fg=self.fg_main,
            bg=self.bg_subpanel,
            justify="left",
            wraplength=500,
            padx=12,
            pady=10,
            anchor="w",
        )
        msg_box.pack(fill=tk.X, pady=(0, 12))

        info_frame = tk.Frame(body, bg=self.bg_input, padx=12, pady=10)
        info_frame.pack(fill=tk.X, pady=(0, 14))

        rows = [
            ("고객사 / 대상", status.customer or "-"),
            ("인증 상태", "정상 인증됨" if status.valid else "사용 제한됨"),
            ("라이선스 ID", status.license_id or "-"),
            ("파일 위치", status.license_path or self.license_manager.get_primary_license_path()),
        ]
        for k, v in rows:
            r = tk.Frame(info_frame, bg=self.bg_input)
            r.pack(fill=tk.X, pady=2)
            tk.Label(r, text=f"{k}:", width=13, anchor="w", font=("맑은 고딕", 8, "bold"), fg=self.fg_muted, bg=self.bg_input).pack(side=tk.LEFT)
            tk.Label(r, text=v, anchor="w", font=("Consolas", 8), fg=self.fg_main, bg=self.bg_input).pack(side=tk.LEFT, fill=tk.X, expand=True)

        def on_import_license():
            src = filedialog.askopenfilename(
                parent=dlg,
                title=f"{LICENSE_FILENAME} 파일 선택",
                filetypes=[("License File", "*.lic"), ("All Files", "*.*")],
            )
            if not src:
                return
            ok, res = self.license_manager.install_license_file(src)
            if not ok:
                messagebox.showerror("라이선스 등록 실패", res, parent=dlg)
                return
            if self.check_and_apply_license(show_dialog_if_invalid=False):
                messagebox.showinfo("등록 완료", "라이선스가 성공적으로 인증되었습니다.", parent=dlg)
                dlg.destroy()
            else:
                new_st = self.license_status
                messagebox.showwarning("인증 실패", new_st.message if new_st else "유효하지 않은 라이선스입니다.", parent=dlg)
                dlg.destroy()
                self.open_license_dialog(force_blocking=force_blocking)

        def on_open_folder():
            folder = get_base_dir()
            try:
                os.startfile(folder)
            except Exception as e:
                messagebox.showerror("오류", f"폴더를 열 수 없습니다:\n{e}", parent=dlg)

        def on_recheck():
            if self.check_and_apply_license(show_dialog_if_invalid=False):
                messagebox.showinfo("인증 완료", "라이선스가 정상적으로 확인되었습니다.", parent=dlg)
                dlg.destroy()
            else:
                dlg.destroy()
                self.open_license_dialog(force_blocking=force_blocking)

        btn_bar = tk.Frame(body, bg=self.bg_panel)
        btn_bar.pack(fill=tk.X, side=tk.BOTTOM)

        tk.Button(
            btn_bar,
            text=f"{LICENSE_FILENAME} 파일 불러오기",
            font=("맑은 고딕", 9, "bold"),
            bg=self.accent_blue,
            fg="#ffffff",
            activebackground=self.accent_blue_hover,
            activeforeground="#ffffff",
            relief="flat",
            padx=12,
            pady=7,
            cursor="hand2",
            command=on_import_license,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            btn_bar,
            text="설치 폴더 열기",
            font=("맑은 고딕", 9),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            activebackground="#3a3a45",
            activeforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=7,
            cursor="hand2",
            command=on_open_folder,
        ).pack(side=tk.LEFT, padx=(0, 6))

        tk.Button(
            btn_bar,
            text="다시 확인",
            font=("맑은 고딕", 9),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            activebackground="#3a3a45",
            activeforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=7,
            cursor="hand2",
            command=on_recheck,
        ).pack(side=tk.LEFT)

        if force_blocking and not status.valid:
            tk.Button(
                btn_bar,
                text="프로그램 종료",
                font=("맑은 고딕", 9, "bold"),
                bg=self.accent_red,
                fg="#ffffff",
                activebackground="#b91c1c",
                activeforeground="#ffffff",
                relief="flat",
                padx=12,
                pady=7,
                cursor="hand2",
                command=lambda: (dlg.destroy(), self.root.destroy()),
            ).pack(side=tk.RIGHT)
        else:
            tk.Button(
                btn_bar,
                text="닫기",
                font=("맑은 고딕", 9),
                bg=self.bg_subpanel,
                fg=self.fg_main,
                relief="flat",
                padx=14,
                pady=7,
                cursor="hand2",
                command=dlg.destroy,
            ).pack(side=tk.RIGHT)

def main():
    import multiprocessing
    multiprocessing.freeze_support()
    root = tk.Tk()
    app = CyberPortScannerGUI(root)
    root.mainloop()

if __name__ == "__main__":
    main()
