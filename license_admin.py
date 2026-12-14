import os
import sys
import json
import uuid
from datetime import datetime, timedelta
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

from license_manager import (
    sign_license_payload,
    LicenseManager,
    LICENSE_FILENAME,
)


def get_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def get_resource_path(relative_path: str) -> str:
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(get_base_dir(), relative_path)


class LicenseAdminGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("CyberPort Scanner - 본사 라이선스 관리 도구 (Admin Only)")
        self.root.geometry("920x680")
        self.root.minsize(820, 600)

        ico_path = get_resource_path("app.ico")
        if os.path.exists(ico_path):
            try:
                self.root.iconbitmap(default=ico_path)
            except Exception:
                try:
                    self.root.iconbitmap(ico_path)
                except Exception:
                    pass

        self.bg_main = "#18181c"
        self.bg_panel = "#222227"
        self.bg_subpanel = "#2a2a32"
        self.bg_input = "#131316"
        self.border_color = "#363640"
        self.fg_main = "#f3f4f6"
        self.fg_muted = "#9ca3af"
        self.accent_blue = "#2563eb"
        self.accent_green = "#16a34a"
        self.accent_amber = "#d97706"
        self.accent_red = "#dc2626"
        self.accent_cyan = "#0284c7"

        self.root.configure(bg=self.bg_main)
        self.setup_styles()

        self.private_key_path = self.find_default_private_key()
        self.history_file = os.path.join(get_base_dir(), "issued_history.json")
        self.verifier = LicenseManager()

        self.build_ui()
        self.refresh_key_status()
        self.load_history()

    def setup_styles(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TNotebook", background=self.bg_main, borderwidth=0)
        style.configure(
            "TNotebook.Tab",
            background="#2a2a32",
            foreground=self.fg_muted,
            padding=[14, 7],
            font=("맑은 고딕", 9, "bold"),
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", self.accent_blue), ("active", "#383842")],
            foreground=[("selected", "#ffffff"), ("active", "#ffffff")],
        )
        style.configure(
            "Treeview",
            background="#18181c",
            foreground="#f3f4f6",
            fieldbackground="#18181c",
            rowheight=26,
            font=("맑은 고딕", 9),
        )
        style.configure(
            "Treeview.Heading",
            background="#222227",
            foreground="#e5e7eb",
            font=("맑은 고딕", 9, "bold"),
            padding=[6, 5],
        )
        style.map("Treeview", background=[("selected", self.accent_blue)], foreground=[("selected", "#ffffff")])

    def find_default_private_key(self) -> str:
        base = get_base_dir()
        candidates = [
            os.path.join(base, "private_key.pem"),
            os.path.join(base, "admin_keys", "private_key.pem"),
            os.path.join(os.path.dirname(base), "admin_keys", "private_key.pem"),
        ]
        for c in candidates:
            if os.path.isfile(c):
                return c
        return ""

    def build_ui(self):
        # Header
        header = tk.Frame(
            self.root,
            bg=self.bg_panel,
            padx=18,
            pady=12,
            highlightbackground=self.border_color,
            highlightthickness=1,
        )
        header.pack(fill=tk.X, padx=14, pady=(12, 8))

        left_h = tk.Frame(header, bg=self.bg_panel)
        left_h.pack(side=tk.LEFT)
        tk.Label(
            left_h,
            text="CyberPort Scanner 라이선스 관리자 (HQ Admin)",
            font=("맑은 고딕", 13, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
        ).pack(anchor="w")
        tk.Label(
            left_h,
            text="Ed25519 전자서명 기반 고객사 기간제 / 본사 내부용 라이선스 발급 및 검증 도구",
            font=("맑은 고딕", 8),
            fg=self.fg_muted,
            bg=self.bg_panel,
        ).pack(anchor="w")

        right_h = tk.Frame(header, bg=self.bg_panel)
        right_h.pack(side=tk.RIGHT)
        self.lbl_key_status = tk.Label(
            right_h,
            text="개인키 확인 중...",
            font=("맑은 고딕", 9, "bold"),
            fg=self.fg_muted,
            bg=self.bg_subpanel,
            padx=10,
            pady=5,
        )
        self.lbl_key_status.pack(side=tk.LEFT, padx=(0, 8))
        tk.Button(
            right_h,
            text="개인키 선택 (.pem)",
            font=("맑은 고딕", 8, "bold"),
            bg=self.bg_subpanel,
            fg=self.fg_main,
            activebackground="#3a3a45",
            activeforeground="#ffffff",
            relief="flat",
            padx=10,
            pady=5,
            cursor="hand2",
            command=self.select_private_key,
        ).pack(side=tk.LEFT)

        # Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=14, pady=(4, 14))

        self.tab_issue = tk.Frame(self.notebook, bg=self.bg_panel, padx=20, pady=18)
        self.tab_inspect = tk.Frame(self.notebook, bg=self.bg_panel, padx=20, pady=18)
        self.tab_history = tk.Frame(self.notebook, bg=self.bg_panel, padx=16, pady=16)

        self.notebook.add(self.tab_issue, text="  라이선스 발급 / 연장 / 해지  ")
        self.notebook.add(self.tab_inspect, text="  라이선스 파일 검증 / 조회  ")
        self.notebook.add(self.tab_history, text="  발급 이력 관리  ")

        self.build_issue_tab()
        self.build_inspect_tab()
        self.build_history_tab()

    def build_issue_tab(self):
        # License Type
        tk.Label(
            self.tab_issue,
            text="1. 라이선스 유형 선택",
            font=("맑은 고딕", 10, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
        ).pack(anchor="w", pady=(0, 6))

        type_frame = tk.Frame(self.tab_issue, bg=self.bg_subpanel, padx=14, pady=10)
        type_frame.pack(fill=tk.X, pady=(0, 14))

        self.var_lic_type = tk.StringVar(value="CLIENT")
        types = [
            ("고객사 기간제 (CLIENT) - 지정된 만료일까지 사용, PC 시간 롤백 방지 적용", "CLIENT"),
            ("본사 내부용 무제한 (INTERNAL) - 기간 제한 없음, 컨설턴트 내부 사용 전용", "INTERNAL"),
            ("라이선스 해지용 (REVOKED) - 기존 라이선스 덮어쓰기 및 즉시 사용 차단용", "REVOKED"),
        ]
        for text, val in types:
            tk.Radiobutton(
                type_frame,
                text=text,
                variable=self.var_lic_type,
                value=val,
                font=("맑은 고딕", 9),
                fg=self.fg_main,
                bg=self.bg_subpanel,
                selectcolor=self.bg_input,
                activebackground=self.bg_subpanel,
                activeforeground="#ffffff",
                command=self.on_type_changed,
            ).pack(anchor="w", pady=2)

        # Customer / Target
        tk.Label(
            self.tab_issue,
            text="2. 고객사명 / 발급 대상",
            font=("맑은 고딕", 10, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
        ).pack(anchor="w", pady=(0, 4))

        self.ent_customer = tk.Entry(
            self.tab_issue,
            font=("맑은 고딕", 10),
            bg=self.bg_input,
            fg="#ffffff",
            insertbackground="#ffffff",
            relief="flat",
            bd=6,
        )
        self.ent_customer.pack(fill=tk.X, pady=(0, 14))
        self.ent_customer.insert(0, "OO고객사")

        # Expiration Date
        self.exp_container = tk.Frame(self.tab_issue, bg=self.bg_panel)
        self.exp_container.pack(fill=tk.X, pady=(0, 14))

        tk.Label(
            self.exp_container,
            text="3. 만료 일시 설정 (기간제 전용)",
            font=("맑은 고딕", 10, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
        ).pack(anchor="w", pady=(0, 6))

        date_row = tk.Frame(self.exp_container, bg=self.bg_panel)
        date_row.pack(fill=tk.X, pady=(0, 6))

        tk.Label(date_row, text="만료일 (YYYY-MM-DD):", font=("맑은 고딕", 9), fg=self.fg_muted, bg=self.bg_panel).pack(side=tk.LEFT)
        self.ent_exp_date = tk.Entry(
            date_row,
            width=14,
            font=("Consolas", 10, "bold"),
            bg=self.bg_input,
            fg="#ffffff",
            insertbackground="#ffffff",
            relief="flat",
            bd=5,
        )
        self.ent_exp_date.pack(side=tk.LEFT, padx=(8, 14))
        default_exp = (datetime.now() + timedelta(days=30)).strftime("%Y-%m-%d")
        self.ent_exp_date.insert(0, default_exp)

        tk.Label(date_row, text="시각 (HH:MM:SS):", font=("맑은 고딕", 9), fg=self.fg_muted, bg=self.bg_panel).pack(side=tk.LEFT)
        self.ent_exp_time = tk.Entry(
            date_row,
            width=10,
            font=("Consolas", 10),
            bg=self.bg_input,
            fg="#ffffff",
            insertbackground="#ffffff",
            relief="flat",
            bd=5,
        )
        self.ent_exp_time.pack(side=tk.LEFT, padx=(8, 0))
        self.ent_exp_time.insert(0, "23:59:59")

        preset_row = tk.Frame(self.exp_container, bg=self.bg_panel)
        preset_row.pack(fill=tk.X)
        tk.Label(preset_row, text="빠른 기간 선택:", font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_panel).pack(side=tk.LEFT, padx=(0, 8))
        for label, days in [("+7일", 7), ("+14일", 14), ("+30일 (1개월)", 30), ("+90일 (3개월)", 90), ("+180일", 180), ("+1년", 365)]:
            tk.Button(
                preset_row,
                text=label,
                font=("맑은 고딕", 8),
                bg=self.bg_subpanel,
                fg=self.fg_main,
                activebackground="#3c3c48",
                activeforeground="#ffffff",
                relief="flat",
                padx=8,
                pady=3,
                cursor="hand2",
                command=lambda d=days: self.set_expiry_days(d),
            ).pack(side=tk.LEFT, padx=3)

        # Note
        tk.Label(
            self.tab_issue,
            text="4. 비고 / 발급 사유 (선택)",
            font=("맑은 고딕", 10, "bold"),
            fg=self.fg_main,
            bg=self.bg_panel,
        ).pack(anchor="w", pady=(0, 4))

        self.ent_note = tk.Entry(
            self.tab_issue,
            font=("맑은 고딕", 9),
            bg=self.bg_input,
            fg="#ffffff",
            insertbackground="#ffffff",
            relief="flat",
            bd=6,
        )
        self.ent_note.pack(fill=tk.X, pady=(0, 18))
        self.ent_note.insert(0, "컨설턴트 철수 후 추가 확인용")

        # Issue Button
        btn_row = tk.Frame(self.tab_issue, bg=self.bg_panel)
        btn_row.pack(fill=tk.X, pady=(6, 0))

        self.btn_issue = tk.Button(
            btn_row,
            text="license.lic 파일 발급 및 저장",
            font=("맑은 고딕", 11, "bold"),
            bg=self.accent_green,
            fg="#ffffff",
            activebackground="#15803d",
            activeforeground="#ffffff",
            relief="flat",
            padx=22,
            pady=10,
            cursor="hand2",
            command=self.issue_license,
        )
        self.btn_issue.pack(side=tk.LEFT)

        tk.Label(
            btn_row,
            text="※ 발급된 license.lic 파일을 고객사에 전달하여 설치 폴더에 복사/붙여넣기 하도록 안내하세요.",
            font=("맑은 고딕", 8),
            fg=self.fg_muted,
            bg=self.bg_panel,
        ).pack(side=tk.LEFT, padx=14)

    def build_inspect_tab(self):
        top = tk.Frame(self.tab_inspect, bg=self.bg_panel)
        top.pack(fill=tk.X, pady=(0, 12))

        tk.Button(
            top,
            text="license.lic 파일 불러오기 및 서명 검증",
            font=("맑은 고딕", 10, "bold"),
            bg=self.accent_blue,
            fg="#ffffff",
            activebackground="#1d4ed8",
            activeforeground="#ffffff",
            relief="flat",
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.inspect_license,
        ).pack(side=tk.LEFT)

        self.txt_inspect = tk.Text(
            self.tab_inspect,
            font=("Consolas", 10),
            bg=self.bg_input,
            fg=self.fg_main,
            relief="flat",
            bd=10,
            state=tk.DISABLED,
        )
        self.txt_inspect.pack(fill=tk.BOTH, expand=True)

    def build_history_tab(self):
        cols = ("issued_at", "license_id", "license_type", "customer", "expires_at", "note")
        self.tree_history = ttk.Treeview(self.tab_history, columns=cols, show="headings")
        headers = [
            ("issued_at", "발급 일시", 145),
            ("license_id", "라이선스 ID", 155),
            ("license_type", "유형", 85),
            ("customer", "고객사 / 대상", 150),
            ("expires_at", "만료 일시", 145),
            ("note", "비고", 180),
        ]
        for cid, title, width in headers:
            self.tree_history.heading(cid, text=title)
            self.tree_history.column(cid, width=width, anchor="w")

        ysb = ttk.Scrollbar(self.tab_history, orient="vertical", command=self.tree_history.yview)
        self.tree_history.configure(yscrollcommand=ysb.set)
        self.tree_history.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        ysb.pack(side=tk.RIGHT, fill=tk.Y)

    def on_type_changed(self):
        ltype = self.var_lic_type.get()
        state = tk.NORMAL if ltype == "CLIENT" else tk.DISABLED
        self.ent_exp_date.config(state=state)
        self.ent_exp_time.config(state=state)
        if ltype == "INTERNAL":
            self.ent_customer.delete(0, tk.END)
            self.ent_customer.insert(0, "본사 보안컨설팅팀 (내부용)")
            self.ent_note.delete(0, tk.END)
            self.ent_note.insert(0, "본사 내부 무제한 라이선스")
        elif ltype == "REVOKED":
            self.ent_note.delete(0, tk.END)
            self.ent_note.insert(0, "관리자 요청에 의한 사용 중지")

    def set_expiry_days(self, days: int):
        if self.var_lic_type.get() != "CLIENT":
            self.var_lic_type.set("CLIENT")
            self.on_type_changed()
        target = (datetime.now() + timedelta(days=days)).strftime("%Y-%m-%d")
        self.ent_exp_date.delete(0, tk.END)
        self.ent_exp_date.insert(0, target)

    def select_private_key(self):
        path = filedialog.askopenfilename(
            title="본사 서명용 개인키 (private_key.pem) 선택",
            filetypes=[("PEM Private Key", "*.pem"), ("All Files", "*.*")],
        )
        if path:
            self.private_key_path = path
            self.refresh_key_status()

    def refresh_key_status(self):
        if self.private_key_path and os.path.isfile(self.private_key_path):
            self.lbl_key_status.config(
                text=f"개인키 로드됨: {os.path.basename(self.private_key_path)}",
                fg="#4ade80",
                bg="#14532d",
            )
        else:
            self.lbl_key_status.config(
                text="개인키 없음 (private_key.pem 선택 필요)",
                fg="#fca5a5",
                bg="#7f1d1d",
            )

    def issue_license(self):
        if not self.private_key_path or not os.path.isfile(self.private_key_path):
            messagebox.showerror("개인키 없음", "본사 서명용 개인키(private_key.pem)를 먼저 선택해주세요.")
            return

        customer = self.ent_customer.get().strip()
        if not customer:
            messagebox.showwarning("입력 오류", "고객사명 또는 발급 대상을 입력해주세요.")
            return

        lic_type = self.var_lic_type.get()
        now = datetime.now()
        expires_iso = None

        if lic_type == "CLIENT":
            date_str = self.ent_exp_date.get().strip()
            time_str = self.ent_exp_time.get().strip() or "23:59:59"
            try:
                exp_dt = datetime.strptime(f"{date_str} {time_str}", "%Y-%m-%d %H:%M:%S")
            except ValueError:
                messagebox.showerror("날짜 형식 오류", "만료일은 YYYY-MM-DD, 시각은 HH:MM:SS 형식으로 입력해주세요.")
                return
            if exp_dt <= now:
                if not messagebox.askyesno("만료일 확인", "지정한 만료 일시가 현재 시각보다 과거입니다. 그래도 발급하시겠습니까?"):
                    return
            expires_iso = exp_dt.isoformat(timespec="seconds")

        lic_id = f"CPS-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:6].upper()}"
        payload = {
            "license_id": lic_id,
            "customer": customer,
            "license_type": lic_type,
            "issued_at": now.isoformat(timespec="seconds"),
            "expires_at": expires_iso,
            "note": self.ent_note.get().strip(),
        }

        try:
            with open(self.private_key_path, "rb") as kf:
                priv_pem = kf.read()
            signed_doc = sign_license_payload(payload, priv_pem)
        except Exception as e:
            messagebox.showerror("서명 실패", f"라이선스 전자서명 생성 중 오류가 발생했습니다:\n{e}")
            return

        save_path = filedialog.asksaveasfilename(
            title="발급된 라이선스 파일 저장",
            defaultextension=".lic",
            initialfile=LICENSE_FILENAME,
            filetypes=[("License File", "*.lic"), ("All Files", "*.*")],
        )
        if not save_path:
            return

        try:
            with open(save_path, "w", encoding="utf-8") as f:
                json.dump(signed_doc, f, indent=2, ensure_ascii=False)
        except Exception as e:
            messagebox.showerror("저장 실패", f"파일 저장 실패:\n{e}")
            return

        self.append_history(payload)
        exp_disp = expires_iso.replace("T", " ") if expires_iso else "무제한"
        messagebox.showinfo(
            "발급 완료",
            f"라이선스 파일이 성공적으로 발급되었습니다.\n\n"
            f"• 파일 경로: {save_path}\n"
            f"• 라이선스 ID: {lic_id}\n"
            f"• 유형: {lic_type}\n"
            f"• 대상: {customer}\n"
            f"• 만료 일시: {exp_disp}",
        )

    def inspect_license(self):
        path = filedialog.askopenfilename(
            title="검증할 license.lic 파일 선택",
            filetypes=[("License File", "*.lic"), ("All Files", "*.*")],
        )
        if not path:
            return

        status = self.verifier.inspect_license_file(path)
        lines = [
            f"============================================================",
            f"  라이선스 파일 검증 결과",
            f"============================================================",
            f"  파일 경로   : {path}",
            f"  검증 상태   : {'[유효함]' if status.valid else '[유효하지 않음]'} ({status.code})",
            f"  상세 메시지 : {status.message}",
            f"------------------------------------------------------------",
            f"  라이선스 ID : {status.license_id or '-'}",
            f"  유형        : {status.license_type or '-'}",
            f"  고객사/대상 : {status.customer or '-'}",
            f"  발급 일시   : {status.issued_at.strftime('%Y-%m-%d %H:%M:%S') if status.issued_at else '-'}",
            f"  만료 일시   : {status.expires_at.strftime('%Y-%m-%d %H:%M:%S') if status.expires_at else ('무제한' if status.license_type == 'INTERNAL' else '-')}",
            f"  잔여 일수   : {f'D-{status.days_remaining}' if status.days_remaining is not None else ('무제한' if status.license_type == 'INTERNAL' else '-')}",
            f"  비고        : {status.note or '-'}",
            f"============================================================",
        ]
        self.txt_inspect.config(state=tk.NORMAL)
        self.txt_inspect.delete("1.0", tk.END)
        self.txt_inspect.insert("1.0", "\n".join(lines))
        self.txt_inspect.config(state=tk.DISABLED)

    def append_history(self, payload: dict):
        items = []
        if os.path.isfile(self.history_file):
            try:
                with open(self.history_file, "r", encoding="utf-8") as f:
                    items = json.load(f)
            except Exception:
                items = []
        items.insert(0, payload)
        try:
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(items, f, indent=2, ensure_ascii=False)
        except Exception:
            pass
        self.load_history()

    def load_history(self):
        for item in self.tree_history.get_children():
            self.tree_history.delete(item)
        if not os.path.isfile(self.history_file):
            return
        try:
            with open(self.history_file, "r", encoding="utf-8") as f:
                items = json.load(f)
            for p in items:
                self.tree_history.insert(
                    "",
                    tk.END,
                    values=(
                        (p.get("issued_at") or "").replace("T", " "),
                        p.get("license_id", ""),
                        p.get("license_type", ""),
                        p.get("customer", ""),
                        (p.get("expires_at") or "무제한").replace("T", " "),
                        p.get("note", ""),
                    ),
                )
        except Exception:
            pass


def main():
    import multiprocessing
    multiprocessing.freeze_support()
    root = tk.Tk()
    LicenseAdminGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
