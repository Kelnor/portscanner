import os
import sys
import shutil
import zipfile
import threading
import subprocess
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

if sys.platform == "win32":
    import winreg
else:
    winreg = None

APP_NAME = "CyberPort Scanner Enterprise"
APP_VERSION = "2.0.0"
APP_PUBLISHER = "CyberPort Security Team"
APP_EXE_NAME = "CyberPortScanner.exe"
UNINSTALL_REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\CyberPortScannerEnterprise"


def get_resource_path(relative_path: str) -> str:
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), relative_path)


def create_windows_shortcut(shortcut_path: str, target_path: str, working_dir: str, icon_path: str, description: str):
    """Create a .lnk shortcut via PowerShell WScript.Shell without external dependencies."""
    os.makedirs(os.path.dirname(shortcut_path), exist_ok=True)
    ps_script = (
        f'$ws = New-Object -ComObject WScript.Shell; '
        f'$s = $ws.CreateShortcut("{shortcut_path}"); '
        f'$s.TargetPath = "{target_path}"; '
        f'$s.WorkingDirectory = "{working_dir}"; '
        f'$s.IconLocation = "{icon_path},0"; '
        f'$s.Description = "{description}"; '
        f'$s.Save()'
    )
    creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_script],
        check=False,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        creationflags=creationflags,
    )


def register_uninstaller(install_dir: str, uninstall_bat: str, icon_path: str):
    if winreg is None:
        return
    try:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, UNINSTALL_REG_PATH) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
            winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
            winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, APP_PUBLISHER)
            winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, install_dir)
            winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, icon_path)
            winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'cmd.exe /c "{uninstall_bat}"')
            winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
    except Exception:
        pass


def write_uninstaller_script(install_dir: str, desktop_lnk: str, startmenu_dir: str) -> str:
    uninstall_bat = os.path.join(install_dir, "uninstall.bat")
    content = f"""@echo off
chcp 65001 >nul
title {APP_NAME} 제거
echo ================================================================
echo   {APP_NAME} 프로그램을 제거합니다.
echo ================================================================
echo.
taskkill /f /im {APP_EXE_NAME} >nul 2>&1
if exist "{desktop_lnk}" del /f /q "{desktop_lnk}" >nul 2>&1
if exist "{startmenu_dir}" rmdir /s /q "{startmenu_dir}" >nul 2>&1
reg delete "HKCU\\{UNINSTALL_REG_PATH}" /f >nul 2>&1
echo [*] 제거가 완료되었습니다.
start "" /min cmd /c "timeout /t 2 /nobreak >nul & rmdir /s /q "{install_dir}""
exit /b 0
"""
    with open(uninstall_bat, "w", encoding="utf-8") as f:
        f.write(content)
    return uninstall_bat


class SetupWizardGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title(f"{APP_NAME} 설치 마법사")
        self.root.minsize(620, 520)
        self.root.resizable(True, True)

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
        self.fg_main = "#f3f4f6"
        self.fg_muted = "#9ca3af"
        self.accent_blue = "#2563eb"
        self.accent_green = "#16a34a"

        self.root.configure(bg=self.bg_main)

        default_dir = os.path.join(
            os.environ.get("LOCALAPPDATA", os.path.expanduser("~")),
            "CyberPortScanner",
        )
        self.var_install_dir = tk.StringVar(value=default_dir)
        self.var_license_file = tk.StringVar(value="")
        self.var_desktop_shortcut = tk.BooleanVar(value=True)
        self.var_startmenu_shortcut = tk.BooleanVar(value=True)
        self.var_launch_after = tk.BooleanVar(value=True)

        # Auto-detect license.lic next to Setup.exe if present
        exe_dir = os.path.dirname(sys.executable) if getattr(sys, "frozen", False) else os.path.dirname(os.path.abspath(__file__))
        nearby_lic = os.path.join(exe_dir, "license.lic")
        if os.path.isfile(nearby_lic):
            self.var_license_file.set(nearby_lic)

        self.installing = False
        self.install_done = False

        self.build_ui()

    def build_ui(self):
        # Banner (Top)
        banner = tk.Frame(self.root, bg=self.bg_panel, padx=24, pady=16)
        banner.pack(fill=tk.X, side=tk.TOP)
        tk.Label(banner, text=f"{APP_NAME} Setup", font=("맑은 고딕", 15, "bold"), fg=self.fg_main, bg=self.bg_panel).pack(anchor="w")
        tk.Label(
            banner,
            text=f"버전 {APP_VERSION}  |  실행 파일 및 필수 DLL 모듈을 PC에 설치합니다.",
            font=("맑은 고딕", 9),
            fg=self.fg_muted,
            bg=self.bg_panel,
        ).pack(anchor="w", pady=(3, 0))

        # Footer buttons (Packed BEFORE content so buttons are NEVER clipped on high DPI)
        footer = tk.Frame(self.root, bg=self.bg_panel, padx=24, pady=12)
        footer.pack(fill=tk.X, side=tk.BOTTOM)

        self.btn_cancel = tk.Button(footer, text="취소", font=("맑은 고딕", 9), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", padx=16, pady=7, cursor="hand2", command=self.root.destroy)
        self.btn_cancel.pack(side=tk.RIGHT)

        self.btn_install = tk.Button(footer, text="설치 시작", font=("맑은 고딕", 10, "bold"), bg=self.accent_blue, fg="#ffffff", activebackground="#1d4ed8", activeforeground="#ffffff", relief="flat", padx=22, pady=7, cursor="hand2", command=self.start_install)
        self.btn_install.pack(side=tk.RIGHT, padx=(0, 10))

        # Content
        self.content = tk.Frame(self.root, bg=self.bg_main, padx=24, pady=14)
        self.content.pack(fill=tk.BOTH, expand=True)

        # 1. Install directory
        tk.Label(self.content, text="1. 설치 경로 선택", font=("맑은 고딕", 10, "bold"), fg=self.fg_main, bg=self.bg_main).pack(anchor="w", pady=(0, 4))
        dir_row = tk.Frame(self.content, bg=self.bg_main)
        dir_row.pack(fill=tk.X, pady=(0, 14))
        self.ent_dir = tk.Entry(dir_row, textvariable=self.var_install_dir, font=("Consolas", 9), bg=self.bg_input, fg="#ffffff", insertbackground="#ffffff", relief="flat", bd=6)
        self.ent_dir.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.btn_browse_dir = tk.Button(dir_row, text="찾아보기...", font=("맑은 고딕", 9), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", padx=12, pady=5, cursor="hand2", command=self.browse_dir)
        self.btn_browse_dir.pack(side=tk.RIGHT)

        # 2. Optional license.lic
        tk.Label(self.content, text="2. 라이선스 파일 (license.lic) 함께 설치 (선택 사항)", font=("맑은 고딕", 10, "bold"), fg=self.fg_main, bg=self.bg_main).pack(anchor="w", pady=(0, 2))
        tk.Label(self.content, text="설치 후 해당 폴더에 license.lic 파일을 직접 복사/붙여넣기 하셔도 됩니다.", font=("맑은 고딕", 8), fg=self.fg_muted, bg=self.bg_main).pack(anchor="w", pady=(0, 4))
        lic_row = tk.Frame(self.content, bg=self.bg_main)
        lic_row.pack(fill=tk.X, pady=(0, 14))
        self.ent_lic = tk.Entry(lic_row, textvariable=self.var_license_file, font=("Consolas", 9), bg=self.bg_input, fg="#ffffff", insertbackground="#ffffff", relief="flat", bd=6)
        self.ent_lic.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        self.btn_browse_lic = tk.Button(lic_row, text="파일 선택...", font=("맑은 고딕", 9), bg=self.bg_subpanel, fg=self.fg_main, relief="flat", padx=12, pady=5, cursor="hand2", command=self.browse_license)
        self.btn_browse_lic.pack(side=tk.RIGHT)

        # 3. Options
        opt_frame = tk.Frame(self.content, bg=self.bg_panel, padx=14, pady=10)
        opt_frame.pack(fill=tk.X, pady=(0, 16))
        tk.Checkbutton(opt_frame, text="바탕화면 바로가기 생성", variable=self.var_desktop_shortcut, font=("맑은 고딕", 9), fg=self.fg_main, bg=self.bg_panel, selectcolor=self.bg_input, activebackground=self.bg_panel, activeforeground="#ffffff").pack(anchor="w")
        tk.Checkbutton(opt_frame, text="시작 메뉴 프로그램 등록 및 제어판 제거 지원", variable=self.var_startmenu_shortcut, font=("맑은 고딕", 9), fg=self.fg_main, bg=self.bg_panel, selectcolor=self.bg_input, activebackground=self.bg_panel, activeforeground="#ffffff").pack(anchor="w")
        tk.Checkbutton(opt_frame, text="설치 완료 후 CyberPort Scanner 바로 실행", variable=self.var_launch_after, font=("맑은 고딕", 9), fg=self.fg_main, bg=self.bg_panel, selectcolor=self.bg_input, activebackground=self.bg_panel, activeforeground="#ffffff").pack(anchor="w")

        # Progress
        self.lbl_progress = tk.Label(self.content, text="설치 준비 완료", font=("맑은 고딕", 9), fg=self.fg_muted, bg=self.bg_main)
        self.lbl_progress.pack(anchor="w", pady=(0, 4))
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Setup.Horizontal.TProgressbar", troughcolor=self.bg_subpanel, background=self.accent_blue, bordercolor=self.bg_main)
        self.progress = ttk.Progressbar(self.content, orient="horizontal", mode="determinate", style="Setup.Horizontal.TProgressbar")
        self.progress.pack(fill=tk.X)

        # Auto-fit window height to content for any Windows DPI scaling (100% ~ 200%)
        self.root.update_idletasks()
        req_w = max(640, self.root.winfo_reqwidth() + 20)
        req_h = max(540, self.root.winfo_reqheight() + 20)
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - req_w) // 2)
        y = max(0, (sh - req_h) // 2)
        self.root.geometry(f"{req_w}x{req_h}+{x}+{y}")

    def browse_dir(self):
        d = filedialog.askdirectory(title="설치 폴더 선택", initialdir=self.var_install_dir.get())
        if d:
            if os.path.basename(d).lower() != "cyberportscanner":
                d = os.path.join(d, "CyberPortScanner")
            self.var_install_dir.set(d)

    def browse_license(self):
        p = filedialog.askopenfilename(title="license.lic 파일 선택", filetypes=[("License File", "*.lic"), ("All Files", "*.*")])
        if p:
            self.var_license_file.set(p)

    def start_install(self):
        if self.install_done:
            if self.var_launch_after.get():
                exe_path = os.path.join(self.var_install_dir.get().strip(), APP_EXE_NAME)
                if os.path.isfile(exe_path):
                    subprocess.Popen([exe_path], cwd=self.var_install_dir.get().strip())
            self.root.destroy()
            return

        if self.installing:
            return

        install_dir = self.var_install_dir.get().strip()
        if not install_dir:
            messagebox.showwarning("경로 오류", "설치 경로를 입력해주세요.")
            return

        payload_zip = get_resource_path("payload.zip")
        if not os.path.isfile(payload_zip):
            messagebox.showerror("설치 오류", "내장된 설치 패키지(payload.zip)를 찾을 수 없습니다.")
            return

        self.installing = True
        self.btn_install.config(state=tk.DISABLED, text="설치 중...")
        self.btn_browse_dir.config(state=tk.DISABLED)
        self.btn_browse_lic.config(state=tk.DISABLED)
        self.btn_cancel.config(state=tk.DISABLED)

        t = threading.Thread(target=self._run_install, args=(payload_zip, install_dir), daemon=True)
        t.start()

    def _set_progress(self, pct: float, text: str):
        self.root.after(0, lambda: (self.progress.config(value=pct), self.lbl_progress.config(text=text)))

    def _run_install(self, payload_zip: str, install_dir: str):
        try:
            self._set_progress(5, "설치 폴더 준비 중...")
            os.makedirs(install_dir, exist_ok=True)

            with zipfile.ZipFile(payload_zip, "r") as zf:
                members = zf.infolist()
                total = max(1, len(members))
                for idx, member in enumerate(members, 1):
                    zf.extract(member, install_dir)
                    if idx % 10 == 0 or idx == total:
                        pct = 5 + (idx / total) * 80
                        self._set_progress(pct, f"모듈 설치 중... ({idx}/{total}) {member.filename}")

            # Copy license.lic if selected
            lic_src = self.var_license_file.get().strip()
            if lic_src and os.path.isfile(lic_src):
                self._set_progress(88, "라이선스 파일 복사 중...")
                dst_lic = os.path.join(install_dir, "license.lic")
                if os.path.abspath(lic_src) != os.path.abspath(dst_lic):
                    shutil.copy2(lic_src, dst_lic)

            exe_path = os.path.join(install_dir, APP_EXE_NAME)
            icon_path = exe_path

            desktop_dir = os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Desktop")
            desktop_lnk = os.path.join(desktop_dir, f"{APP_NAME}.lnk")
            if self.var_desktop_shortcut.get():
                self._set_progress(92, "바탕화면 바로가기 생성 중...")
                create_windows_shortcut(desktop_lnk, exe_path, install_dir, icon_path, APP_NAME)

            startmenu_dir = os.path.join(
                os.environ.get("APPDATA", ""),
                "Microsoft",
                "Windows",
                "Start Menu",
                "Programs",
                APP_NAME,
            )
            if self.var_startmenu_shortcut.get() and os.environ.get("APPDATA"):
                self._set_progress(95, "시작 메뉴 및 제거 정보 등록 중...")
                start_lnk = os.path.join(startmenu_dir, f"{APP_NAME}.lnk")
                create_windows_shortcut(start_lnk, exe_path, install_dir, icon_path, APP_NAME)
                uninstall_bat = write_uninstaller_script(install_dir, desktop_lnk, startmenu_dir)
                uninst_lnk = os.path.join(startmenu_dir, f"{APP_NAME} 제거.lnk")
                create_windows_shortcut(uninst_lnk, uninstall_bat, install_dir, icon_path, f"{APP_NAME} 제거")
                register_uninstaller(install_dir, uninstall_bat, icon_path)

            self._set_progress(100, f"설치 완료! 경로: {install_dir}")
            self.install_done = True
            self.installing = False
            self.root.after(0, lambda: (
                self.btn_install.config(state=tk.NORMAL, text="마침", bg=self.accent_green),
                self.btn_cancel.config(state=tk.NORMAL, text="닫기"),
            ))
        except Exception as e:
            self.installing = False
            self.root.after(0, lambda: (
                messagebox.showerror("설치 실패", f"설치 중 오류가 발생했습니다:\n{e}"),
                self.btn_install.config(state=tk.NORMAL, text="설치 시작"),
                self.btn_browse_dir.config(state=tk.NORMAL),
                self.btn_browse_lic.config(state=tk.NORMAL),
                self.btn_cancel.config(state=tk.NORMAL),
            ))


def main():
    import multiprocessing
    multiprocessing.freeze_support()
    root = tk.Tk()
    SetupWizardGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
