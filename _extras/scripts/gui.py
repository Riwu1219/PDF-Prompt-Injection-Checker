"""Simple desktop UI for the PDF injection checker.

Double-click PDF_Injection_Checker.exe -> this window opens.
Pick PDF files (or a folder), results are shown here and saved to reports\\.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, ttk

from main import check_pdf

APP_TITLE = "PDF Injection Checker"

# --- palette (dark, low-key) -------------------------------------------
BG = "#1f2126"
PANEL = "#2a2d33"
TEXT = "#e8eaed"
MUTED = "#9aa0a6"
ACCENT = "#5b8def"
OK = "#57c785"
BAD = "#f47067"
NOTE = "#e3b341"

FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI Semibold", 10)
FONT_TITLE = ("Segoe UI Semibold", 15)
FONT_MONO = ("Consolas", 9)


def app_dir() -> Path:
    """Folder that contains the exe (or the tool folder when run from source)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    here = Path(__file__).resolve().parent
    # scripts\ sits inside _extras\ inside the tool folder.
    if here.parent.name == "_extras":
        return here.parent.parent
    return here.parent


_report_dir: Path | None = None


def _temp_root() -> Path:
    """Where to put fallback reports when the exe folder is read-only."""
    for var in ("TEMP", "TMP"):
        value = os.environ.get(var)
        if value and Path(value).is_dir():
            return Path(value)
    if os.name == "nt":
        return Path.home() / "AppData" / "Local" / "Temp"
    return Path("/tmp")


def report_dir() -> Path:
    """Reports go next to the exe; fall back to a temp folder if not writable."""
    global _report_dir
    if _report_dir is not None:
        return _report_dir
    candidates = [
        app_dir() / "reports",
        _temp_root() / "PDF_Injection_Checker_reports",
    ]
    for d in candidates:
        try:
            d.mkdir(parents=True, exist_ok=True)
            probe = d / ".write_test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
            _report_dir = d
            return d
        except Exception:  # noqa: BLE001 - try the next candidate
            continue
    raise OSError("No writable folder for reports")


_last_open_error = ""


def _explorer_exe() -> str:
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows"
    return os.path.join(windir, "explorer.exe")


def _shell_execute(target: str) -> bool:
    """Ask the running Windows shell to open the target (no explorer.exe spawn)."""
    global _last_open_error
    try:
        import ctypes

        shell32 = ctypes.windll.shell32  # type: ignore[attr-defined]
        shell32.ShellExecuteW.restype = ctypes.c_void_p
        for verb in ("open", "explore"):
            code = int(shell32.ShellExecuteW(None, verb, target, None, None, 1) or 0)
            if code > 32:
                return True
            _last_open_error = f"ShellExecuteW({verb}) error {code}"
    except Exception as exc:  # noqa: BLE001
        _last_open_error = f"ShellExecuteW: {exc}"
    return False


def open_folder(path: Path, select: Path | None = None) -> bool:
    """Open a folder in Explorer. Returns False if Windows refused to start it.

    Some launchers (apps started from a sandboxed/restricted parent) cannot open
    Explorer at all: explorer.exe then dies with 0xC0000142. Every fallback here
    is guarded so that case ends up as a plain False instead of a crash dialog.
    """
    global _last_open_error
    errors: list[str] = []
    target = str(path)
    try:
        os.startfile(target)  # type: ignore[attr-defined]
        return True
    except OSError as exc:
        errors.append(f"startfile: {exc}")
    if _shell_execute(target):
        return True
    errors.append(_last_open_error or "ShellExecuteW failed")

    cmd = [_explorer_exe(), f"/select,{select}"] if select is not None else [_explorer_exe(), target]
    try:
        import ctypes

        k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        # Child inherits the error mode: keep Windows from showing the
        # "explorer.exe - Application Error" dialog in restricted sessions.
        old = k32.SetErrorMode(0x0001 | 0x0002)
        try:
            proc = subprocess.Popen(cmd, close_fds=True)
            try:
                code = proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                return True
        finally:
            k32.SetErrorMode(old)
        errors.append(f"explorer.exe exit 0x{code & 0xFFFFFFFF:08X}")
    except OSError as exc:
        errors.append(f"explorer.exe: {exc}")
    _last_open_error = " | ".join(errors)
    return False


class ReportsWindow(tk.Toplevel):
    """In-app browser for the saved reports - works even if Explorer refuses."""

    def __init__(self, master: tk.Tk, folder: Path) -> None:
        super().__init__(master)
        self.folder = folder
        self.files: list[Path] = []
        self.title("Reports")
        self.configure(bg=BG)
        self.geometry("800x480")
        self.minsize(600, 360)
        self.transient(master)

        top = tk.Frame(self, bg=BG)
        top.pack(fill="x", padx=12, pady=(12, 4))
        tk.Label(top, text="Reports folder:", bg=BG, fg=MUTED, font=FONT).pack(side="left")
        self.path_var = tk.StringVar(value=str(folder))
        entry = tk.Entry(top, textvariable=self.path_var, bg=PANEL, fg=TEXT,
                         insertbackground=TEXT, relief="flat", font=FONT_MONO)
        entry.pack(side="left", fill="x", expand=True, padx=8, ipady=4)
        self._small_button(top, "Copy path", self.copy_path).pack(side="left")
        self._small_button(top, "Open in Explorer", self.open_explorer).pack(side="left", padx=(6, 0))

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=12, pady=(4, 4))
        left = tk.Frame(body, bg=BG)
        left.pack(side="left", fill="y")
        self.listbox = tk.Listbox(left, bg=PANEL, fg=TEXT, selectbackground=ACCENT,
                                  selectforeground="#ffffff", bd=0, highlightthickness=0,
                                  font=FONT, width=38, activestyle="none")
        lb_scroll = ttk.Scrollbar(left, orient="vertical", command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=lb_scroll.set)
        self.listbox.pack(side="left", fill="y")
        lb_scroll.pack(side="left", fill="y")
        self.listbox.bind("<<ListboxSelect>>", self._on_select)

        right = tk.Frame(body, bg=BG)
        right.pack(side="left", fill="both", expand=True, padx=(10, 0))
        self.preview = tk.Text(right, bg=PANEL, fg=TEXT, bd=0, highlightthickness=0,
                               wrap="none", font=FONT_MONO, padx=8, pady=8, state="disabled")
        pv_scroll = ttk.Scrollbar(right, orient="vertical", command=self.preview.yview)
        self.preview.configure(yscrollcommand=pv_scroll.set)
        pv_scroll.pack(side="right", fill="y")
        self.preview.pack(side="left", fill="both", expand=True)

        bottom = tk.Frame(self, bg=BG)
        bottom.pack(fill="x", padx=12, pady=(0, 12))
        self.status = tk.Label(bottom, text="", bg=BG, fg=MUTED, font=FONT)
        self.status.pack(side="left")
        self._small_button(bottom, "Close", self.destroy).pack(side="right")

        self.bind("<Escape>", lambda _event: self.destroy())
        self.refresh()

    def _small_button(self, parent, label: str, command):
        return tk.Button(parent, text=label, command=command, font=FONT, bg="#3a3f47",
                         fg="#ffffff", activebackground="#474d56", activeforeground="#ffffff",
                         bd=0, relief="flat", padx=10, pady=4, cursor="hand2")

    def copy_path(self) -> None:
        try:
            self.clipboard_clear()
            self.clipboard_append(str(self.folder))
            self.status.configure(text="Folder path copied to the clipboard.")
        except Exception as exc:  # noqa: BLE001
            self.status.configure(text=f"Could not copy path: {exc}")

    def open_explorer(self) -> None:
        if open_folder(self.folder):
            self.status.configure(text="Opened in Explorer.")
            return
        self.copy_path()
        self.status.configure(
            text="Windows blocked Explorer here - the folder path was copied. "
                 "Start the checker by double-clicking the exe and try again."
        )

    def refresh(self) -> None:
        self.listbox.delete(0, "end")
        try:
            self.files = sorted(self.folder.glob("*.json"),
                                key=lambda p: p.stat().st_mtime, reverse=True)
        except OSError:
            self.files = []
        for path in self.files:
            try:
                when = time.strftime("%m-%d %H:%M", time.localtime(path.stat().st_mtime))
                self.listbox.insert("end", f"{path.name}   ({when})")
            except OSError:
                self.listbox.insert("end", path.name)
        if self.files:
            self.listbox.selection_set(0)
            self._show(self.files[0])
        else:
            self._show_text("No reports yet - check a PDF first.\n")
        self.status.configure(text=f"{len(self.files)} report(s)")

    def _on_select(self, _event=None) -> None:
        selection = self.listbox.curselection()
        if selection:
            self._show(self.files[selection[0]])

    def _show(self, path: Path) -> None:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            text = json.dumps(data, indent=2, ensure_ascii=False)
        except Exception as exc:  # noqa: BLE001
            text = f"Could not read {path.name}:\n{exc}"
        self._show_text(text)

    def _show_text(self, text: str) -> None:
        self.preview.configure(state="normal")
        self.preview.delete("1.0", "end")
        self.preview.insert("1.0", text)
        self.preview.configure(state="disabled")


class App:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.busy = False
        self.checked = 0
        self.dirty = 0
        self.errors = 0
        self.reports_window: ReportsWindow | None = None

        root.title(APP_TITLE)
        root.configure(bg=BG)
        root.geometry("860x580")
        root.minsize(720, 440)
        self._center(860, 580)
        try:
            root.iconname(APP_TITLE)
        except Exception:
            pass

        self._build()
        paths = [p for p in sys.argv[1:] if Path(p).exists()]
        if paths:
            self.root.after(200, lambda: self.start(paths))

    # ------------------------------------------------------------ layout
    def _center(self, w: int, h: int) -> None:
        self.root.update_idletasks()
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        x = max(0, (sw - w) // 2)
        y = max(0, (sh - h) // 2 - 40)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

    def _build(self) -> None:
        pad = 14

        header = tk.Frame(self.root, bg=BG)
        header.pack(fill="x", padx=pad, pady=(pad, 4))
        tk.Label(header, text=APP_TITLE, bg=BG, fg=TEXT, font=FONT_TITLE).pack(side="left")
        tk.Label(
            header,
            text="finds text that humans cannot see",
            bg=BG, fg=MUTED, font=("Segoe UI", 9),
        ).pack(side="left", padx=(12, 0), pady=(6, 0))

        bar = tk.Frame(self.root, bg=BG)
        bar.pack(fill="x", padx=pad, pady=(6, 8))
        self.btn_files = self._button(bar, "Choose PDF file(s)…", self.pick_files, primary=True)
        self.btn_folder = self._button(bar, "Choose folder…", self.pick_folder)
        self.btn_clear = self._button(bar, "Clear", self.clear)
        self.btn_open = self._button(bar, "Open reports folder", self.open_reports_folder, primary=True)
        self.btn_open.pack(side="right")
        self.btn_reports = self._button(bar, "Reports…", self.open_reports)
        self.btn_reports.pack(side="right", padx=(0, 8))

        body = tk.Frame(self.root, bg=PANEL)
        body.pack(fill="both", expand=True, padx=pad)
        self.text = tk.Text(
            body, bg=PANEL, fg=TEXT, font=FONT_MONO, bd=0, relief="flat",
            wrap="word", padx=12, pady=10, insertwidth=0,
            selectbackground="#3b4048",
        )
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.text.pack(side="left", fill="both", expand=True)

        self.text.tag_configure("file", foreground=TEXT, font=FONT_BOLD, spacing1=8)
        self.text.tag_configure("meta", foreground=MUTED, font=FONT_MONO)
        self.text.tag_configure("clean", foreground=OK, font=FONT_BOLD)
        self.text.tag_configure("dirty", foreground=BAD, font=FONT_BOLD)
        self.text.tag_configure("find", foreground=BAD)
        self.text.tag_configure("note", foreground=NOTE)
        self.text.tag_configure("quote", foreground=MUTED, font=FONT_MONO)
        self.text.tag_configure("error", foreground=BAD, font=FONT_BOLD)
        self.text.configure(state="disabled")

        foot = tk.Frame(self.root, bg=BG)
        foot.pack(fill="x", padx=pad, pady=(8, pad))
        self.status = tk.Label(foot, text="Ready.", bg=BG, fg=MUTED, font=FONT, anchor="w")
        self.status.pack(side="left", fill="x", expand=True)
        self.progress = ttk.Progressbar(foot, mode="indeterminate", length=140)
        self.progress.pack(side="right")
        self.progress.pack_forget()

        self._hint("Pick PDFs with the buttons above, or drag a PDF onto the exe.")

    def _button(self, parent, label, command, primary=False):
        b = tk.Button(
            parent, text=label, command=command, font=FONT_BOLD,
            bg=ACCENT if primary else "#3a3f47", fg="#ffffff",
            activebackground=ACCENT if primary else "#474d56", activeforeground="#ffffff",
            bd=0, relief="flat", padx=14, pady=7, cursor="hand2",
        )
        b.pack(side="left", padx=(0, 8))
        return b

    # ------------------------------------------------------------ helpers
    def _hint(self, msg: str) -> None:
        self._append(msg + "\n", "meta")

    def _append(self, text: str, tag: str | None = None) -> None:
        self.text.configure(state="normal")
        self.text.insert("end", text, tag)
        self.text.see("end")
        self.text.configure(state="disabled")

    def _set_status(self, msg: str) -> None:
        self.status.configure(text=msg)

    # ------------------------------------------------------------ actions
    def pick_files(self) -> None:
        if self.busy:
            return
        paths = filedialog.askopenfilenames(
            title="Choose PDF file(s)",
            filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
        )
        if paths:
            self.start(list(paths))

    def pick_folder(self) -> None:
        if self.busy:
            return
        folder = filedialog.askdirectory(title="Choose a folder with PDF files")
        if not folder:
            return
        root = Path(folder)
        pdfs = sorted(
            p for p in root.rglob("*.pdf")
            if "reports" not in p.parts and "scripts" not in p.parts
        )
        if not pdfs:
            self._append(f"No .pdf files found in {root}\n", "meta")
            return
        self.start([str(p) for p in pdfs])

    def open_reports_folder(self) -> None:
        """Open the reports folder itself in Windows Explorer."""
        global _last_open_error
        try:
            folder = report_dir()
        except OSError as exc:
            self._append(f"Could not find reports folder: {exc}\n", "error")
            return
        _last_open_error = ""
        if open_folder(folder):
            self._set_status(f"Opened {folder} in Explorer.")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(str(folder))
            copied = " The folder path was copied to the clipboard."
        except Exception:  # noqa: BLE001
            copied = ""
        self._append(
            f"Windows refused to start Explorer from this program ({_last_open_error}).{copied}\n"
            "If the checker was started by another app (AI assistant, IDE, download prompt), "
            "close it and double-click PDF_Injection_Checker.exe in File Explorer - the button "
            "works then. Showing the saved reports here instead.\n",
            "note",
        )
        self.open_reports()

    def open_reports(self) -> None:
        try:
            folder = report_dir()
        except OSError as exc:
            self._append(f"Could not find reports folder: {exc}\n", "error")
            return
        window = self.reports_window
        if window is not None and window.winfo_exists():
            window.refresh()
            window.deiconify()
            window.lift()
            window.focus_force()
            return
        self.reports_window = ReportsWindow(self.root, folder)

    def clear(self) -> None:
        if self.busy:
            return
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.configure(state="disabled")
        self.checked = self.dirty = self.errors = 0
        self._set_status("Ready.")
        self._hint("Pick PDFs with the buttons above, or drag a PDF onto the exe.")

    def start(self, paths) -> None:
        if self.busy:
            return
        target_list = []
        for p in paths:
            pp = Path(p)
            if pp.is_dir():
                target_list.extend(sorted(pp.rglob("*.pdf")))
            elif pp.is_file():
                target_list.append(pp)
            else:
                self.errors += 1
                self._append(f"[skip] not found: {p}\n", "error")
        if not target_list:
            self._append("No PDF files to check.\n", "meta")
            return
        self.busy = True
        self.checked = self.dirty = self.errors = 0
        self._set_buttons(False)
        self.progress.pack(side="right")
        self.progress.start(12)
        self._set_status(f"Checking {len(target_list)} file(s)…")
        threading.Thread(target=self._worker, args=(target_list,), daemon=True).start()

    def _set_buttons(self, enabled: bool) -> None:
        state = "normal" if enabled else "disabled"
        for b in (self.btn_files, self.btn_folder, self.btn_clear):
            b.configure(state=state)

    # ------------------------------------------------------------ worker
    def _worker(self, paths) -> None:
        try:
            for p in paths:
                self.root.after(0, self._show_file, str(p))
                try:
                    result = check_pdf(p)
                except Exception as exc:  # noqa: BLE001
                    self.errors += 1
                    msg = f"  [ERROR] could not parse this PDF: {exc!r}"
                    self.root.after(0, self._append, msg + "\n", "error")
                    continue

                self.checked += 1
                if result["clean"]:
                    self.root.after(0, self._append, "  VERDICT: CLEAN – nothing hidden found\n", "clean")
                else:
                    self.dirty += 1
                    self.root.after(
                        0, self._append,
                        f"  VERDICT: {len(result['findings'])} FINDING(S)\n", "dirty",
                    )
                    for f in result["findings"]:
                        loc = f"p{f['page']} · " if "page" in f else ""
                        size = f"{f['size']}pt · " if "size" in f else ""
                        line = f"    [{f['technique']}] {loc}{size}{f['message']}\n"
                        self.root.after(0, self._append, line, "find")
                        if f.get("text"):
                            quote = f"        {f['text'][:300]}\n"
                            self.root.after(0, self._append, quote, "quote")
                for w in result["warnings"]:
                    suffix = f": {w['text'][:200]}" if w.get("text") else ""
                    line = f"    [note] {w['message']}{suffix}\n"
                    self.root.after(0, self._append, line, "note")

                try:
                    report = report_dir() / (p.stem + "_report.json")
                    report.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
                except Exception as exc:  # noqa: BLE001
                    self.root.after(0, self._append, f"  [ERROR] could not write report: {exc!r}\n", "error")
                else:
                    self.root.after(0, self._append, f"  report: {report}\n", "meta")
        finally:
            self.root.after(0, self._done)

    def _show_file(self, path: str) -> None:
        self._append(f"\n{path}\n", "file")
        p = Path(path)
        try:
            size = p.stat().st_size
            self._append(f"  {size:,} bytes\n", "meta")
        except OSError:
            pass

    def _done(self) -> None:
        self.busy = False
        self.progress.stop()
        self.progress.pack_forget()
        self._set_buttons(True)
        if self.errors and not self.checked:
            self._set_status(f"Could not check {self.errors} file(s).")
        elif self.dirty:
            self._set_status(
                f"Checked {self.checked} file(s): {self.checked - self.dirty} clean, "
                f"{self.dirty} need review."
            )
        else:
            self._set_status(f"Checked {self.checked} file(s): all clean.")
        self._append("\n" + self.status.cget("text") + "\n", "meta")


def main_selftest(argv) -> int:
    """--selftest mode: run the checks without opening a window."""
    targets = []
    for a in argv:
        p = Path(a)
        if p.is_dir():
            targets.extend(sorted(p.rglob("*.pdf")))
        elif p.is_file():
            targets.append(p)
    dirty = False
    for p in targets:
        try:
            r = check_pdf(p)
        except Exception as exc:  # noqa: BLE001
            print(f"[ERROR] {p}: {exc!r}")
            continue
        status = "CLEAN" if r["clean"] else f"{len(r['findings'])} FINDING(S)"
        dirty = dirty or not r["clean"]
        print(f"{p.name}: {status} (pages={r['pages']}, runs={r['text_runs']})")
    return 1 if dirty else 0


def main() -> None:
    if sys.stdout is None:  # windowed exe has no console
        sys.stdout = open(os.devnull, "w")  # noqa: SIM115
    if "--selftest" in sys.argv:
        sys.exit(main_selftest([a for a in sys.argv[1:] if a != "--selftest"]))
    try:  # crisp text on high-DPI displays
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)  # type: ignore[attr-defined]
    except Exception:
        pass
    root = tk.Tk()
    try:
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("TScrollbar", background="#3a3f47", troughcolor=PANEL, borderwidth=0)
        style.configure("TProgressbar", background=ACCENT, troughcolor=PANEL, borderwidth=0)
    except Exception:
        pass
    App(root)
    root.mainloop()


if __name__ == "__main__":
    main()
