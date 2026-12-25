#!/usr/bin/env python3
"""JarMintic - Linux Mod Triage (stdlib + tkinter, no external deps)."""

import os
import re
import sys
import struct
import tkinter as tk
from tkinter import filedialog, ttk
import zipfile

MAX_JAR_BYTES = 256 * 1024 * 1024
STR_LIMIT = 400_000
HIT_LIMIT = 5_000
VIEW_LIMIT = 3_000
TEXT_MAX = 1024

TEXT_EXTS = (
    ".json", ".toml", ".yml", ".yaml", ".txt", ".cfg",
    ".properties", ".mf", ".info", ".md",
)

PATS = [
    ("CHEAT CLIENT", "meteorclient", 2),
    ("CHEAT CLIENT", "meteor-client", 2),
    ("CHEAT CLIENT", "wurst", 2),
    ("CHEAT CLIENT", "liquidbounce", 2),
    ("CHEAT CLIENT", "impactclient", 2),
    ("CHEAT CLIENT", "sigmaclient", 2),
    ("CHEAT CLIENT", "rusherhack", 2),
    ("CHEAT CLIENT", "aristois", 2),
    ("CHEAT CLIENT", "bleachhack", 2),
    ("CHEAT CLIENT", "futureclient", 2),
    ("CHEAT CLIENT", "vapeclient", 2),
    ("CHEAT CLIENT", "konas", 1),
    ("CHEAT CLIENT", "tenacity", 1),
    ("GHOST", "ghostclient", 2),
    ("GHOST", "ghost client", 2),
    ("INJECTION", "dllinject", 2),
    ("INJECTION", "manualmap", 2),
    ("INJECTION", "injector", 1),
    ("MODULE", "killaura", 2),
    ("MODULE", "triggerbot", 2),
    ("MODULE", "antiknockback", 2),
    ("MODULE", "autocrystal", 2),
    ("MODULE", "autototem", 2),
    ("MODULE", "anchormacro", 2),
    ("MODULE", "criticals", 1),
    ("MODULE", "scaffold", 1),
    ("MODULE", "freecam", 1),
    ("MODULE", "bhop", 1),
    ("MODULE", "xray", 1),
    ("CLICKER", "autoclick", 2),
    ("CLICKER", "jitterclick", 2),
    ("CLICKER", "clickmacro", 2),
    ("CLICKER", "clicker", 1),
    ("BYPASS", "hwidspoof", 2),
    ("BYPASS", "spoofer", 1),
    ("BYPASS", "bypass", 1),
    ("BYPASS", "anticheat", 0),
    ("EXFIL", "discord.com/api/webhooks", 2),
    ("EXFIL", "discordapp.com/api/webhooks", 2),
    ("EXFIL", "api.telegram.org/bot", 2),
    ("EXFIL", "pastebin.com", 1),
    ("LOADER", "urlclassloader", 1),
    ("LOADER", "defineclass", 1),
    ("LOADER", "processbuilder", 1),
]

BG = "#0d1119"
PANEL = "#161d29"
PANEL2 = "#202938"
FG = "#dce4f0"
MUTED = "#9ba9bc"
RED = "#f06c74"
AMBER = "#f5b855"
SEL = "#304e5b"


def sev_name(sev: int) -> str:
    return "HIGH" if sev >= 2 else ("WARNING" if sev == 1 else "info")


def has_non_ascii(s: str) -> bool:
    return any(ord(c) >= 0x80 for c in s)


class JarAnalyzer:
    def __init__(self) -> None:
        self.findings = []       # (signal, name, detail, sev)
        self.strings = []        # (entry, text)
        self.auto_hits = []      # (str_idx, pat_idx)
        self.view_hits = []      # (str_idx, pat_idx)  pat_idx=-1 for manual

    def clear(self) -> None:
        self.findings.clear()
        self.strings.clear()
        self.auto_hits.clear()
        self.view_hits.clear()

    def add_finding(self, name: str, signal: str, detail: str, sev: int) -> None:
        self.findings.append((signal, name, detail, sev))

    def add_str(self, entry: str, text: str) -> None:
        if not text or len(self.strings) >= STR_LIMIT:
            return
        if len(text) > TEXT_MAX:
            text = text[:TEXT_MAX]
        self.strings.append((entry, text))

    def add_text_lines(self, entry: str, data: bytes) -> None:
        text = data.decode("utf-8", errors="replace")
        for line in text.splitlines():
            s = line.strip(" \t\r")
            if s:
                self.add_str(entry, s)

    def scan_class_constants(self, entry_name: str, buf: bytes) -> None:
        if len(buf) < 10 or struct.unpack(">I", buf[:4])[0] != 0xCAFEBABE:
            return
        cp_count = struct.unpack(">H", buf[8:10])[0]
        pos = 10
        hits = 0
        n = len(buf)

        i = 1
        while i < cp_count and pos < n:
            tag = buf[pos]
            pos += 1
            if tag == 1:
                if pos + 2 > n:
                    return
                slen = struct.unpack(">H", buf[pos:pos + 2])[0]
                pos += 2
                if pos + slen > n:
                    return
                raw = buf[pos:pos + slen]
                pos += slen
                tmp = raw.decode("utf-8", errors="replace")
                self.add_str(entry_name, tmp)

                sev = 0
                tag_hit = None
                if "ProcessBuilder" in tmp or ("Runtime" in tmp and "exec" in tmp):
                    sev, tag_hit = 2, "EXEC_API"
                elif (
                    "defineClass" in tmp
                    or "DefineAnonymousClass" in tmp
                    or "Unsafe" in tmp
                ):
                    sev, tag_hit = 2, "CLASS_INJECT"
                elif (
                    "discord.com/api/webhooks" in tmp
                    or "discordapp.com/api/webhooks" in tmp
                    or "telegram.org/bot" in tmp
                ):
                    sev, tag_hit = 2, "EXFIL_URL"
                elif (
                    "URLClassLoader" in tmp
                    or "MethodHandles" in tmp
                    or "invokeExact" in tmp
                ):
                    sev, tag_hit = 1, "LOADER_MH"
                elif "HttpURLConnection" in tmp or "java/net/Socket" in tmp:
                    sev, tag_hit = 1, "NET_SOCKET"
                elif "java/lang/reflect" in tmp:
                    sev, tag_hit = 1, "REFLECTION"

                if tag_hit and hits < 4:
                    hits += 1
                    self.add_finding(entry_name, tag_hit, tmp[:TEXT_MAX], sev)
            elif tag in (3, 4):
                pos += 4
            elif tag in (5, 6):
                pos += 8
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                pos += 2
            elif tag in (9, 10, 11, 12, 17, 18):
                pos += 4
            elif tag == 15:
                pos += 3
            else:
                return
            i += 1

        if cp_count > 4500:
            self.add_finding(
                entry_name,
                "LARGE_CP",
                f"Constant pool entries: {cp_count} (heavy/merged class)",
                1,
            )

    def scan_strings(self) -> None:
        self.auto_hits.clear()
        for idx, (_, txt) in enumerate(self.strings):
            if len(self.auto_hits) >= HIT_LIMIT:
                break
            low = txt.lower()
            for pat_idx, (_, pat, _) in enumerate(PATS):
                if pat in low:
                    self.auto_hits.append((idx, pat_idx))
                    if len(self.auto_hits) >= HIT_LIMIT:
                        break
        self.view_hits = list(self.auto_hits)

    def manual_search(self, query: str) -> int:
        q = query.lower()
        total = 0
        self.view_hits.clear()
        for idx, (_, txt) in enumerate(self.strings):
            if q in txt.lower():
                total += 1
                if len(self.view_hits) < VIEW_LIMIT:
                    self.view_hits.append((idx, -1))
        return total

    def analyze(self, path: str) -> str:
        self.clear()
        path = os.path.expanduser(path.strip())
        if not os.path.isfile(path):
            self.add_finding("(file)", "ERROR", f"File not found: {path}", 2)
            return "File not found."

        size = os.path.getsize(path)
        if size < 22 or size > MAX_JAR_BYTES:
            self.add_finding("(file)", "ERROR", "File is empty, too small, or over 256 MB", 2)
            return "Invalid file size."

        total_classes = total_deflate = total_store = mixins_json = text_files = 0
        entries_cnt = 0

        try:
            with zipfile.ZipFile(path, "r") as zf:
                infos = zf.infolist()
                entries_cnt = len(infos)
                for info in infos:
                    name = info.filename
                    if info.compress_type == zipfile.ZIP_DEFLATED:
                        total_deflate += 1
                    elif info.compress_type == zipfile.ZIP_STORED:
                        total_store += 1

                    self.add_str("(file list)", name)

                    if has_non_ascii(name):
                        self.add_finding(name, "NON_ASCII", "Unicode/non-ASCII entry path", 1)

                    low_name = name.lower()
                    if low_name.endswith(".json") and ("mixin" in low_name or "refmap" in low_name):
                        mixins_json += 1
                        self.add_finding(name, "MIXIN_CFG", "Mixin/refmap JSON descriptor", 0)

                    if low_name.endswith(".jar"):
                        self.add_finding(name, "NESTED_JAR", "Jar-in-Jar (JiJ) embedded archive", 1)
                    elif low_name.endswith((".dll", ".so", ".dylib")):
                        self.add_finding(name, "NATIVE_LIB", "Native binary inside JAR", 2)
                    elif low_name.endswith(".class"):
                        total_classes += 1
                        try:
                            data = zf.read(info)
                            self.scan_class_constants(name, data)
                        except Exception:
                            pass
                    elif low_name.endswith(TEXT_EXTS) and info.file_size <= 512 * 1024:
                        text_files += 1
                        try:
                            data = zf.read(info)
                            self.add_text_lines(name, data)
                        except Exception:
                            pass
        except zipfile.BadZipFile:
            self.add_finding("(archive)", "INVALID_ZIP", "Missing or corrupt ZIP/EOCD structure", 2)
            return "Invalid archive."
        except OSError as exc:
            self.add_finding("(file)", "ERROR", f"Could not read file: {exc}", 2)
            return "Read error."

        inv = (
            f"Entries: {entries_cnt} | Classes: {total_classes} | Text files: {text_files} | "
            f"DEFLATE: {total_deflate} | STORE: {total_store} | Mixin JSONs: {mixins_json} | "
            f"Strings kept: {len(self.strings)}"
        )
        self.add_finding("(inventory)", "INVENTORY", inv, 0)
        self.scan_strings()
        return (
            f"Done: {len(self.findings)} findings, {len(self.auto_hits)} suspicious strings, "
            f"{len(self.strings)} text strings kept."
        )


class JarMinticApp:
    def __init__(self, root: tk.Tk, initial_path: str = "") -> None:
        self.root = root
        self.root.title("JarMintic - Mod Triage (Linux)")
        self.root.geometry("1200x760")
        self.root.configure(bg=BG)

        self.analyzer = JarAnalyzer()
        self.row_sev_findings = {}
        self.row_sev_strings = {}

        self._setup_style()
        self._build_ui()

        if initial_path:
            self.path_var.set(initial_path)
            self.run_analyze(initial_path)

    def _setup_style(self) -> None:
        st = ttk.Style(self.root)
        try:
            st.theme_use("clam")
        except tk.TclError:
            pass

        st.configure("TNotebook", background=BG, borderwidth=0)
        st.configure("TNotebook.Tab", background=PANEL2, foreground=MUTED, padding=(12, 4))
        st.map("TNotebook.Tab", background=[("selected", PANEL)], foreground=[("selected", FG)])

        st.configure(
            "Treeview",
            background=PANEL,
            fieldbackground=PANEL,
            foreground=FG,
            rowheight=24,
            borderwidth=0,
        )
        st.configure(
            "Treeview.Heading",
            background=PANEL2,
            foreground=FG,
            relief="flat",
        )
        st.map("Treeview", background=[("selected", SEL)], foreground=[("selected", FG)])

    def _build_ui(self) -> None:
        top = tk.Frame(self.root, bg=BG)
        top.pack(fill="x", padx=12, pady=(10, 4))

        tk.Label(top, text="JAR Path:", bg=BG, fg=FG, font=("TkDefaultFont", 10, "bold")).pack(side="left")

        self.path_var = tk.StringVar()
        path_entry = tk.Entry(
            top, textvariable=self.path_var, bg=PANEL, fg=FG,
            insertbackground=FG, relief="solid", bd=1
        )
        path_entry.pack(side="left", fill="x", expand=True, padx=(6, 6), ipady=4)
        path_entry.bind("<Return>", lambda _e: self.run_analyze(self.path_var.get()))

        tk.Button(
            top, text="Browse...", bg=PANEL2, fg=FG, activebackground=SEL,
            activeforeground=FG, relief="flat", padx=12, pady=4,
            command=self.browse_jar
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            top, text="Scan", bg="#264b66", fg=FG, activebackground="#326487",
            activeforeground=FG, relief="flat", padx=14, pady=4,
            command=lambda: self.run_analyze(self.path_var.get())
        ).pack(side="left")

        status_row = tk.Frame(self.root, bg=BG)
        status_row.pack(fill="x", padx=12, pady=(0, 4))
        self.status_var = tk.StringVar(value="Enter a .jar path or click Browse to triage.")
        tk.Label(status_row, textvariable=self.status_var, bg=BG, fg=MUTED, anchor="w").pack(fill="x")

        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=(2, 6))

        # Tab 0: Findings
        self.tab_find = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(self.tab_find, text="Findings (0)")

        f_bar = tk.Frame(self.tab_find, bg=BG)
        f_bar.pack(fill="x", pady=(4, 6))

        self.filter_var = tk.StringVar(value="All rows")
        f_combo = ttk.Combobox(
            f_bar, textvariable=self.filter_var, state="readonly", width=18,
            values=["All rows", "High risk only", "Warning and high"]
        )
        f_combo.pack(side="left", padx=(0, 8))
        f_combo.bind("<<ComboboxSelected>>", lambda _e: self.refresh_findings())

        self.f_search_var = tk.StringVar()
        f_search = tk.Entry(
            f_bar, textvariable=self.f_search_var, bg=PANEL, fg=FG,
            insertbackground=FG, relief="solid", bd=1, width=38
        )
        f_search.pack(side="left", ipady=3)
        self.f_search_var.trace_add("write", lambda *_args: self.refresh_findings())

        self.tree_find = self._make_tree(
            self.tab_find,
            ("Signal", "Entry (.class / .jar / .dll)", "Evidence"),
            (150, 420, 580),
            self.on_select_finding,
        )

        # Tab 1: Suspicious strings
        self.tab_str = tk.Frame(self.notebook, bg=BG)
        self.notebook.add(self.tab_str, text="Suspicious strings (0)")

        s_bar = tk.Frame(self.tab_str, bg=BG)
        s_bar.pack(fill="x", pady=(4, 6))

        self.s_search_var = tk.StringVar()
        s_entry = tk.Entry(
            s_bar, textvariable=self.s_search_var, bg=PANEL, fg=FG,
            insertbackground=FG, relief="solid", bd=1, width=52
        )
        s_entry.pack(side="left", padx=(0, 6), ipady=3)
        s_entry.bind("<Return>", lambda _e: self.run_manual_search())

        tk.Button(
            s_bar, text="Search", bg=PANEL2, fg=FG, relief="flat", padx=12,
            command=self.run_manual_search
        ).pack(side="left", padx=(0, 6))

        tk.Button(
            s_bar, text="Show suspicious only", bg=PANEL2, fg=FG, relief="flat", padx=12,
            command=self.show_suspicious_only
        ).pack(side="left")

        self.tree_str = self._make_tree(
            self.tab_str,
            ("Match", "File", "Text"),
            (250, 310, 590),
            self.on_select_string,
        )

        # Detail pane
        det_frame = tk.Frame(self.root, bg=BG)
        det_frame.pack(fill="both", padx=12, pady=(0, 10))
        self.detail = tk.Text(
            det_frame, height=8, bg=PANEL, fg=FG, insertbackground=FG,
            font=("TkFixedFont", 10), relief="solid", bd=1, wrap="word"
        )
        self.detail.pack(side="left", fill="both", expand=True)
        d_scroll = tk.Scrollbar(det_frame, command=self.detail.yview)
        d_scroll.pack(side="right", fill="y")
        self.detail.configure(yscrollcommand=d_scroll.set)
        self.set_detail("Open a .jar to start.")

    def _make_tree(self, parent, cols, widths, on_select):
        frame = tk.Frame(parent, bg=BG)
        frame.pack(fill="both", expand=True)
        tree = ttk.Treeview(frame, columns=cols, show="headings", selectmode="browse")
        for col, w in zip(cols, widths):
            tree.heading(col, text=col)
            tree.column(col, width=w, stretch=True)
        tree.tag_configure("sev2", foreground=RED)
        tree.tag_configure("sev1", foreground=AMBER)
        tree.tag_configure("sev0", foreground=FG)

        ysb = tk.Scrollbar(frame, orient="vertical", command=tree.yview)
        xsb = tk.Scrollbar(frame, orient="horizontal", command=tree.xview)
        tree.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)

        tree.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)

        tree.bind("<<TreeviewSelect>>", on_select)
        return tree

    def set_detail(self, text: str) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def browse_jar(self) -> None:
        start_dir = os.path.dirname(os.path.expanduser(self.path_var.get().strip())) or os.path.expanduser("~")
        if not os.path.isdir(start_dir):
            start_dir = os.path.expanduser("~")
        chosen = filedialog.askopenfilename(
            title="Select Java Archive",
            initialdir=start_dir,
            filetypes=[("Java Archives", "*.jar"), ("All Files", "*.*")],
        )
        if chosen:
            self.path_var.set(chosen)
            self.run_analyze(chosen)

    def run_analyze(self, path: str) -> None:
        self.status_var.set("Analyzing...")
        self.root.update_idletasks()
        msg = self.analyzer.analyze(path)
        self.refresh_findings()
        self.refresh_strings()
        self.status_var.set(msg)
        self.set_detail("Click a row to see the full evidence.")

    def refresh_findings(self) -> None:
        self.tree_find.delete(*self.tree_find.get_children())
        self.row_sev_findings.clear()

        mode = self.filter_var.get()
        q = self.f_search_var.get().strip().lower()
        shown = high = warn = 0

        for idx, (sig, name, det, sev) in enumerate(self.analyzer.findings):
            if sev == 2:
                high += 1
            elif sev == 1:
                warn += 1
            if mode == "High risk only" and sev < 2:
                continue
            if mode == "Warning and high" and sev < 1:
                continue
            if q and not (q in name.lower() or q in sig.lower() or q in det.lower()):
                continue

            iid = str(idx)
            self.tree_find.insert("", "end", iid=iid, values=(sig, name, det), tags=(f"sev{min(sev, 2)}",))
            self.row_sev_findings[iid] = idx
            shown += 1

        self.notebook.tab(self.tab_find, text=f"Findings ({len(self.analyzer.findings)})")
        self.notebook.tab(self.tab_str, text=f"Suspicious strings ({len(self.analyzer.auto_hits)})")
        if self.analyzer.findings:
            self.status_var.set(
                f"Findings: {shown} shown / {len(self.analyzer.findings)} total   |   High: {high}   Warn: {warn}"
            )

    def refresh_strings(self) -> None:
        self.tree_str.delete(*self.tree_str.get_children())
        self.row_sev_strings.clear()

        for i, (s_idx, p_idx) in enumerate(self.analyzer.view_hits):
            entry, txt = self.analyzer.strings[s_idx]
            if p_idx >= 0:
                cat, pat, sev = PATS[p_idx]
                match_lbl = f"{cat}: {pat}"
            else:
                sev = 0
                match_lbl = "MANUAL MATCH"
            iid = str(i)
            self.tree_str.insert("", "end", iid=iid, values=(match_lbl, entry, txt), tags=(f"sev{min(sev, 2)}",))
            self.row_sev_strings[iid] = (s_idx, p_idx)

        self.notebook.tab(self.tab_str, text=f"Suspicious strings ({len(self.analyzer.auto_hits)})")

    def run_manual_search(self) -> None:
        q = self.s_search_var.get().strip()
        if not q:
            self.status_var.set("Type text to search for, then press Search.")
            return
        if not self.analyzer.strings:
            self.status_var.set("Open a .jar first.")
            return
        total = self.analyzer.manual_search(q)
        self.refresh_strings()
        if total > VIEW_LIMIT:
            self.status_var.set(f"{total} matches for the search; showing the first {VIEW_LIMIT}.")
        else:
            self.status_var.set(f"{total} match(es) for the search.")

    def show_suspicious_only(self) -> None:
        self.analyzer.view_hits = list(self.analyzer.auto_hits)
        self.refresh_strings()
        self.status_var.set("Showing the suspicious-string matches.")

    def on_select_finding(self, _event) -> None:
        sel = self.tree_find.selection()
        if not sel:
            return
        idx = self.row_sev_findings.get(sel[0])
        if idx is None:
            return
        sig, name, det, sev = self.analyzer.findings[idx]
        self.set_detail(f"SIGNAL\n  {sig}  ({sev_name(sev)})\n\nENTRY\n  {name}\n\nEVIDENCE\n  {det}\n")

    def on_select_string(self, _event) -> None:
        sel = self.tree_str.selection()
        if not sel:
            return
        pair = self.row_sev_strings.get(sel[0])
        if not pair:
            return
        s_idx, p_idx = pair
        entry, txt = self.analyzer.strings[s_idx]
        if p_idx >= 0:
            cat, pat, sev = PATS[p_idx]
            self.set_detail(
                f"MATCHED PATTERN\n  Category:  {cat}\n  Pattern:   {pat}\n  Severity:  {sev_name(sev)}\n\n"
                f"FILE\n  {entry}\n\nTEXT\n  {txt}\n"
            )
        else:
            self.set_detail(f"MANUAL SEARCH MATCH\n\nFILE\n  {entry}\n\nTEXT\n  {txt}\n")


def main() -> None:
    initial = sys.argv[1] if len(sys.argv) > 1 else ""
    root = tk.Tk()
    JarMinticApp(root, initial)
    root.mainloop()


if __name__ == "__main__":
    main()
