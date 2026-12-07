"""Scryer desktop window (CustomTkinter). Scan logic lives in scryer.gui.session."""
from __future__ import annotations

import os
import queue
import threading
import time
import tkinter as tk
import tkinter.font as tkfont
import webbrowser
from pathlib import Path

import customtkinter as ctk

from scryer import __version__
from scryer.compat import IS_WINDOWS
from scryer.config import TOP_PORTS
from scryer.gui.session import (ScanJob, ScanRequest, ScanResult, UpdateJob, data_status, default_output_dir,
                                split_targets)
from scryer.modules import REGISTRY

BRAND = Path(__file__).resolve().parent.parent / "data" / "brand"

# Windows 11 dark surfaces, with the logo's lavender as the one accent.
BASE, LAYER, CONTROL, CONTROL_HOVER = "#202020", "#282828", "#2f2f2f", "#383838"
STROKE, DIVIDER, SCROLLBAR = "#3d3d3d", "#363636", "#454545"
TEXT, TEXT2, TEXT3 = "#f3f3f3", "#c8c8c8", "#9d9d9d"
ACCENT, ACCENT_HOVER, ON_ACCENT = "#c4b5fd", "#d5cbfe", "#1c1433"
SUCCESS = "#6ccb5f"
SEVERITY = {"critical": "#ff99a4", "high": "#ffb27a", "medium": "#f7d774", "low": "#8cc8ff", "info": TEXT3}
SEVERITY_ORDER = ["critical", "high", "medium", "low"]
ON_EXPLOITED = "#3b0a12"  # text on the critical-coloured "Exploited" badge
LOG_COLORS = {"ok": SUCCESS, "warn": SEVERITY["medium"], "error": SEVERITY["critical"], "found": TEXT,
              "info": TEXT2, "debug": TEXT3}

PORT_PRESETS = {  # choice: (ports value, label, hint)
    "Quick": ("top", "Common ports", f"The {len(TOP_PORTS)} ports most often open. Quickest."),
    "Standard": ("1-1024", "Ports 1 to 1024", "Every well-known port."),
    "Full": ("all", "All 65,535 ports", "Thorough, but takes several minutes per host."),
    "Custom": (None, "Custom list", "Numbers and ranges, for example 22,80,8000-8100."),
}
SPEEDS = {"Gentle": "gentle", "Normal": "normal", "Fast": "fast"}
MODULE_LABELS = {
    "discovery": "Host discovery", "portscan": "Port scan", "services": "Service versions",
    "web": "Web fingerprint", "tls": "TLS and certificates", "content": "Content discovery",
    "cve": "Known CVEs", "findings": "Findings",
}
ORB_SIZE = 96  # logical px of the orb shown in the empty and scanning states
SCAN_FRAMES, FRAME_MS = 36, 55  # one sweep of the orb takes about two seconds


def open_path(path: Path) -> None:
    if IS_WINDOWS:
        os.startfile(str(path))  # noqa: S606 - opens the user's own report/folder
    else:
        webbrowser.open(path.resolve().as_uri())


def animations_enabled() -> bool:
    """False when the user turned off 'Animation effects' in Windows settings."""
    if not IS_WINDOWS:
        return True
    try:
        import ctypes
        value = ctypes.c_int(1)
        if ctypes.windll.user32.SystemParametersInfoW(0x1042, 0, ctypes.byref(value), 0):  # SPI_GETCLIENTAREAANIMATION
            return bool(value.value)
    except (AttributeError, OSError):
        pass
    return True


def plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


class Fonts:
    """Segoe UI Variable and Cascadia Mono where installed (Windows 11), with older fallbacks."""

    def __init__(self):
        families = set(tkfont.families())

        def pick(*names: str) -> str:
            return next((n for n in names if n in families), names[-1])

        self.families = {
            "display": pick("Segoe UI Variable Display Semib", "Segoe UI Semibold", "Segoe UI"),
            "text": pick("Segoe UI Variable Text", "Segoe UI"),
            "strong": pick("Segoe UI Variable Text Semibold", "Segoe UI Semibold", "Segoe UI"),
            "mono": pick("Cascadia Mono", "Consolas"),
            "mono_strong": pick("Cascadia Mono SemiBold", "Consolas"),
            "icons": pick("Segoe Fluent Icons", "Segoe MDL2 Assets", "Segoe UI Symbol"),
        }
        self._cache: dict[tuple[str, int], ctk.CTkFont] = {}

    def __call__(self, role: str, size: int) -> ctk.CTkFont:
        key = (role, size)
        if key not in self._cache:
            family = self.families[role]
            heavy = role in ("display", "strong", "mono_strong") and "semi" not in family.lower()
            self._cache[key] = ctk.CTkFont(family=family, size=size, weight="bold" if heavy else "normal")
        return self._cache[key]


class Pivot(ctk.CTkFrame):
    """Text tabs with a short accent bar under the selected one."""

    def __init__(self, master, names: list[str], command, font: ctk.CTkFont):
        super().__init__(master, fg_color="transparent")
        self._command = command
        self._items: dict[str, tuple[ctk.CTkButton, ctk.CTkFrame]] = {}
        for name in names:
            cell = ctk.CTkFrame(self, fg_color="transparent")
            cell.pack(side="left", padx=(0, 2))
            button = ctk.CTkButton(cell, text=name, width=0, height=32, corner_radius=4, font=font,
                                   fg_color="transparent", hover_color=CONTROL, text_color=TEXT2,
                                   command=lambda n=name: self._choose(n))
            button.pack(padx=2)
            bar = ctk.CTkFrame(cell, width=18, height=3, corner_radius=2, fg_color="transparent")
            bar.pack(pady=(1, 0))
            self._items[name] = (button, bar)
        self._current = names[0]
        self.set(names[0])

    def _choose(self, name: str) -> None:
        self.set(name)
        self._command(name)

    def set(self, name: str) -> None:
        self._current = name
        for item, (button, bar) in self._items.items():
            selected = item == name
            button.configure(text_color=TEXT if selected else TEXT2)
            bar.configure(fg_color=ACCENT if selected else LAYER)

    def get(self) -> str:
        return self._current


class ScryerApp(ctk.CTk):
    def __init__(self):
        ctk.set_appearance_mode("dark")
        super().__init__(fg_color=BASE)
        self.title("Scryer")
        self.fonts = Fonts()
        self._size_window()
        self._set_icon()
        self.events: queue.Queue = queue.Queue()
        self.job: ScanJob | None = None
        self.update_job: UpdateJob | None = None
        self.scope_file: str | None = None
        self.report_paths: list[Path] = []
        self.output_dir = default_output_dir()
        self.has_results = False
        self._scan_title = "Scanning"
        self._scan_started = 0.0
        self._frames: list[tk.PhotoImage] | None = None
        self._frame_index = 0
        self._animate = animations_enabled()
        self._wrap_width = 560.0
        self._wrapping: list[tuple[ctk.CTkLabel, int]] = []

        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self._build_form()
        self._build_content()
        self.set_running(False)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.bind("<Control-Return>", lambda _e: self.start_scan())
        self.after(100, self._poll)
        self.after(150, self._match_titlebar)

    # ------------------------------------------------------------------ window setup
    def _scale(self) -> float:
        return ctk.ScalingTracker.get_widget_scaling(self)

    def _size_window(self) -> None:
        scale = ctk.ScalingTracker.get_window_scaling(self)
        w = min(1240, int(self.winfo_screenwidth() / scale * 0.92))
        h = min(800, int(self.winfo_screenheight() / scale * 0.86))
        self.geometry(f"{w}x{h}")
        self.minsize(980, 640)

    def _set_icon(self) -> None:
        try:
            self.iconbitmap(str(BRAND / "scryer.ico"))
        except tk.TclError:
            pass

    def _match_titlebar(self) -> None:
        """Paint the Windows 11 title bar in the window colour so the two read as one surface."""
        if not IS_WINDOWS:
            return
        try:
            import ctypes
            hwnd = ctypes.windll.user32.GetParent(self.winfo_id())
            r, g, b = (int(BASE[i:i + 2], 16) for i in (1, 3, 5))
            color = ctypes.c_int(r | g << 8 | b << 16)
            ctypes.windll.dwmapi.DwmSetWindowAttribute(hwnd, 35, ctypes.byref(color), 4)  # DWMWA_CAPTION_COLOR
        except (AttributeError, OSError):
            pass  # older Windows keeps the standard dark title bar

    def _brand_image(self, prefix: str) -> tk.PhotoImage | None:
        want = ORB_SIZE * self._scale()
        sizes = sorted(int(p.stem.rsplit("-", 1)[1]) for p in BRAND.glob(f"{prefix}-*.png"))
        if not sizes:
            return None
        best = min(sizes, key=lambda s: abs(s - want))
        return tk.PhotoImage(file=str(BRAND / f"{prefix}-{best}.png"), master=self)

    def _scan_frames(self) -> list[tk.PhotoImage]:
        if self._frames is None:
            strip = self._brand_image("scan")
            self._frames = []
            if strip is not None:
                size = strip.height()
                for i in range(strip.width() // size):
                    frame = tk.PhotoImage(master=self, width=size, height=size)
                    frame.tk.call(frame, "copy", strip, "-from", i * size, 0, (i + 1) * size, size)
                    self._frames.append(frame)
        return self._frames

    # ------------------------------------------------------------------ small builders
    def _label(self, parent, text: str, role: str = "text", size: int = 14, color: str = TEXT, **kw) -> ctk.CTkLabel:
        # height=0: size to the text, not CTk's 28px minimum (which pads single lines unevenly)
        return ctk.CTkLabel(parent, text=text, font=self.fonts(role, size), text_color=color, anchor="w",
                            justify="left", height=0, **kw)

    def _autohide_scrollbar(self, frame: ctk.CTkScrollableFrame) -> None:
        """Show a scrollable frame's scrollbar only when its content is taller than the view."""
        def update() -> None:
            if not frame.winfo_exists():
                return
            first, last = frame._parent_canvas.yview()
            if first <= 0.0 and last >= 1.0:
                frame._scrollbar.grid_remove()
            else:
                frame._scrollbar.grid()
        frame.bind("<Configure>", lambda _e: self.after_idle(update), add="+")
        frame._parent_canvas.bind("<Configure>", lambda _e: self.after_idle(update), add="+")

    def _entry(self, parent, placeholder: str, mono: bool = False) -> ctk.CTkEntry:
        entry = ctk.CTkEntry(parent, placeholder_text=placeholder, height=34, corner_radius=4, border_width=1,
                             fg_color=CONTROL, border_color=STROKE, text_color=TEXT,
                             placeholder_text_color=TEXT3, font=self.fonts("mono" if mono else "text", 14))
        self._focus_ring(entry)
        return entry

    def _focus_ring(self, widget) -> None:
        widget.bind("<FocusIn>", lambda _e: widget.configure(border_color=ACCENT), add="+")
        widget.bind("<FocusOut>", lambda _e: widget.configure(border_color=STROKE), add="+")

    def _quiet_button(self, parent, text: str, command, width: int = 0) -> ctk.CTkButton:
        return ctk.CTkButton(parent, text=text, command=command, width=width, height=32, corner_radius=4,
                             fg_color=CONTROL, hover_color=CONTROL_HOVER, border_width=1, border_color=STROKE,
                             text_color=TEXT, text_color_disabled=TEXT3, font=self.fonts("text", 14))

    def _check(self, parent, text: str) -> ctk.CTkCheckBox:
        return ctk.CTkCheckBox(parent, text=text, font=self.fonts("text", 14), text_color=TEXT,
                               fg_color=ACCENT, hover_color=ACCENT_HOVER, checkmark_color=ON_ACCENT,
                               border_color=TEXT3, border_width=2, corner_radius=4,
                               checkbox_width=18, checkbox_height=18)

    def _divider(self, parent) -> tk.Frame:
        return tk.Frame(parent, height=1, bg=DIVIDER, bd=0, highlightthickness=0)

    def _rail(self, parent, color: str) -> ctk.CTkFrame:
        """A 3px severity stripe; height=1 so it only grows to its row instead of CTk's default 200px."""
        return ctk.CTkFrame(parent, width=3, height=1, corner_radius=2, fg_color=color)

    # ------------------------------------------------------------------ scan form (left)
    def _heading(self, parent, text: str, hint: str | None = None, top: int = 22) -> None:
        self._label(parent, text, "strong", 14).pack(fill="x", padx=20, pady=(top, 6))
        if hint:
            self._label(parent, hint, size=12, color=TEXT3, wraplength=300).pack(fill="x", padx=20, pady=(0, 8))

    def _build_form(self) -> None:
        pane = ctk.CTkFrame(self, fg_color=BASE, corner_radius=0)
        pane.grid(row=0, column=0, sticky="nsw")
        pane.grid_rowconfigure(0, weight=1)
        form = ctk.CTkScrollableFrame(pane, width=352, fg_color=BASE, corner_radius=0,
                                      scrollbar_button_color=SCROLLBAR, scrollbar_button_hover_color=TEXT3)
        form.grid(row=0, column=0, sticky="nsew")
        self.form = form
        self._autohide_scrollbar(form)

        self._label(form, "New scan", "display", 20).pack(fill="x", padx=20, pady=(14, 0))

        self._heading(form, "Targets", top=18)
        self.targets_box = ctk.CTkTextbox(form, height=92, corner_radius=4, border_width=1, fg_color=CONTROL,
                                          border_color=STROKE, text_color=TEXT, font=self.fonts("mono", 14),
                                          wrap="none", activate_scrollbars=False)
        self.targets_box.pack(fill="x", padx=20)
        self._focus_ring(self.targets_box)
        self._label(form, "Any IP address, range like 10.0.0.0/24, or domain name. One per line, or separated "
                          "by commas.",
                    size=12, color=TEXT3, wraplength=300).pack(fill="x", padx=20, pady=(6, 0))

        self._heading(form, "Ports")
        self.ports_choice = tk.StringVar(self, value="Quick")
        for key, (_value, label, _hint) in PORT_PRESETS.items():
            ctk.CTkRadioButton(form, text=label, value=key, variable=self.ports_choice, font=self.fonts("text", 14),
                               text_color=TEXT, fg_color=ACCENT, hover_color=ACCENT_HOVER, border_color=TEXT3,
                               radiobutton_width=18, radiobutton_height=18, border_width_unchecked=2,
                               border_width_checked=5).pack(fill="x", padx=20, pady=4)
        self.custom_ports_entry = self._entry(form, "22,80,443,8000-8100", mono=True)
        self.ports_hint = self._label(form, "", size=12, color=TEXT3, wraplength=300)
        self.ports_hint.pack(fill="x", padx=20, pady=(6, 0))
        self.ports_choice.trace_add("write", lambda *_: self.on_ports_choice(self.ports_choice.get()))
        self.on_ports_choice("Quick")

        self._heading(form, "Engagement")
        self.engagement_entry = self._entry(form, "Client or project name (optional)")
        self.engagement_entry.pack(fill="x", padx=20)
        self._label(form, "Shown at the top of the report.", size=12, color=TEXT3).pack(fill="x", padx=20,
                                                                                       pady=(6, 0))

        self.more_toggle = ctk.CTkButton(form, text="", height=30, corner_radius=4, anchor="w",
                                         fg_color="transparent", hover_color=CONTROL, text_color=TEXT2,
                                         font=self.fonts("text", 14), command=self.toggle_more_options)
        self.more_toggle.pack(fill="x", padx=14, pady=(20, 0))
        self.more_options = ctk.CTkFrame(form, fg_color="transparent")
        self._build_more_options(self.more_options)
        self._more_shown = True
        self.toggle_more_options()

        footer = ctk.CTkFrame(pane, fg_color=BASE, corner_radius=0)
        footer.grid(row=1, column=0, sticky="ew")
        self._divider(footer).pack(fill="x")
        self.status_label = self._label(footer, "", size=13, color=TEXT3, wraplength=320)
        buttons = ctk.CTkFrame(footer, fg_color="transparent")
        buttons.pack(fill="x", padx=20, pady=(14, 0))
        self._footer_buttons = buttons
        self.scan_button = ctk.CTkButton(buttons, text="Start scan", height=36, corner_radius=4,
                                         font=self.fonts("strong", 14), fg_color=ACCENT, hover_color=ACCENT_HOVER,
                                         text_color=ON_ACCENT, text_color_disabled=TEXT3, command=self.start_scan)
        self.scan_button.pack(side="left", fill="x", expand=True)
        self.stop_button = self._quiet_button(buttons, "Stop", self.stop_scan, width=84)
        self.stop_button.configure(height=36)
        self.stop_button.pack(side="left", padx=(8, 0))
        self.progress = ctk.CTkProgressBar(footer, height=3, corner_radius=2, mode="indeterminate",
                                           fg_color=BASE, progress_color=ACCENT)
        self.progress.pack(fill="x", padx=20, pady=(10, 14))

    def _build_more_options(self, box) -> None:
        self._heading(box, "Speed", "Gentle sends fewer connections at once, for fragile networks.", top=12)
        self.speed_choice = ctk.CTkSegmentedButton(box, values=list(SPEEDS), height=32, corner_radius=4,
                                                   font=self.fonts("text", 14), fg_color=CONTROL,
                                                   selected_color="#4a4a4a", selected_hover_color="#525252",
                                                   unselected_color=CONTROL, unselected_hover_color=CONTROL_HOVER,
                                                   text_color=TEXT)
        self.speed_choice.pack(fill="x", padx=20)
        self.speed_choice.set("Normal")

        self._heading(box, "Checks")
        grid = ctk.CTkFrame(box, fg_color="transparent")
        grid.pack(fill="x", padx=20)
        self.module_checks: dict[str, ctk.CTkCheckBox] = {}
        for i, name in enumerate(REGISTRY):
            cb = self._check(grid, MODULE_LABELS.get(name, name))
            cb.grid(row=i // 2, column=i % 2, sticky="w", padx=(0, 12), pady=4)
            cb.select()
            self.module_checks[name] = cb

        self._heading(box, "Scope file", "Optional. A signed-off scope file replaces the target list as the limit.")
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 6))
        self._quiet_button(row, "Choose file…", self.choose_scope_file, width=110).pack(side="left")
        self.scope_label = self._label(row, "", size=13, color=TEXT2)
        self.scope_label.pack(side="left", padx=10, fill="x", expand=True)
        self._show_scope()

        self._heading(box, "Vulnerability data", "Known CVEs from NVD, and CISA's list of those exploited in the "
                                                 "wild. Updating takes 10 to 20 minutes; you can keep scanning.")
        row = ctk.CTkFrame(box, fg_color="transparent")
        row.pack(fill="x", padx=20, pady=(0, 6))
        self.update_button = self._quiet_button(row, "Update", self.start_update, width=110)
        self.update_button.pack(side="left", anchor="n")
        self.data_label = self._label(row, data_status(), size=13, color=TEXT2, wraplength=170)
        self.data_label.pack(side="left", padx=10, fill="x", expand=True)

    def toggle_more_options(self) -> None:
        self._more_shown = not self._more_shown
        chevron = "" if self._more_shown else ""  # ChevronDown / ChevronRight
        if self.fonts.families["icons"] in ("Segoe Fluent Icons", "Segoe MDL2 Assets"):
            self.more_toggle.configure(text=f"{chevron}   More options")
        else:
            self.more_toggle.configure(text=("Fewer options" if self._more_shown else "More options"))
        if self._more_shown:
            self.more_options.pack(fill="x", after=self.more_toggle)
            self.after(30, lambda: self.form._parent_canvas.yview_moveto(1.0))
        else:
            self.more_options.pack_forget()

    def on_ports_choice(self, choice: str) -> None:
        if choice == "Custom":
            self.custom_ports_entry.pack(fill="x", padx=20, pady=(6, 0), before=self.ports_hint)
        else:
            self.custom_ports_entry.pack_forget()
        self.ports_hint.configure(text=PORT_PRESETS[choice][2])

    def choose_scope_file(self) -> None:
        path = ctk.filedialog.askopenfilename(title="Choose a scope file",
                                              filetypes=[("Scope files", "*.yaml *.yml"), ("All files", "*.*")])
        self.scope_file = path or None
        self._show_scope()

    def _show_scope(self) -> None:
        self.scope_label.configure(text=Path(self.scope_file).name if self.scope_file else "None chosen")

    def request_from_form(self) -> ScanRequest:
        choice = self.ports_choice.get()
        ports = PORT_PRESETS[choice][0] if choice != "Custom" else self.custom_ports_entry.get().strip()
        return ScanRequest(
            targets=[self.targets_box.get("1.0", "end").strip()],
            engagement=self.engagement_entry.get().strip(),
            ports=ports,
            speed=SPEEDS[self.speed_choice.get()],
            modules=[name for name, cb in self.module_checks.items() if cb.get()],
            scope_file=self.scope_file,
            output_dir=self.output_dir,
        )

    # ------------------------------------------------------------------ content (right)
    def _build_content(self) -> None:
        layer = ctk.CTkFrame(self, fg_color=LAYER, corner_radius=8, border_width=1, border_color="#303030")
        layer.grid(row=0, column=1, sticky="nsew", padx=(0, 12), pady=(8, 12))
        layer.grid_columnconfigure(0, weight=1)
        layer.grid_rowconfigure(2, weight=1)

        self.tabs = Pivot(layer, ["Results", "Activity"], self._show_tab, self.fonts("strong", 14))
        self.tabs.grid(row=0, column=0, sticky="w", padx=14, pady=(10, 0))
        self._divider(layer).grid(row=1, column=0, sticky="ew", padx=1)

        body = ctk.CTkFrame(layer, fg_color="transparent")
        body.grid(row=2, column=0, sticky="nsew", padx=2, pady=(0, 6))
        body.grid_columnconfigure(0, weight=1)
        body.grid_rowconfigure(0, weight=1)

        self._build_state_view(body)
        self.results_frame = ctk.CTkScrollableFrame(body, fg_color=LAYER, corner_radius=0,
                                                    scrollbar_button_color=SCROLLBAR,
                                                    scrollbar_button_hover_color=TEXT3)
        self.results_frame.grid(row=0, column=0, sticky="nsew")
        self.results_frame.bind("<Configure>", self._on_results_resize, add="+")
        self._autohide_scrollbar(self.results_frame)
        self._build_summary(self.results_frame)
        self.hosts_frame = ctk.CTkFrame(self.results_frame, fg_color="transparent")
        self.hosts_frame.pack(fill="x")

        self.activity_box = ctk.CTkTextbox(body, fg_color=LAYER, text_color=TEXT2, wrap="word", border_width=0,
                                           font=self.fonts("mono", 13), scrollbar_button_color=SCROLLBAR,
                                           scrollbar_button_hover_color=TEXT3)
        self.activity_box.grid(row=0, column=0, sticky="nsew", padx=(14, 0), pady=(10, 0))
        for level, color in LOG_COLORS.items():
            self.activity_box.tag_config(level, foreground=color)
        self.activity_box.configure(state="disabled")
        self._set_results_mode("empty")
        self._show_tab("Results")

    def _build_state_view(self, body) -> None:
        self.state_view = ctk.CTkFrame(body, fg_color=LAYER, corner_radius=0)
        self.state_view.grid(row=0, column=0, sticky="nsew")
        inner = ctk.CTkFrame(self.state_view, fg_color="transparent")
        inner.place(relx=0.5, rely=0.42, anchor="center")
        self._orb_rest = self._brand_image("orb")
        self.orb_label = tk.Label(inner, image=self._orb_rest, bg=LAYER, bd=0, highlightthickness=0)
        self.orb_label.pack(pady=(0, 18))
        self.state_title = ctk.CTkLabel(inner, text="", font=self.fonts("display", 20), text_color=TEXT)
        self.state_title.pack()
        self.state_body = ctk.CTkLabel(inner, text="", font=self.fonts("text", 14), text_color=TEXT2,
                                       wraplength=440, justify="center")
        self.state_body.pack(pady=(6, 0))
        self.scan_activity_label = ctk.CTkLabel(inner, text="", font=self.fonts("mono", 13), text_color=TEXT3)
        self.scan_activity_label.pack(pady=(14, 0))

    def _build_summary(self, parent) -> None:
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.pack(fill="x", padx=18, pady=(18, 6))
        box.grid_columnconfigure(0, weight=1)
        self.headline_label = self._label(box, "", "display", 20)
        self.headline_label.grid(row=0, column=0, sticky="w")
        actions = ctk.CTkFrame(box, fg_color="transparent")
        actions.grid(row=0, column=1, rowspan=2, sticky="ne")
        self.report_button = self._quiet_button(actions, "Open report", self.open_report)
        self.report_button.pack(side="left")
        self._quiet_button(actions, "Show in folder", self.open_reports_folder).pack(side="left", padx=(8, 0))
        self.summary_label = self._label(box, "", size=13, color=TEXT2)
        self.summary_label.grid(row=1, column=0, sticky="w", pady=(4, 0))
        self.saved_label = self._label(box, "", size=12, color=TEXT3)
        self.saved_label.grid(row=4, column=0, columnspan=2, sticky="w", pady=(10, 0))
        self.severity_bar = tk.Canvas(box, height=6, bg=LAYER, highlightthickness=0, bd=0)
        self.severity_bar.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(14, 0))
        self.severity_bar.bind("<Configure>", lambda _e: self._draw_severity_bar())
        self.legend = ctk.CTkFrame(box, fg_color="transparent")
        self.legend.grid(row=3, column=0, columnspan=2, sticky="w", pady=(8, 0))
        self._severity_counts: dict[str, int] = {}

    def _show_tab(self, name: str) -> None:
        self.tabs.set(name)
        views = {"activity": self.activity_box, "results": self.results_frame, "state": self.state_view}
        if name == "Activity":
            show = "activity"
        else:
            show = "results" if self._results_mode == "done" else "state"
        for key, view in views.items():
            target = view._parent_frame if key == "results" else view
            if key == show:
                target.grid()
            else:
                target.grid_remove()

    def _set_results_mode(self, mode: str) -> None:
        """mode: 'empty', 'scanning' or 'done'."""
        self._results_mode = mode
        if mode == "empty":
            self.orb_label.configure(image=self._orb_rest)
            self.state_title.configure(text="No results yet")
            self.state_body.configure(text="Add targets on the left and start the scan. Open ports, services "
                                           "and the issues worth fixing show up here.")
            self.scan_activity_label.configure(text=f"Scryer {__version__}")
        elif mode == "scanning":
            self.state_title.configure(text=self._scan_title)
            self.state_body.configure(text="Starting…")
            self.scan_activity_label.configure(text="")
            frames = self._scan_frames()
            if frames:
                self.orb_label.configure(image=frames[0])
        if self.tabs.get() == "Results":
            self._show_tab("Results")

    # ------------------------------------------------------------------ results
    def _wrapped(self, label: ctk.CTkLabel, inset: int) -> ctk.CTkLabel:
        label.configure(wraplength=max(240, self._wrap_width - inset))
        self._wrapping.append((label, inset))
        return label

    def _on_results_resize(self, event) -> None:
        width = event.width / self._scale()
        if abs(width - self._wrap_width) < 8:
            return
        self._wrap_width = width
        for label, inset in self._wrapping:
            if label.winfo_exists():
                label.configure(wraplength=max(240, width - inset))

    def show_results(self, result: ScanResult) -> None:
        doc, s = result.doc, result.doc["summary"]
        counts = {sev: s["findings"].get(sev, 0) for sev in SEVERITY_ORDER}
        issues, hosts = sum(counts.values()), plural(s["hosts_total"], "host")
        self.headline_label.configure(text=f"{plural(issues, 'issue')} on {hosts}" if issues
                                      else f"No issues found on {hosts}")
        self.report_paths = list(result.report_paths)
        summary = (f"{s['hosts_up']} of {s['hosts_total']} hosts up, {plural(s['open_ports'], 'open port')}, "
                   f"finished in {doc['scan']['duration_s']:.1f} s.")
        self.summary_label.configure(text=summary)
        folder = Path(self.report_paths[0]).parent if self.report_paths else None
        self.saved_label.configure(text=f"Reports saved in {folder}" if folder else "No reports were saved.")
        self._severity_counts = counts
        self._draw_severity_bar()
        for child in self.legend.winfo_children():
            child.destroy()
        for sev in SEVERITY_ORDER:
            if counts[sev]:
                ctk.CTkFrame(self.legend, width=8, height=8, corner_radius=4,
                             fg_color=SEVERITY[sev]).pack(side="left", padx=(0, 6))
                self._label(self.legend, f"{counts[sev]} {sev}", size=13, color=TEXT2).pack(side="left", padx=(0, 18))

        for child in self.hosts_frame.winfo_children():
            child.destroy()
        self._wrapping = [(self.summary_label, 260), (self.saved_label, 40)]
        for label, inset in self._wrapping:
            label.configure(wraplength=max(240, self._wrap_width - inset))
        for ref in doc.get("refused_targets", []):
            self._notice(f"Not scanned: {ref['target']}. {ref['reason']}", SEVERITY["medium"])
        for host in doc["hosts"]:
            self._host_section(host)
        self.report_button.configure(state="normal" if self._html_report() else "disabled")
        self.has_results = True
        self._set_results_mode("done")
        self.results_frame._parent_canvas.yview_moveto(0)

    def _draw_severity_bar(self) -> None:
        bar = self.severity_bar
        bar.delete("all")
        counts = getattr(self, "_severity_counts", {})
        total = sum(counts.values())
        width, height = bar.winfo_width(), bar.winfo_height()
        if not total:
            bar.grid_remove()
            return
        bar.grid()
        if width < 10:
            return  # not laid out yet; <Configure> draws it
        gap, x = 4, 0.0
        segments = [(sev, n) for sev in SEVERITY_ORDER if (n := counts.get(sev, 0))]
        usable = width - gap * (len(segments) - 1)
        for sev, n in segments:
            w = usable * n / total
            bar.create_line(x + height / 2, height / 2, x + w - height / 2, height / 2, fill=SEVERITY[sev],
                            width=height, capstyle="round")
            x += w + gap

    def _notice(self, text: str, color: str) -> None:
        row = ctk.CTkFrame(self.hosts_frame, fg_color="transparent")
        row.pack(fill="x", padx=18, pady=(10, 0))
        self._rail(row, color).pack(side="left", fill="y")
        self._wrapped(self._label(row, text, size=13, color=TEXT2), 70).pack(side="left", padx=(12, 0), pady=2)

    def _host_section(self, host: dict) -> None:
        section = ctk.CTkFrame(self.hosts_frame, fg_color="transparent")
        section.pack(fill="x", padx=18, pady=(18, 0))
        self._divider(section).pack(fill="x", pady=(0, 16))

        top = ctk.CTkFrame(section, fg_color="transparent")
        top.pack(fill="x")
        self._label(top, host["ip"], "mono_strong", 17).pack(side="left")
        if host.get("hostnames"):
            self._label(top, ", ".join(host["hostnames"]), size=14, color=TEXT2).pack(side="left", padx=(12, 0))
        state = "Up via " + host["discovery_method"] if host["alive"] else "No response"
        self._label(top, state, size=13, color=TEXT3).pack(side="right")
        ctk.CTkFrame(top, width=7, height=7, corner_radius=4,
                     fg_color=SUCCESS if host["alive"] else TEXT3).pack(side="right", padx=(0, 8))
        if not host["alive"]:
            return

        self._services_table(section, host["services"])
        findings = sorted((f for f in host["findings"] if f["severity"] in SEVERITY_ORDER),
                          key=lambda f: (not f.get("exploited"), SEVERITY_ORDER.index(f["severity"])))
        if findings:
            head = ctk.CTkFrame(section, fg_color="transparent")
            head.pack(fill="x", pady=(22, 2))
            self._label(head, "Issues", "strong", 14).pack(side="left")
            self._label(head, str(len(findings)), size=14, color=TEXT3).pack(side="left", padx=(8, 0))
            for f in findings:
                self._issue(section, f)
        for err in host.get("errors", []):
            self._wrapped(self._label(section, f"Error: {err}", size=13, color=SEVERITY["critical"]), 60).pack(
                fill="x", pady=(8, 0))

    def _services_table(self, parent, services: list[dict]) -> None:
        if not services:
            self._label(parent, "No open ports in the scanned range.", size=13, color=TEXT3).pack(
                fill="x", pady=(14, 0))
            return
        table = ctk.CTkFrame(parent, fg_color="transparent")
        table.pack(fill="x", pady=(14, 0))
        table.grid_columnconfigure(2, weight=1)
        for col, head in enumerate(("Port", "Service", "Version")):
            self._label(table, head, "strong", 12, TEXT3).grid(row=0, column=col, sticky="w", padx=(0, 28), pady=(0, 4))
        for i, svc in enumerate(services):
            row = 1 + i * 2
            self._divider(table).grid(row=row, column=0, columnspan=3, sticky="ew")
            version = " ".join(x for x in (svc.get("product"), svc.get("version")) if x)
            cells = ((f"{svc['port']}/tcp", TEXT), (svc["name"], TEXT), (version, TEXT2))
            for col, (text, color) in enumerate(cells):
                self._label(table, text, "mono", 13, color).grid(row=row + 1, column=col, sticky="w",
                                                                 padx=(0, 28), pady=6)

    def _issue(self, parent, f: dict) -> None:
        row = ctk.CTkFrame(parent, fg_color="transparent")
        row.pack(fill="x", pady=(16, 0))
        row.grid_columnconfigure(1, weight=1)
        self._rail(row, SEVERITY[f["severity"]]).grid(row=0, column=0, rowspan=3, sticky="ns", padx=(0, 14))
        title = ctk.CTkFrame(row, fg_color="transparent")
        title.grid(row=0, column=1, sticky="ew")
        self._wrapped(self._label(title, f["title"], "strong", 14), 260).pack(side="left")
        if f.get("port"):
            self._label(title, f"port {f['port']}", "mono", 12, TEXT3).pack(side="right")
        self._label(title, f["severity"].capitalize(), "strong", 12, SEVERITY[f["severity"]]).pack(
            side="right", padx=(0, 14))
        if f.get("exploited"):  # a matched CVE is in CISA's known-exploited catalogue
            ctk.CTkLabel(title, text="Exploited", font=self.fonts("strong", 12), text_color=ON_EXPLOITED,
                         fg_color=SEVERITY["critical"], corner_radius=4, height=20, width=0, padx=6).pack(
                side="right", padx=(0, 10))
        self._wrapped(self._label(row, f["description"], size=13, color=TEXT2), 90).grid(
            row=1, column=1, sticky="w", pady=(3, 0))
        fix = ctk.CTkFrame(row, fg_color="transparent")
        fix.grid(row=2, column=1, sticky="ew", pady=(6, 2))
        self._label(fix, "Fix", "strong", 13, ACCENT).pack(side="left", anchor="n")
        self._wrapped(self._label(fix, f["remediation"], size=13), 130).pack(side="left", padx=(10, 0), anchor="n")

    def _html_report(self) -> Path | None:
        return next((p for p in self.report_paths if p.suffix == ".html" and p.exists()), None)

    def open_report(self) -> None:
        html = self._html_report()
        if html:
            open_path(html)

    def open_reports_folder(self) -> None:
        folder = Path(self.report_paths[0]).parent if self.report_paths else Path(self.output_dir) / "reports"
        folder.mkdir(parents=True, exist_ok=True)
        open_path(folder)

    # ------------------------------------------------------------------ running state
    def status(self, text: str, color: str = TEXT3) -> None:
        self.status_label.configure(text=text, text_color=color)
        if text:
            self.status_label.pack(fill="x", padx=20, pady=(12, 0), before=self._footer_buttons)
        else:
            self.status_label.pack_forget()

    def set_running(self, running: bool) -> None:
        self.scan_button.configure(state="disabled" if running else "normal",
                                   text="Scanning…" if running else "Start scan",
                                   fg_color=CONTROL if running else ACCENT)
        self.stop_button.configure(state="normal" if running else "disabled")
        self.update_button.configure(state="disabled" if running or self.update_job else "normal")
        if running:
            self.progress.configure(fg_color=CONTROL, progress_color=ACCENT)
            self.progress.start()
            self._scan_started = time.monotonic()
            self._set_results_mode("scanning")
            self._tick()
        else:
            self.progress.stop()
            self.progress.set(0)
            self.progress.configure(fg_color=BASE, progress_color=BASE)
            if self._results_mode == "scanning":
                self._set_results_mode("done" if self.has_results else "empty")

    def _tick(self) -> None:
        """Advance the orb's sweep and the elapsed time while a scan runs."""
        if self._results_mode != "scanning":
            return
        frames = self._scan_frames()
        if frames and self._animate:
            self._frame_index = (self._frame_index + 1) % len(frames)
            self.orb_label.configure(image=frames[self._frame_index])
        elapsed = int(time.monotonic() - self._scan_started)
        self.state_body.configure(text=f"Running for {elapsed // 60}:{elapsed % 60:02d}. "
                                       "Every step is listed under Activity.")
        self.after(FRAME_MS, self._tick)

    # ------------------------------------------------------------------ scanning
    def start_scan(self) -> None:
        if self.job is not None:
            return
        request = self.request_from_form()
        targets = split_targets(request.targets)
        if len(targets) == 1:
            self._scan_title = f"Scanning {targets[0]}"
        else:
            self._scan_title = f"Scanning {len(targets)} targets" if targets else "Scanning"
        if self.activity_box.get("1.0", "end").strip():
            self._log("debug", "")
        self._log("debug", f"New scan at {time.strftime('%H:%M:%S')}")
        self.job = ScanJob(request, self.events)
        self.status("")
        self.set_running(True)
        threading.Thread(target=self.job.run, daemon=True, name="scryer-scan").start()

    def start_update(self) -> None:
        if self.update_job is not None or self.job is not None:
            return
        self.update_job = UpdateJob(self.events)
        self.update_button.configure(state="disabled", text="Updating…")
        self.data_label.configure(text="Connecting to NVD…")
        self._log("debug", f"Vulnerability data update at {time.strftime('%H:%M:%S')}")
        threading.Thread(target=self.update_job.run, daemon=True, name="scryer-update").start()

    def _update_finished(self, event: tuple) -> None:
        self.update_job = None
        self.update_button.configure(state="disabled" if self.job else "normal", text="Update")
        if event[0] == "update-done":
            self.data_label.configure(text=event[1])
            self._log("ok", f"Vulnerability data updated: {event[1]}")
            self.status("Vulnerability data updated.", SUCCESS)
        else:
            self.data_label.configure(text=data_status())
            self._log("error", event[1])
            self.status(event[1], SEVERITY["critical"])

    def stop_scan(self) -> None:
        if self.job is not None:
            self.job.stop()
            self.status("Stopping…", TEXT2)

    def _poll(self) -> None:
        try:
            while True:
                self.handle_event(self.events.get_nowait())
        except queue.Empty:
            pass
        self.after(100, self._poll)

    def handle_event(self, event: tuple) -> None:
        kind = event[0]
        if kind == "log":
            self._log(event[1], event[2])
            if event[1] != "debug" and self._results_mode == "scanning":
                line = str(event[2]).strip()
                self.scan_activity_label.configure(text=line if len(line) <= 90 else line[:89] + "…")
            return
        if kind == "update-progress":
            self.data_label.configure(text=event[1])
            return
        if kind in ("update-done", "update-failed"):
            self._update_finished(event)
            return
        self.job = None
        if kind == "done":
            result: ScanResult = event[1]
            self.show_results(result)
            self.set_running(False)
            self._show_tab("Results")
            self.status(f"Done in {result.doc['scan']['duration_s']:.1f} s.", SUCCESS)
        elif kind == "stopped":
            self.set_running(False)
            self._log("warn", "Scan stopped.")
            self.status("Scan stopped. Nothing was saved.", TEXT2)
        else:
            self.set_running(False)
            self._log("error", event[1])
            self.status(event[1], SEVERITY["critical"])

    def _log(self, level: str, text: str) -> None:
        self.activity_box.configure(state="normal")
        self.activity_box.insert("end", text + "\n", level)
        self.activity_box.see("end")
        self.activity_box.configure(state="disabled")

    def _on_close(self) -> None:
        if self.job is not None:
            self.job.stop()
        self.destroy()

    def destroy(self) -> None:
        # Nothing may fire into a destroyed window. Cancel at the Tcl level: after_cancel() would also delete
        # callbacks that other widgets still own and delete themselves when destroyed.
        for after_id in self.tk.splitlist(self.tk.call("after", "info")):
            try:
                self.tk.call("after", "cancel", after_id)
            except tk.TclError:
                pass
        super().destroy()


def run_app() -> int:
    if IS_WINDOWS:
        try:  # own taskbar group and icon instead of python.exe's
            import ctypes
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("Nullscry.Scryer")
        except (AttributeError, OSError):
            pass
    app = ScryerApp()
    app.mainloop()
    return 0
