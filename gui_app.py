# -*- coding: utf-8 -*-
"""
gui_app.py
GUI средства контроля целостности.
Вход + регистрация, recovery-код, SQLite, логи ИБ (фильтры по полям),
самопроверка ПО, RBAC (admin/user), затирание пароля, современный UI,
офлайн-обновление ПО (Вариант Б): manifest → подпись → SHA-256 → SBOM → staging/backup.
"""

from __future__ import annotations

import json
import logging
import queue
import threading
import traceback
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from typing import Any, Dict, List, Optional

from integrity_core import (
    BaseIntegrityChecker,
    DirectoryIntegrityChecker,
    FileIntegrityChecker,
)
from core.baseline_store import SqliteBaselineStore
from core.config_manager import ConfigManager
from core.database import Database
from core.log_analyzer import LogAnalyzer
from core.logger import SecurityLogger
from core.models import now_str
from core.self_integrity import SelfIntegrityChecker
from core.paths import project_root
from core.themes import theme_for_release, theme_for_version
from core.version import format_version

ROOT = project_root()
_log = logging.getLogger(__name__)

UI = {
    "bg": "#f5f7fb",
    "card": "#ffffff",
    "primary": "#4f46e5",
    "primary_hover": "#4338ca",
    "danger": "#dc2626",
    "danger_soft": "#fef2f2",
    "danger_soft_hover": "#fee2e2",
    "success": "#059669",
    "warning": "#d97706",
    "muted": "#64748b",
    "border": "#e2e8f0",
    "header_bg": "#0f172a",
    "header_fg": "#f8fafc",
    "header_muted": "#94a3b8",
    "header_user": "#c7d2fe",
    "header_chip": "#1e293b",
    "chip": "#eef2ff",
    "log_bg": "#f8fafc",
    "log_fg": "#0f172a",
    "hint": "#64748b",
    "tree_bg": "#ffffff",
    "tree_fg": "#0f172a",
    "tree_sel": "#e0e7ff",
    "tree_sel_fg": "#312e81",
    "heading_bg": "#f8fafc",
    "heading_fg": "#334155",
    "trough": "#e2e8f0",
    "banner_bg": "#eef2ff",
    "banner_fg": "#3730a3",
}


def _secure_wipe_ba(buf: Optional[bytearray]) -> None:
    if not buf:
        return
    try:
        for i in range(len(buf)):
            buf[i] = 0
    except Exception:
        _log.debug("пропущено исключение", exc_info=True)


class IntegrityGUI(tk.Tk):
    STATUS_TITLES = {
        "ok": "OK",
        "modified": "Изменён",
        "missing": "Нет файла",
        "not_in_baseline": "Вне эталона",
        "error": "Ошибка",
        "unknown": "—",
        "baseline": "Эталон",
    }
    STATUS_COLORS = {
        "ok": "#059669",
        "modified": "#dc2626",
        "missing": "#d97706",
        "not_in_baseline": "#64748b",
        "error": "#dc2626",
        "unknown": "#64748b",
        "baseline": "#4f46e5",
    }

    def __init__(self) -> None:
        super().__init__()
        self.title("Средство контроля целостности — вход")
        self.minsize(560, 680)
        self.resizable(True, True)
        self.configure(bg=UI["bg"])
        self._place_window(680, 860)

        self.checker: Optional[BaseIntegrityChecker] = None
        self.mode = tk.StringVar(value="file")
        self._busy = False
        self._msg_queue: queue.Queue = queue.Queue()
        self.current_user = "system"
        self.user_role = "user"
        self._logged_in = False

        cfg_path = ROOT / "config" / "app_config.json"
        self.config = ConfigManager(str(cfg_path))

        db_rel = self.config.get("database", "path", default="data/integrity.db")
        db_path = Path(db_rel)
        if not db_path.is_absolute():
            db_path = ROOT / db_path
        db_path.parent.mkdir(parents=True, exist_ok=True)

        self.db = Database(str(db_path))
        self.sec_logger = SecurityLogger(
            self.config, self.db, user_account="system"
        )
        self.config.set_change_callback(
            lambda path, old, new: self.sec_logger.log_config_change(
                path, old, new
            )
        )
        self.store = SqliteBaselineStore(self.db, user=self.current_user)

        from core.auth_service import AuthService
        from core.device_fingerprint import get_device_id

        self.auth = AuthService(self.db, self.sec_logger)
        self.session_token = None
        self.device_id = get_device_id()
        self._update_sbom_tree = None
        self._announce_update = False
        self._announce_after_id = None
        self._theme = theme_for_version(
            str(self.config.get("app", "version", default="1.0.0"))
        )
        self._install_palette(self._theme)
        self.configure(bg=UI["bg"])

        self._build_style()

        self.login_frame = tk.Frame(self, bg=UI["bg"])
        self.main_frame = tk.Frame(self, bg=UI["bg"])

        self._build_login_ui()
        self._build_main_ui()

        self.main_frame.pack_forget()
        self.login_frame.pack(fill=tk.BOTH, expand=True)

        self.protocol("WM_DELETE_WINDOW", self._on_exit)
        self.after(100, self._poll_queue)
        self.after(20000, self._watch_session)

        self.lift()
        self.focus_force()
        try:
            self.attributes("-topmost", True)
            self.after(400, lambda: self.attributes("-topmost", False))
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)

    # ================================================================= STYLE
    def _place_window(self, w: int, h: int) -> None:
        self.update_idletasks()
        sw, sh = self.winfo_screenwidth(), self.winfo_screenheight()
        w = min(w, max(520, sw - 48))
        h = min(h, max(480, sh - 80))
        self.geometry(
            f"{w}x{h}+{max(0, (sw - w) // 2)}+{max(0, (sh - h) // 2)}"
        )

    def _card(self, parent: tk.Misc) -> tk.Frame:
        return tk.Frame(
            parent,
            bg=UI["card"],
            highlightbackground=UI["border"],
            highlightcolor=UI["border"],
            highlightthickness=1,
        )

    def _paint_segment(self, btn: tk.Label, active: bool) -> None:
        if active:
            btn.configure(
                bg=UI["primary"],
                fg="#ffffff",
                font=("Segoe UI", 10, "bold"),
            )
        else:
            btn.configure(
                bg=UI["chip"],
                fg=UI["header_bg"],
                font=("Segoe UI", 10),
            )

    def _sync_mode_buttons(self) -> None:
        file_btn = getattr(self, "_mode_file_btn", None)
        dir_btn = getattr(self, "_mode_dir_btn", None)
        if file_btn is None or dir_btn is None:
            return
        file_on = self.mode.get() == "file"
        self._paint_segment(file_btn, file_on)
        self._paint_segment(dir_btn, not file_on)

    def _set_work_mode(self, mode: str) -> None:
        self.mode.set(mode)
        self._sync_mode_buttons()
        self._create_checker()

    def _sync_status_colors(self) -> None:
        self.STATUS_COLORS = {
            "ok": UI["success"],
            "modified": UI["danger"],
            "missing": UI["warning"],
            "not_in_baseline": UI["muted"],
            "error": UI["danger"],
            "unknown": UI["muted"],
            "baseline": UI["primary"],
        }
        tree = getattr(self, "tree", None)
        if tree is None:
            return
        try:
            for status, color in self.STATUS_COLORS.items():
                tree.tag_configure(status, foreground=color)
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)

    def _status_title(self, status: str) -> str:
        return self.STATUS_TITLES.get(status, status)

    def _build_style(self) -> None:
        style = ttk.Style(self)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        def flat(name: str) -> None:
            style.layout(
                name,
                [
                    (
                        "Button.border",
                        {
                            "sticky": "nswe",
                            "border": "0",
                            "children": [
                                (
                                    "Button.padding",
                                    {
                                        "sticky": "nswe",
                                        "children": [
                                            (
                                                "Button.label",
                                                {"sticky": "nswe"},
                                            )
                                        ],
                                    },
                                )
                            ],
                        },
                    )
                ],
            )

        style.configure(".", font=("Segoe UI", 10), background=UI["bg"])
        style.configure(
            "Title.TLabel",
            font=("Segoe UI", 22, "bold"),
            background=UI["card"],
            foreground=UI["header_bg"],
        )
        style.configure(
            "Subtitle.TLabel",
            font=("Segoe UI", 10),
            background=UI["card"],
            foreground=UI["muted"],
        )
        style.configure(
            "Primary.TButton",
            font=("Segoe UI", 10, "bold"),
            padding=(16, 10),
            background=UI["primary"],
            foreground="#ffffff",
            borderwidth=0,
            focusthickness=0,
            focuscolor=UI["primary"],
        )
        style.map(
            "Primary.TButton",
            background=[
                ("pressed", UI["primary_hover"]),
                ("active", UI["primary_hover"]),
                ("disabled", UI["chip"]),
            ],
            foreground=[("disabled", UI["muted"])],
        )
        style.configure(
            "Toolbar.TButton",
            font=("Segoe UI", 10),
            padding=(12, 8),
            background=UI["chip"],
            foreground=UI["tree_fg"],
            borderwidth=0,
            focusthickness=0,
            focuscolor=UI["chip"],
        )
        style.map(
            "Toolbar.TButton",
            background=[
                ("pressed", UI["border"]),
                ("active", UI["border"]),
                ("disabled", UI["bg"]),
            ],
            foreground=[("disabled", UI["muted"])],
        )
        style.configure(
            "Danger.TButton",
            font=("Segoe UI", 10),
            padding=(12, 8),
            background=UI["danger_soft"],
            foreground=UI["danger"],
            borderwidth=0,
            focusthickness=0,
            focuscolor=UI["danger_soft"],
        )
        style.map(
            "Danger.TButton",
            background=[
                ("pressed", UI["danger_soft_hover"]),
                ("active", UI["danger_soft_hover"]),
            ],
        )
        style.configure(
            "Ghost.TButton",
            font=("Segoe UI", 10),
            padding=(12, 7),
            background=UI["header_bg"],
            foreground=UI["header_fg"],
            borderwidth=0,
            focusthickness=0,
            focuscolor=UI["header_bg"],
        )
        style.map(
            "Ghost.TButton",
            background=[
                ("pressed", UI["header_chip"]),
                ("active", UI["header_chip"]),
            ],
        )
        for name in (
            "TButton",
            "Primary.TButton",
            "Toolbar.TButton",
            "Danger.TButton",
            "Ghost.TButton",
        ):
            flat(name)

        style.configure(
            "Treeview",
            rowheight=34,
            font=("Segoe UI", 10),
            background=UI["tree_bg"],
            fieldbackground=UI["tree_bg"],
            foreground=UI["tree_fg"],
            borderwidth=0,
            relief="flat",
        )
        style.configure(
            "Treeview.Heading",
            font=("Segoe UI", 9, "bold"),
            background=UI["heading_bg"],
            foreground=UI["heading_fg"],
            relief="flat",
            borderwidth=0,
            padding=(8, 8),
        )
        style.map(
            "Treeview",
            background=[("selected", UI["tree_sel"])],
            foreground=[("selected", UI["tree_sel_fg"])],
        )
        try:
            style.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)
        style.configure(
            "Modern.Horizontal.TProgressbar",
            troughcolor=UI["trough"],
            background=UI["primary"],
            thickness=6,
            borderwidth=0,
        )
        style.configure("TCombobox", padding=6, font=("Segoe UI", 10))
        style.map(
            "TCombobox",
            fieldbackground=[("readonly", UI["card"])],
            selectbackground=[("readonly", UI["card"])],
            selectforeground=[("readonly", UI["tree_fg"])],
        )
        style.configure(
            "TEntry",
            padding=8,
            relief="flat",
            bordercolor=UI["border"],
            lightcolor=UI["card"],
            darkcolor=UI["card"],
            fieldbackground=UI["card"],
            foreground=UI["tree_fg"],
        )
        style.configure(
            "TCheckbutton",
            background=UI["bg"],
            foreground=UI["tree_fg"],
            font=("Segoe UI", 10),
        )
        style.map("TCheckbutton", background=[("active", UI["bg"])])
        style.configure(
            "TNotebook",
            background=UI["bg"],
            borderwidth=0,
            tabmargins=(2, 6, 2, 0),
        )
        style.configure(
            "TNotebook.Tab",
            padding=(16, 8),
            font=("Segoe UI", 10),
            background=UI["chip"],
            foreground=UI["muted"],
            borderwidth=0,
        )
        style.map(
            "TNotebook.Tab",
            background=[("selected", UI["card"]), ("active", UI["card"])],
            foreground=[
                ("selected", UI["primary"]),
                ("active", UI["tree_fg"]),
            ],
            expand=[("selected", (1, 1, 1, 0))],
        )
        for orient in ("Vertical", "Horizontal"):
            style.configure(
                f"{orient}.TScrollbar",
                gripcount=0,
                background=UI["border"],
                troughcolor=UI["bg"],
                bordercolor=UI["bg"],
                arrowcolor=UI["muted"],
                width=10,
            )
            style.map(
                f"{orient}.TScrollbar",
                background=[("active", UI["muted"])],
            )

    # ================================================================= password
    def _take_password(
        self, var: tk.StringVar, entry: Optional[ttk.Entry] = None
    ) -> bytearray:
        raw = var.get() or ""
        buf = bytearray(raw.encode("utf-8"))
        var.set("")
        if entry is not None:
            try:
                entry.delete(0, tk.END)
            except Exception:
                _log.debug("пропущено исключение", exc_info=True)
        return buf

    def _clear_auth_fields(self) -> None:
        try:
            self.login_pass.set("")
            self.pass2_var.set("")
            self.entry_pass.delete(0, tk.END)
            self.entry_pass2.delete(0, tk.END)
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)

    # ================================================================= RBAC
    def _is_admin(self) -> bool:
        return self.user_role == "admin"

    def _apply_role_ui(self) -> None:
        if not self._logged_in:
            return
        is_admin = self._is_admin()
        self.btn_users.configure(state=tk.NORMAL if is_admin else tk.DISABLED)
        self.btn_clear.configure(state=tk.NORMAL if is_admin else tk.DISABLED)
        # Обновление ПО — по умолчанию только admin (config update.admin_only)
        upd_cfg = self.config.get("update") or {}
        admin_only = bool(upd_cfg.get("admin_only", True))
        allow_upd = is_admin or not admin_only
        enabled = bool(upd_cfg.get("enabled", True))
        self.btn_update.configure(
            state=tk.NORMAL if (allow_upd and enabled) else tk.DISABLED
        )
        self.user_label_var.set(f"{self.current_user}  ·  {self.user_role}")

    def _deny(self, action: str) -> None:
        messagebox.showwarning(
            "Доступ запрещён",
            f"{action} доступно только администратору.",
        )
        try:
            self.sec_logger.log(
                f"Отказ в доступе: {action} (user={self.current_user}, "
                f"role={self.user_role})",
                category="access",
                action="access_denied",
                level="warning",
                status="failure",
                user=self.current_user,
                source_name="RBAC",
            )
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)

    # ================================================================= LOGIN
    def _build_login_ui(self) -> None:
        outer = self.login_frame
        outer.configure(bg=UI["bg"])

        canvas = tk.Canvas(outer, bg=UI["bg"], highlightthickness=0)
        scroll = ttk.Scrollbar(outer, orient=tk.VERTICAL, command=canvas.yview)
        canvas.configure(yscrollcommand=scroll.set)
        scroll.pack(side=tk.RIGHT, fill=tk.Y)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        wrapper = tk.Frame(canvas, bg=UI["bg"])
        win_id = canvas.create_window((0, 0), window=wrapper, anchor="nw")

        def _on_cfg(event=None) -> None:
            if event is not None and event.widget is canvas:
                width = event.width
            else:
                width = canvas.winfo_width()
            width = max(width, 1)
            bbox = canvas.bbox("all")
            try:
                canvas.itemconfig(win_id, width=width)
            except tk.TclError:
                return
            bbox = canvas.bbox("all")
            canvas.configure(scrollregion=bbox if bbox else (0, 0, 0, 0))
            if not bbox:
                return
            content_h = bbox[3] - bbox[1]
            view_h = canvas.winfo_height()
            y = 16 if content_h + 32 >= view_h else max(16, (view_h - content_h) // 2)
            canvas.coords(win_id, 0, y)
            if content_h <= view_h + 4:
                scroll.pack_forget()
            elif not scroll.winfo_ismapped():
                scroll.pack(side=tk.RIGHT, fill=tk.Y)

        wrapper.bind("<Configure>", _on_cfg)
        canvas.bind("<Configure>", _on_cfg)

        center = tk.Frame(wrapper, bg=UI["bg"])
        center.pack(fill=tk.X)

        card = self._card(center)
        card.pack()
        tk.Frame(card, bg=UI["primary"], height=4).pack(fill=tk.X)

        inner = tk.Frame(card, bg=UI["card"])
        inner.pack(padx=32, pady=22)

        badge = tk.Canvas(
            inner, width=56, height=56, bg=UI["card"], highlightthickness=0
        )
        badge.pack(pady=(0, 14))
        badge.create_oval(4, 4, 52, 52, fill=UI["primary"], outline="")
        badge.create_text(
            28, 28, text="CI", fill="white", font=("Segoe UI", 13, "bold")
        )

        ttk.Label(
            inner, text="Контроль целостности", style="Title.TLabel"
        ).pack()
        ttk.Label(
            inner,
            text="Файлы, роли, журнал ИБ и офлайн-обновление",
            style="Subtitle.TLabel",
        ).pack(pady=(6, 20))

        self.auth_mode = tk.StringVar(value="login")
        track = tk.Frame(inner, bg=UI["chip"], padx=4, pady=4)
        track.pack(pady=(0, 18))

        self._mode_login_btn = tk.Label(
            track,
            text="  Вход  ",
            font=("Segoe UI", 10, "bold"),
            bg=UI["primary"],
            fg="white",
            cursor="hand2",
            padx=18,
            pady=6,
        )
        self._mode_login_btn.pack(side=tk.LEFT)
        self._mode_login_btn.bind(
            "<Button-1>", lambda e: self._set_auth_mode("login")
        )

        self._mode_reg_btn = tk.Label(
            track,
            text="  Регистрация  ",
            font=("Segoe UI", 10),
            bg=UI["chip"],
            fg=UI["header_bg"],
            cursor="hand2",
            padx=18,
            pady=6,
        )
        self._mode_reg_btn.pack(side=tk.LEFT)
        self._mode_reg_btn.bind(
            "<Button-1>", lambda e: self._set_auth_mode("register")
        )

        self.auth_title = ttk.Label(
            inner, text="Вход в систему", style="Subtitle.TLabel"
        )
        self.auth_title.pack(pady=(0, 8))

        form = tk.Frame(inner, bg=UI["card"])
        form.pack(fill=tk.X)
        form.columnconfigure(0, weight=1)

        def _caption(row: int, text: str) -> None:
            tk.Label(
                form,
                text=text,
                bg=UI["card"],
                fg=UI["muted"],
                font=("Segoe UI", 9),
            ).grid(row=row, column=0, sticky="w", pady=(10, 4))

        _caption(0, "Логин")
        self.login_user = tk.StringVar(value="")
        self.entry_user = ttk.Entry(
            form, textvariable=self.login_user, width=36, font=("Segoe UI", 11)
        )
        self.entry_user.grid(row=1, column=0, sticky="ew", ipady=2)

        _caption(2, "Пароль")
        self.login_pass = tk.StringVar(value="")
        self.entry_pass = ttk.Entry(
            form,
            textvariable=self.login_pass,
            show="•",
            width=36,
            font=("Segoe UI", 11),
        )
        self.entry_pass.grid(row=3, column=0, sticky="ew", ipady=2)

        self.lbl_pass2 = tk.Label(
            form,
            text="Повтор пароля",
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
        )
        self.lbl_pass2.grid(row=4, column=0, sticky="w", pady=(10, 4))
        self.pass2_var = tk.StringVar(value="")
        self.entry_pass2 = ttk.Entry(
            form,
            textvariable=self.pass2_var,
            show="•",
            width=36,
            font=("Segoe UI", 11),
        )
        self.entry_pass2.grid(row=5, column=0, sticky="ew", ipady=2)

        self.strength_var = tk.StringVar(value="")
        self.lbl_strength = tk.Label(
            inner,
            textvariable=self.strength_var,
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
        )
        self.lbl_strength.pack(pady=(8, 0))
        self.login_pass.trace_add("write", self._on_pass_change)

        self.entry_pass.bind("<Return>", lambda e: self._do_auth())
        self.entry_pass2.bind("<Return>", lambda e: self._do_auth())
        self.entry_user.bind(
            "<Return>", lambda e: self.entry_pass.focus_set()
        )

        self.auth_btn = ttk.Button(
            inner, text="Войти", style="Primary.TButton", command=self._do_auth
        )
        self.auth_btn.pack(pady=(18, 8), fill=tk.X)

        self.login_msg = tk.Label(
            inner,
            text="Нет аккаунта? Перейдите на вкладку Регистрация",
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
            wraplength=380,
            justify=tk.CENTER,
        )
        self.login_msg.pack(pady=(4, 12))

        rec_frame = tk.Frame(inner, bg=UI["chip"])
        rec_frame.pack(fill=tk.X, pady=(4, 0))
        rec_inner = tk.Frame(rec_frame, bg=UI["chip"])
        rec_inner.pack(fill=tk.X, padx=14, pady=12)
        tk.Label(
            rec_inner,
            text="Сброс привязки устройства",
            bg=UI["chip"],
            fg=UI["header_bg"],
            font=("Segoe UI", 9, "bold"),
        ).pack(anchor="w")
        tk.Label(
            rec_inner,
            text="Вход с другого компьютера — логин и recovery-код",
            bg=UI["chip"],
            fg=UI["hint"],
            font=("Segoe UI", 8),
        ).pack(anchor="w", pady=(2, 0))
        self.recovery_code_var = tk.StringVar(value="")
        self.entry_recovery = ttk.Entry(
            rec_inner,
            textvariable=self.recovery_code_var,
            width=34,
            font=("Segoe UI", 10),
        )
        self.entry_recovery.pack(fill=tk.X, pady=(8, 8))
        ttk.Button(
            rec_inner,
            text="Сбросить привязку",
            style="Toolbar.TButton",
            command=self._do_recover_device,
        ).pack(fill=tk.X)

        tk.Label(
            inner,
            text="Первый вход: admin / admin  ·  новые пользователи — роль user",
            bg=UI["card"],
            fg=UI["hint"],
            font=("Segoe UI", 8),
            justify=tk.CENTER,
        ).pack(pady=(16, 0))

        self._set_auth_mode("login")
        self.entry_user.focus_set()

    def _set_auth_mode(self, mode: str) -> None:
        self.auth_mode.set(mode)
        self._paint_segment(self._mode_login_btn, mode == "login")
        self._paint_segment(self._mode_reg_btn, mode != "login")
        if mode == "login":
            self.auth_title.configure(text="Вход в систему")
            self.auth_btn.configure(text="Войти")
            self.login_msg.configure(
                text="Нет аккаунта? Перейдите на вкладку Регистрация",
                fg=UI["muted"],
            )
            self.lbl_pass2.grid_remove()
            self.entry_pass2.grid_remove()
            self.strength_var.set("")
        else:
            self.auth_title.configure(text="Регистрация нового пользователя")
            self.auth_btn.configure(text="Зарегистрироваться и войти")
            self.login_msg.configure(
                text="После регистрации будет показан одноразовый recovery-код",
                fg=UI["muted"],
            )
            self.lbl_pass2.grid()
            self.entry_pass2.grid()
            self._on_pass_change()

    def _on_pass_change(self, *_args) -> None:
        if self.auth_mode.get() != "register":
            self.strength_var.set("")
            return
        from core.auth_service import password_strength

        score, label = password_strength(self.login_pass.get() or "")
        colors = {
            0: "#dc2626",
            1: "#dc2626",
            2: "#d97706",
            3: "#16a34a",
            4: "#16a34a",
            5: "#16a34a",
        }
        self.strength_var.set(f"Сложность: {label}")
        self.lbl_strength.configure(fg=colors.get(score, UI["muted"]))

    def _do_auth(self) -> None:
        if self.auth_mode.get() == "register":
            self._do_register()
        else:
            self._do_login()

    def _do_login(self) -> None:
        u = self.login_user.get().strip()
        p_buf = self._take_password(self.login_pass, self.entry_pass)
        if not u or not p_buf:
            _secure_wipe_ba(p_buf)
            self.login_msg.configure(
                text="Введите логин и пароль", fg=UI["danger"]
            )
            return
        try:
            result = self.auth.login(u, p_buf, device_id=self.device_id)
        except Exception as e:
            msg = getattr(e, "message", str(e))
            code = getattr(e, "code", "")
            self.login_msg.configure(text=msg, fg=UI["danger"])
            if code == "device_mismatch":
                messagebox.showwarning(
                    "Чужое устройство",
                    msg
                    + "\n\nВведите recovery-код в поле ниже "
                    "(выдавался один раз при регистрации).",
                )
            return
        finally:
            _secure_wipe_ba(p_buf)
            self._clear_auth_fields()

        self.session_token = result["token"]
        self._enter_app(result["user"])

    def _do_register(self) -> None:
        u = self.login_user.get().strip()
        p_buf = self._take_password(self.login_pass, self.entry_pass)
        p2_buf = self._take_password(self.pass2_var, self.entry_pass2)
        try:
            if not u or not p_buf:
                self.login_msg.configure(
                    text="Заполните логин и пароль", fg=UI["danger"]
                )
                return
            if len(u) < 3:
                self.login_msg.configure(
                    text="Логин не короче 3 символов", fg=UI["danger"]
                )
                return
            if p_buf != p2_buf:
                self.login_msg.configure(
                    text="Пароли не совпадают", fg=UI["danger"]
                )
                return
            try:
                p_copy = bytearray(p_buf)
                reg = self.auth.register(
                    u, p_buf, device_id=self.device_id, role="user"
                )
                recovery = reg.get("recovery_code") or ""
                result = self.auth.login(u, p_copy, device_id=self.device_id)
                _secure_wipe_ba(p_copy)
            except Exception as e:
                msg = getattr(e, "message", str(e))
                self.login_msg.configure(text=msg, fg=UI["danger"])
                return

            if recovery:
                messagebox.showinfo(
                    "Recovery-код (сохраните!)",
                    "Одноразовый код сброса привязки устройства.\n"
                    "Показывается ОДИН раз. Сохраните в надёжном месте.\n\n"
                    f"Логин: {u}\n"
                    f"Код:  {recovery}\n\n"
                    "Нужен при входе с другого ПК/устройства.\n"
                    "В базе хранится только хеш кода.",
                )
            self.session_token = result["token"]
            self._enter_app(result["user"])
        finally:
            _secure_wipe_ba(p_buf)
            _secure_wipe_ba(p2_buf)
            self._clear_auth_fields()

    def _do_recover_device(self) -> None:
        u = self.login_user.get().strip()
        code = (self.recovery_code_var.get() or "").strip()
        if not u or not code:
            self.login_msg.configure(
                text="Укажите логин и recovery-код", fg=UI["danger"]
            )
            return
        try:
            info = self.auth.recover_device(
                u, code, device_id=self.device_id
            )
            self.recovery_code_var.set("")
            try:
                self.entry_recovery.delete(0, tk.END)
            except Exception:
                _log.debug("пропущено исключение", exc_info=True)
            msg = (
                info.get("message")
                or "Привязка сброшена. Войдите с паролем."
            )
            self.login_msg.configure(text=msg, fg=UI["success"])
            messagebox.showinfo("Готово", msg)
        except Exception as e:
            msg = getattr(e, "message", str(e))
            self.login_msg.configure(text=msg, fg=UI["danger"])

    def _enter_app(self, user: dict) -> None:
        u = user["username"]
        self.sec_logger.user_account = u
        self.current_user = u
        self.user_role = user.get("role", "user")
        self.store.user = self.current_user
        self._logged_in = True

        self.login_frame.pack_forget()
        self.main_frame.pack(fill=tk.BOTH, expand=True)

        self.minsize(1040, 680)
        self._place_window(1240, 800)

        self.user_label_var.set(f"{self.current_user}  ·  {self.user_role}")
        self._update_title()

        try:
            self._create_checker()
        except Exception as e:
            self.checker = None
            self._log(f"Ошибка создания checker: {e}")
            messagebox.showerror(
                "Ошибка инициализации",
                f"Не удалось создать checker:\n{e}\n\n{traceback.format_exc()}",
            )

        self._apply_role_ui()
        self._log(f"Вход выполнен: {self.current_user} ({self.user_role})")
        try:
            self.sec_logger.log_info("App", "Главное окно открыто")
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self.after(400, self._startup_self_check)
        self.lift()
        self.focus_force()

    def _logout(self) -> None:
        try:
            self.auth.logout(self.session_token)
            if self.sec_logger:
                self.sec_logger.log_logout(self.current_user)
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self.session_token = None
        self._logged_in = False
        self.current_user = "system"
        self.user_role = "user"
        self.checker = None
        self._announce_update = False
        self._cancel_announce_timer()
        self._refresh_chrome()
        self.main_frame.pack_forget()
        self.login_frame.pack(fill=tk.BOTH, expand=True)
        self.minsize(560, 680)
        self._place_window(680, 860)
        self.title("Средство контроля целостности — вход")
        self._clear_auth_fields()
        self.login_msg.configure(text="Вы вышли из системы", fg=UI["muted"])

    # ================================================================= MAIN UI
    def _build_main_ui(self) -> None:
        root = self.main_frame
        root.configure(bg=UI["bg"])

        self.release_banner = tk.Frame(root, bg=UI["banner_bg"])
        self.release_banner.pack(fill=tk.X)
        self.release_banner_label = tk.Label(
            self.release_banner,
            text="",
            bg=UI["banner_bg"],
            fg=UI["banner_fg"],
            font=("Segoe UI", 10, "bold"),
            justify=tk.LEFT,
            anchor="w",
            padx=20,
            pady=8,
        )
        self.release_banner_label.pack(fill=tk.X)

        header = tk.Frame(root, bg=UI["header_bg"])
        header.pack(fill=tk.X)
        self._header_bar = header
        header_inner = tk.Frame(header, bg=UI["header_bg"])
        header_inner.pack(fill=tk.X, padx=20, pady=14)

        brand = tk.Frame(header_inner, bg=UI["header_bg"])
        brand.pack(side=tk.LEFT)
        tk.Label(
            brand,
            text="Контроль целостности",
            bg=UI["header_bg"],
            fg=UI["header_fg"],
            font=("Segoe UI", 15, "bold"),
        ).pack(anchor="w")
        self.header_meta = tk.Label(
            brand,
            text="",
            bg=UI["header_bg"],
            fg=UI["header_muted"],
            font=("Segoe UI", 9),
        )
        self.header_meta.pack(anchor="w", pady=(2, 0))

        right = tk.Frame(header_inner, bg=UI["header_bg"])
        right.pack(side=tk.RIGHT)
        self.user_label_var = tk.StringVar(value="—")
        user_pill = tk.Frame(right, bg=UI["header_chip"])
        user_pill.pack(side=tk.LEFT, padx=(0, 10))
        tk.Label(
            user_pill,
            textvariable=self.user_label_var,
            bg=UI["header_chip"],
            fg=UI["header_user"],
            font=("Segoe UI", 10),
            padx=12,
            pady=6,
        ).pack()
        self.btn_logout = ttk.Button(
            right, text="Выход", style="Ghost.TButton", command=self._logout
        )
        self.btn_logout.pack(side=tk.LEFT)

        cmd = self._card(root)
        cmd.pack(fill=tk.X, padx=16, pady=(14, 0))
        cmd_inner = tk.Frame(cmd, bg=UI["card"])
        cmd_inner.pack(fill=tk.X, padx=12, pady=12)

        top = tk.Frame(cmd_inner, bg=UI["card"])
        top.pack(fill=tk.X)

        mode_wrap = tk.Frame(top, bg=UI["card"])
        mode_wrap.pack(side=tk.LEFT)
        tk.Label(
            mode_wrap,
            text="Режим",
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 8),
        ).pack(anchor="w")
        track = tk.Frame(mode_wrap, bg=UI["chip"], padx=3, pady=3)
        track.pack(anchor="w", pady=(4, 0))
        self._mode_file_btn = tk.Label(
            track,
            text="  Файлы  ",
            bg=UI["primary"],
            fg="#ffffff",
            font=("Segoe UI", 10, "bold"),
            cursor="hand2",
            padx=12,
            pady=5,
        )
        self._mode_file_btn.pack(side=tk.LEFT)
        self._mode_file_btn.bind(
            "<Button-1>", lambda e: self._set_work_mode("file")
        )
        self._mode_dir_btn = tk.Label(
            track,
            text="  Каталог  ",
            bg=UI["chip"],
            fg=UI["header_bg"],
            font=("Segoe UI", 10),
            cursor="hand2",
            padx=12,
            pady=5,
        )
        self._mode_dir_btn.pack(side=tk.LEFT)
        self._mode_dir_btn.bind(
            "<Button-1>", lambda e: self._set_work_mode("directory")
        )

        alg_wrap = tk.Frame(top, bg=UI["card"])
        alg_wrap.pack(side=tk.LEFT, padx=(18, 0))
        tk.Label(
            alg_wrap,
            text="Алгоритм",
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 8),
        ).pack(anchor="w")
        default_alg = self.config.get(
            "integrity", "default_algorithm", default="sha256"
        )
        self.alg_var = tk.StringVar(value=default_alg)
        self.alg_box = ttk.Combobox(
            alg_wrap,
            textvariable=self.alg_var,
            values=list(BaseIntegrityChecker.SUPPORTED_ALGORITHMS.keys()),
            width=12,
            state="readonly",
        )
        self.alg_box.pack(anchor="w", pady=(4, 0))
        self.alg_box.bind("<<ComboboxSelected>>", self._on_algorithm_change)

        self.summary_var = tk.StringVar(value="Эталон пуст")
        sum_chip = tk.Frame(top, bg=UI["chip"])
        sum_chip.pack(side=tk.RIGHT, pady=(12, 0))
        tk.Label(
            sum_chip,
            textvariable=self.summary_var,
            bg=UI["chip"],
            fg=UI["header_bg"],
            font=("Segoe UI", 9),
            padx=12,
            pady=6,
        ).pack()

        tk.Frame(cmd_inner, bg=UI["border"], height=1).pack(fill=tk.X, pady=12)

        actions = tk.Frame(cmd_inner, bg=UI["card"])
        actions.pack(fill=tk.X)

        def _tbtn(parent, text, command, style="Toolbar.TButton"):
            b = ttk.Button(parent, text=text, command=command, style=style)
            b.pack(side=tk.LEFT, padx=(0, 6))
            return b

        self.btn_check = _tbtn(
            actions, "Проверить", self._check_all, "Primary.TButton"
        )
        self.btn_add = _tbtn(actions, "Добавить", self._add_target)
        self.btn_save = _tbtn(actions, "Сохранить", self._save_baseline)
        self.btn_load = _tbtn(actions, "Загрузить", self._load_baseline)
        self.btn_clear = _tbtn(actions, "Очистить", self._clear, "Danger.TButton")

        tools = tk.Frame(cmd_inner, bg=UI["card"])
        tools.pack(fill=tk.X, pady=(8, 0))
        self.btn_logs = _tbtn(tools, "Журнал", self._open_log_viewer)
        self.btn_users = _tbtn(tools, "Пользователи", self._open_users)
        self.btn_self = _tbtn(tools, "Проверка ПО", self._run_self_check)
        self.btn_update = _tbtn(tools, "Обновление", self._open_update_dialog)
        self.btn_sbom = _tbtn(tools, "SBOM", self._open_sbom_window)
        self.btn_sast = _tbtn(tools, "Анализ кода", self._run_security_scan)
        self.btn_about = _tbtn(tools, "О программе", self._show_about)

        prog = tk.Frame(root, bg=UI["bg"])
        prog.pack(fill=tk.X, padx=16, pady=(10, 0))
        self.progress = ttk.Progressbar(
            prog, mode="indeterminate", style="Modern.Horizontal.TProgressbar"
        )
        self.status_var = tk.StringVar(value="Готово к работе")
        self.status_label = tk.Label(
            prog,
            textvariable=self.status_var,
            bg=UI["bg"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
            anchor="w",
        )
        self.status_label.pack(fill=tk.X)

        mid = tk.Frame(root, bg=UI["bg"])
        tk.Label(
            mid,
            text="Объекты контроля",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill=tk.X, pady=(0, 6))

        table_card = self._card(mid)
        table_card.pack(fill=tk.BOTH, expand=True)

        columns = ("status", "path", "hash", "size", "user", "checked_at")
        self.tree = ttk.Treeview(
            table_card, columns=columns, show="headings", selectmode="browse"
        )
        self.tree.heading("status", text="Статус")
        self.tree.heading("path", text="Путь")
        self.tree.heading("hash", text="Хеш")
        self.tree.heading("size", text="Размер")
        self.tree.heading("user", text="Добавил")
        self.tree.heading("checked_at", text="Проверено")

        self.tree.column("status", width=120, anchor=tk.CENTER)
        self.tree.column("path", width=360)
        self.tree.column("hash", width=240)
        self.tree.column("size", width=90, anchor=tk.E)
        self.tree.column("user", width=120, anchor=tk.CENTER)
        self.tree.column("checked_at", width=150, anchor=tk.CENTER)

        vsb = ttk.Scrollbar(
            table_card, orient=tk.VERTICAL, command=self.tree.yview
        )
        hsb = ttk.Scrollbar(
            table_card, orient=tk.HORIZONTAL, command=self.tree.xview
        )
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)
        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        table_card.rowconfigure(0, weight=1)
        table_card.columnconfigure(0, weight=1)

        for status, color in self.STATUS_COLORS.items():
            self.tree.tag_configure(status, foreground=color)

        bottom = tk.Frame(root, bg=UI["bg"])
        bottom.pack(side=tk.BOTTOM, fill=tk.X, padx=16, pady=(0, 14))
        tk.Label(
            bottom,
            text="Журнал сессии",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 11, "bold"),
            anchor="w",
        ).pack(fill=tk.X, pady=(0, 6))
        log_card = self._card(bottom)
        log_card.pack(fill=tk.X)
        self.log = scrolledtext.ScrolledText(
            log_card,
            height=5,
            font=("Consolas", 9),
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg=UI["log_bg"],
            fg=UI["log_fg"],
            relief=tk.FLAT,
            borderwidth=0,
            padx=8,
            pady=6,
        )
        self.log.pack(fill=tk.X)
        mid.pack(fill=tk.BOTH, expand=True, padx=16, pady=(12, 8))
        self._sync_mode_buttons()
        self._refresh_chrome()

    # ================================================================= helpers
    def _install_palette(self, theme: dict) -> None:
        colors = theme.get("colors") or {}
        for key, value in colors.items():
            UI[key] = value
        self._theme = theme
        self._sync_status_colors()

    def _apply_theme(self, theme: dict) -> None:
        colors = theme.get("colors") or {}
        old = {key: UI.get(key) for key in colors}
        mapping: Dict[str, str] = {}
        for key, new in colors.items():
            prev = old.get(key)
            if isinstance(prev, str) and prev.lower() != str(new).lower():
                mapping.setdefault(prev.lower(), str(new))
        self._install_palette(theme)
        try:
            self.configure(bg=UI["bg"])
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)
        self._build_style()
        self._recolor_tree(self, mapping)
        self._refresh_chrome()
        self._sync_mode_buttons()
        try:
            self._set_auth_mode(self.auth_mode.get())
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)

    def _recolor_tree(self, widget: tk.Misc, mapping: Dict[str, str]) -> None:
        if not mapping:
            return
        for opt in ("bg", "fg", "highlightbackground", "highlightcolor"):
            try:
                val = str(widget.cget(opt))
            except tk.TclError:
                continue
            nxt = mapping.get(val.lower())
            if nxt:
                try:
                    widget.configure(**{opt: nxt})
                except tk.TclError:
                    _log.debug("пропущено исключение", exc_info=True)
        if isinstance(widget, tk.Canvas):
            try:
                for item in widget.find_all():
                    for opt in ("fill", "outline"):
                        try:
                            val = str(widget.itemcget(item, opt))
                        except tk.TclError:
                            continue
                        nxt = mapping.get(val.lower())
                        if nxt:
                            widget.itemconfig(item, **{opt: nxt})
            except tk.TclError:
                _log.debug("пропущено исключение", exc_info=True)
        for child in widget.winfo_children():
            self._recolor_tree(child, mapping)

    def _refresh_chrome(self) -> None:
        ver = str(self.config.get("app", "version", default="1.0.0"))
        theme = getattr(self, "_theme", None) or theme_for_version(ver)
        note = str(self.config.get("app", "sbom_note", default="") or "")
        who = self.current_user if self._logged_in else "вход"
        self.title(f"Средство контроля целостности v{ver} — {who}")
        meta = getattr(self, "header_meta", None)
        if meta is not None:
            try:
                meta.configure(
                    text=f"v{ver}   ·   {theme.get('name') or 'Базовая'}"
                )
            except tk.TclError:
                _log.debug("пропущено исключение", exc_info=True)
        if not hasattr(self, "release_banner_label"):
            return
        # Жёлтая плашка — только сразу после установки. Тема версии остаётся.
        if theme.get("updated") and not getattr(self, "_announce_update", False):
            self.release_banner.pack_forget()
            return
        if not self.release_banner.winfo_ismapped():
            before = getattr(self, "_header_bar", None)
            if before is not None:
                self.release_banner.pack(fill=tk.X, before=before)
            else:
                self.release_banner.pack(fill=tk.X)
        if theme.get("updated") and getattr(self, "_announce_update", False):
            text = (
                f"ОБНОВЛЕНИЕ УСТАНОВЛЕНО     версия {ver}     "
                f"тема «{theme.get('banner_title') or theme.get('name')}»"
            )
            if note:
                text += f"\n{note}"
            bg = UI["banner_bg"]
            fg = UI["banner_fg"]
            font = ("Segoe UI", 12, "bold")
            pady = 10
        else:
            text = (
                f"Версия {ver}  ·  тема «{theme.get('name')}». "
                "После установки обновления фон и шапка сменятся."
            )
            bg = UI["banner_bg"]
            fg = UI["banner_fg"]
            font = ("Segoe UI", 9)
            pady = 4
        self.release_banner.configure(bg=bg)
        self.release_banner_label.configure(
            text=text, bg=bg, fg=fg, font=font, pady=pady
        )

    def _cancel_announce_timer(self) -> None:
        job = getattr(self, "_announce_after_id", None)
        if not job:
            return
        self._announce_after_id = None
        try:
            self.after_cancel(job)
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)

    def _dismiss_update_banner(self) -> None:
        self._cancel_announce_timer()
        if not getattr(self, "_announce_update", False):
            return
        self._announce_update = False
        self._refresh_chrome()

    def _arm_update_banner(self) -> None:
        self._announce_update = True
        self._cancel_announce_timer()
        self._announce_after_id = self.after(60_000, self._dismiss_update_banner)

    def _update_title(self) -> None:
        self._refresh_chrome()

    def _watch_session(self) -> None:
        try:
            if self._logged_in and self.session_token:
                self.auth.me(self.session_token)
        except Exception as e:
            code = getattr(e, "code", "")
            if code in ("expired", "invalid_token", "no_token", "disabled"):
                messagebox.showwarning(
                    "Сессия",
                    getattr(e, "message", None) or "Срок сессии истёк. Войдите снова.",
                )
                self._logout()
        try:
            self.after(20000, self._watch_session)
        except tk.TclError:
            _log.debug("пропущено исключение", exc_info=True)

    def _store_sbom_report(self, report: Any, status: str) -> None:
        if report is None:
            return
        try:
            data = report.to_dict()
        except Exception:
            return
        data["status"] = status
        path = ROOT / "data" / "last_sbom_report.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        try:
            self.config.set("app", "sbom_note", report.summary())
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)

    def _fill_sbom_tree(self, tree: ttk.Treeview, report: Any) -> None:
        tree.delete(*tree.get_children())
        if report is None:
            return
        rows = list(getattr(report, "components", None) or [])
        if not rows and isinstance(report, dict):
            rows = report.get("components") or []
        for comp in rows:
            if isinstance(comp, dict):
                values = (
                    comp.get("type") or "",
                    comp.get("name") or "",
                    comp.get("version") or "",
                    comp.get("purl") or comp.get("sha256") or "",
                )
            else:
                values = (
                    getattr(comp, "type", ""),
                    getattr(comp, "name", ""),
                    getattr(comp, "version", ""),
                    getattr(comp, "purl", "") or getattr(comp, "sha256", ""),
                )
            tree.insert("", tk.END, values=values)

    def _open_sbom_window(self) -> None:
        path = ROOT / "data" / "last_sbom_report.json"
        win = tk.Toplevel(self)
        win.title("SBOM — состав поставки")
        win.geometry("860x480")
        win.configure(bg=UI["bg"])
        win.transient(self)
        head = tk.Label(
            win,
            text="Состав последнего проверенного пакета",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        )
        head.pack(fill=tk.X, padx=12, pady=(12, 4))
        note = tk.Label(
            win,
            text="",
            bg=UI["bg"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
            anchor="w",
            justify=tk.LEFT,
            wraplength=820,
        )
        note.pack(fill=tk.X, padx=12, pady=(0, 8))
        cols = ("type", "name", "version", "purl")
        tree = ttk.Treeview(win, columns=cols, show="headings")
        for col, title, width in (
            ("type", "Тип", 90),
            ("name", "Компонент", 340),
            ("version", "Версия", 90),
            ("purl", "purl / SHA-256", 300),
        ):
            tree.heading(col, text=title)
            tree.column(col, width=width)
        tree.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        if not path.is_file():
            note.configure(
                text="SBOM ещё не проверялся. Откройте «Обновление ПО» и проверьте пакет."
            )
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception as e:
            note.configure(text=f"Не удалось прочитать отчёт: {e}")
            return
        note.configure(
            text=(
                f"Статус: {data.get('status') or '—'}  ·  "
                f"{data.get('summary') or ''}"
            )
        )
        self._fill_sbom_tree(tree, data)

    # ============================================ SAST/SCA (ПЗ_7, core.security_scan)
    def _run_security_scan(self) -> None:
        """Запускает статический анализ кода и зависимостей проекта.

        Используется штатный модуль приложения ``core.security_scan``: он сам
        связывает анализатор ``tools/sastsca`` с журналом ИБ и моделями SBOM,
        поэтому GUI не создаёт второй журнал и второй формат отчёта.
        """
        if self._busy or not self._logged_in:
            return
        try:
            from core.security_scan import SecurityScanError, sastsca_available
            from core.security_scan import scan_project
        except Exception as e:
            messagebox.showerror("Анализ кода", f"Модуль анализа недоступен: {e}")
            return
        if not sastsca_available():
            messagebox.showerror(
                "Анализ кода",
                "Анализатор tools/sastsca не найден в поставке.",
            )
            return

        self._set_busy(True, "Статический анализ кода и зависимостей…")
        self._log("SAST/SCA: начат анализ проекта…")

        def work() -> None:
            outcome = None
            err = None
            try:
                outcome = scan_project(logger=self.sec_logger)
            except SecurityScanError as e:
                err = str(e)
            except Exception as e:
                err = str(e)
            self._msg_queue.put(("done_sast", (outcome, err)))

        threading.Thread(target=work, daemon=True).start()

    def _on_security_scan_finished(self, outcome: Any) -> None:
        """Записывает итог анализа в журнал и SBOM и открывает окно находок."""
        report = getattr(outcome, "report", None)
        counts = report.count_by_severity() if report is not None else {}
        stats = getattr(report, "stats", {}) or {}
        message = (
            "SAST/SCA: файлов %s, находок %d (critical %d, high %d, medium %d, low %d), "
            "зависимостей %d, SCA: %s"
            % (
                stats.get("files_scanned", 0),
                len(getattr(outcome, "findings", []) or []),
                counts.get("CRITICAL", 0),
                counts.get("HIGH", 0),
                counts.get("MEDIUM", 0),
                counts.get("LOW", 0),
                len(getattr(report, "dependencies", []) or []),
                getattr(report, "sca_status", "n/a") or "n/a",
            )
        )
        self._log(message)
        self._store_sbom_report(getattr(outcome, "sbom", None), "SAST/SCA")
        self._open_security_scan_window(outcome)

    def _open_security_scan_window(self, outcome: Any) -> None:
        """Окно с находками анализатора: уровень, правило, место, описание."""
        report = getattr(outcome, "report", None)
        findings = list(getattr(report, "findings", []) or [])
        win = tk.Toplevel(self)
        win.title("Анализ кода — SAST/SCA")
        win.geometry("980x520")
        win.configure(bg=UI["bg"])
        win.transient(self)

        tk.Label(
            win,
            text="Находки статического анализа кода и зависимостей",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 12, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=12, pady=(12, 4))

        counts = report.count_by_severity() if report is not None else {}
        note = tk.Label(
            win,
            text=(
                f"Цель: {getattr(report, 'target', '') or '—'}  ·  "
                f"находок: {len(findings)}  ·  "
                f"critical {counts.get('CRITICAL', 0)}, high {counts.get('HIGH', 0)}, "
                f"medium {counts.get('MEDIUM', 0)}, low {counts.get('LOW', 0)}  ·  "
                f"SCA: {getattr(report, 'sca_status', 'n/a') or 'n/a'}"
            ),
            bg=UI["bg"],
            fg=UI["muted"],
            font=("Segoe UI", 9),
            anchor="w",
            justify=tk.LEFT,
            wraplength=940,
        )
        note.pack(fill=tk.X, padx=12, pady=(0, 8))

        cols = ("severity", "rule", "place", "message")
        tree = ttk.Treeview(win, columns=cols, show="headings")
        for col, title, width in (
            ("severity", "Уровень", 90),
            ("rule", "Правило", 90),
            ("place", "Файл:строка", 320),
            ("message", "Описание", 460),
        ):
            tree.heading(col, text=title)
            tree.column(col, width=width)
        for finding in findings[:500]:
            tree.insert(
                "",
                tk.END,
                values=(
                    finding.severity,
                    finding.rule_id,
                    "%s:%s" % (finding.file, finding.line),
                    (finding.message or "").strip(),
                ),
            )
        tree.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 12))
        if not findings:
            note.configure(text="Находок нет: правила не обнаружили проблем в коде и зависимостях.")

    def _set_busy(self, busy: bool, text: str = "") -> None:
        self._busy = busy
        btns = (
            self.btn_add,
            self.btn_check,
            self.btn_save,
            self.btn_load,
            self.btn_clear,
            self.btn_logs,
            self.btn_users,
            self.btn_self,
            self.btn_update,
            self.btn_sbom,
            self.btn_sast,
            self.btn_about,
            self.btn_logout,
        )
        if busy:
            for btn in btns:
                btn.configure(state=tk.DISABLED)
            self.status_var.set(text or "Выполняется…")
            self.progress.pack(fill=tk.X, pady=(0, 6), before=self.status_label)
            self.progress.start(12)
        else:
            self.status_var.set(text or "Готово к работе")
            self.progress.stop()
            self.progress.pack_forget()
            for btn in (
                self.btn_add,
                self.btn_check,
                self.btn_save,
                self.btn_load,
                self.btn_logs,
                self.btn_self,
                self.btn_sbom,
                self.btn_sast,
                self.btn_about,
                self.btn_logout,
            ):
                btn.configure(state=tk.NORMAL)
            self._apply_role_ui()

    def _poll_queue(self) -> None:
        try:
            while True:
                kind, payload = self._msg_queue.get_nowait()
                if kind == "log":
                    self._log(payload)
                elif kind == "done_add":
                    n, err = payload
                    self._set_busy(False)
                    if err:
                        messagebox.showerror("Ошибка", err)
                    else:
                        self._log(f"Добавлено файлов в эталон: {n}")
                        self._refresh_baseline_view()
                        self._update_summary()
                elif kind == "done_check":
                    results, err = payload
                    self._set_busy(False)
                    if err:
                        messagebox.showerror("Ошибка", err)
                    else:
                        self._show_check_results(results)
                elif kind == "done_sast":
                    outcome, err = payload
                    self._set_busy(False)
                    if err:
                        messagebox.showerror("Анализ кода", err)
                        self._log(f"SAST/SCA: ошибка — {err}")
                    elif outcome is not None:
                        self._on_security_scan_finished(outcome)
                elif kind == "done_update":
                    result, err = payload
                    self._set_busy(False)
                    if err:
                        messagebox.showerror("Обновление ПО", err)
                        self._log(f"Обновление: ошибка — {err}")
                    elif result is not None:
                        self._on_update_finished(result)
                elif kind == "status":
                    self.status_var.set(payload)
                elif kind == "update_step":
                    self._log(payload)
                    self.status_var.set(payload[:80])
        except queue.Empty:
            _log.debug("пропущено исключение", exc_info=True)
        if self.winfo_exists():
            self.after(100, self._poll_queue)

    def _create_checker(self) -> None:
        if self._busy or not self._logged_in:
            return
        try:
            alg = self.alg_var.get()
            baseline_path = self.config.get(
                "integrity", "baseline_path", default="baseline.json"
            )
            bp = Path(baseline_path)
            if not bp.is_absolute():
                bp = ROOT / bp
            chunk = int(
                self.config.get("integrity", "chunk_size", default=8192) or 8192
            )
            old_baseline = self.checker.baseline if self.checker else {}
            common = dict(
                algorithm=alg,
                chunk_size=chunk,
                baseline_path=str(bp),
                current_user=self.current_user,
                db_store=self.store,
            )
            if self.mode.get() == "file":
                self.checker = FileIntegrityChecker(**common)
            else:
                self.checker = DirectoryIntegrityChecker(**common)
            if old_baseline and not self.checker.baseline:
                self.checker.baseline = dict(old_baseline)
            self.user_label_var.set(
                f"{self.current_user}  ·  {self.user_role}"
            )
            self._update_summary()
            if self.checker.baseline:
                self._refresh_baseline_view()
            self._log(f"Создан объект: {self.checker}")
        except Exception as e:
            self.checker = None
            self._log(f"Ошибка создания checker: {e}")
            messagebox.showerror(
                "Ошибка checker", f"{e}\n\n{traceback.format_exc()}"
            )

    def _on_algorithm_change(self, _event=None) -> None:
        if self.checker and not self._busy:
            try:
                self.checker.set_algorithm(self.alg_var.get())
                self.config.set(
                    "integrity", "default_algorithm", self.alg_var.get()
                )
                self._update_summary()
                self._log(f"Алгоритм изменён на: {self.checker.algorithm}")
            except ValueError as e:
                messagebox.showerror("Ошибка", str(e))

    # ================================================================= actions
    def _add_target(self) -> None:
        if self._busy:
            return
        if not self.checker:
            try:
                self._create_checker()
            except Exception as e:
                messagebox.showerror("Ошибка checker", str(e))
                return
            if not self.checker:
                messagebox.showerror(
                    "Ошибка",
                    "Модуль проверки не инициализирован.\nПерезайдите в систему.",
                )
                return

        if self.mode.get() == "file":
            paths = filedialog.askopenfilenames(title="Выберите файл(ы)")
            if not paths:
                return
            self._set_busy(True, "Добавление файлов…")

            def work() -> None:
                err, n = None, 0
                try:
                    assert isinstance(self.checker, FileIntegrityChecker)
                    n = self.checker.add_files(list(paths))
                    for p in paths:
                        self.sec_logger.log_baseline_add(str(p))
                except Exception as e:
                    err = str(e)
                self._msg_queue.put(("done_add", (n, err)))

            threading.Thread(target=work, daemon=True).start()
        else:
            path = filedialog.askdirectory(
                title="Выберите папку (не корень диска)"
            )
            if not path:
                return
            self._set_busy(True, f"Сканирование: {path}")
            self._log(f"Сканирование папки: {path}")

            def work() -> None:
                err, n = None, 0
                try:
                    assert isinstance(self.checker, DirectoryIntegrityChecker)
                    n = self.checker.add_target(path)
                    self.sec_logger.log_baseline_add(path, count=n)
                except Exception as e:
                    err = str(e)
                self._msg_queue.put(("done_add", (n, err)))

            threading.Thread(target=work, daemon=True).start()

    def _check_all(self) -> None:
        if self._busy:
            return
        if not self.checker:
            messagebox.showerror(
                "Ошибка",
                "Модуль проверки не инициализирован. Перезайдите в систему.",
            )
            return
        if not self.checker.baseline:
            messagebox.showinfo(
                "Инфо", "Эталон пуст. Сначала добавьте файлы/папку."
            )
            return

        self._set_busy(True, "Проверка целостности…")
        self._log("Идёт проверка…")

        def work() -> None:
            err = None
            results: List[Dict[str, Any]] = []
            try:
                op_start = now_str()
                run_id = self.db.check_run_start(
                    self.current_user, self.checker.algorithm
                )
                results = self.checker.check_all()
                if not self._is_admin():
                    results = [
                        r
                        for r in results
                        if not r.get("added_by")
                        or r.get("added_by") == self.current_user
                    ]
                op_end = now_str()
                summary = self.checker.get_summary(results)
                status = (
                    "success"
                    if not (
                        summary.get("modified")
                        or summary.get("missing")
                        or summary.get("error")
                    )
                    else "failure"
                )
                self.db.check_results_add_many(run_id, results)
                self.db.check_run_finish(run_id, summary, status)
                self.sec_logger.log_check(summary, op_start, op_end)
                for r in results:
                    if r["status"] in ("modified", "missing", "error"):
                        who = r.get("added_by") or "?"
                        self.sec_logger.log_file_event(
                            r["path"],
                            r["status"],
                            details=(
                                f"Эталон добавил: {who}. "
                                f"{r.get('details') or ''}"
                            ),
                        )
            except Exception as e:
                err = str(e)
                try:
                    self.sec_logger.log_file_event(
                        "—", "error", details=str(e)
                    )
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)
            self._msg_queue.put(("done_check", (results, err)))

        threading.Thread(target=work, daemon=True).start()

    def _show_check_results(self, results: List[Dict[str, Any]]) -> None:
        summary = self.checker.get_summary(results) if self.checker else {}
        self.tree.delete(*self.tree.get_children())
        for r in results:
            status = r["status"]
            cur = r.get("current_hash") or "—"
            exp = r.get("expected_hash") or "—"
            if status == "ok":
                hash_show = (cur[:16] + "…") if cur != "—" else "—"
            else:
                hash_show = f"{(cur or '—')[:12]}… / {(exp or '—')[:12]}…"
            size = ""
            details = r.get("details") or {}
            if isinstance(details, dict) and details.get("size_now") is not None:
                size = str(details["size_now"])
            elif (
                status == "ok"
                and self.checker
                and r["path"] in self.checker.baseline
            ):
                size = str(self.checker.baseline[r["path"]].get("size", ""))
            who = (
                r.get("added_by")
                or (
                    details.get("baseline_added_by")
                    if isinstance(details, dict)
                    else None
                )
                or "—"
            )
            checked = (r.get("checked_at") or "")[:19].replace("T", " ")
            self.tree.insert(
                "",
                tk.END,
                values=(
                    self._status_title(status),
                    r["path"],
                    hash_show,
                    size,
                    who,
                    checked,
                ),
                tags=(status,),
            )
        self.summary_var.set(
            f"Всего: {summary.get('total', 0)} | OK: {summary.get('ok', 0)} | "
            f"Изменено: {summary.get('modified', 0)} | "
            f"Нет: {summary.get('missing', 0)} | "
            f"Ошибки: {summary.get('error', 0)}"
        )
        self._log(f"Проверка завершена: {summary}")
        if (
            summary.get("modified")
            or summary.get("missing")
            or summary.get("error")
        ):
            lines = []
            for r in results:
                if r["status"] in ("modified", "missing", "error"):
                    lines.append(
                        f"{r['status'].upper()}: {r['path']}\n"
                        f"  эталон добавил: {r.get('added_by') or '—'}"
                    )
            messagebox.showwarning(
                "Нарушение целостности",
                "Обнаружены проблемы!\n\n"
                f"Изменено: {summary.get('modified', 0)}\n"
                f"Отсутствует: {summary.get('missing', 0)}\n"
                f"Ошибки: {summary.get('error', 0)}\n\n"
                + "\n".join(lines[:15]),
            )
        else:
            messagebox.showinfo(
                "OK", "Целостность не нарушена. Все файлы в порядке."
            )

    def _refresh_baseline_view(self) -> None:
        self.tree.delete(*self.tree.get_children())
        if not self.checker:
            return
        is_admin = self._is_admin()
        for key, rec in self.checker.baseline.items():
            added_by = rec.get("added_by") or ""
            if not is_admin and added_by and added_by != self.current_user:
                continue
            h = rec.get("hash", "")
            self.tree.insert(
                "",
                tk.END,
                values=(
                    self._status_title("baseline"),
                    rec.get("path", key),
                    (h[:20] + "…") if h else "—",
                    str(rec.get("size", "")),
                    added_by or "—",
                    (rec.get("added_at") or "")[:19].replace("T", " "),
                ),
                tags=("baseline",),
            )

    def _save_baseline(self) -> None:
        if self._busy or not self.checker or not self.checker.baseline:
            messagebox.showinfo("Инфо", "Нечего сохранять — эталон пуст.")
            return
        path = filedialog.asksaveasfilename(
            title="Сохранить эталон (JSON-бэкап)",
            defaultextension=".json",
            filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")],
            initialfile="baseline.json",
        )
        if not path:
            return
        self.checker.save_baseline(path)
        try:
            self.sec_logger.log_info(
                "IntegrityService",
                f"Эталон сохранён: {path} ({len(self.checker.baseline)} файлов) "
                f"пользователем {self.current_user}",
            )
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self._log(
            f"Эталон сохранён: {path} ({len(self.checker.baseline)} файлов)"
        )
        messagebox.showinfo("Сохранено", f"Эталон записан в:\n{path}")

    def _load_baseline(self) -> None:
        if self._busy or not self.checker:
            return
        path = filedialog.askopenfilename(
            title="Загрузить эталон",
            filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")],
        )
        if not path:
            return
        self.checker.load_baseline(path)
        self.checker.baseline_path = path
        for rec in self.checker.baseline.values():
            if not rec.get("added_by"):
                rec["added_by"] = self.current_user
        if self.checker.db_store:
            self.checker.db_store.save_all(self.checker.baseline)
        self._refresh_baseline_view()
        self._update_summary()
        try:
            self.sec_logger.log_info(
                "IntegrityService",
                f"Эталон загружен: {path} ({len(self.checker.baseline)} файлов)",
            )
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self._log(
            f"Эталон загружен: {path} ({len(self.checker.baseline)} файлов)"
        )

    def _clear(self) -> None:
        if self._busy or not self.checker:
            return
        if not self._is_admin():
            self._deny("Полная очистка эталона")
            return
        if not messagebox.askyesno(
            "Подтверждение", "Очистить эталон и таблицу?"
        ):
            return
        self.checker.clear_baseline()
        try:
            self.sec_logger.log_baseline_remove("(all)")
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self.tree.delete(*self.tree.get_children())
        self._update_summary()
        self._log("Эталон очищен.")

    def _update_summary(self) -> None:
        if not self.checker:
            self.summary_var.set("Эталон пуст")
            return
        is_admin = self._is_admin()
        if is_admin:
            n = len(self.checker.baseline)
        else:
            n = sum(
                1
                for rec in self.checker.baseline.values()
                if not rec.get("added_by")
                or rec.get("added_by") == self.current_user
            )
        mode = "файлы" if self.mode.get() == "file" else "каталог"
        try:
            alg = (self.alg_var.get() or "").upper()
        except Exception:
            alg = ""
        text = f"В эталоне: {n}  ·  {mode}"
        if alg:
            text += f"  ·  {alg}"
        self.summary_var.set(text)
        self.user_label_var.set(f"{self.current_user}  ·  {self.user_role}")

    def _log(self, msg: str) -> None:
        try:
            self.log.configure(state=tk.NORMAL)
            self.log.insert(tk.END, f"[{now_str()}] {msg}\n")
            self.log.see(tk.END)
            self.log.configure(state=tk.DISABLED)
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)

    # ================================================================= UPDATE (Вариант Б)
    def _resolve_update_paths(self) -> Dict[str, Path]:
        upd = self.config.get("update") or {}
        def _p(key: str, default: str) -> Path:
            v = upd.get(key, default)
            p = Path(str(v))
            if not p.is_absolute():
                p = ROOT / p
            return p

        app_dir = _p("app_dir", ".")
        # Для dev-режима (исходники) не подменяем весь ROOT — используем
        # отдельный каталог update_app, чтобы не затереть проект.
        # Для PyInstaller onedir app_dir можно указать на dist/SecureClient.
        if app_dir.resolve() == ROOT.resolve():
            app_dir = ROOT / "update_app"
        return {
            "app_dir": app_dir,
            "staging_dir": _p("staging_dir", "update_staging"),
            "backup_dir": _p("backup_dir", "update_backup"),
            "public_key": _p("public_key_path", "keys/update_public.pem"),
        }

    def _open_update_dialog(self) -> None:
        if self._busy:
            return
        upd_cfg = self.config.get("update") or {}
        if not bool(upd_cfg.get("enabled", True)):
            messagebox.showinfo("Обновление ПО", "Обновление отключено в конфигурации.")
            return
        admin_only = bool(upd_cfg.get("admin_only", True))
        if admin_only and not self._is_admin():
            self._deny("Обновление ПО")
            return

        win = tk.Toplevel(self)
        win.title("Безопасное обновление ПО (офлайн)")
        win.geometry("880x700")
        win.minsize(760, 560)
        win.configure(bg=UI["bg"])
        win.transient(self)

        cur_ver = str(self.config.get("app", "version", default="1.0.0"))
        paths = self._resolve_update_paths()

        head = tk.Frame(win, bg=UI["card"])
        head.pack(fill=tk.X, padx=12, pady=10)
        tk.Label(
            head,
            text="Локальный пакет: manifest.json, архив и SBOM",
            bg=UI["card"],
            fg=UI["header_bg"],
            font=("Segoe UI", 14, "bold"),
        ).pack(anchor="w")
        tk.Label(
            head,
            text=(
                f"Текущая версия: {cur_ver}  ·  user: {self.current_user}\n"
                f"Ключ: {paths['public_key']}\n"
                f"app → {paths['app_dir']}  |  staging → {paths['staging_dir']}  |  "
                f"backup → {paths['backup_dir']}"
            ),
            bg=UI["card"],
            fg=UI["muted"],
            font=("Segoe UI", 8),
            justify=tk.LEFT,
        ).pack(anchor="w", pady=(4, 0))

        row = tk.Frame(win, bg=UI["bg"])
        row.pack(fill=tk.X, padx=12, pady=6)
        tk.Label(
            row, text="manifest.json", bg=UI["bg"], fg=UI["muted"], font=("Segoe UI", 9)
        ).pack(side=tk.LEFT)
        manifest_var = tk.StringVar(value="")
        ent = ttk.Entry(row, textvariable=manifest_var, width=64)
        ent.pack(side=tk.LEFT, padx=6, fill=tk.X, expand=True)

        def browse() -> None:
            p = filedialog.askopenfilename(
                parent=win,
                title="Выберите manifest.json",
                filetypes=[
                    ("Manifest", "manifest.json"),
                    ("JSON", "*.json"),
                    ("Все файлы", "*.*"),
                ],
            )
            if p:
                manifest_var.set(p)

        ttk.Button(row, text="Обзор…", command=browse, style="Toolbar.TButton").pack(
            side=tk.LEFT
        )

        opts = tk.Frame(win, bg=UI["bg"])
        opts.pack(fill=tk.X, padx=12)
        only_verify = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            opts,
            text="Только проверить (без установки)",
            variable=only_verify,
        ).pack(side=tk.LEFT)

        log_card = tk.Frame(
            win, bg=UI["card"], highlightbackground=UI["border"], highlightthickness=1
        )
        log_card.pack(fill=tk.BOTH, expand=True, padx=12, pady=8)
        step_log = scrolledtext.ScrolledText(
            log_card,
            height=8,
            font=("Consolas", 9),
            wrap=tk.WORD,
            state=tk.DISABLED,
            bg=UI["log_bg"],
            fg=UI["log_fg"],
            relief=tk.FLAT,
        )
        step_log.pack(fill=tk.BOTH, expand=True, padx=6, pady=6)

        sbom_card = tk.Frame(
            win, bg=UI["card"], highlightbackground=UI["border"], highlightthickness=1
        )
        sbom_card.pack(fill=tk.BOTH, expand=True, padx=12, pady=(0, 8))
        tk.Label(
            sbom_card,
            text="Состав SBOM (появится после проверки пакета)",
            bg=UI["card"],
            fg=UI["header_bg"],
            font=("Segoe UI", 9, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=8, pady=(6, 2))
        sbom_cols = ("type", "name", "version", "purl")
        sbom_tree = ttk.Treeview(
            sbom_card, columns=sbom_cols, show="headings", height=6
        )
        for col, title, width in (
            ("type", "Тип", 80),
            ("name", "Компонент", 320),
            ("version", "Версия", 80),
            ("purl", "purl / SHA-256", 280),
        ):
            sbom_tree.heading(col, text=title)
            sbom_tree.column(col, width=width)
        sbom_tree.pack(fill=tk.BOTH, expand=True, padx=6, pady=(0, 6))
        self._update_sbom_tree = sbom_tree

        def append_step(msg: str) -> None:
            try:
                step_log.configure(state=tk.NORMAL)
                step_log.insert(tk.END, f"{msg}\n")
                step_log.see(tk.END)
                step_log.configure(state=tk.DISABLED)
            except Exception:
                _log.debug("пропущено исключение", exc_info=True)

        btn_row = tk.Frame(win, bg=UI["bg"])
        btn_row.pack(fill=tk.X, padx=12, pady=(0, 12))

        def run_update(perform_install: bool) -> None:
            path = (manifest_var.get() or "").strip()
            if not path:
                messagebox.showwarning(
                    "Обновление", "Укажите путь к manifest.json", parent=win
                )
                return
            if not Path(path).is_file():
                messagebox.showerror(
                    "Обновление", f"Файл не найден:\n{path}", parent=win
                )
                return
            if not paths["public_key"].is_file():
                messagebox.showerror(
                    "Обновление",
                    "Нет публичного ключа обновлений:\n"
                    f"{paths['public_key']}\n\n"
                    "Сначала: python tools\\gen_update_keys.py",
                    parent=win,
                )
                return

            append_step("— запуск —")
            self._set_busy(True, "Обновление ПО…")
            try:
                win.grab_set()
            except Exception:
                _log.debug("пропущено исключение", exc_info=True)

            def work() -> None:
                err = None
                result = None
                try:
                    from core.updater import Updater

                    def progress(msg: str) -> None:
                        self._msg_queue.put(("update_step", msg))
                        try:
                            win.after(0, lambda m=msg: append_step(m))
                        except Exception:
                            _log.debug("пропущено исключение", exc_info=True)

                    # host ip
                    try:
                        from core.models import get_host_ip
                        ip = get_host_ip()
                    except Exception:
                        ip = "127.0.0.1"

                    updater = Updater(
                        app_dir=paths["app_dir"],
                        staging_dir=paths["staging_dir"],
                        backup_dir=paths["backup_dir"],
                        public_key_path=paths["public_key"],
                        current_version=cur_ver,
                        db=self.db,
                        username=self.current_user,
                        device_id=self.device_id,
                        ip=ip,
                    )
                    result = updater.apply(
                        path,
                        perform_install=perform_install,
                        progress=progress,
                    )
                    try:
                        self.sec_logger.log(
                            f"Обновление ПО: status={result.status} "
                            f"{result.from_version}→{result.to_version} "
                            f"{result.message}",
                            category="update",
                            action="software_update",
                            level="info" if result.ok else "warning",
                            status="success" if result.ok else "failure",
                            user=self.current_user,
                            source_name="Updater",
                        )
                    except Exception:
                        _log.debug("пропущено исключение", exc_info=True)
                except Exception as e:
                    err = f"{e}\n\n{traceback.format_exc()}"
                self._msg_queue.put(("done_update", (result, err)))
                try:
                    win.after(0, lambda: win.grab_release())
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)

            threading.Thread(target=work, daemon=True).start()

        ttk.Button(
            btn_row,
            text="Проверить пакет",
            style="Toolbar.TButton",
            command=lambda: run_update(False),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            btn_row,
            text="Установить обновление",
            style="Primary.TButton",
            command=lambda: run_update(not only_verify.get()),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            btn_row,
            text="Аудит обновлений",
            style="Toolbar.TButton",
            command=lambda: self._show_update_audit(parent=win),
        ).pack(side=tk.LEFT, padx=4)
        ttk.Button(
            btn_row,
            text="Закрыть",
            style="Toolbar.TButton",
            command=win.destroy,
        ).pack(side=tk.RIGHT, padx=4)

        append_step(
            "1) Рядом с manifest.json должны быть package zip и sbom.json\n"
            "2) Подпись Ed25519, SHA-256 пакета, SBOM (хеш и состав)\n"
            "3) Установка: staging → app, старый app → backup; при сбое — откат\n"
            "4) После установки фон и шапка переключаются на тему новой версии"
        )

    def _on_update_finished(self, result: Any) -> None:
        report = getattr(result, "sbom_report", None)
        self._store_sbom_report(report, result.status)
        tree = getattr(self, "_update_sbom_tree", None)
        if tree is not None:
            try:
                if tree.winfo_exists():
                    self._fill_sbom_tree(tree, report)
            except tk.TclError:
                _log.debug("пропущено исключение", exc_info=True)
        sbom_line = ""
        try:
            if report is not None:
                sbom_line = report.summary()
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self._log(
            f"Обновление: {result.status} "
            f"{result.from_version}→{result.to_version} — {result.message}"
        )
        if sbom_line:
            self._log(sbom_line)
        if result.ok and result.status == "installed":
            try:
                if result.to_version:
                    self.config.set("app", "version", result.to_version)
                if getattr(result, "release_date", ""):
                    self.config.set("app", "build_date", result.release_date)
            except Exception:
                _log.debug("пропущено исключение", exc_info=True)
            theme = theme_for_release(
                str(result.to_version or ""),
                getattr(result, "branding", None) or None,
            )
            self._arm_update_banner()
            self._apply_theme(theme)
            try:
                self.update_idletasks()
            except tk.TclError:
                _log.debug("пропущено исключение", exc_info=True)
            messagebox.showinfo(
                "Обновление установлено",
                f"{result.from_version} → {result.to_version}\n\n"
                f"Оформление переключено на тему «{theme.get('name')}»: "
                f"фон и шапка изменены.\n\n"
                f"{sbom_line or result.message}\n\n"
                "Запись добавлена в update_audit.",
            )
            return
        if result.ok and result.status == "verified":
            messagebox.showinfo(
                "Проверка OK",
                f"{result.from_version} → {result.to_version}\n\n"
                f"{result.message}\n\n{sbom_line}\n\n"
                "Установка не выполнялась, оформление не менялось.",
            )
            return
        title = "Обновление не выполнено"
        if result.status == "sbom_mismatch":
            title = "SBOM mismatch"
        elif result.status == "rolled_back":
            title = "Откат"
        text = f"Статус: {result.status}\n{result.message}"
        if sbom_line:
            text += f"\n\n{sbom_line}"
        if result.status == "rolled_back":
            messagebox.showwarning(title, text)
        else:
            messagebox.showerror(title, text)

    def _show_update_audit(self, parent=None) -> None:
        win = tk.Toplevel(parent or self)
        win.title("Аудит обновлений (update_audit)")
        win.geometry("900x420")
        win.configure(bg=UI["bg"])
        win.transient(parent or self)

        cols = (
            "event_time",
            "username",
            "from_version",
            "to_version",
            "status",
            "ip",
            "device_id",
            "message",
        )
        tree = ttk.Treeview(win, columns=cols, show="headings", selectmode="browse")
        for c, t, w in [
            ("event_time", "event_time", 140),
            ("username", "username", 90),
            ("from_version", "from", 70),
            ("to_version", "to", 70),
            ("status", "status", 100),
            ("ip", "ip", 100),
            ("device_id", "device_id", 140),
            ("message", "message", 280),
        ]:
            tree.heading(c, text=t)
            tree.column(c, width=w)
        sb = ttk.Scrollbar(win, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(10, 0), pady=10)
        sb.pack(side=tk.RIGHT, fill=tk.Y, padx=(0, 10), pady=10)

        try:
            rows = self.db.list_update_audit(limit=300)
        except Exception:
            rows = []
        for i, r in enumerate(rows):
            st = (r.get("status") or "").lower()
            color = "#0550AE"
            if st in ("failed", "sbom_mismatch"):
                color = "#dc2626"
            elif st in ("installed", "verified"):
                color = "#16a34a"
            elif st == "rolled_back":
                color = "#d97706"
            tag = f"u{i}"
            tree.tag_configure(tag, foreground=color)
            tree.insert(
                "",
                tk.END,
                values=(
                    r.get("event_time", ""),
                    r.get("username", ""),
                    r.get("from_version", ""),
                    r.get("to_version", ""),
                    r.get("status", ""),
                    r.get("ip", ""),
                    (r.get("device_id") or "")[:24],
                    r.get("message", ""),
                ),
                tags=(tag,),
            )

    # ================================================================= logs
    def _open_log_viewer(self) -> None:
        win = tk.Toplevel(self)
        is_admin = self._is_admin()
        title = "Журнал событий информационной безопасности"
        if not is_admin:
            title += f" — только {self.current_user}"
        win.title(title)
        win.geometry("1080x600")
        win.minsize(820, 420)
        win.configure(bg=UI["bg"])
        win.transient(self)

        tk.Label(
            win,
            text="Журнал информационной безопасности",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 15, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(14, 2))

        filt = tk.Frame(win, bg=UI["card"])
        filt.pack(fill=tk.X, padx=16, pady=8)

        def _flabel(parent, t):
            tk.Label(
                parent,
                text=t,
                bg=UI["card"],
                fg=UI["muted"],
                font=("Segoe UI", 9),
            ).pack(side=tk.LEFT, padx=(6, 2))

        _flabel(filt, "user_account")
        user_var = tk.StringVar(value="" if is_admin else self.current_user)
        ent_user = ttk.Entry(filt, textvariable=user_var, width=12)
        ent_user.pack(side=tk.LEFT)
        if not is_admin:
            ent_user.configure(state="disabled")

        _flabel(filt, "action")
        action_var = tk.StringVar(value="")
        ttk.Combobox(
            filt,
            textvariable=action_var,
            width=14,
            values=[
                "",
                "login_success",
                "login_fail",
                "logout",
                "baseline_add",
                "check",
                "self_check",
                "software_update",
                "access_denied",
                "info",
            ],
        ).pack(side=tk.LEFT)

        _flabel(filt, "level")
        level_var = tk.StringVar(value="")
        ttk.Combobox(
            filt,
            textvariable=level_var,
            width=10,
            state="readonly",
            values=["", "info", "warning", "critical"],
        ).pack(side=tk.LEFT)

        _flabel(filt, "status")
        status_var = tk.StringVar(value="")
        ttk.Combobox(
            filt,
            textvariable=status_var,
            width=10,
            values=["", "success", "failure", "info"],
        ).pack(side=tk.LEFT)

        _flabel(filt, "category")
        cat_var = tk.StringVar(value="")
        ttk.Combobox(
            filt,
            textvariable=cat_var,
            width=12,
            values=[
                "",
                "auth",
                "integrity",
                "access",
                "self_check",
                "update",
                "general",
            ],
        ).pack(side=tk.LEFT)

        row2 = tk.Frame(win, bg=UI["card"])
        row2.pack(fill=tk.X, padx=10, pady=(0, 6))

        _flabel(row2, "description")
        desc_var = tk.StringVar(value="")
        ttk.Entry(row2, textvariable=desc_var, width=28).pack(side=tk.LEFT)

        _flabel(row2, "file_path")
        path_var = tk.StringVar(value="")
        ttk.Entry(row2, textvariable=path_var, width=24).pack(side=tk.LEFT)

        _flabel(row2, "source_name")
        source_var = tk.StringVar(value="")
        ttk.Entry(row2, textvariable=source_var, width=16).pack(side=tk.LEFT)

        notebook = ttk.Notebook(win)
        notebook.pack(fill=tk.BOTH, expand=True, padx=10, pady=6)

        tab_ev = tk.Frame(notebook, bg=UI["bg"])
        notebook.add(tab_ev, text="security_events")

        cols = (
            "event_datetime",
            "category",
            "user_account",
            "action",
            "level",
            "status",
            "file_path",
            "source_name",
            "description",
        )
        tree = ttk.Treeview(
            tab_ev, columns=cols, show="headings", selectmode="browse"
        )
        headers = [
            ("event_datetime", "event_datetime", 140),
            ("category", "category", 90),
            ("user_account", "user_account", 100),
            ("action", "action", 110),
            ("level", "level", 70),
            ("status", "status", 70),
            ("file_path", "file_path", 160),
            ("source_name", "source_name", 110),
            ("description", "description", 300),
        ]
        for c, t, w in headers:
            tree.heading(c, text=t)
            tree.column(c, width=w, anchor=tk.W)
        vsb = ttk.Scrollbar(tab_ev, orient=tk.VERTICAL, command=tree.yview)
        tree.configure(yscrollcommand=vsb.set)
        tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        vsb.pack(side=tk.RIGHT, fill=tk.Y)

        tab_au = tk.Frame(notebook, bg=UI["bg"])
        notebook.add(tab_au, text="login_audit")

        acols = (
            "event_time",
            "username",
            "ip",
            "device_id",
            "result",
            "message",
        )
        atree = ttk.Treeview(
            tab_au, columns=acols, show="headings", selectmode="browse"
        )
        for c, t, w in [
            ("event_time", "event_time", 140),
            ("username", "username", 100),
            ("ip", "ip", 110),
            ("device_id", "device_id", 180),
            ("result", "result", 80),
            ("message", "message", 280),
        ]:
            atree.heading(c, text=t)
            atree.column(c, width=w)
        asb = ttk.Scrollbar(tab_au, orient=tk.VERTICAL, command=atree.yview)
        atree.configure(yscrollcommand=asb.set)
        atree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        asb.pack(side=tk.RIGHT, fill=tk.Y)

        # update_audit tab
        tab_up = tk.Frame(notebook, bg=UI["bg"])
        notebook.add(tab_up, text="update_audit")
        ucols = (
            "event_time",
            "username",
            "from_version",
            "to_version",
            "status",
            "ip",
            "message",
        )
        utree = ttk.Treeview(
            tab_up, columns=ucols, show="headings", selectmode="browse"
        )
        for c, t, w in [
            ("event_time", "event_time", 140),
            ("username", "username", 100),
            ("from_version", "from", 70),
            ("to_version", "to", 70),
            ("status", "status", 110),
            ("ip", "ip", 100),
            ("message", "message", 320),
        ]:
            utree.heading(c, text=t)
            utree.column(c, width=w)
        usb = ttk.Scrollbar(tab_up, orient=tk.VERTICAL, command=utree.yview)
        utree.configure(yscrollcommand=usb.set)
        utree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        usb.pack(side=tk.RIGHT, fill=tk.Y)

        def _match(hay: str, needle: str) -> bool:
            if not needle:
                return True
            return needle.lower() in (hay or "").lower()

        def reload() -> None:
            tree.delete(*tree.get_children())
            atree.delete(*atree.get_children())
            utree.delete(*utree.get_children())

            u_q = (user_var.get() or "").strip()
            a_q = (action_var.get() or "").strip()
            l_q = (level_var.get() or "").strip()
            s_q = (status_var.get() or "").strip()
            c_q = (cat_var.get() or "").strip()
            d_q = (desc_var.get() or "").strip()
            p_q = (path_var.get() or "").strip()
            src_q = (source_var.get() or "").strip()

            try:
                rows = self.db.list_events(limit=1000)
            except Exception:
                rows = []
                try:
                    analyzer = LogAnalyzer(self.db)
                    rows = analyzer.analyze() or []
                except Exception:
                    rows = []

            my = self.current_user
            for i, e in enumerate(rows):
                who = str(
                    e.get("user_account") or e.get("username") or ""
                )
                if not is_admin and who.lower() != my.lower():
                    continue
                if is_admin and u_q and u_q.lower() not in who.lower():
                    continue
                if not _match(str(e.get("action") or ""), a_q):
                    continue
                if l_q and (
                    str(e.get("level") or "").lower() != l_q.lower()
                ):
                    continue
                if s_q and not _match(str(e.get("status") or ""), s_q):
                    continue
                cat_val = str(
                    e.get("category") or e.get("_event_type") or ""
                )
                if c_q and not _match(cat_val, c_q):
                    continue
                if not _match(str(e.get("description") or ""), d_q):
                    continue
                if not _match(str(e.get("file_path") or ""), p_q):
                    continue
                if not _match(str(e.get("source_name") or ""), src_q):
                    continue

                tag = f"e{i}"
                lvl = (e.get("level") or "").lower()
                color = "#0550AE"
                if lvl == "warning":
                    color = "#d97706"
                if lvl == "critical":
                    color = "#dc2626"
                if (e.get("status") or "").lower() == "failure":
                    color = "#dc2626"
                tree.tag_configure(tag, foreground=color)
                tree.insert(
                    "",
                    tk.END,
                    values=(
                        e.get("event_datetime", e.get("event_time", "")),
                        cat_val,
                        who,
                        e.get("action", ""),
                        e.get("level", ""),
                        e.get("status", ""),
                        e.get("file_path", ""),
                        e.get("source_name", ""),
                        e.get("description", ""),
                    ),
                    tags=(tag,),
                )

            try:
                audits = self.auth.list_audit(limit=500)
            except Exception:
                audits = []
            for j, a in enumerate(audits):
                who = str(a.get("username") or "")
                if not is_admin and who.lower() != my.lower():
                    continue
                if is_admin and u_q and u_q.lower() not in who.lower():
                    continue
                if not _match(str(a.get("message") or ""), d_q):
                    continue
                if s_q and not _match(str(a.get("result") or ""), s_q):
                    continue
                tag = f"a{j}"
                color = (
                    "#16a34a"
                    if (a.get("result") or "") == "success"
                    else "#dc2626"
                )
                atree.tag_configure(tag, foreground=color)
                atree.insert(
                    "",
                    tk.END,
                    values=(
                        a.get("event_time", ""),
                        who,
                        a.get("ip", ""),
                        (a.get("device_id") or "")[:28],
                        a.get("result", ""),
                        a.get("message", ""),
                    ),
                    tags=(tag,),
                )

            try:
                urows = self.db.list_update_audit(limit=300)
            except Exception:
                urows = []
            for k, r in enumerate(urows):
                who = str(r.get("username") or "")
                if not is_admin and who.lower() != my.lower():
                    continue
                if is_admin and u_q and u_q.lower() not in who.lower():
                    continue
                if c_q and c_q.lower() not in ("update", ""):
                    # если фильтр category не update — всё равно показываем
                    # вкладку, но можно сузить по status через status_var
                    _log.debug("пропущено исключение", exc_info=True)
                if s_q and not _match(str(r.get("status") or ""), s_q):
                    continue
                if not _match(str(r.get("message") or ""), d_q):
                    continue
                tag = f"u{k}"
                st = (r.get("status") or "").lower()
                color = "#0550AE"
                if st in ("failed", "sbom_mismatch"):
                    color = "#dc2626"
                elif st in ("installed", "verified", "downloaded"):
                    color = "#16a34a"
                elif st == "rolled_back":
                    color = "#d97706"
                utree.tag_configure(tag, foreground=color)
                utree.insert(
                    "",
                    tk.END,
                    values=(
                        r.get("event_time", ""),
                        who,
                        r.get("from_version", ""),
                        r.get("to_version", ""),
                        r.get("status", ""),
                        r.get("ip", ""),
                        r.get("message", ""),
                    ),
                    tags=(tag,),
                )

        ttk.Button(
            row2, text="Обновить", command=reload, style="Toolbar.TButton"
        ).pack(side=tk.LEFT, padx=8)
        if is_admin:
            ttk.Button(
                row2,
                text="Очистка старых логов",
                style="Danger.TButton",
                command=lambda: messagebox.showinfo(
                    "Очистка",
                    f"Удалено: {self.sec_logger.cleanup_old_logs()}",
                    parent=win,
                ),
            ).pack(side=tk.LEFT, padx=4)

        tk.Label(
            win,
            text="Фильтры = поля security_events / login_audit / update_audit  ·  "
            "RBAC: user видит только свои записи",
            bg=UI["bg"],
            fg=UI["muted"],
            font=("Segoe UI", 8),
        ).pack(anchor="w", padx=12, pady=(0, 6))

        reload()

    # ================================================================= users
    def _open_users(self) -> None:
        if not self._is_admin():
            self._deny("Управление пользователями")
            return

        win = tk.Toplevel(self)
        win.title("Управление учётными записями")
        win.geometry("720x420")
        win.configure(bg=UI["bg"])
        win.transient(self)
        win.grab_set()

        tk.Label(
            win,
            text="Учётные записи",
            bg=UI["bg"],
            fg=UI["header_bg"],
            font=("Segoe UI", 15, "bold"),
            anchor="w",
        ).pack(fill=tk.X, padx=16, pady=(14, 0))

        cols = ("username", "role", "active", "created", "last_login")
        tree = ttk.Treeview(
            win, columns=cols, show="headings", selectmode="browse"
        )
        for c, t, w in [
            ("username", "Логин", 120),
            ("role", "Роль", 80),
            ("active", "Активен", 70),
            ("created", "Создан", 150),
            ("last_login", "Последний вход", 150),
        ]:
            tree.heading(c, text=t)
            tree.column(c, width=w)
        tree.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)

        def reload() -> None:
            tree.delete(*tree.get_children())
            for u in self.db.list_users():
                tree.insert(
                    "",
                    tk.END,
                    values=(
                        u["username"],
                        u["role"],
                        "да" if u.get("is_active", 1) else "нет",
                        u.get("created_at") or "",
                        u.get("last_login") or "",
                    ),
                )

        def add_user() -> None:
            username = simpledialog.askstring(
                "Новый пользователь", "Логин:", parent=win
            )
            if not username:
                return
            username = username.strip()
            password = simpledialog.askstring(
                "Новый пользователь", "Пароль:", parent=win, show="*"
            )
            if not password:
                return
            pw_buf = bytearray(password.encode("utf-8"))
            password = ""
            role = (
                simpledialog.askstring(
                    "Новый пользователь",
                    "Роль (admin/user):",
                    parent=win,
                    initialvalue="user",
                )
                or "user"
            )
            role = role.strip().lower()
            if role not in ("admin", "user"):
                role = "user"
            try:
                try:
                    reg = self.auth.register(
                        username, pw_buf, device_id=None, role=role
                    )
                    code = reg.get("recovery_code") or ""
                    if code:
                        messagebox.showinfo(
                            "Recovery-код",
                            f"Пользователь: {username}\nКод: {code}\n\n"
                            "Показывается один раз!",
                            parent=win,
                        )
                except Exception:
                    ok = self.db.create_user(
                        username,
                        pw_buf.decode("utf-8") if pw_buf else "",
                        role,
                    )
                    if not ok:
                        messagebox.showerror(
                            "Ошибка",
                            "Не удалось создать (логин занят?).",
                            parent=win,
                        )
                        return
                    try:
                        self.sec_logger.log_user_manage(
                            "add", username, f"role={role}"
                        )
                    except Exception:
                        _log.debug("пропущено исключение", exc_info=True)
                reload()
            except Exception as e:
                messagebox.showerror("Ошибка", str(e), parent=win)
            finally:
                _secure_wipe_ba(pw_buf)

        def del_user() -> None:
            sel = tree.selection()
            if not sel:
                return
            username = str(tree.item(sel[0])["values"][0])
            if username == self.current_user:
                messagebox.showwarning(
                    "Отказ",
                    "Нельзя удалить текущего пользователя.",
                    parent=win,
                )
                return
            if not messagebox.askyesno(
                "Подтверждение", f"Удалить {username}?", parent=win
            ):
                return
            if self.db.delete_user(username):
                try:
                    self.sec_logger.log_user_manage("delete", username)
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)
                reload()
            else:
                messagebox.showwarning(
                    "Отказ", "Нельзя удалить admin.", parent=win
                )

        def change_pass() -> None:
            sel = tree.selection()
            if not sel:
                return
            username = str(tree.item(sel[0])["values"][0])
            password = simpledialog.askstring(
                "Смена пароля",
                f"Новый пароль для {username}:",
                parent=win,
                show="*",
            )
            if not password:
                return
            pw_buf = bytearray(password.encode("utf-8"))
            password = ""
            try:
                if hasattr(self.auth, "change_password"):
                    self.auth.change_password(
                        username, pw_buf, admin_user=self.current_user
                    )
                else:
                    self.db.change_password(
                        username, pw_buf.decode("utf-8")
                    )
                messagebox.showinfo("OK", "Пароль изменён.", parent=win)
            except Exception as e:
                messagebox.showerror("Ошибка", str(e), parent=win)
            finally:
                _secure_wipe_ba(pw_buf)

        def reset_device() -> None:
            sel = tree.selection()
            if not sel:
                return
            username = str(tree.item(sel[0])["values"][0])
            if messagebox.askyesno(
                "Сброс устройства",
                f"Сбросить привязку устройства для {username}?",
                parent=win,
            ):
                self.auth.reset_device_binding(username, self.current_user)
                messagebox.showinfo("OK", "Привязка сброшена.", parent=win)

        def issue_recovery() -> None:
            sel = tree.selection()
            if not sel:
                return
            username = str(tree.item(sel[0])["values"][0])
            try:
                if not hasattr(self.auth, "issue_recovery_code"):
                    messagebox.showerror(
                        "Ошибка",
                        "Обновите core/auth_service.py "
                        "(нет issue_recovery_code).",
                        parent=win,
                    )
                    return
                code = self.auth.issue_recovery_code(
                    username, admin_user=self.current_user
                )
                messagebox.showinfo(
                    "Новый recovery-код",
                    f"Пользователь: {username}\n\n"
                    f"Код (показать один раз):\n{code}\n\n"
                    "Передайте пользователю по защищённому каналу.",
                    parent=win,
                )
            except Exception as e:
                messagebox.showerror("Ошибка", str(e), parent=win)

        bar = tk.Frame(win, bg=UI["bg"])
        bar.pack(fill=tk.X, padx=10, pady=8)
        for text, cmd in [
            ("Добавить", add_user),
            ("Удалить", del_user),
            ("Сменить пароль", change_pass),
            ("Сброс устройства", reset_device),
            ("Выдать recovery-код", issue_recovery),
            ("Обновить", reload),
        ]:
            ttk.Button(
                bar, text=text, command=cmd, style="Toolbar.TButton"
            ).pack(side=tk.LEFT, padx=4)
        reload()

    # ================================================================= about / self
    def _show_about(self) -> None:
        info = format_version(self.config)
        crypto = self.config.get("crypto") or {}
        messagebox.showinfo(
            "О программе",
            info
            + f"\n\nХэширование: {crypto.get('hashing', 'SHA-256')}"
            + f"\nШифрование: {crypto.get('encryption', 'AES-256-GCM')}"
            + f"\nЭЦП: {crypto.get('digital_signature', 'ECDSA-P256')}"
            + f"\n\nТекущий пользователь: {self.current_user}"
            + f"\nРоль: {self.user_role}"
            + f"\nБД: {getattr(self.db, 'path', '')}"
            + f"\nDevice ID: {self.device_id[:16]}…"
            + f"\nСессия: {'активна' if self.session_token else 'нет'}"
            + "\n\nПароли: PBKDF2-HMAC-SHA256 (200k) + затирание"
            + "\nRecovery-код: одноразовый при регистрации"
            + "\nRate-limit: 5 попыток / 5 мин"
            + "\nАудит: login_audit + security_events + update_audit"
            + "\nОбновление ПО: офлайн (Ed25519 + SHA-256 + SBOM)"
            + f"\nТема: {getattr(self, '_theme', {}).get('name', '—')}",
        )

    def _make_self_checker(self) -> SelfIntegrityChecker:
        sc_cfg = self.config.get("self_check") or {}
        files = sc_cfg.get("files") or [
            "integrity_core.py",
            "gui_app.py",
            "main.py",
        ]
        files_abs = []
        for f in files:
            p = Path(f)
            files_abs.append(str(p if p.is_absolute() else ROOT / p))

        def _rel(key: str, default: str) -> str:
            v = sc_cfg.get(key, default)
            p = Path(v)
            return str(p if p.is_absolute() else ROOT / p)

        return SelfIntegrityChecker(
            files=files_abs,
            hashes_file=_rel("hashes_file", "keys/baseline_hashes.json"),
            public_key_path=_rel("public_key_path", "keys/public.pem"),
            signatures_dir=_rel("signatures_dir", "keys/signatures"),
            algorithm="sha256",
        )

    def _startup_self_check(self) -> None:
        try:
            sc = self._make_self_checker()
            result = sc.check_integrity()
            if not result["ok"]:
                try:
                    self.sec_logger.log_self_check(
                        False,
                        f"Целостность ПО: {result.get('error') or result}",
                    )
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)
                self._log(
                    "Целостность ПО не подтверждена "
                    "(python tools/build_baseline.py)."
                )
            else:
                try:
                    self.sec_logger.log_self_check(True, "Целостность ПО: OK")
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)
                self._log("Самопроверка целостности ПО: OK")
        except Exception as e:
            self._log(f"Самопроверка: {e}")

    def _run_self_check(self) -> None:
        try:
            sc = self._make_self_checker()
            result = sc.full_check()
        except Exception as e:
            messagebox.showerror("Ошибка", str(e))
            return

        integ = result.get("integrity") or {}
        auth = result.get("authenticity") or {}
        lines = ["=== Проверка целостности ПО ==="]
        if integ.get("error"):
            lines.append(str(integ["error"]))
        for f in integ.get("files", []):
            lines.append(
                f"  [{f.get('status', '?').upper()}] {f.get('path', '')}"
            )
        lines.append("\n=== Проверка подлинности (ЭЦП) ===")
        if auth.get("error"):
            lines.append(str(auth["error"]))
        for f in auth.get("files", []):
            lines.append(
                f"  [{f.get('status', '?').upper()}] {f.get('path', '')}"
            )
        ok = result.get("ok")
        try:
            self.sec_logger.log_self_check(bool(ok), " | ".join(lines)[:1500])
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self._log("Самопроверка ПО выполнена.")
        messagebox.showinfo(
            "ПО в порядке" if ok else "Нарушение целостности/подлинности ПО",
            "\n".join(lines),
        )

    def _on_exit(self) -> None:
        try:
            if self._logged_in:
                try:
                    self.auth.logout(self.session_token)
                except Exception:
                    _log.debug("пропущено исключение", exc_info=True)
                self.sec_logger.log_logout(self.current_user)
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self._clear_auth_fields()
        try:
            self.db.close()
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)
        self.destroy()


def _enable_windows_dpi() -> None:
    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        try:
            import ctypes

            ctypes.windll.user32.SetProcessDPIAware()
        except Exception:
            _log.debug("пропущено исключение", exc_info=True)


def main() -> None:
    _enable_windows_dpi()
    app = IntegrityGUI()
    app.mainloop()


if __name__ == "__main__":
    main()