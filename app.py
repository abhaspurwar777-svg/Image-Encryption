"""
app.py
======
Main application entry point for the Image Encryption & Decryption Tool.
Built with ttkbootstrap (dark Tkinter theme) for a modern cybersecurity look.

Features:
  - Encrypt Tab  : Upload image → enter password → encrypt to .enc file
  - Decrypt Tab  : Upload .enc file → enter password → restore original image
  - Key Manager  : Generate secure passwords / keys, assess strength, export keys
  - About Tab    : Project info, algorithm details
"""

import os
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

import ttkbootstrap as tbs
from ttkbootstrap.constants import *

from crypto_engine import encrypt_image, decrypt_image
from image_handler  import (
    load_image_bytes, save_image_bytes, get_image_metadata,
    create_thumbnail, create_encrypted_preview, format_size,
    is_supported_image, SUPPORTED_FORMATS
)
from integrity    import compute_file_hash, compute_bytes_hash, format_hash_display
from key_manager  import (
    generate_strong_password, assess_password_strength,
    export_key_to_file, import_key_from_file, generate_key_report
)


# ── Palette ───────────────────────────────────────────────────────────────────
BG_DARK      = '#0D0D1A'
BG_PANEL     = '#13132B'
BG_CARD      = '#1A1A35'
BG_INPUT     = '#0F0F22'
ACCENT_CYAN  = '#00D4FF'
ACCENT_PURP  = '#7B2FFF'
ACCENT_GREEN = '#00FF88'
ACCENT_RED   = '#FF4466'
ACCENT_GOLD  = '#FFD700'
TEXT_PRIMARY = '#E8E8FF'
TEXT_MUTED   = '#6B6B9A'
BORDER_CLR   = '#2A2A4A'


# ─────────────────────────────────────────────────────────────────────────────
#  Helper widget builder
# ─────────────────────────────────────────────────────────────────────────────
def _label(parent, text, fg=TEXT_PRIMARY, font=('Consolas', 10), **kw):
    return tk.Label(parent, text=text, fg=fg, bg=kw.pop('bg', BG_CARD),
                    font=font, **kw)


def _btn(parent, text, cmd, fg='black', bg=ACCENT_CYAN,
         font=('Consolas', 10, 'bold'), width=20, **kw):
    b = tk.Button(parent, text=text, command=cmd,
                  fg=fg, bg=bg, activebackground=bg,
                  activeforeground=fg, font=font,
                  relief='flat', cursor='hand2', width=width, **kw)
    # Hover effect
    b.bind('<Enter>', lambda e: b.config(bg=_lighten(bg)))
    b.bind('<Leave>', lambda e: b.config(bg=bg))
    return b


def _lighten(hex_color: str) -> str:
    """Return a slightly lighter version of a hex colour."""
    h = hex_color.lstrip('#')
    r, g, b = (min(255, int(h[i:i+2], 16) + 30) for i in (0, 2, 4))
    return f'#{r:02x}{g:02x}{b:02x}'


def _entry(parent, show=None, width=40, **kw):
    e = tk.Entry(parent, bg=BG_INPUT, fg=TEXT_PRIMARY,
                 insertbackground=ACCENT_CYAN, relief='flat',
                 font=('Consolas', 10), width=width,
                 highlightthickness=1, highlightcolor=ACCENT_PURP,
                 highlightbackground=BORDER_CLR, show=show, **kw)
    return e


def _scrolled_text(parent, height=6, width=60):
    frame = tk.Frame(parent, bg=BG_INPUT, highlightthickness=1,
                     highlightbackground=BORDER_CLR)
    text = tk.Text(frame, bg=BG_INPUT, fg=TEXT_PRIMARY,
                   font=('Consolas', 9), relief='flat',
                   height=height, width=width, wrap='word',
                   insertbackground=ACCENT_CYAN)
    sb = tk.Scrollbar(frame, command=text.yview, bg=BG_PANEL)
    text.config(yscrollcommand=sb.set)
    sb.pack(side='right', fill='y')
    text.pack(side='left', fill='both', expand=True, padx=4, pady=4)
    return frame, text


# ─────────────────────────────────────────────────────────────────────────────
#  Section header
# ─────────────────────────────────────────────────────────────────────────────
def _section(parent, title: str):
    f = tk.Frame(parent, bg=BG_CARD)
    tk.Frame(f, bg=ACCENT_PURP, height=2).pack(fill='x')
    tk.Label(f, text=f'  {title}', bg=BG_CARD, fg=ACCENT_CYAN,
             font=('Consolas', 11, 'bold'), anchor='w').pack(
                 fill='x', padx=8, pady=(6, 4))
    return f


# ─────────────────────────────────────────────────────────────────────────────
#  EncryptTab
# ─────────────────────────────────────────────────────────────────────────────
class EncryptTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG_DARK)
        self._image_path   = None
        self._image_data   = None
        self._thumb_ref    = None   # prevent GC
        self._enc_thumb    = None
        self._build()

    # ── Layout ────────────────────────────────────────────────────────────────
    def _build(self):
        # Title bar
        hdr = tk.Frame(self, bg=BG_PANEL, pady=10)
        hdr.pack(fill='x')
        tk.Label(hdr, text='🔒  IMAGE ENCRYPTOR',
                 bg=BG_PANEL, fg=ACCENT_CYAN,
                 font=('Consolas', 16, 'bold')).pack(side='left', padx=20)
        tk.Label(hdr, text='AES-256-CBC | PBKDF2-HMAC-SHA256',
                 bg=BG_PANEL, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='right', padx=20)

        # Main container
        main = tk.Frame(self, bg=BG_DARK)
        main.pack(fill='both', expand=True, padx=20, pady=10)

        # Left: controls
        left = tk.Frame(main, bg=BG_CARD, padx=16, pady=16,
                        highlightthickness=1, highlightbackground=BORDER_CLR)
        left.pack(side='left', fill='both', expand=True, padx=(0, 10))

        # File selection
        sec1 = _section(left, '① SELECT IMAGE FILE')
        sec1.pack(fill='x', pady=(0, 10))

        row1 = tk.Frame(left, bg=BG_CARD)
        row1.pack(fill='x', pady=4)
        self._file_var = tk.StringVar(value='No file selected…')
        tk.Label(row1, textvariable=self._file_var, bg=BG_INPUT, fg=TEXT_MUTED,
                 font=('Consolas', 9), relief='flat', anchor='w',
                 padx=8, pady=6, width=38).pack(side='left', padx=(0, 8))
        _btn(row1, '📂  Browse', self._browse_image,
             width=14).pack(side='left')

        # Supported formats note
        _label(left,
               f'Supported: {", ".join(sorted(SUPPORTED_FORMATS))}',
               fg=TEXT_MUTED, font=('Consolas', 8), bg=BG_CARD).pack(
                   anchor='w', pady=(0, 10))

        # File info area
        self._info_frame, self._info_text = _scrolled_text(left, height=4)
        self._info_frame.pack(fill='x', pady=(0, 12))
        self._info_text.config(state='disabled')

        # Password section
        sec2 = _section(left, '② SET ENCRYPTION PASSWORD')
        sec2.pack(fill='x', pady=(0, 10))

        pw_row = tk.Frame(left, bg=BG_CARD)
        pw_row.pack(fill='x', pady=4)
        self._pw_var  = tk.StringVar()
        self._pw_show = tk.BooleanVar(value=False)
        self._pw_entry = _entry(pw_row, show='●', width=30)
        self._pw_entry.pack(side='left')
        self._pw_entry.bind('<KeyRelease>', self._on_pw_change)

        tk.Checkbutton(pw_row, text='Show', bg=BG_CARD, fg=TEXT_MUTED,
                       selectcolor=BG_INPUT, activebackground=BG_CARD,
                       font=('Consolas', 9), variable=self._pw_show,
                       command=self._toggle_pw).pack(side='left', padx=8)

        _btn(left, '🎲  Generate Password', self._gen_password,
             bg=ACCENT_PURP, fg='white', width=22).pack(anchor='w', pady=4)

        # Strength bar
        str_row = tk.Frame(left, bg=BG_CARD)
        str_row.pack(fill='x', pady=(0, 6))
        tk.Label(str_row, text='Strength:', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='left')
        self._strength_bar = ttk.Progressbar(str_row, length=160,
                                              mode='determinate',
                                              style='success.Horizontal.TProgressbar')
        self._strength_bar.pack(side='left', padx=8)
        self._strength_lbl = tk.Label(str_row, text='—', bg=BG_CARD,
                                       fg=TEXT_MUTED, font=('Consolas', 9, 'bold'))
        self._strength_lbl.pack(side='left')

        # Output path
        sec3 = _section(left, '③ OUTPUT FILE')
        sec3.pack(fill='x', pady=(0, 10))

        out_row = tk.Frame(left, bg=BG_CARD)
        out_row.pack(fill='x', pady=4)
        self._out_var = tk.StringVar(value='(auto-generated alongside source)')
        tk.Label(out_row, textvariable=self._out_var, bg=BG_INPUT, fg=TEXT_MUTED,
                 font=('Consolas', 8), relief='flat', anchor='w',
                 padx=8, pady=6, width=38).pack(side='left', padx=(0, 8))
        _btn(out_row, '📁  Change', self._choose_output,
             width=12).pack(side='left')

        # Encrypt button
        _btn(left, '🔒  ENCRYPT IMAGE', self._do_encrypt,
             bg=ACCENT_CYAN, fg='#000000',
             font=('Consolas', 12, 'bold'), width=28,
             pady=8).pack(pady=(16, 4))

        # Progress
        self._prog = ttk.Progressbar(left, length=380, mode='determinate',
                                      style='info.Horizontal.TProgressbar')
        self._prog.pack(pady=4)
        self._status_lbl = tk.Label(left, text='Ready.', bg=BG_CARD,
                                     fg=TEXT_MUTED, font=('Consolas', 9))
        self._status_lbl.pack()

        # Right: preview
        right = tk.Frame(main, bg=BG_CARD, padx=12, pady=12,
                         highlightthickness=1, highlightbackground=BORDER_CLR,
                         width=310)
        right.pack(side='right', fill='y')
        right.pack_propagate(False)

        tk.Label(right, text='IMAGE PREVIEW', bg=BG_CARD, fg=ACCENT_PURP,
                 font=('Consolas', 10, 'bold')).pack(pady=(4, 8))

        self._orig_lbl = tk.Label(right, text='Original', bg=BG_CARD,
                                   fg=TEXT_MUTED, font=('Consolas', 8))
        self._orig_lbl.pack()
        self._orig_canvas = tk.Label(right, bg=BG_INPUT, width=280, height=180,
                                      text='No image loaded', fg=TEXT_MUTED,
                                      font=('Consolas', 9))
        self._orig_canvas.pack(pady=(0, 12))

        tk.Label(right, text='After Encryption', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 8)).pack()
        self._enc_canvas = tk.Label(right, bg=BG_INPUT, width=280, height=180,
                                     text='—', fg=TEXT_MUTED,
                                     font=('Consolas', 9))
        self._enc_canvas.pack()

        # Hash display
        tk.Label(right, text='SHA-256 (original):', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 8)).pack(pady=(14, 2))
        self._hash_lbl = tk.Label(right, text='—', bg=BG_CARD, fg=ACCENT_GREEN,
                                   font=('Consolas', 7), wraplength=290,
                                   justify='left')
        self._hash_lbl.pack(padx=8)

    # ── Callbacks ─────────────────────────────────────────────────────────────
    def _browse_image(self):
        exts = ' '.join(f'*{e}' for e in sorted(SUPPORTED_FORMATS))
        path = filedialog.askopenfilename(
            title='Select Image to Encrypt',
            filetypes=[('Image Files', exts), ('All Files', '*.*')]
        )
        if not path:
            return
        if not is_supported_image(path):
            messagebox.showerror('Unsupported Format',
                                 f'File type not supported.\n'
                                 f'Supported: {", ".join(sorted(SUPPORTED_FORMATS))}')
            return

        self._image_path = path
        self._image_data = load_image_bytes(path)
        short = Path(path).name
        self._file_var.set(short if len(short) < 42 else '…' + short[-39:])

        # Default output path
        p = Path(path)
        self._out_path = str(p.parent / (p.stem + '.enc'))
        self._out_var.set(Path(self._out_path).name)

        # Show file info
        try:
            meta = get_image_metadata(path)
            info = (
                f"File    : {Path(path).name}\n"
                f"Format  : {meta['format']}   Mode: {meta['mode']}\n"
                f"Size    : {meta['width']}×{meta['height']} px   "
                f"{format_size(meta['file_size'])}\n"
                f"SHA-256 : {compute_file_hash(path)}"
            )
            self._info_text.config(state='normal')
            self._info_text.delete('1.0', 'end')
            self._info_text.insert('end', info)
            self._info_text.config(state='disabled')
        except Exception:
            pass

        # Preview
        try:
            thumb = create_thumbnail(path, (280, 180))
            self._thumb_ref = thumb
            self._orig_canvas.config(image=thumb, text='')
        except Exception:
            self._orig_canvas.config(text='Preview N/A')

        # Hash display
        h = compute_file_hash(path)
        self._hash_lbl.config(text=format_hash_display(h, 8))

        self._enc_canvas.config(image='', text='—')
        self._status_lbl.config(text='Image loaded. Set password & encrypt.',
                                 fg=TEXT_MUTED)

    def _choose_output(self):
        path = filedialog.asksaveasfilename(
            title='Save Encrypted File As',
            defaultextension='.enc',
            filetypes=[('Encrypted Image', '*.enc'), ('All Files', '*.*')]
        )
        if path:
            self._out_path = path
            self._out_var.set(Path(path).name)

    def _toggle_pw(self):
        self._pw_entry.config(show='' if self._pw_show.get() else '●')

    def _on_pw_change(self, event=None):
        pw = self._pw_entry.get()
        label, score, color = assess_password_strength(pw)
        self._strength_bar['value'] = score
        self._strength_lbl.config(text=label, fg=color)

    def _gen_password(self):
        pw = generate_strong_password(24)
        self._pw_entry.delete(0, 'end')
        self._pw_entry.insert(0, pw)
        self._pw_show.set(True)
        self._pw_entry.config(show='')
        self._on_pw_change()
        self.clipboard_clear()
        self.clipboard_append(pw)
        self._status_lbl.config(
            text='✅ Strong password generated & copied to clipboard!',
            fg=ACCENT_GREEN)

    def _do_encrypt(self):
        if not self._image_data:
            messagebox.showwarning('No Image', 'Please select an image file first.')
            return
        pw = self._pw_entry.get().strip()
        if len(pw) < 6:
            messagebox.showwarning('Weak Password',
                                   'Please enter a password with at least 6 characters.')
            return
        out_path = getattr(self, '_out_path', None)
        if not out_path:
            messagebox.showwarning('No Output', 'Please set an output file path.')
            return

        self._status_lbl.config(text='🔐 Encrypting…', fg=ACCENT_GOLD)
        self._prog['value'] = 0
        self.update_idletasks()

        def worker():
            try:
                ext = Path(self._image_path).suffix
                enc = encrypt_image(
                    self._image_data, pw, ext,
                    progress_callback=lambda p: self._set_prog(p)
                )
                save_image_bytes(enc, out_path)
                self.after(0, self._on_encrypt_done, out_path)
            except Exception as ex:
                self.after(0, self._on_encrypt_error, str(ex))

        threading.Thread(target=worker, daemon=True).start()

    def _set_prog(self, pct):
        self.after(0, lambda: self._prog.__setitem__('value', pct))
        self.after(0, self.update_idletasks)

    def _on_encrypt_done(self, out_path):
        self._prog['value'] = 100
        self._status_lbl.config(
            text=f'✅ Encrypted → {Path(out_path).name}', fg=ACCENT_GREEN)
        # Show encrypted preview (noise)
        try:
            enc_thumb = create_encrypted_preview((280, 180))
            self._enc_thumb = enc_thumb
            self._enc_canvas.config(image=enc_thumb, text='')
        except Exception:
            pass
        messagebox.showinfo(
            'Encryption Successful',
            f'Image encrypted successfully!\n\nSaved to:\n{out_path}\n\n'
            f'⚠️  Keep your password safe — it cannot be recovered!'
        )

    def _on_encrypt_error(self, msg):
        self._prog['value'] = 0
        self._status_lbl.config(text=f'❌ Error: {msg}', fg=ACCENT_RED)
        messagebox.showerror('Encryption Failed', msg)


# ─────────────────────────────────────────────────────────────────────────────
#  DecryptTab
# ─────────────────────────────────────────────────────────────────────────────
class DecryptTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG_DARK)
        self._enc_path  = None
        self._enc_data  = None
        self._thumb_ref = None
        self._build()

    def _build(self):
        # Header
        hdr = tk.Frame(self, bg=BG_PANEL, pady=10)
        hdr.pack(fill='x')
        tk.Label(hdr, text='🔓  IMAGE DECRYPTOR',
                 bg=BG_PANEL, fg=ACCENT_GREEN,
                 font=('Consolas', 16, 'bold')).pack(side='left', padx=20)
        tk.Label(hdr, text='Integrity Verified via SHA-256',
                 bg=BG_PANEL, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='right', padx=20)

        main = tk.Frame(self, bg=BG_DARK)
        main.pack(fill='both', expand=True, padx=20, pady=10)

        # Left controls
        left = tk.Frame(main, bg=BG_CARD, padx=16, pady=16,
                        highlightthickness=1, highlightbackground=BORDER_CLR)
        left.pack(side='left', fill='both', expand=True, padx=(0, 10))

        sec1 = _section(left, '① SELECT ENCRYPTED FILE (.enc)')
        sec1.pack(fill='x', pady=(0, 10))

        row1 = tk.Frame(left, bg=BG_CARD)
        row1.pack(fill='x', pady=4)
        self._file_var = tk.StringVar(value='No file selected…')
        tk.Label(row1, textvariable=self._file_var, bg=BG_INPUT, fg=TEXT_MUTED,
                 font=('Consolas', 9), relief='flat', anchor='w',
                 padx=8, pady=6, width=38).pack(side='left', padx=(0, 8))
        _btn(row1, '📂  Browse', self._browse_enc, width=14).pack(side='left')

        self._enc_info_frame, self._enc_info_text = _scrolled_text(left, height=4)
        self._enc_info_frame.pack(fill='x', pady=(0, 12))
        self._enc_info_text.config(state='disabled')

        sec2 = _section(left, '② ENTER DECRYPTION PASSWORD')
        sec2.pack(fill='x', pady=(0, 10))

        pw_row = tk.Frame(left, bg=BG_CARD)
        pw_row.pack(fill='x', pady=4)
        self._pw_show = tk.BooleanVar(value=False)
        self._pw_entry = _entry(pw_row, show='●', width=34)
        self._pw_entry.pack(side='left')
        tk.Checkbutton(pw_row, text='Show', bg=BG_CARD, fg=TEXT_MUTED,
                       selectcolor=BG_INPUT, activebackground=BG_CARD,
                       font=('Consolas', 9), variable=self._pw_show,
                       command=self._toggle_pw).pack(side='left', padx=8)

        sec3 = _section(left, '③ OUTPUT LOCATION')
        sec3.pack(fill='x', pady=(0, 10))

        out_row = tk.Frame(left, bg=BG_CARD)
        out_row.pack(fill='x', pady=4)
        self._out_var = tk.StringVar(value='(auto-generated alongside source)')
        tk.Label(out_row, textvariable=self._out_var, bg=BG_INPUT, fg=TEXT_MUTED,
                 font=('Consolas', 8), relief='flat', anchor='w',
                 padx=8, pady=6, width=38).pack(side='left', padx=(0, 8))
        _btn(out_row, '📁  Change', self._choose_output,
             width=12).pack(side='left')

        _btn(left, '🔓  DECRYPT IMAGE', self._do_decrypt,
             bg=ACCENT_GREEN, fg='#000000',
             font=('Consolas', 12, 'bold'), width=28,
             pady=8).pack(pady=(16, 4))

        self._prog = ttk.Progressbar(left, length=380, mode='determinate',
                                      style='success.Horizontal.TProgressbar')
        self._prog.pack(pady=4)
        self._status_lbl = tk.Label(left, text='Ready.', bg=BG_CARD,
                                     fg=TEXT_MUTED, font=('Consolas', 9))
        self._status_lbl.pack()

        # Integrity result
        int_frame = tk.Frame(left, bg=BG_CARD, pady=8)
        int_frame.pack(fill='x', pady=(8, 0))
        tk.Label(int_frame, text='Integrity Check:', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='left')
        self._int_lbl = tk.Label(int_frame, text='—', bg=BG_CARD,
                                  fg=TEXT_MUTED,
                                  font=('Consolas', 9, 'bold'))
        self._int_lbl.pack(side='left', padx=8)

        # Right preview
        right = tk.Frame(main, bg=BG_CARD, padx=12, pady=12,
                         highlightthickness=1, highlightbackground=BORDER_CLR,
                         width=310)
        right.pack(side='right', fill='y')
        right.pack_propagate(False)

        tk.Label(right, text='DECRYPTION PREVIEW', bg=BG_CARD,
                 fg=ACCENT_GREEN, font=('Consolas', 10, 'bold')).pack(pady=(4, 8))

        tk.Label(right, text='Encrypted (Unreadable)', bg=BG_CARD,
                 fg=TEXT_MUTED, font=('Consolas', 8)).pack()
        self._enc_canvas = tk.Label(right, bg=BG_INPUT, width=280, height=180,
                                     text='No file loaded', fg=TEXT_MUTED,
                                     font=('Consolas', 9))
        self._enc_canvas.pack(pady=(0, 12))

        tk.Label(right, text='Decrypted (Restored)', bg=BG_CARD,
                 fg=TEXT_MUTED, font=('Consolas', 8)).pack()
        self._dec_canvas = tk.Label(right, bg=BG_INPUT, width=280, height=180,
                                     text='—', fg=TEXT_MUTED,
                                     font=('Consolas', 9))
        self._dec_canvas.pack()

        tk.Label(right, text='SHA-256 (restored):', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 8)).pack(pady=(14, 2))
        self._hash_lbl = tk.Label(right, text='—', bg=BG_CARD,
                                   fg=ACCENT_GREEN, font=('Consolas', 7),
                                   wraplength=290, justify='left')
        self._hash_lbl.pack(padx=8)

    def _browse_enc(self):
        path = filedialog.askopenfilename(
            title='Select Encrypted File',
            filetypes=[('Encrypted Image', '*.enc'), ('All Files', '*.*')]
        )
        if not path:
            return
        self._enc_path = path
        self._enc_data = load_image_bytes(path)
        short = Path(path).name
        self._file_var.set(short if len(short) < 42 else '…' + short[-39:])

        # Default output — strip .enc and restore original extension
        # (we don't know the extension yet — will be set after decryption)
        self._out_path = str(Path(path).parent / Path(path).stem)

        from pathlib import Path as P
        info = (
            f"File    : {P(path).name}\n"
            f"Size    : {format_size(P(path).stat().st_size)}\n"
            f"SHA-256 : {compute_file_hash(path)}"
        )
        self._enc_info_text.config(state='normal')
        self._enc_info_text.delete('1.0', 'end')
        self._enc_info_text.insert('end', info)
        self._enc_info_text.config(state='disabled')

        # Show encrypted noise preview
        try:
            enc_thumb = create_encrypted_preview((280, 180))
            self._enc_thumb = enc_thumb
            self._enc_canvas.config(image=enc_thumb, text='')
        except Exception:
            pass

        self._dec_canvas.config(image='', text='—')
        self._out_var.set('(determined after decryption)')
        self._status_lbl.config(text='Encrypted file loaded. Enter password.',
                                 fg=TEXT_MUTED)

    def _choose_output(self):
        path = filedialog.asksaveasfilename(
            title='Save Decrypted Image As',
            filetypes=[('All Files', '*.*')]
        )
        if path:
            self._out_path = path
            self._out_var.set(Path(path).name)

    def _toggle_pw(self):
        self._pw_entry.config(show='' if self._pw_show.get() else '●')

    def _do_decrypt(self):
        if not self._enc_data:
            messagebox.showwarning('No File', 'Please select an encrypted .enc file.')
            return
        pw = self._pw_entry.get().strip()
        if not pw:
            messagebox.showwarning('No Password', 'Please enter the decryption password.')
            return

        self._status_lbl.config(text='🔓 Decrypting…', fg=ACCENT_GOLD)
        self._prog['value'] = 0
        self._int_lbl.config(text='Checking…', fg=ACCENT_GOLD)
        self.update_idletasks()

        def worker():
            try:
                plaintext, ext = decrypt_image(
                    self._enc_data, pw,
                    progress_callback=lambda p: self.after(0, lambda: self._prog.__setitem__('value', p))
                )
                self.after(0, self._on_decrypt_done, plaintext, ext)
            except ValueError as ex:
                self.after(0, self._on_decrypt_error, str(ex))
            except Exception as ex:
                self.after(0, self._on_decrypt_error, str(ex))

        threading.Thread(target=worker, daemon=True).start()

    def _on_decrypt_done(self, plaintext: bytes, ext: str):
        self._prog['value'] = 100
        self._status_lbl.config(text='✅ Decryption successful!', fg=ACCENT_GREEN)
        self._int_lbl.config(text='✅ PASSED — File is authentic', fg=ACCENT_GREEN)

        # Determine output path
        base = getattr(self, '_out_path', 'decrypted_image')
        if not base.endswith(ext):
            out_path = base + ext
        else:
            out_path = base
        save_image_bytes(plaintext, out_path)
        self._out_var.set(Path(out_path).name)

        # Preview
        try:
            thumb = create_thumbnail(plaintext, (280, 180), from_bytes=True)
            self._dec_thumb = thumb
            self._dec_canvas.config(image=thumb, text='')
        except Exception:
            self._dec_canvas.config(text='Preview N/A')

        # Hash display
        h = compute_bytes_hash(plaintext)
        self._hash_lbl.config(text=format_hash_display(h, 8))

        messagebox.showinfo(
            'Decryption Successful',
            f'Image decrypted and integrity verified!\n\nSaved to:\n{out_path}'
        )

    def _on_decrypt_error(self, msg):
        self._prog['value'] = 0
        self._status_lbl.config(text=f'❌ {msg}', fg=ACCENT_RED)
        self._int_lbl.config(text='❌ FAILED', fg=ACCENT_RED)
        messagebox.showerror('Decryption Failed', msg)


# ─────────────────────────────────────────────────────────────────────────────
#  KeyManagerTab
# ─────────────────────────────────────────────────────────────────────────────
class KeyManagerTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG_DARK)
        self._key_hex = None
        self._build()

    def _build(self):
        hdr = tk.Frame(self, bg=BG_PANEL, pady=10)
        hdr.pack(fill='x')
        tk.Label(hdr, text='🗝️  KEY MANAGER',
                 bg=BG_PANEL, fg=ACCENT_GOLD,
                 font=('Consolas', 16, 'bold')).pack(side='left', padx=20)

        main = tk.Frame(self, bg=BG_DARK)
        main.pack(fill='both', expand=True, padx=20, pady=10)

        # Left: password generator
        left = tk.Frame(main, bg=BG_CARD, padx=16, pady=16,
                        highlightthickness=1, highlightbackground=BORDER_CLR)
        left.pack(side='left', fill='both', expand=True, padx=(0, 10))

        _section(left, '🎲 PASSWORD GENERATOR').pack(fill='x', pady=(0, 12))

        len_row = tk.Frame(left, bg=BG_CARD)
        len_row.pack(fill='x', pady=4)
        tk.Label(len_row, text='Length:', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='left')
        self._len_var = tk.IntVar(value=24)
        tk.Spinbox(len_row, from_=8, to=64, textvariable=self._len_var,
                   bg=BG_INPUT, fg=TEXT_PRIMARY, font=('Consolas', 10),
                   relief='flat', width=8,
                   buttonbackground=BG_PANEL).pack(side='left', padx=8)

        _btn(left, '🎲  Generate Password', self._gen_password,
             bg=ACCENT_PURP, fg='white', width=22).pack(anchor='w', pady=8)

        pw_frame = tk.Frame(left, bg=BG_INPUT, highlightthickness=1,
                            highlightbackground=BORDER_CLR)
        pw_frame.pack(fill='x', pady=(0, 8))
        self._pw_text = tk.Text(pw_frame, bg=BG_INPUT, fg=ACCENT_CYAN,
                                font=('Consolas', 11, 'bold'), height=2,
                                relief='flat', wrap='word')
        self._pw_text.pack(padx=8, pady=8, fill='x')
        self._pw_text.config(state='disabled')

        # Strength
        str_row = tk.Frame(left, bg=BG_CARD)
        str_row.pack(fill='x', pady=(0, 12))
        tk.Label(str_row, text='Strength:', bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='left')
        self._strength_bar = ttk.Progressbar(str_row, length=200,
                                              mode='determinate',
                                              style='success.Horizontal.TProgressbar')
        self._strength_bar.pack(side='left', padx=8)
        self._strength_lbl = tk.Label(str_row, text='—', bg=BG_CARD,
                                       fg=TEXT_MUTED, font=('Consolas', 9, 'bold'))
        self._strength_lbl.pack(side='left')

        btn_row = tk.Frame(left, bg=BG_CARD)
        btn_row.pack(fill='x', pady=4)
        _btn(btn_row, '📋  Copy', self._copy_password,
             bg=ACCENT_PURP, fg='white', width=12).pack(side='left', padx=(0, 8))
        _btn(btn_row, '💾  Export Key File', self._export_key,
             bg=ACCENT_CYAN, fg='#000', width=18).pack(side='left')

        # ── Random AES Key Generator ──────────────────────────────────────
        _section(left, '🔑 AES-256 KEY GENERATOR').pack(fill='x', pady=(16, 10))

        _btn(left, '⚡  Generate Random AES Key', self._gen_aes_key,
             bg=ACCENT_GOLD, fg='#000', width=28).pack(anchor='w', pady=4)

        key_frame = tk.Frame(left, bg=BG_INPUT, highlightthickness=1,
                             highlightbackground=BORDER_CLR)
        key_frame.pack(fill='x', pady=(0, 8))
        self._key_text = tk.Text(key_frame, bg=BG_INPUT, fg=ACCENT_GREEN,
                                  font=('Consolas', 9), height=3,
                                  relief='flat', wrap='word')
        self._key_text.pack(padx=8, pady=8, fill='x')
        self._key_text.config(state='disabled')

        _btn(left, '📋  Copy Key (Hex)', self._copy_key,
             bg=ACCENT_GOLD, fg='#000', width=20).pack(anchor='w', pady=4)

        # Right: import & assess
        right = tk.Frame(main, bg=BG_CARD, padx=16, pady=16,
                         highlightthickness=1, highlightbackground=BORDER_CLR,
                         width=340)
        right.pack(side='right', fill='y')
        right.pack_propagate(False)

        _section(right, '📂 IMPORT KEY FILE').pack(fill='x', pady=(0, 10))
        _btn(right, '📂  Import .key File', self._import_key,
             bg=ACCENT_CYAN, fg='#000', width=22).pack(anchor='w', pady=4)

        imp_frame = tk.Frame(right, bg=BG_INPUT, highlightthickness=1,
                             highlightbackground=BORDER_CLR)
        imp_frame.pack(fill='x', pady=(0, 12))
        self._imp_text = tk.Text(imp_frame, bg=BG_INPUT, fg=TEXT_PRIMARY,
                                  font=('Consolas', 8), height=6,
                                  relief='flat', wrap='word')
        self._imp_text.pack(padx=6, pady=6, fill='x')
        self._imp_text.config(state='disabled')

        _section(right, '🔍 PASSWORD STRENGTH CHECKER').pack(fill='x', pady=(8, 10))

        chk_row = tk.Frame(right, bg=BG_CARD)
        chk_row.pack(fill='x', pady=4)
        self._chk_entry = _entry(chk_row, show='●', width=26)
        self._chk_entry.pack(side='left')
        self._chk_entry.bind('<KeyRelease>', self._check_strength)
        tk.Checkbutton(chk_row, text='Show', bg=BG_CARD, fg=TEXT_MUTED,
                       selectcolor=BG_INPUT, activebackground=BG_CARD,
                       font=('Consolas', 9),
                       command=self._toggle_chk).pack(side='left', padx=6)

        chk_str_row = tk.Frame(right, bg=BG_CARD)
        chk_str_row.pack(fill='x', pady=4)
        self._chk_bar = ttk.Progressbar(chk_str_row, length=200,
                                         mode='determinate',
                                         style='success.Horizontal.TProgressbar')
        self._chk_bar.pack(side='left')
        self._chk_lbl = tk.Label(chk_str_row, text='—', bg=BG_CARD,
                                  fg=TEXT_MUTED, font=('Consolas', 9, 'bold'))
        self._chk_lbl.pack(side='left', padx=8)

        chk_tips = (
            "Tips for a strong password:\n"
            "  ✔ At least 16 characters\n"
            "  ✔ Mix uppercase & lowercase\n"
            "  ✔ Include numbers (0–9)\n"
            "  ✔ Use special chars: !@#$%^&*()\n"
            "  ✔ Avoid dictionary words\n"
            "  ✔ Never reuse passwords"
        )
        tk.Label(right, text=chk_tips, bg=BG_CARD, fg=TEXT_MUTED,
                 font=('Consolas', 8), justify='left').pack(
                     anchor='w', padx=8, pady=(10, 0))

        self._chk_show = False

    def _toggle_chk(self):
        self._chk_show = not self._chk_show
        self._chk_entry.config(show='' if self._chk_show else '●')

    def _gen_password(self):
        pw = generate_strong_password(self._len_var.get())
        self._pw_text.config(state='normal')
        self._pw_text.delete('1.0', 'end')
        self._pw_text.insert('end', pw)
        self._pw_text.config(state='disabled')
        label, score, color = assess_password_strength(pw)
        self._strength_bar['value'] = score
        self._strength_lbl.config(text=label, fg=color)
        self._last_pw = pw

    def _copy_password(self):
        pw = self._pw_text.get('1.0', 'end').strip()
        if pw:
            self.clipboard_clear()
            self.clipboard_append(pw)

    def _gen_aes_key(self):
        from crypto_engine import generate_secure_key, key_to_hex
        key = generate_secure_key(32)
        self._key_hex = key_to_hex(key)
        report = generate_key_report(self._key_hex)
        self._key_text.config(state='normal')
        self._key_text.delete('1.0', 'end')
        self._key_text.insert('end', report)
        self._key_text.config(state='disabled')

    def _copy_key(self):
        if self._key_hex:
            self.clipboard_clear()
            self.clipboard_append(self._key_hex)

    def _export_key(self):
        pw = self._pw_text.get('1.0', 'end').strip()
        if not pw:
            messagebox.showwarning('No Key', 'Generate a password first.')
            return
        path = filedialog.asksaveasfilename(
            title='Export Key File',
            defaultextension='.json',
            filetypes=[('Key File', '*.json'), ('All Files', '*.*')]
        )
        if path:
            export_key_to_file(
                pw, path,
                metadata={'note': 'Password-based key for Image Encryption Tool'}
            )
            messagebox.showinfo('Exported', f'Key exported to:\n{path}')

    def _import_key(self):
        path = filedialog.askopenfilename(
            title='Import Key File',
            filetypes=[('Key File', '*.json *.key'), ('All Files', '*.*')]
        )
        if not path:
            return
        try:
            payload = import_key_from_file(path)
            display = '\n'.join(f'{k}: {v}' for k, v in payload.items()
                                if k != 'key_hex')
            display += f"\nkey_hex: {payload['key_hex'][:32]}…"
            self._imp_text.config(state='normal')
            self._imp_text.delete('1.0', 'end')
            self._imp_text.insert('end', display)
            self._imp_text.config(state='disabled')
        except Exception as ex:
            messagebox.showerror('Import Failed', str(ex))

    def _check_strength(self, event=None):
        pw = self._chk_entry.get()
        label, score, color = assess_password_strength(pw)
        self._chk_bar['value'] = score
        self._chk_lbl.config(text=label, fg=color)


# ─────────────────────────────────────────────────────────────────────────────
#  AboutTab
# ─────────────────────────────────────────────────────────────────────────────
class AboutTab(tk.Frame):
    def __init__(self, parent):
        super().__init__(parent, bg=BG_DARK)
        self._build()

    def _build(self):
        canvas = tk.Canvas(self, bg=BG_DARK, highlightthickness=0)
        scrollbar = tk.Scrollbar(self, orient='vertical', command=canvas.yview)
        canvas.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side='right', fill='y')
        canvas.pack(side='left', fill='both', expand=True)

        inner = tk.Frame(canvas, bg=BG_DARK)
        canvas_win = canvas.create_window((0, 0), window=inner, anchor='nw')

        def on_frame_configure(e):
            canvas.configure(scrollregion=canvas.bbox('all'))

        def on_canvas_configure(e):
            canvas.itemconfig(canvas_win, width=e.width)

        inner.bind('<Configure>', on_frame_configure)
        canvas.bind('<Configure>', on_canvas_configure)

        # ── Hero ──────────────────────────────────────────────────────────
        hero = tk.Frame(inner, bg=BG_PANEL, pady=24)
        hero.pack(fill='x')
        tk.Label(hero, text='🛡️', bg=BG_PANEL, fg=ACCENT_CYAN,
                 font=('Segoe UI Emoji', 36)).pack()
        tk.Label(hero, text='IMAGE ENCRYPTION TOOL',
                 bg=BG_PANEL, fg=ACCENT_CYAN,
                 font=('Consolas', 20, 'bold')).pack()
        tk.Label(hero, text='v1.0  |  Cybersecurity Project',
                 bg=BG_PANEL, fg=TEXT_MUTED,
                 font=('Consolas', 10)).pack(pady=4)
        tk.Label(hero, text='Protect your visual data with military-grade AES-256 encryption',
                 bg=BG_PANEL, fg=TEXT_PRIMARY,
                 font=('Consolas', 10)).pack()

        pad = tk.Frame(inner, bg=BG_DARK)
        pad.pack(fill='both', expand=True, padx=30, pady=20)

        def card(parent, title, content, title_color=ACCENT_CYAN):
            f = tk.Frame(parent, bg=BG_CARD, padx=16, pady=12,
                         highlightthickness=1, highlightbackground=BORDER_CLR)
            f.pack(fill='x', pady=(0, 14))
            tk.Label(f, text=title, bg=BG_CARD, fg=title_color,
                     font=('Consolas', 11, 'bold')).pack(anchor='w')
            tk.Frame(f, bg=BORDER_CLR, height=1).pack(fill='x', pady=4)
            tk.Label(f, text=content, bg=BG_CARD, fg=TEXT_PRIMARY,
                     font=('Consolas', 9), justify='left',
                     wraplength=700).pack(anchor='w', pady=4)
            return f

        card(pad, '🔒 Encryption Algorithm',
             'AES-256-CBC (Advanced Encryption Standard)\n'
             '• 256-bit key length — the same standard used by governments and militaries\n'
             '• CBC mode with a random 16-byte Initialisation Vector (IV) per encryption\n'
             '• PKCS7 padding to handle arbitrary data lengths\n'
             '• Cipher Block Chaining prevents pattern leakage even with identical plaintexts')

        card(pad, '🔑 Key Derivation',
             'PBKDF2-HMAC-SHA256 (Password-Based Key Derivation Function 2)\n'
             '• 310,000 iterations — compliant with OWASP 2023 recommendations\n'
             '• 16-byte random salt generated per encryption (prevents rainbow table attacks)\n'
             '• Transforms a human-friendly password into a secure 256-bit cryptographic key',
             title_color=ACCENT_PURP)

        card(pad, '✅ Integrity Verification',
             'SHA-256 (Secure Hash Algorithm 2 — 256-bit)\n'
             '• SHA-256 digest of the original image is embedded in the encrypted file\n'
             '• On decryption, the restored data is re-hashed and compared\n'
             '• Any corruption or tampering is detected immediately\n'
             '• Provides both data integrity and authenticity guarantees',
             title_color=ACCENT_GREEN)

        card(pad, '📁 Encrypted File Format (.enc)',
             'Custom binary format with structured header:\n'
             '  [MAGIC: 8B]  IMGCRYPT — file type identifier\n'
             '  [VER:    1B]  format version\n'
             '  [SALT:  16B]  random PBKDF2 salt\n'
             '  [IV:    16B]  random AES initialization vector\n'
             '  [HASH:  32B]  SHA-256 digest of original data\n'
             '  [EXT:  1+NB]  original file extension\n'
             '  [LEN:   8B]  encrypted data length\n'
             '  [DATA:  …B]  AES-256-CBC ciphertext',
             title_color=ACCENT_GOLD)

        card(pad, '🛡️ Security Features',
             '• Cryptographically random salt & IV (os.urandom) — never reused\n'
             '• OWASP-compliant PBKDF2 iteration count\n'
             '• SHA-256 tamper detection on every decryption\n'
             '• Password strength assessment with real-time feedback\n'
             '• Secure key generation (secrets module — CSPRNG)\n'
             '• All operations run in background threads (non-blocking UI)',
             title_color=ACCENT_RED)

        card(pad, '📚 Libraries Used',
             '• cryptography  — AES-256-CBC, PBKDF2-HMAC-SHA256 (PyCA/cryptography)\n'
             '• Pillow        — Image loading, validation, thumbnail generation\n'
             '• ttkbootstrap  — Modern dark-themed Tkinter UI framework\n'
             '• hashlib       — SHA-256 integrity hashing\n'
             '• secrets       — Cryptographically secure random generation\n'
             '• threading     — Non-blocking encryption/decryption operations',
             title_color=TEXT_MUTED)


# ─────────────────────────────────────────────────────────────────────────────
#  Main Application
# ─────────────────────────────────────────────────────────────────────────────
class ImageEncryptionApp:
    def __init__(self):
        self.root = tbs.Window(themename='darkly')
        self.root.title('🛡️ Image Encryption Tool  |  AES-256-CBC')
        self.root.geometry('1100x720')
        self.root.minsize(900, 620)
        self.root.configure(bg=BG_DARK)

        # Custom icon colour (where supported)
        try:
            self.root.iconbitmap(default='')
        except Exception:
            pass

        self._style_tabs()
        self._build_header()
        self._build_notebook()
        self._build_statusbar()

    def _style_tabs(self):
        style = ttk.Style()
        style.theme_use('darkly')
        style.configure('TNotebook',         background=BG_DARK, borderwidth=0)
        style.configure('TNotebook.Tab',
                        background=BG_PANEL, foreground=TEXT_MUTED,
                        font=('Consolas', 10, 'bold'),
                        padding=[16, 8])
        style.map('TNotebook.Tab',
                  background=[('selected', BG_CARD)],
                  foreground=[('selected', ACCENT_CYAN)])

    def _build_header(self):
        hdr = tk.Frame(self.root, bg=BG_PANEL, pady=0)
        hdr.pack(fill='x')

        # Gradient-like accent bar
        accent = tk.Frame(hdr, bg=ACCENT_PURP, height=3)
        accent.pack(fill='x')

        title_row = tk.Frame(hdr, bg=BG_PANEL, pady=8)
        title_row.pack(fill='x', padx=20)

        tk.Label(title_row, text='🛡️  IMAGE ENCRYPTION TOOL',
                 bg=BG_PANEL, fg=ACCENT_CYAN,
                 font=('Consolas', 18, 'bold')).pack(side='left')

        tk.Label(title_row,
                 text='AES-256 | PBKDF2 | SHA-256  •  Cybersecurity Project',
                 bg=BG_PANEL, fg=TEXT_MUTED,
                 font=('Consolas', 9)).pack(side='right')

    def _build_notebook(self):
        self.nb = ttk.Notebook(self.root)
        self.nb.pack(fill='both', expand=True, padx=0, pady=0)

        self.tab_enc  = EncryptTab(self.nb)
        self.tab_dec  = DecryptTab(self.nb)
        self.tab_keys = KeyManagerTab(self.nb)
        self.tab_about = AboutTab(self.nb)

        self.nb.add(self.tab_enc,   text='  🔒  Encrypt  ')
        self.nb.add(self.tab_dec,   text='  🔓  Decrypt  ')
        self.nb.add(self.tab_keys,  text='  🗝️  Key Manager  ')
        self.nb.add(self.tab_about, text='  ℹ️  About  ')

    def _build_statusbar(self):
        bar = tk.Frame(self.root, bg=BG_PANEL, pady=4)
        bar.pack(fill='x', side='bottom')
        tk.Frame(bar, bg=ACCENT_PURP, height=1).pack(fill='x')
        tk.Label(bar, text='  🛡️ Image Encryption Tool  |  AES-256-CBC Encryption  |  '
                           'SHA-256 Integrity Verification  |  PBKDF2-HMAC-SHA256 Key Derivation',
                 bg=BG_PANEL, fg=TEXT_MUTED,
                 font=('Consolas', 8)).pack(side='left', padx=8, pady=2)
        tk.Label(bar, text='Secure  ✔  ',
                 bg=BG_PANEL, fg=ACCENT_GREEN,
                 font=('Consolas', 8, 'bold')).pack(side='right', padx=8)

    def run(self):
        self.root.mainloop()


# ─────────────────────────────────────────────────────────────────────────────
if __name__ == '__main__':
    app = ImageEncryptionApp()
    app.run()
