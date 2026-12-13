#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASQBioCrypto2026 V6 GUI - V5.1 image encryption and decryption."""

import os
import sys
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from pathlib import Path
from time import perf_counter

from PIL import Image, ImageTk

# Project layout:
# Project/
#   Original/EncryptClassBio.py, DecryptClassBio.py
#   V6_All_GUI.py, V6_All_Optimized_EncryptClassBio.py, V6_All_Optimized_DecryptClassBio.py

SCRIPT_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCRIPT_DIR

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import V6_All_Optimized_EncryptClassBio_FIX7 as V5_Encrypt
import V6_All_Optimized_DecryptClassBio_FIX7 as V5_Decrypt

SUPPORTED_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".bmp", ".tif", ".tiff", ".webp", ".gif"
}
DEFAULT_INPUT_DIR = PROJECT_ROOT / "Test_Images"
DEFAULT_ENCRYPTED_DIR = PROJECT_ROOT / "Encrypted_Images"
DEFAULT_DECRYPTED_DIR = PROJECT_ROOT / "Decrypted_Images"


class ImageEncryptionApp:
    def __init__(self, root):
        self.root = root
        root.title("ASQBioCrypto2026 V6 FIX7 - DNA Image Protection")
        root.geometry("850x790")
        root.minsize(760, 680)
        root.configure(bg="#f4f6f8")

        self.input_path = None
        self.encrypted_path = None
        self.key_var = tk.StringVar(value=V5_Encrypt.SECRET_KEY)
        self.status_var = tk.StringVar(value="Select an image or run a batch operation.")

        outer = tk.Frame(root, bg="#f4f6f8", padx=24, pady=18)
        outer.pack(fill="both", expand=True)

        tk.Label(outer, text="ASQBioCrypto2026 - V6 FIX7 | TWO-DIRECTION DIFFUSION",
                 font=("Segoe UI", 22, "bold"), bg="#f4f6f8",
                 fg="#17324d").pack(anchor="w")
        tk.Label(outer,
                 text="Key-dependent DNA mapping | AES-256-CBC | PKCS7 | HMAC-SHA-256",
                 font=("Segoe UI", 10), bg="#f4f6f8",
                 fg="#536575").pack(anchor="w", pady=(2, 12))

        key_frame = tk.LabelFrame(
            outer, text="Experimental Secret Key", bg="#f4f6f8",
            padx=12, pady=9, font=("Segoe UI", 10, "bold")
        )
        key_frame.pack(fill="x", pady=(0, 10))
        self.key_entry = tk.Entry(
            key_frame, textvariable=self.key_var, show="*",
            font=("Consolas", 11)
        )
        self.key_entry.pack(fill="x")
        tk.Label(
            key_frame,
            text="Use exactly the same key for decryption. The field is masked.",
            bg="#f4f6f8", fg="#667788", font=("Segoe UI", 8)
        ).pack(anchor="w", pady=(4, 0))

        single = tk.LabelFrame(
            outer, text="Single-image operations", bg="#f4f6f8",
            padx=10, pady=7, font=("Segoe UI", 9, "bold")
        )
        single.pack(fill="x", pady=5)
        self._button(single, "1. Browse Original Image",
                     self.browse_image, "#536575").pack(fill="x", pady=3)
        self._button(single, "2. Encrypt Selected Image",
                     self.encrypt_image, "#19734a").pack(fill="x", pady=3)
        self._button(single, "3. Decrypt Selected Encrypted PNG",
                     self.decrypt_image, "#205a91").pack(fill="x", pady=3)

        batch = tk.LabelFrame(
            outer, text="Batch operations – process folders recursively",
            bg="#f4f6f8", padx=10, pady=7, font=("Segoe UI", 9, "bold")
        )
        batch.pack(fill="x", pady=5)
        self._button(batch, "4. Encrypt ALL images in a selected folder",
                     self.encrypt_all_images, "#126b45").pack(fill="x", pady=3)
        self._button(batch, "5. Decrypt ALL encrypted images in a selected folder",
                     self.decrypt_all_images, "#174f82").pack(fill="x", pady=3)

        self.progress = ttk.Progressbar(outer, mode="determinate")
        self.progress.pack(fill="x", pady=(10, 3))
        self.progress_label = tk.Label(
            outer, text="", bg="#f4f6f8", fg="#536575",
            font=("Segoe UI", 8)
        )
        self.progress_label.pack(anchor="w")

        self.preview = tk.Label(
            outer, text="No image selected", bg="white", fg="#82909b",
            relief="groove", height=7
        )
        self.preview.pack(fill="both", expand=True, pady=(8, 6))
        tk.Label(
            outer, textvariable=self.status_var, bg="#f4f6f8",
            fg="#34495e", font=("Segoe UI", 9), anchor="w",
            wraplength=790
        ).pack(fill="x")

    @staticmethod
    def _button(parent, text, command, color):
        return tk.Button(
            parent, text=text, command=command, bg=color, fg="white",
            activebackground=color, activeforeground="white",
            relief="flat", font=("Segoe UI", 10, "bold"),
            padx=10, pady=7, cursor="hand2"
        )

    def _show_preview(self, path, title):
        try:
            with Image.open(path) as im:
                im.load()
                preview = im.copy()
            preview.thumbnail((470, 190))
            photo = ImageTk.PhotoImage(preview)
            self.preview.configure(image=photo, text=title, compound="top", height=0)
            self.preview.image = photo
        except Exception:
            self.preview.configure(image="", text=title)
            self.preview.image = None

    def _get_key(self):
        key = self.key_var.get()
        if not key or not key.strip():
            raise ValueError("Secret key cannot be empty.")
        return key

    @staticmethod
    def _iter_images(folder):
        for current, dirs, files in os.walk(folder):
            dirs.sort()
            for name in sorted(files):
                if Path(name).suffix.lower() in SUPPORTED_EXTENSIONS:
                    yield os.path.join(current, name)

    @staticmethod
    def _safe_output_path(folder, relative_path, suffix):
        relative_dir = os.path.dirname(relative_path)
        stem = Path(relative_path).stem
        output_dir = os.path.join(folder, relative_dir)
        os.makedirs(output_dir, exist_ok=True)
        candidate = os.path.join(output_dir, f"{stem}{suffix}.png")
        if os.path.exists(candidate):
            index = 2
            while True:
                alternative = os.path.join(output_dir, f"{stem}{suffix}_{index}.png")
                if not os.path.exists(alternative):
                    candidate = alternative
                    break
                index += 1
        return candidate

    def browse_image(self):
        path = filedialog.askopenfilename(
            title="Select original image",
            filetypes=[
                ("Supported images", "*.png *.jpg *.jpeg *.bmp *.tif *.tiff *.webp *.gif"),
                ("All files", "*.*")
            ]
        )
        if not path:
            return
        self.input_path = path
        self.status_var.set(f"Selected: {path}")
        self._show_preview(path, "Original Image")

    def encrypt_image(self):
        if not self.input_path:
            messagebox.showwarning("Missing image", "Please browse and select an original image first.")
            return
        output = filedialog.asksaveasfilename(
            title="Save V6 encrypted grayscale image",
            defaultextension=".png",
            initialfile=f"{Path(self.input_path).stem}_V6_FIX7_Encrypted.png",
            filetypes=[("Encrypted grayscale PNG", "*.png")]
        )
        if not output:
            return
        try:
            result = V5_Encrypt.encrypt_image(self.input_path, output, self._get_key())
            self.encrypted_path = output
            self.status_var.set(f"V6 encryption complete: {result['encryption_time']:.3f}s")
            self._show_preview(output, "V6 Encrypted Grayscale PNG")
            messagebox.showinfo(
                "V6 encryption successful",
                "One grayscale PNG container was created. No sidecar files are required.\n\n"
                f"Cipher: AES-256-CBC\nAuthentication: HMAC-SHA-256\n"
                f"Original mode: {result['original_mode']}\n"
                f"Original size: {result['original_size']}\n"
                f"Encryption time: {result['encryption_time']:.4f} s"
            )
        except Exception as exc:
            messagebox.showerror("Encryption failed", str(exc))
            self.status_var.set("V6 encryption failed.")

    def decrypt_image(self):
        encrypted = filedialog.askopenfilename(
            title="Select encrypted grayscale PNG",
            filetypes=[("PNG images", "*.png"), ("All files", "*.*")]
        )
        if not encrypted:
            return
        default_name = Path(encrypted).stem
        for suffix in ("_V6_FIX7_Encrypted", "_Encrypted"):
            if default_name.endswith(suffix):
                default_name = default_name[:-len(suffix)]
                break
        output = filedialog.asksaveasfilename(
            title="Save recovered image", defaultextension=".png",
            initialfile=f"{default_name}_Decrypted.png",
            filetypes=[("PNG image", "*.png")]
        )
        if not output:
            return
        try:
            result = V5_Decrypt.decrypt_image(encrypted, output, self._get_key())
            self.status_var.set(
                f"Decryption complete: {result['decryption_time']:.3f}s | HMAC verified"
            )
            self._show_preview(output, f"Recovered {result['original_mode']} image")
            messagebox.showinfo(
                "Decryption successful",
                "HMAC authentication verified before decryption.\n\n"
                f"Detected format: {result['decryption_format']}\n"
                f"Original mode: {result['original_mode']}\n"
                f"Original size: {result['original_size']}\n"
                f"Decryption time: {result['decryption_time']:.4f} s"
            )
        except Exception as exc:
            messagebox.showerror("Decryption rejected", str(exc))
            self.status_var.set("Decryption rejected: authentication or format check failed.")

    def _run_batch(self, title, input_folder, output_folder, operation):
        if not os.path.isdir(input_folder):
            messagebox.showerror(title, f"Input folder does not exist:\n{input_folder}")
            return
        try:
            key = self._get_key()
        except Exception as exc:
            messagebox.showerror(title, str(exc))
            return

        files = list(self._iter_images(input_folder))
        if not files:
            messagebox.showwarning(title, f"No supported image files were found in:\n{input_folder}")
            return

        source_abs = os.path.abspath(input_folder)
        output_abs = os.path.abspath(output_folder)
        if output_abs == source_abs or output_abs.startswith(source_abs + os.sep):
            messagebox.showerror(
                title, "The output folder must be separate from, and not inside, the input folder."
            )
            return

        os.makedirs(output_folder, exist_ok=True)
        success, failed, skipped = [], [], []
        total_started = perf_counter()
        self.progress.configure(maximum=len(files), value=0)
        self.progress_label.configure(text=f"0 / {len(files)}")
        self.root.update_idletasks()

        for index, source in enumerate(files, start=1):
            relative = os.path.relpath(source, input_folder)
            try:
                if operation == "encrypt":
                    target = self._safe_output_path(output_folder, relative, "_V6_FIX7_Encrypted")
                    result = V5_Encrypt.encrypt_image(source, target, key)
                    success.append((relative, target, result.get("encryption_time", 0.0)))
                else:
                    if Path(source).suffix.lower() != ".png":
                        skipped.append((relative, "Not a PNG encrypted container"))
                    else:
                        target = self._safe_output_path(output_folder, relative, "_Decrypted")
                        result = V5_Decrypt.decrypt_image(source, target, key)
                        success.append((relative, target, result.get("decryption_time", 0.0)))
            except Exception as exc:
                message = str(exc)
                if operation == "decrypt" and (
                    "not a supported ASQBioCrypto encrypted image" in message
                    or "Unsupported encrypted-image" in message
                ):
                    skipped.append((relative, "Not a supported ASQBioCrypto V4/V5/V5.1 container"))
                else:
                    failed.append((relative, message))

            self.progress.configure(value=index)
            self.progress_label.configure(
                text=f"{index} / {len(files)} processed | {len(success)} successful | "
                     f"{len(failed)} failed | {len(skipped)} skipped"
            )
            self.status_var.set(f"Processing {index}/{len(files)}: {relative}")
            self.root.update_idletasks()

        elapsed = perf_counter() - total_started
        summary = (
            f"Batch {operation} completed.\n\nDiscovered: {len(files)}\n"
            f"Successful: {len(success)}\nFailed: {len(failed)}\n"
            f"Skipped: {len(skipped)}\nTotal time: {elapsed:.3f} s\n\n"
            f"Output folder:\n{os.path.abspath(output_folder)}"
        )
        self.status_var.set(
            f"Batch {operation} finished: {len(success)} successful, "
            f"{len(failed)} failed, {len(skipped)} skipped."
        )
        if failed:
            messagebox.showwarning(title + " completed with errors", summary)
        else:
            messagebox.showinfo(title + " completed", summary)

    def encrypt_all_images(self):
        source = filedialog.askdirectory(
            title="Select root folder containing original images",
            initialdir=str(DEFAULT_INPUT_DIR if DEFAULT_INPUT_DIR.is_dir() else PROJECT_ROOT)
        )
        if not source:
            return
        destination = filedialog.askdirectory(
            title="Select destination for V6 encrypted images",
            initialdir=str(DEFAULT_ENCRYPTED_DIR if DEFAULT_ENCRYPTED_DIR.is_dir() else PROJECT_ROOT)
        )
        if destination:
            self._run_batch("V6 batch encryption", source, destination, "encrypt")

    def decrypt_all_images(self):
        source = filedialog.askdirectory(
            title="Select folder containing encrypted V4/V5/V5.1 PNG images",
            initialdir=str(DEFAULT_ENCRYPTED_DIR if DEFAULT_ENCRYPTED_DIR.is_dir() else PROJECT_ROOT)
        )
        if not source:
            return
        destination = filedialog.askdirectory(
            title="Select destination for recovered images",
            initialdir=str(DEFAULT_DECRYPTED_DIR if DEFAULT_DECRYPTED_DIR.is_dir() else PROJECT_ROOT)
        )
        if destination:
            self._run_batch("V4/V5/V5.1 batch decryption", source, destination, "decrypt")


def main():
    root = tk.Tk()
    ImageEncryptionApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
