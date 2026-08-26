############################################################
# ASQBioCrypto2026
# Main GUI
#
# Dynamic DNA Diffusion
# 8-bit Packed DNA Cipher Image
############################################################

import tkinter as tk
from tkinter import filedialog, messagebox

from PIL import Image, ImageTk

import os
import shutil
import numpy as np

import EncryptClassBio
import DecryptClassBio


class ImageEncryptionApp:

    def __init__(
            self,
            root
    ):

        self.root = root

        self.root.title(
            "ASQBioCrypto2026"
        )

        self.root.configure(
            bg="white"
        )

        # ==================================================
        # WINDOW
        # ==================================================

        window_width = 700
        window_height = 500

        screen_width = (
            self.root.winfo_screenwidth()
        )

        screen_height = (
            self.root.winfo_screenheight()
        )

        x = int(
            (
                screen_width
                - window_width
            )
            / 2
        )

        y = int(
            (
                screen_height
                - window_height
            )
            / 2
        )

        self.root.geometry(

            f"{window_width}x"
            f"{window_height}+"
            f"{x}+{y}"

        )

        self.root.resizable(
            False,
            False
        )

        # ==================================================
        # ICON
        # ==================================================

        try:

            self.root.iconbitmap(
                "icon.ico"
            )

        except:

            pass

        # ==================================================
        # MAIN FRAME
        # ==================================================

        main_frame = tk.Frame(

            root,

            bg="white"

        )

        main_frame.pack(

            fill=tk.BOTH,

            expand=True

        )

        # ==================================================
        # CENTER FRAME
        # ==================================================

        center_frame = tk.Frame(

            main_frame,

            bg="white"

        )

        center_frame.pack(

            side=tk.LEFT,

            expand=True,

            fill=tk.BOTH

        )

        # ==================================================
        # LOGO
        # ==================================================

        try:

            logo_img = Image.open(
                "logo.png"
            )

            logo_img = logo_img.resize(

                (400, 300),

                Image.Resampling.LANCZOS

            )

            self.logo = ImageTk.PhotoImage(
                logo_img
            )

            tk.Label(

                center_frame,

                image=self.logo,

                bg="white"

            ).pack(

                expand=True

            )

        except Exception as e:

            print(
                "Logo load error:",
                e
            )

        # ==================================================
        # BUTTON FRAME
        # ==================================================

        btn_frame = tk.Frame(

            main_frame,

            bg="white"

        )

        btn_frame.pack(

            side=tk.RIGHT,

            padx=25

        )

        # ==================================================
        # BUTTON STYLE
        # ==================================================

        def styled_button(

                text,

                command,

                bg

        ):

            return tk.Button(

                btn_frame,

                text=text,

                command=command,

                width=20,

                height=2,

                bg=bg,

                fg="white",

                font=(

                    "Segoe UI",

                    10,

                    "bold"

                ),

                relief=tk.FLAT,

                cursor="hand2",

                activebackground=bg

            )

        # ==================================================
        # BUTTONS
        # ==================================================

        styled_button(

            "Browse Image",

            self.browse_image,

            "#5a5a5a"

        ).pack(
            pady=6
        )

        styled_button(

            "Encrypt Image",

            self.encrypt_image,

            "#2e7d32"

        ).pack(
            pady=6
        )

        styled_button(

            "Decrypt Image",

            self.decrypt_image,

            "#1565c0"

        ).pack(
            pady=6
        )

        styled_button(

            "Exit",

            root.quit,

            "#8e0000"

        ).pack(
            pady=20
        )

        # ==================================================
        # FOOTER
        # ==================================================

        footer = tk.Label(

            root,

            text=(

                "ASQBioCrypto for DNA-Driven Encryption\n"

                "Dynamic DNA Diffusion\n"

                "Version 3.0\n"

                "(c) 2025–2026\n"

                "Multimedia University\n"

                "Selangor, Malaysia."

            ),

            font=(

                "Segoe UI",

                8

            ),

            justify=tk.LEFT,

            bg="white"

        )

        footer.pack(

            side=tk.BOTTOM,

            anchor="w",

            padx=10,

            pady=5

        )

        # ==================================================
        # PATH VARIABLES
        # ==================================================

        self.original_image_path = None

        self.encrypted_path = None

        self.decrypted_path = None

        # ==================================================
        # PREPARE FOLDERS
        # ==================================================

        self.prepare_folders()


    ########################################################
    # PREPARE FOLDERS
    ########################################################

    def prepare_folders(self):

        folders = [

            "imagetoencrypt",

            "encryptedimages",

            "decodedimages",

            "imagetodecode"

        ]

        for folder in folders:

            os.makedirs(

                folder,

                exist_ok=True

            )

            for f in os.listdir(folder):

                full_path = os.path.join(

                    folder,

                    f

                )

                if os.path.isfile(
                        full_path
                ):

                    try:

                        os.remove(
                            full_path
                        )

                    except:

                        pass


    ########################################################
    # BROWSE IMAGE
    ########################################################

    def browse_image(self):

        path = filedialog.askopenfilename(

            title=
            "Select Original Image",

            filetypes=[

                (

                    "Images",

                    "*.png;*.jpg;*.jpeg;*.bmp"

                )

            ]

        )

        if not path:

            return

        # ==================================================
        # Clean folders
        # ==================================================

        self.prepare_folders()

        # ==================================================
        # Copy original
        # ==================================================

        dst = os.path.join(

            "imagetoencrypt",

            os.path.basename(path)

        )

        shutil.copy2(

            path,

            dst

        )

        self.original_image_path = dst

        # ==================================================
        # Show original
        # ==================================================

        self.show_image_window(

            dst,

            "Original Image"

        )

        print(
            "\nOriginal image selected:"
        )

        print(
            self.original_image_path
        )


    ########################################################
    # ENCRYPT IMAGE
    ########################################################

    def encrypt_image(self):

        if not self.original_image_path:

            messagebox.showerror(

                "Encryption Error",

                "Please select an image first."

            )

            return

        # ==================================================
        # SELECT OUTPUT
        # ==================================================

        save_path = (

            filedialog.asksaveasfilename(

                title=
                "Save Encrypted Image",

                defaultextension=".png",

                filetypes=[

                    (

                        "PNG Image",

                        "*.png"

                    )

                ],

                initialfile=
                "Encrypted_imageASQ.png"

            )

        )

        if not save_path:

            return

        try:

            print(
                "\n=========================================="
            )

            print(
                "START ENCRYPTION"
            )

            print(
                "=========================================="
            )

            # ==================================================
            # STEP 1:
            # IMAGE FINGERPRINT
            # ==================================================

            img = Image.open(

                self.original_image_path

            ).convert("RGB")

            img.load()

            img_array = np.asarray(

                img,

                dtype=np.uint8

            )

            image_fingerprint = (

                EncryptClassBio
                .generate_image_fingerprint(

                    img_array

                )

            )

            print(
                "\nImage fingerprint:"
            )

            print(
                image_fingerprint
            )

            # ==================================================
            # STEP 2:
            # IMAGE -> BINARY
            # ==================================================

            EncryptClassBio.encrypt_images(

                "imagetoencrypt",

                intermediate_save=False

            )

            # ==================================================
            # STEP 3:
            # FIND BINARY FILE
            # ==================================================

            binary_files = [

                file

                for file in os.listdir(

                    "encryptedimages"

                )

                if file.endswith(
                    "_encrypted.txt"
                )

            ]

            if not binary_files:

                raise FileNotFoundError(

                    "Binary encrypted file "
                    "was not created."

                )

            binary_file = (
                binary_files[0]
            )

            binary_path = os.path.join(

                "encryptedimages",

                binary_file

            )

            print(
                "\nBinary file:"
            )

            print(
                binary_path
            )

            # ==================================================
            # STEP 4:
            # READ BINARY
            # ==================================================

            binary_data = (

                EncryptClassBio
                .read_txt_file(

                    binary_path

                )

            )

            if not binary_data:

                raise ValueError(
                    "Binary data is empty."
                )

            # ==================================================
            # STEP 5:
            # BINARY -> G1
            # ==================================================

            g1 = (

                EncryptClassBio
                .divide_bits_to_array(

                    binary_data,

                    3

                )

            )

            # ==================================================
            # STEP 6:
            # G1 -> G2
            # ==================================================

            g2 = (

                EncryptClassBio
                .add_zero_to_left(

                    g1

                )

            )

            # ==================================================
            # STEP 7:
            # G2 -> DNA
            # ==================================================

            nuclides, prime = (

                EncryptClassBio
                .convert_to_dna_base(

                    g2

                )

            )

            EncryptClassBio.save_text(

                "".join(
                    nuclides
                ),

                "Step4_nuclides.txt"

            )

            EncryptClassBio.save_text(

                "".join(

                    map(

                        str,

                        prime

                    )

                ),

                "Step4_Prime.txt"

            )

            # ==================================================
            # STEP 8:
            # PRIME -> PRIME EQUIVALENT
            # ==================================================

            prime_eq = (

                EncryptClassBio
                .convert_to_Prime_equivalent(

                    prime

                )

            )

            EncryptClassBio.save_text(

                prime_eq,

                "Step5_Prime_Equivalent.txt"

            )

            # ==================================================
            # STEP 9:
            # CREATE DNA CHAIN
            # ==================================================

            dna_chain = (

                EncryptClassBio
                .merge_with_U(

                    "Step5_Prime_Equivalent.txt",

                    "Step4_nuclides.txt",

                    "Step6_DNA_Chain.txt"

                )

            )

            print(
                "\nDNA chain length:"
            )

            print(
                len(dna_chain)
            )

            # ==================================================
            # STEP 10:
            # DYNAMIC DNA DIFFUSION
            # ==================================================

            print(
                "\nGenerating dynamic DNA keystream..."
            )

            print(
                "Secret Key + Image Fingerprint"
            )

            print(
                "        ↓"
            )

            print(
                "SHA-256"
            )

            print(
                "        ↓"
            )

            print(
                "Logistic Chaotic Map"
            )

            print(
                "        ↓"
            )

            print(
                "DNA Keystream"
            )

            print(
                "        ↓"
            )

            print(
                "DNA XOR"
            )

            print(
                "        ↓"
            )

            print(
                "2-bit DNA Packing"
            )

            print(
                "        ↓"
            )

            print(
                "8-bit Cipher Image"
            )

            # ==================================================
            # STEP 11:
            # CREATE 8-BIT CIPHER IMAGE
            # ==================================================

            encrypted_image = (

                EncryptClassBio
                .convert_text_to_grayscale_image(

                    input_file=
                    "Step6_DNA_Chain.txt",

                    output_image=
                    save_path,

                    image_fingerprint=
                    image_fingerprint

                )

            )

            # ==================================================
            # CHECK RESULT
            # ==================================================

            if encrypted_image is None:

                raise RuntimeError(

                    "Encryption function returned "
                    "no image."

                )

            if not os.path.exists(
                    save_path
            ):

                raise RuntimeError(

                    "Encryption completed but "
                    "the encrypted image was "
                    "not created."

                )

            # ==================================================
            # CHECK METADATA
            # ==================================================

            info_path = (
                save_path
                + ".info"
            )

            if not os.path.exists(
                    info_path
            ):

                raise RuntimeError(

                    "Encrypted image was created "
                    "but its metadata file was not created."

                )

            # ==================================================
            # SUCCESS
            # ==================================================

            self.encrypted_path = (
                save_path
            )

            print(
                "\n=========================================="
            )

            print(
                "ENCRYPTION SUCCESSFUL"
            )

            print(
                "=========================================="
            )

            print(
                f"Encrypted image : "
                f"{save_path}"
            )

            print(
                f"Metadata        : "
                f"{info_path}"
            )

            print(
                "Representation  : "
                "8-bit packed DNA"
            )

            print(
                "==========================================\n"
            )

            messagebox.showinfo(

                "Encryption Successful",

                "Image encryption completed successfully.\n\n"

                "Dynamic DNA diffusion was applied.\n"

                "8-bit packed DNA representation "
                "was successfully created."

            )

            self.show_image_window(

                save_path,

                "Encrypted Image"

            )

        except Exception as e:

            print(
                "\nEncryption error:"
            )

            print(
                str(e)
            )

            messagebox.showerror(

                "Encryption Error",

                "Encryption failed:\n\n"
                + str(e)

            )


    ########################################################
    # DECRYPT IMAGE
    ########################################################

    def decrypt_image(self):

        enc_path = (

            filedialog.askopenfilename(

                title=
                "Select Encrypted Image",

                filetypes=[

                    (

                        "PNG Image",

                        "*.png"

                    )

                ]

            )

        )

        if not enc_path:

            return

        # ==================================================
        # METADATA
        # ==================================================

        info_path = (
            enc_path
            + ".info"
        )

        if not os.path.exists(
                info_path
        ):

            messagebox.showerror(

                "Decryption Error",

                "The metadata file was not found:\n\n"

                + info_path

                + "\n\n"

                "Dynamic DNA decryption requires "
                "the metadata file."

            )

            return

        # ==================================================
        # OUTPUT
        # ==================================================

        save_path = (

            filedialog.asksaveasfilename(

                title=
                "Save Decrypted Image",

                defaultextension=".png",

                filetypes=[

                    (

                        "PNG Image",

                        "*.png"

                    )

                ],

                initialfile=
                "final_output_decoded.png"

            )

        )

        if not save_path:

            return

        try:

            print(
                "\n=========================================="
            )

            print(
                "START DECRYPTION"
            )

            print(
                "=========================================="
            )

            result = (

                DecryptClassBio
                .decrypt_image(

                    enc_path,

                    save_path=
                    save_path

                )

            )

            # ==================================================
            # CHECK RESULT
            # ==================================================

            if result is False:

                raise RuntimeError(

                    "Decryption function "
                    "reported failure."

                )

            if not os.path.exists(
                    save_path
            ):

                raise RuntimeError(

                    "Decryption completed but "
                    "the decrypted image "
                    "was not created."

                )

            # ==================================================
            # SUCCESS
            # ==================================================

            self.decrypted_path = (
                save_path
            )

            messagebox.showinfo(

                "Decryption Successful",

                "Image decryption completed successfully."

            )

            self.show_image_window(

                save_path,

                "Decrypted Image"

            )

        except Exception as e:

            print(
                "\nDecryption error:"
            )

            print(
                str(e)
            )

            messagebox.showerror(

                "Decryption Error",

                "Decryption failed:\n\n"
                + str(e)

            )


    ########################################################
    # SHOW IMAGE
    ########################################################

    def show_image_window(

            self,

            image_path,

            title

    ):

        try:

            win = tk.Toplevel(
                self.root
            )

            win.title(
                title
            )

            win.geometry(
                "450x450"
            )

            win.configure(
                bg="white"
            )

            img = Image.open(
                image_path
            )

            img.thumbnail(
                (400, 380)
            )

            photo = ImageTk.PhotoImage(
                img
            )

            lbl = tk.Label(

                win,

                image=photo,

                bg="white"

            )

            lbl.image = photo

            lbl.pack(
                expand=True
            )

            tk.Button(

                win,

                text="Close",

                command=
                win.destroy,

                bg="#444444",

                fg="white",

                relief=tk.FLAT,

                width=15

            ).pack(
                pady=10
            )

        except Exception as e:

            messagebox.showerror(

                "Image Error",

                str(e)

            )


############################################################
# MAIN
############################################################

if __name__ == "__main__":

    root = tk.Tk()

    app = ImageEncryptionApp(
        root
    )

    root.mainloop()