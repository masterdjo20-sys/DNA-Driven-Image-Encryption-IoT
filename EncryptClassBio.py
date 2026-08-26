############################################################
# ASQBioCrypto2026
# EncryptClassBio.py
# Ahmad Salman Ahmad AlQudah
# Dynamic DNA Diffusion - Encryption
#
# Secret Key
#      +
# Image Fingerprint
#      ↓
# SHA-256
#      ↓
# Logistic Chaotic Map
#      ↓
# Dynamic DNA Keystream
#      ↓
# DNA XOR
#      ↓
# 2-bit DNA Encoding
#      ↓
# 8-bit Packed Representation
#      ↓
# Lossless PNG Cipher Image
############################################################

import os
import hashlib
from datetime import datetime


import numpy as np
from PIL import Image


# ============================================================
# SECRET KEY
# ============================================================

SECRET_KEY = "ASQBioCrypto_2026_Secure_Key"
# For # Key Sensitivity
#SECRET_KEY = "ASQBioCrypto_2026_Secure_KeY"


# ============================================================
# TIME DECORATOR
# ============================================================

def time_decorator(func):

    def wrapper(*args, **kwargs):

        start_time = datetime.now()

        result = func(*args, **kwargs)

        elapsed = datetime.now() - start_time

        print(
            str(elapsed).split(":")[2]
            + " "
            + func.__name__
        )

        return result

    return wrapper


##############################################################
# IMAGE CONVERSION
##############################################################

@time_decorator
def encrypt_images(
        input_image_path,
        intermediate_save=False
):

    all_input_images = os.listdir(
        input_image_path
    )

    print("Start encrypting all")

    for input_image in all_input_images:

        print(
            f"{input_image} encrypting started"
        )

        image_path = os.path.join(
            input_image_path,
            input_image
        )

        # --------------------------------------------------
        # Open image
        # --------------------------------------------------

        img = Image.open(
            image_path
        ).convert("RGB")

        img.load()

        img_array = np.asarray(
            img,
            dtype=np.uint8
        )

        # --------------------------------------------------
        # Optional intermediate save
        # --------------------------------------------------

        if intermediate_save:

            save_intermediate(
                input_image,
                img_array
            )

        # --------------------------------------------------
        # Image fingerprint
        # --------------------------------------------------

        image_fingerprint = generate_image_fingerprint(
            img_array
        )

        # --------------------------------------------------
        # Save fingerprint
        # --------------------------------------------------

        save_image_fingerprint(
            image_fingerprint,
            input_image
        )

        # --------------------------------------------------
        # Original conversion
        # --------------------------------------------------

        img_numbers = text_array_wrapper(
            gen_str(img_array),
            img_array.shape[1]
        )

        # --------------------------------------------------
        # Decimal representation -> Binary
        # --------------------------------------------------

        binary_data = convert_to_binary(
            img_numbers
        )

        # --------------------------------------------------
        # Save binary representation
        # --------------------------------------------------

        save_str_as_txt(
            binary_data,
            input_image
        )


# ============================================================
# IMAGE FINGERPRINT
# ============================================================

def generate_image_fingerprint(
        img_array
):

    """
    Generate deterministic image-dependent value
    using SHA-256.
    """

    image_bytes = img_array.tobytes()

    fingerprint = hashlib.sha256(
        image_bytes
    ).hexdigest()

    return fingerprint


# ============================================================
# SAVE IMAGE FINGERPRINT
# ============================================================

def save_image_fingerprint(
        fingerprint,
        image_name,
        path="encryptedimages"
):

    os.makedirs(
        path,
        exist_ok=True
    )

    name = os.path.splitext(
        image_name
    )[0]

    fingerprint_file = os.path.join(
        path,
        name + "_fingerprint.txt"
    )

    with open(
            fingerprint_file,
            "w",
            encoding="utf-8"
    ) as f:

        f.write(
            fingerprint
        )


# ============================================================
# READ IMAGE FINGERPRINT
# ============================================================

def read_image_fingerprint(
        image_name,
        path="encryptedimages"
):

    name = os.path.splitext(
        os.path.basename(image_name)
    )[0]

    fingerprint_file = os.path.join(
        path,
        name + "_fingerprint.txt"
    )

    if not os.path.exists(
            fingerprint_file
    ):

        raise FileNotFoundError(
            "Image fingerprint file not found."
        )

    with open(
            fingerprint_file,
            "r",
            encoding="utf-8"
    ) as f:

        return f.read().strip()


##############################################################
# BINARY CONVERSION
##############################################################

@time_decorator
def convert_to_binary(
        input_string
):

    binary_string_array = [

        format(
            int(i),
            "04b"
        )

        for i in input_string

    ]

    binary_string = "".join(
        binary_string_array
    )

    return binary_string


@time_decorator
def gen_str(
        input_array
):

    input_array = np.reshape(
        input_array,
        newshape=(-1)
    )

    img_str = ""

    for i in input_array:

        item_str = str(i)

        while len(item_str) < 3:

            item_str = "0" + item_str

        img_str += item_str

    return img_str


@time_decorator
def text_array_wrapper(
        input_array,
        width
):

    width_str = str(width)

    while len(width_str) < 5:

        width_str = "0" + width_str

    img_str = (
        width_str
        + input_array
    )

    return img_str


@time_decorator
def save_str_as_txt(
        str_data,
        name,
        postfix="_encrypted",
        format=".txt",
        path="encryptedimages"
):

    os.makedirs(
        path,
        exist_ok=True
    )

    name = name.split(".")[0]

    output_file = os.path.join(
        path,
        name + postfix + format
    )

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as img_file:

        img_file.write(
            str_data
        )


@time_decorator
def save_str_as_txt2(
        str_data,
        name,
        postfix="_encrypted",
        format=".txt",
        path="imagetodecode"
):

    os.makedirs(
        path,
        exist_ok=True
    )

    name = name.split(".")[0]

    output_file = os.path.join(
        path,
        name + postfix + format
    )

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as img_file:

        img_file.write(
            str_data
        )


def save_intermediate(
        name,
        img_array,
        path="intermediate_arrays"
):

    os.makedirs(
        path,
        exist_ok=True
    )

    img_str = img_array.astype(str)

    img_2d = np.array(
        [
            [
                " ".join(pixel)
                for pixel in row
            ]
            for row in img_str
        ]
    )

    np.savetxt(
        f'{path}/{name.split(".")[0]}_pixels_2d_array.txt',
        img_2d,
        fmt="%-10s",
        delimiter="|"
    )


##############################################################
# BINARY -> G1
##############################################################

def divide_bits_to_array(
        binary_data,
        group_size=3
):

    remainder = (
        len(binary_data)
        % group_size
    )

    if remainder > 0:

        binary_data = (
            '0'
            * (group_size - remainder)
            + binary_data
        )

    array_g1 = [

        binary_data[i:i + group_size]

        for i in range(
            0,
            len(binary_data),
            group_size
        )

    ]

    return array_g1


# ============================================================
# G1 -> G2
# ============================================================

def add_zero_to_left(
        array_g1
):

    return [
        "0" + element
        for element in array_g1
    ]


# ============================================================
# G2 -> DNA
# ============================================================

def convert_to_dna_base(
        array_g2
):

    dna_base_table = {

        "0101": ("A", 0),
        "0100": ("C", 0),
        "0001": ("G", 0),
        "0000": ("T", 0),

        "0111": ("A", 1),
        "0110": ("C", 1),
        "0011": ("G", 1),
        "0010": ("T", 1)

    }

    nuclides = [

        dna_base_table[element][0]

        for element in array_g2

    ]

    Prime = [

        dna_base_table[element][1]

        for element in array_g2

    ]

    return nuclides, Prime


# ============================================================
# PRIME -> DNA
# ============================================================

def Prime_equivalent_to_string(
        Prime_equivalent
):

    Prime_equivalent_table = {

        0: "A",
        1: "C",
        2: "G",
        3: "T"

    }

    return Prime_equivalent_table[
        Prime_equivalent
    ]


# ============================================================
# PRIME EQUIVALENT
# ============================================================

def convert_to_Prime_equivalent(
        Prime
):

    Prime_equivalent = []

    for i in range(
            0,
            len(Prime),
            2
    ):

        if i + 1 < len(Prime):

            Prime_equivalent.append(

                Prime_equivalent_to_string(

                    (Prime[i] << 1)
                    | Prime[i + 1]

                )

            )

        else:

            Prime_equivalent.append(

                Prime_equivalent_to_string(
                    Prime[i] << 1
                )

            )

    return "".join(
        Prime_equivalent
    )


##############################################################
# DNA CHAIN
##############################################################

def save_text(
        output_text,
        output_file
):

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as output:

        output.write(
            output_text
        )


# ============================================================
# MERGE DNA
# ============================================================

def merge_with_U(
        Prime_equivalent_file,
        nuclides_file,
        output_file="DNAChain.txt"
):

    with open(
            Prime_equivalent_file,
            "r",
            encoding="utf-8"
    ) as Prime_file:

        Prime_equivalent = (
            Prime_file.read().strip()
        )

    with open(
            nuclides_file,
            "r",
            encoding="utf-8"
    ) as nuclides_file:

        nuclides = (
            nuclides_file.read().strip()
        )

    dna_chain = (
        f"{Prime_equivalent}"
        f"U"
        f"{nuclides}"
    )

    dna_chain = dna_chain.replace(
        " ",
        ""
    )

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as output:

        output.write(
            dna_chain
        )

    return dna_chain


# ============================================================
# READ TXT
# ============================================================

def read_txt_file(
        file_path
):

    try:

        with open(
                file_path,
                "r",
                encoding="utf-8"
        ) as file:

            return file.read()

    except FileNotFoundError:

        print(
            f"File {file_path} not found."
        )

        return None

    except Exception as e:

        print(
            f"Error reading file: {e}"
        )

        return None


##############################################################
# DYNAMIC DNA KEYSTREAM
##############################################################

def generate_dynamic_dna_keystream(
        secret_key,
        image_fingerprint,
        length
):

    """
    Dynamic DNA keystream:

        Secret Key
             +
        Image Fingerprint
             ↓
          SHA-256
             ↓
       Logistic Map
             ↓
        DNA Keystream
    """

    if length <= 0:

        return ""

    seed_material = (
        secret_key
        + ":"
        + image_fingerprint
    )

    digest = hashlib.sha256(
        seed_material.encode("utf-8")
    ).digest()

    x_seed = int.from_bytes(
        digest[:8],
        byteorder="big"
    )

    x = (
        x_seed
        / float(2 ** 64)
    )

    if x <= 0:

        x = 0.123456789

    if x >= 1:

        x = 0.987654321

    r = 3.999999

    # --------------------------------------------------
    # Burn-in
    # --------------------------------------------------

    for _ in range(100):

        x = r * x * (1 - x)

        if x <= 0 or x >= 1:

            x = 0.123456789

    # --------------------------------------------------
    # Chaotic sequence
    # --------------------------------------------------

    chaotic_values = []

    for _ in range(length):

        x = r * x * (1 - x)

        chaotic_values.append(
            x
        )

    # --------------------------------------------------
    # Chaotic values -> DNA
    # --------------------------------------------------

    dna_alphabet = [
        "A",
        "T",
        "C",
        "G"
    ]

    dna_keystream = []

    for value in chaotic_values:

        index = int(
            value * 4
        )

        if index >= 4:

            index = 3

        dna_keystream.append(
            dna_alphabet[index]
        )

    return "".join(
        dna_keystream
    )


##############################################################
# DYNAMIC DNA XOR
##############################################################

def xor_dna_with_dynamic_key(
        dna_sequence,
        secret_key,
        image_fingerprint
):

    base_map = {

        "A": 0,
        "T": 1,
        "C": 2,
        "G": 3

    }

    inv_base_map = {

        0: "A",
        1: "T",
        2: "C",
        3: "G"

    }

    # --------------------------------------------------
    # Count DNA bases only
    # U does not consume a key
    # --------------------------------------------------

    dna_base_count = sum(

        1

        for base in dna_sequence

        if base in base_map

    )

    # --------------------------------------------------
    # Generate key
    # --------------------------------------------------

    dna_key = generate_dynamic_dna_keystream(

        secret_key,

        image_fingerprint,

        dna_base_count

    )

    xor_result = []

    key_index = 0

    # --------------------------------------------------
    # XOR
    # --------------------------------------------------

    for base in dna_sequence:

        if base == "U":

            xor_result.append("U")

            continue

        if base not in base_map:

            raise ValueError(
                f"Invalid DNA base found: {base}"
            )

        if key_index >= len(dna_key):

            raise ValueError(
                "Dynamic DNA keystream is shorter "
                "than the DNA sequence."
            )

        base_val = base_map[base]

        key_val = base_map[
            dna_key[key_index]
        ]

        xor_val = (
            base_val ^ key_val
        )

        xor_result.append(
            inv_base_map[xor_val]
        )

        key_index += 1

    return "".join(
        xor_result
    )


##############################################################
# DNA -> 8-BIT PACKED CIPHER IMAGE
##############################################################

def convert_text_to_grayscale_image(

        input_file="Step6_DNA_Chain.txt",

        output_image=
        "DNA_Sequence_Grayscale_Image.png",

        secret_key=SECRET_KEY,

        image_fingerprint=None

):

    """
    Final representation:

        DNA Chain
            ↓
        Dynamic DNA XOR
            ↓
        Remove U
            ↓
        Optional DNA padding
            ↓
        A=00
        T=01
        C=10
        G=11
            ↓
        4 DNA bases = 1 byte
            ↓
        8-bit grayscale image
            ↓
        PNG
    """

    try:

        # ==================================================
        # STEP 1: READ DNA
        # ==================================================

        if not os.path.exists(input_file):

            raise FileNotFoundError(
                f"DNA input file not found:\n{input_file}"
            )

        with open(
                input_file,
                "r",
                encoding="utf-8"
        ) as f:

            dna_sequence = f.read().strip()

        if not dna_sequence:

            raise ValueError(
                "DNA sequence is empty."
            )

        print(
            f"Original DNA length: "
            f"{len(dna_sequence)}"
        )

        # ==================================================
        # STEP 2: FINGERPRINT
        # ==================================================

        if image_fingerprint is None:

            raise ValueError(
                "Image fingerprint is required."
            )

        if len(image_fingerprint) != 64:

            raise ValueError(
                "Invalid SHA-256 fingerprint."
            )

        # ==================================================
        # STEP 3: VALIDATE ORIGINAL DNA
        # ==================================================

        invalid_chars = (
            set(dna_sequence)
            - set("ATCGU")
        )

        if invalid_chars:

            raise ValueError(
                "Invalid characters found in DNA: "
                f"{invalid_chars}"
            )

        if dna_sequence.count("U") != 1:

            raise ValueError(
                "DNA sequence must contain exactly "
                "one U separator."
            )

        # ==================================================
        # STEP 4: DYNAMIC DNA DIFFUSION
        # ==================================================

        print(
            "Applying dynamic DNA diffusion..."
        )

        dna_sequence = xor_dna_with_dynamic_key(

            dna_sequence,

            secret_key,

            image_fingerprint

        )

        # ==================================================
        # STEP 5: FIND U
        # ==================================================

        u_positions = [

            i

            for i, c in enumerate(dna_sequence)

            if c == "U"

        ]

        if len(u_positions) != 1:

            raise ValueError(
                "Encrypted DNA must contain exactly "
                "one U separator."
            )

        u_position = u_positions[0]

        # ==================================================
        # STEP 6: REMOVE U
        # ==================================================

        dna_without_u = dna_sequence.replace(
            "U",
            ""
        )

        # ==================================================
        # STEP 7: VALIDATE DNA
        # ==================================================

        invalid_bases = (
            set(dna_without_u)
            - set("ATCG")
        )

        if invalid_bases:

            raise ValueError(
                "Invalid DNA bases after diffusion: "
                f"{invalid_bases}"
            )

        # ==================================================
        # STEP 8:
        # ADD DNA REPRESENTATION PADDING
        #
        # 4 DNA bases = 8 bits = 1 byte
        #
        # Padding is NOT part of the encrypted DNA.
        # It is only representation padding.
        # ==================================================

        remainder = (
            len(dna_without_u) % 4
        )

        if remainder == 0:

            dna_padding = 0

        else:

            dna_padding = (
                4 - remainder
            )

            dna_without_u += (
                "A"
                * dna_padding
            )

        print(
            f"DNA representation padding: "
            f"{dna_padding}"
        )

        # ==================================================
        # STEP 9: DNA -> 2-BIT
        # ==================================================

        dna_to_bits = {

            "A": "00",

            "T": "01",

            "C": "10",

            "G": "11"

        }

        bit_string = "".join(

            dna_to_bits[base]

            for base in dna_without_u

        )

        # ==================================================
        # STEP 10: CHECK 8-BIT
        # ==================================================

        if len(bit_string) % 8 != 0:

            raise ValueError(

                "Packed binary length is not divisible "
                "by 8.\n"

                f"Length: {len(bit_string)}"

            )

        # ==================================================
        # STEP 11: PACK INTO BYTES
        # ==================================================

        data = bytes(

            int(

                bit_string[i:i + 8],

                2

            )

            for i in range(

                0,

                len(bit_string),

                8

            )

        )

        total_bytes = len(data)

        if total_bytes == 0:

            raise ValueError(
                "No packed data available."
            )

        # ==================================================
        # STEP 12: IMAGE DIMENSIONS
        # ==================================================

        width = int(

            np.ceil(

                np.sqrt(
                    total_bytes
                )

            )

        )

        height = int(

            np.ceil(

                total_bytes / width

            )

        )

        # ==================================================
        # STEP 13: IMAGE PADDING
        # ==================================================

        image_padding = (
            width * height
            - total_bytes
        )

        if image_padding > 0:

            data += (
                b"\x00"
                * image_padding
            )

        # ==================================================
        # STEP 14: NUMPY ARRAY
        # ==================================================

        image_array = np.frombuffer(

            data,

            dtype=np.uint8

        ).reshape(

            height,

            width

        )

        # ==================================================
        # STEP 15: CREATE IMAGE
        # ==================================================

        image = Image.fromarray(

            image_array,

            mode="L"

        )

        # ==================================================
        # STEP 16: OUTPUT DIRECTORY
        # ==================================================

        output_directory = os.path.dirname(

            os.path.abspath(
                output_image
            )

        )

        os.makedirs(
            output_directory,
            exist_ok=True
        )

        # ==================================================
        # STEP 17: SAVE PNG
        # ==================================================

        image.save(

            output_image,

            format="PNG"

        )

        # ==================================================
        # STEP 18: VERIFY IMAGE
        # ==================================================

        if not os.path.exists(
                output_image
        ):

            raise RuntimeError(
                "Cipher image was not created."
            )

        if os.path.getsize(
                output_image
        ) <= 0:

            raise RuntimeError(
                "Cipher image file is empty."
            )

        # ==================================================
        # STEP 19: METADATA
        # ==================================================

        info_file = (
            output_image
            + ".info"
        )

        original_dna_length_without_u = (
            len(dna_without_u)
            - dna_padding
        )

        with open(
                info_file,
                "w",
                encoding="utf-8"
        ) as f:

            f.write(
                f"width={width}\n"
            )

            f.write(
                f"height={height}\n"
            )

            f.write(
                f"dna_length={len(dna_sequence)}\n"
            )

            f.write(
                f"dna_length_without_u="
                f"{original_dna_length_without_u}\n"
            )

            f.write(
                f"dna_padding={dna_padding}\n"
            )

            f.write(
                f"packed_bytes={total_bytes}\n"
            )

            f.write(
                f"image_padding={image_padding}\n"
            )

            f.write(
                f"u_position={u_position}\n"
            )

            f.write(
                f"fingerprint="
                f"{image_fingerprint}\n"
            )

            f.write(
                "encoding=2-bit DNA packing\n"
            )

            f.write(
                "mapping=A:00,T:01,C:10,G:11\n"
            )

            f.write(
                "format=8-bit grayscale PNG\n"
            )

        # ==================================================
        # DISPLAY
        # ==================================================

        print(
            "\n=========================================="
        )

        print(
            "DYNAMIC DNA DIFFUSION"
        )

        print(
            "=========================================="
        )

        print(
            f"DNA length             : "
            f"{len(dna_sequence)}"
        )

        print(
            f"DNA without U          : "
            f"{original_dna_length_without_u}"
        )

        print(
            f"DNA representation pad : "
            f"{dna_padding}"
        )

        print(
            f"Packed bytes            : "
            f"{total_bytes}"
        )

        print(
            f"Image padding           : "
            f"{image_padding}"
        )

        print(
            f"Image width             : "
            f"{width}"
        )

        print(
            f"Image height            : "
            f"{height}"
        )

        print(
            f"U position              : "
            f"{u_position}"
        )

        print(
            f"Fingerprint             : "
            f"{image_fingerprint}"
        )

        print(
            f"Cipher image            : "
            f"{output_image}"
        )

        print(
            f"Cipher file size        : "
            f"{os.path.getsize(output_image)} bytes"
        )

        print(
            "Key type                : Dynamic"
        )

        print(
            "Key generation          : "
            "SHA-256 + Logistic Map"
        )

        print(
            "Representation          : "
            "8-bit packed DNA"
        )

        print(
            "Encoding                : "
            "A=00 T=01 C=10 G=11"
        )

        print(
            "Format                  : "
            "PNG (Lossless)"
        )

        print(
            "==========================================\n"
        )

        return image

    except Exception as e:

        print(
            "\n=========================================="
        )

        print(
            "ERROR IN CIPHER IMAGE CREATION"
        )

        print(
            "=========================================="
        )

        print(
            f"Error type    : "
            f"{type(e).__name__}"
        )

        print(
            f"Error message : "
            f"{e}"
        )

        print(
            "==========================================\n"
        )

        # Important:
        # Do not hide the real error.

        raise
