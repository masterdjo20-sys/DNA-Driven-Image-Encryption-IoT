############################################################
# DecryptClassBio.py
# ASQBioCrypto2026
# Ahmad Salman Ahmad AlQudah
# Dynamic DNA Diffusion Decryption
#
# Compatible with EncryptClassBio.py
#
# 8-bit Packed DNA Cipher Image
############################################################

from PIL import Image
import os
import shutil
import numpy as np
import hashlib
from datetime import datetime
from tkinter import filedialog, Tk


# ============================================================
# SECRET KEY
# ============================================================

SECRET_KEY = "ASQBioCrypto_2026_Secure_Key"


# ============================================================
# TIME DECORATOR
# ============================================================

def time_decorator(func):

    def wrapper(*args, **kwargs):

        start_time = datetime.now()

        try:

            result = func(*args, **kwargs)

            print(
                f"{func.__name__} finished in "
                f"{datetime.now() - start_time}"
            )

            return result

        except Exception as e:

            print(
                f"Error occurred in "
                f"{func.__name__}: {e}"
            )

            raise

    return wrapper


# ============================================================
# READ METADATA
# ============================================================

def read_image_metadata(info_file):

    if not os.path.exists(
            info_file
    ):

        raise FileNotFoundError(

            "Image information file not found:\n"
            f"{info_file}"

        )

    metadata = {}

    with open(
            info_file,
            "r",
            encoding="utf-8"
    ) as f:

        for line in f:

            line = line.strip()

            if not line:
                continue

            if "=" not in line:
                continue

            key, value = line.split(
                "=",
                1
            )

            metadata[
                key.strip()
            ] = value.strip()

    return metadata


##############################################################
# DYNAMIC DNA KEYSTREAM
##############################################################

def generate_dynamic_dna_keystream(
        secret_key,
        image_fingerprint,
        length
):

    if length <= 0:

        return ""

    # ==================================================
    # Same seed construction
    # ==================================================

    seed_material = (
        secret_key
        + ":"
        + image_fingerprint
    )

    # ==================================================
    # SHA-256
    # ==================================================

    digest = hashlib.sha256(
        seed_material.encode("utf-8")
    ).digest()

    # ==================================================
    # Initial value
    # ==================================================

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

    # ==================================================
    # Logistic parameter
    # ==================================================

    r = 3.999999

    # ==================================================
    # Burn-in
    # ==================================================

    for _ in range(100):

        x = r * x * (1 - x)

        if x <= 0 or x >= 1:

            x = 0.123456789

    # ==================================================
    # Chaotic sequence
    # ==================================================

    chaotic_values = []

    for _ in range(length):

        x = r * x * (1 - x)

        chaotic_values.append(
            x
        )

    # ==================================================
    # Chaotic -> DNA
    # ==================================================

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
# REVERSE DNA XOR
##############################################################

def xor_dna_with_dynamic_key_reverse(
        dna_sequence,
        dna_keystream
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

    result = []

    key_index = 0

    # ==================================================
    # Reverse XOR
    # ==================================================

    for base in dna_sequence:

        # ------------------------------------------------
        # U separator is not encrypted
        # ------------------------------------------------

        if base == "U":

            result.append("U")

            continue

        # ------------------------------------------------
        # Validate
        # ------------------------------------------------

        if base not in base_map:

            raise ValueError(

                f"Invalid DNA base found: "
                f"{base}"

            )

        if key_index >= len(
                dna_keystream
        ):

            raise ValueError(

                "Dynamic DNA keystream is shorter "
                "than the DNA sequence."

            )

        base_value = base_map[
            base
        ]

        key_value = base_map[
            dna_keystream[key_index]
        ]

        # ------------------------------------------------
        # XOR
        # ------------------------------------------------

        xor_value = (
            base_value
            ^ key_value
        )

        result.append(
            inv_base_map[xor_value]
        )

        key_index += 1

    return "".join(result)


##############################################################
# CIPHER IMAGE -> ORIGINAL DNA
##############################################################

@time_decorator
def convert_grayscale_image_to_text(

        input_image,

        output_text,

        secret_key=SECRET_KEY

):

    # ==================================================
    # STEP 1: CHECK IMAGE
    # ==================================================

    if not os.path.exists(
            input_image
    ):

        raise FileNotFoundError(

            "Encrypted image not found:\n"
            f"{input_image}"

        )

    # ==================================================
    # STEP 2: OPEN IMAGE
    # ==================================================

    img = Image.open(
        input_image
    )

    img = img.convert("L")

    # ==================================================
    # STEP 3: METADATA
    # ==================================================

    info_file = (
        input_image
        + ".info"
    )

    metadata = read_image_metadata(
        info_file
    )

    # ==================================================
    # STEP 4: READ REQUIRED METADATA
    # ==================================================

    try:

        width = int(
            metadata["width"]
        )

        height = int(
            metadata["height"]
        )

        dna_length = int(
            metadata["dna_length"]
        )

        dna_length_without_u = int(
            metadata[
                "dna_length_without_u"
            ]
        )

        dna_padding = int(
            metadata.get(
                "dna_padding",
                0
            )
        )

        packed_bytes = int(
            metadata["packed_bytes"]
        )

        image_padding = int(
            metadata.get(
                "image_padding",
                metadata.get(
                    "padding",
                    0
                )
            )
        )

        u_position = int(
            metadata["u_position"]
        )

    except KeyError as e:

        raise ValueError(

            "Required metadata is missing: "
            f"{e}"

        )

    # ==================================================
    # STEP 5: FINGERPRINT
    # ==================================================

    image_fingerprint = metadata.get(
        "fingerprint"
    )

    if not image_fingerprint:

        raise ValueError(

            "Image fingerprint is missing "
            "from the .info file."

        )

    if len(image_fingerprint) != 64:

        raise ValueError(
            "Invalid SHA-256 fingerprint."
        )

    # ==================================================
    # STEP 6: DIMENSIONS
    # ==================================================

    if img.size != (
            width,
            height
    ):

        raise ValueError(

            "Image dimensions do not match metadata.\n"

            f"Expected: {(width, height)}\n"

            f"Found: {img.size}"

        )

    # ==================================================
    # STEP 7: IMAGE -> BYTES
    # ==================================================

    image_array = np.asarray(
        img,
        dtype=np.uint8
    )

    data = (
        image_array
        .flatten()
        .tobytes()
    )

    # ==================================================
    # STEP 8: VERIFY IMAGE SIZE
    # ==================================================

    expected_size = (
        width * height
    )

    if len(data) != expected_size:

        raise ValueError(

            "Recovered image byte count does not "
            "match metadata."

        )

    # ==================================================
    # STEP 9: VERIFY PACKED SIZE
    # ==================================================

    if packed_bytes > len(data):

        raise ValueError(

            "Packed DNA byte count is larger "
            "than available cipher data."

        )

    # ==================================================
    # STEP 10: REMOVE IMAGE PADDING
    # ==================================================

    packed_data = data[
        :packed_bytes
    ]

    # ==================================================
    # STEP 11: BYTES -> DNA
    # ==================================================

    bit_to_dna = {

        "00": "A",

        "01": "T",

        "10": "C",

        "11": "G"

    }

    dna_without_u_padded = []

    for byte_value in packed_data:

        bits = format(
            byte_value,
            "08b"
        )

        for i in range(
                0,
                8,
                2
        ):

            two_bits = bits[
                i:i + 2
            ]

            dna_without_u_padded.append(

                bit_to_dna[
                    two_bits
                ]

            )

    dna_without_u_padded = "".join(
        dna_without_u_padded
    )

    # ==================================================
    # STEP 12: REMOVE DNA REPRESENTATION PADDING
    #
    # This padding was added ONLY to make:
    #
    # 4 DNA bases = 1 byte
    #
    # It must be removed BEFORE DNA XOR.
    # ==================================================

    if dna_padding < 0:

        raise ValueError(
            "Invalid DNA padding value."
        )

    if dna_padding > len(
            dna_without_u_padded
    ):

        raise ValueError(
            "DNA padding exceeds recovered DNA length."
        )

    if dna_padding > 0:

        dna_without_u = (
            dna_without_u_padded[
                :-dna_padding
            ]
        )

    else:

        dna_without_u = (
            dna_without_u_padded
        )

    # ==================================================
    # STEP 13: VALIDATE DNA LENGTH
    # ==================================================

    if len(dna_without_u) != (
            dna_length_without_u
    ):

        raise ValueError(

            "Recovered DNA length does not "
            "match metadata.\n"

            f"Expected: "
            f"{dna_length_without_u}\n"

            f"Recovered: "
            f"{len(dna_without_u)}"

        )

    # ==================================================
    # STEP 14: RESTORE U
    # ==================================================

    if (
        u_position < 0
        or
        u_position > len(dna_without_u)
    ):

        raise ValueError(

            "Invalid U separator position."

        )

    cipher_dna = (

        dna_without_u[
            :u_position
        ]

        + "U"

        + dna_without_u[
            u_position:
        ]

    )

    # ==================================================
    # STEP 15: VALIDATE CIPHER DNA
    # ==================================================

    invalid_characters = (

        set(cipher_dna)
        - set("ATCGU")

    )

    if invalid_characters:

        raise ValueError(

            "Recovered cipher DNA contains "
            "invalid characters: "
            f"{invalid_characters}"

        )

    if len(cipher_dna) != dna_length:

        raise ValueError(

            "Recovered DNA length does not "
            "match metadata.\n"

            f"Expected: {dna_length}\n"

            f"Recovered: {len(cipher_dna)}"

        )

    # ==================================================
    # STEP 16: COUNT DNA BASES
    # ==================================================

    dna_base_count = sum(

        1

        for c in cipher_dna

        if c in "ATCG"

    )

    print(
        "\n=========================================="
    )

    print(
        "8-BIT CIPHER IMAGE DECODING"
    )

    print(
        "=========================================="
    )

    print(
        f"Image dimensions      : "
        f"{width} x {height}"
    )

    print(
        f"Packed bytes          : "
        f"{packed_bytes}"
    )

    print(
        f"Image padding         : "
        f"{image_padding}"
    )

    print(
        f"DNA padding           : "
        f"{dna_padding}"
    )

    print(
        f"Recovered DNA         : "
        f"{len(cipher_dna)}"
    )

    print(
        f"DNA bases             : "
        f"{dna_base_count}"
    )

    print(
        f"U position            : "
        f"{u_position}"
    )

    # ==================================================
    # STEP 17: GENERATE SAME KEYSTREAM
    # ==================================================

    dynamic_keystream = (

        generate_dynamic_dna_keystream(

            secret_key,

            image_fingerprint,

            dna_base_count

        )

    )

    print(
        f"Keystream length      : "
        f"{len(dynamic_keystream)}"
    )

    # ==================================================
    # STEP 18: REVERSE XOR
    # ==================================================

    original_dna = (

        xor_dna_with_dynamic_key_reverse(

            cipher_dna,

            dynamic_keystream

        )

    )

    # ==================================================
    # STEP 19: VALIDATE ORIGINAL DNA
    # ==================================================

    if original_dna.count("U") != 1:

        raise ValueError(

            "Recovered DNA sequence does not "
            "contain exactly one U separator."

        )

    # ==================================================
    # STEP 20: SAVE ORIGINAL DNA
    # ==================================================

    output_directory = os.path.dirname(

        os.path.abspath(
            output_text
        )

    )

    os.makedirs(
        output_directory,
        exist_ok=True
    )

    with open(

            output_text,

            "w",

            encoding="utf-8"

    ) as f:

        f.write(
            original_dna
        )

    print(
        "Original DNA recovered successfully."
    )

    print(
        "==========================================\n"
    )

    return original_dna


##############################################################
# REVERSE DNA CHAIN
##############################################################

def reverse_dna_chain(
        dna_chain
):

    if dna_chain is None:

        raise ValueError(
            "DNA chain is None."
        )

    index_of_u = (
        dna_chain.find("U")
    )

    if index_of_u == -1:

        raise ValueError(
            "DNA separator U was not found."
        )

    cluster_equivalent = (
        dna_chain[:index_of_u]
    )

    nuclides = (
        dna_chain[index_of_u + 1:]
    )

    if not cluster_equivalent:

        raise ValueError(
            "Cluster equivalent is empty."
        )

    if not nuclides:

        raise ValueError(
            "Nuclides sequence is empty."
        )

    return (
        cluster_equivalent,
        nuclides
    )


##############################################################
# CLUSTER -> BINARY
##############################################################

def convert_cluster_equivalent_to_binary(
        cluster_equivalent
):

    table = {

        "A": "00",
        "C": "01",
        "G": "10",
        "T": "11"

    }

    result = []

    for base in cluster_equivalent:

        if base not in table:

            raise ValueError(
                f"Invalid cluster base: {base}"
            )

        result.append(
            table[base]
        )

    return "".join(result)


##############################################################
# READ FILE
##############################################################

def read_file(
        file_path
):

    with open(
            file_path,
            "r",
            encoding="utf-8"
    ) as f:

        return f.read().strip()


##############################################################
# DETERMINE G2
##############################################################

def determine_value(
        nuclide,
        cluster
):

    table = {

        "A": {
            "0": "0101",
            "1": "0111"
        },

        "C": {
            "0": "0100",
            "1": "0110"
        },

        "G": {
            "0": "0001",
            "1": "0011"
        },

        "T": {
            "0": "0000",
            "1": "0010"
        }

    }

    if nuclide not in table:

        raise ValueError(
            f"Invalid nuclide: {nuclide}"
        )

    if cluster not in table[nuclide]:

        raise ValueError(
            f"Invalid cluster bit: {cluster}"
        )

    return table[
        nuclide
    ][cluster]


##############################################################
# SAVE ARRAY
##############################################################

def save_array_to_file(
        array,
        output_file
):

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as f:

        f.write(
            " ".join(array)
        )


##############################################################
# REMOVE FIRST ZERO
##############################################################

def remove_one_zero_and_copy(
        array
):

    return [
        x[1:]
        for x in array
    ]


##############################################################
# SAVE WITHOUT SPACES
##############################################################

def save_array_to_file_without_spaces(
        array,
        output_file
):

    with open(
            output_file,
            "w",
            encoding="utf-8"
    ) as f:

        f.write(
            "".join(array)
        )


##############################################################
# REMOVE ONE ZERO
##############################################################

def remove_one_zero(
        file_path,
        output_file_path
):

    with open(
            file_path,
            "r",
            encoding="utf-8"
    ) as f:

        content = f.read()

    new_content = content.replace(
        "0",
        "",
        1
    )

    with open(
            output_file_path,
            "w",
            encoding="utf-8"
    ) as f:

        f.write(
            new_content
        )


##############################################################
# COPY FILE
##############################################################

def copy_text_file(
        source_file,
        destination_folder
):

    os.makedirs(
        destination_folder,
        exist_ok=True
    )

    shutil.copy(
        source_file,
        destination_folder
    )


##############################################################
# BINARY -> DECIMAL
##############################################################

@time_decorator
def convert_from_binary_to_decimal(
        binary_text
):

    remainder = (
        len(binary_text)
        % 4
    )

    if remainder > 0:

        binary_text += (
            "0"
            * (4 - remainder)
        )

    return "".join(

        str(

            int(

                binary_text[
                    i:i + 4
                ],

                2

            )

        )

        for i in range(
            0,
            len(binary_text),
            4
        )

    )


##############################################################
# DECIMAL -> RGB ARRAY
##############################################################

@time_decorator
def convert_to_array(
        img_text
):

    img_char_array = list(
        img_text
    )

    if len(img_char_array) < 5:

        raise ValueError(
            "Recovered image data is too short."
        )

    # ==================================================
    # Original width
    # ==================================================

    width_str = "".join(

        img_char_array.pop(0)

        for _ in range(5)

    )

    try:

        width = int(
            width_str
        )

    except ValueError:

        raise ValueError(

            "Invalid recovered image width: "
            f"{width_str}"

        )

    if width <= 0:

        raise ValueError(
            "Recovered image width is invalid."
        )

    # ==================================================
    # RGB triplets
    # ==================================================

    if len(img_char_array) % 3 != 0:

        raise ValueError(

            "Recovered decimal image data is not "
            "divisible into RGB triplets.\n\n"

            f"Recovered decimal digits: "
            f"{len(img_char_array)}\n"

            f"Remainder: "
            f"{len(img_char_array) % 3}\n"

            f"Recovered width: "
            f"{width}\n\n"

            "This usually indicates that the recovered "
            "DNA/binary sequence is corrupted."

        )

    img_array = np.array(

        img_char_array,

        dtype=str

    ).reshape(

        -1,
        3

    )

    img_array = np.array(

        [

            int(
                "".join(pixel)
            )

            for pixel in img_array

        ],

        dtype=np.uint8

    )

    # ==================================================
    # RGB image
    # ==================================================

    if len(img_array) % width != 0:

        raise ValueError(

            "Recovered RGB data does not "
            "match the original width."

        )

    img_array = img_array.reshape(

        -1,

        width,

        3

    )

    return img_array


##############################################################
# SAVE IMAGE
##############################################################

@time_decorator
def save_image(
        img_array,
        save_path
):

    image = Image.fromarray(
        img_array,
        mode="RGB"
    )

    image.save(
        save_path,
        format="PNG"
    )

    return True


##############################################################
# DECODE IMAGES
##############################################################

@time_decorator
def decode_images(
        encrypted_image_folder,
        save_path
):

    all_files = os.listdir(
        encrypted_image_folder
    )

    text_files = [

        f

        for f in all_files

        if f.endswith(".txt")

    ]

    if not text_files:

        raise FileNotFoundError(

            "No TXT file found in imagetodecode."

        )

    preferred_file = (
        "Reversed_Step1_BinaryBefore_Image_2.txt"
    )

    if preferred_file in text_files:

        selected_file = preferred_file

    else:

        selected_file = text_files[-1]

    full_path = os.path.join(

        encrypted_image_folder,

        selected_file

    )

    print(
        f"Decoding file: {selected_file}"
    )

    with open(
            full_path,
            "r",
            encoding="utf-8"
    ) as f:

        binary_text = (
            f.read().strip()
        )

    if not binary_text:

        raise ValueError(
            "Recovered binary image data is empty."
        )

    decimal_text = (

        convert_from_binary_to_decimal(

            binary_text

        )

    )

    img_array = (

        convert_to_array(

            decimal_text

        )

    )

    save_image(

        img_array,

        save_path

    )

    return True


##############################################################
# MAIN DECRYPTION
##############################################################

def decrypt_image(

        encrypted_image_path=None,

        save_path=None

):

    root = Tk()

    root.withdraw()

    try:

        # ==================================================
        # Select encrypted image
        # ==================================================

        if encrypted_image_path is None:

            encrypted_image_path = (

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

            if not encrypted_image_path:

                return False

        # ==================================================
        # Select output
        # ==================================================

        if save_path is None:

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

                    ]

                )

            )

            if not save_path:

                return False

        # ==================================================
        # STEP 1:
        # Cipher Image -> Original DNA
        # ==================================================

        text_data = (

            convert_grayscale_image_to_text(

                encrypted_image_path,

                "Reversed_Step6_DNA_Chain.txt",

                SECRET_KEY

            )

        )

        if text_data is None:

            raise RuntimeError(
                "Failed to recover DNA sequence."
            )

        # ==================================================
        # STEP 2:
        # DNA -> Cluster + Nuclides
        # ==================================================

        cluster, nuclides = (

            reverse_dna_chain(
                text_data
            )

        )

        with open(
                "Reversed_Step5_Prime_Equivalent.txt",
                "w",
                encoding="utf-8"
        ) as f:

            f.write(
                cluster
            )

        with open(
                "Reversed_Step4_nuclides.txt",
                "w",
                encoding="utf-8"
        ) as f:

            f.write(
                nuclides
            )

        # ==================================================
        # STEP 3:
        # Cluster -> Binary
        # ==================================================

        cluster_binary = (

            convert_cluster_equivalent_to_binary(

                cluster

            )

        )

        # ==================================================
        # Prime pair reconstruction correction
        # ==================================================

        if len(cluster_binary) < len(nuclides):

            raise ValueError(

                "Cluster binary is shorter than "
                "the nuclides sequence.\n"

                f"Cluster binary: "
                f"{len(cluster_binary)}\n"

                f"Nuclides: "
                f"{len(nuclides)}"

            )

        if len(cluster_binary) > len(nuclides):

            difference = (

                len(cluster_binary)
                - len(nuclides)

            )

            if difference != 1:

                raise ValueError(

                    "Unexpected cluster/nuclide "
                    "length difference.\n"

                    f"Cluster binary: "
                    f"{len(cluster_binary)}\n"

                    f"Nuclides: "
                    f"{len(nuclides)}"

                )

            print(

                "INFO: Removing one extra final "
                "cluster bit."

            )

            cluster_binary = (

                cluster_binary[
                    :len(nuclides)
                ]

            )

        # ==================================================
        # Save corrected cluster binary
        # ==================================================

        with open(
                "Reversed_Step4_Prime.txt",
                "w",
                encoding="utf-8"
        ) as f:

            f.write(
                cluster_binary
            )

        print(
            "\nDNA reconstruction lengths:"
        )

        print(
            f"Cluster DNA    : {len(cluster)}"
        )

        print(
            f"Cluster binary : {len(cluster_binary)}"
        )

        print(
            f"Nuclides       : {len(nuclides)}"
        )

        # ==================================================
        # STEP 4:
        # DNA -> G2
        # ==================================================

        RArray_G2 = [

            determine_value(

                nuclide,

                cluster_bit

            )

            for nuclide, cluster_bit

            in zip(

                nuclides,

                cluster_binary

            )

        ]

        save_array_to_file(

            RArray_G2,

            "Reversed_Step3_Array_G2.txt"

        )

        # ==================================================
        # STEP 5:
        # G2 -> G1
        # ==================================================

        RArray_G1 = (

            remove_one_zero_and_copy(

                RArray_G2

            )

        )

        save_array_to_file(

            RArray_G1,

            "Reversed_Step2_Array_G1.txt"

        )

        # ==================================================
        # STEP 6:
        # G1 -> Binary
        # ==================================================

        save_array_to_file_without_spaces(

            RArray_G1,

            "Reversed_Step1_BinaryBefore_Image.txt"

        )

        # ==================================================
        # STEP 7:
        # Remove single padding bit
        # ==================================================

        binary_before_padding = read_file(

            "Reversed_Step1_BinaryBefore_Image.txt"

        )

        if not binary_before_padding:

            raise ValueError(
                "Recovered binary data is empty."
            )

        print(
            "\nBinary reconstruction:"
        )

        print(
            f"Before padding removal : "
            f"{len(binary_before_padding)} bits"
        )

        # The original pipeline adds one leading zero
        # because the original binary length is always
        # remainder 2 modulo 3.

        if binary_before_padding[0] != "0":

            raise ValueError(

                "Expected a leading padding bit '0', "
                "but recovered binary data does not "
                "start with 0."

            )

        binary_original = (

            binary_before_padding[1:]

        )

        print(

            f"After padding removal  : "
            f"{len(binary_original)} bits"

        )

        if len(binary_original) % 4 != 0:

            raise ValueError(

                "Recovered binary length is not divisible "
                "by 4 after padding removal.\n"

                f"Length: {len(binary_original)}"

            )

        with open(

                "Reversed_Step1_BinaryBefore_Image_2.txt",

                "w",

                encoding="utf-8"

        ) as f:

            f.write(
                binary_original
            )

        # ==================================================
        # STEP 8:
        # Temporary folder
        # ==================================================

        destination_folder = (
            "imagetodecode"
        )

        os.makedirs(
            destination_folder,
            exist_ok=True
        )

        for file_name in os.listdir(

                destination_folder

        ):

            file_path = os.path.join(

                destination_folder,

                file_name

            )

            if os.path.isfile(
                    file_path
            ):

                try:

                    os.remove(
                        file_path
                    )

                except:

                    pass

        # ==================================================
        # STEP 9:
        # Copy binary
        # ==================================================

        copy_text_file(

            "Reversed_Step1_BinaryBefore_Image_2.txt",

            destination_folder

        )

        # ==================================================
        # STEP 10:
        # Binary -> RGB
        # ==================================================

        decode_images(

            destination_folder,

            save_path

        )

        # ==================================================
        # STEP 11:
        # Verify output
        # ==================================================

        if not os.path.exists(
                save_path
        ):

            raise RuntimeError(

                "Decrypted image was not created."

            )

        # ==================================================
        # SUCCESS
        # ==================================================

        print(
            "\n=========================================="
        )

        print(
            "DECRYPTION COMPLETED SUCCESSFULLY"
        )

        print(
            "=========================================="
        )

        print(
            f"Encrypted image : "
            f"{encrypted_image_path}"
        )

        print(
            f"Decrypted image : "
            f"{save_path}"
        )

        print(
            "Dynamic DNA diffusion reversed."
        )

        print(
            "Original RGB image reconstructed."
        )

        print(
            "==========================================\n"
        )

        return save_path

    finally:

        try:

            root.destroy()

        except:

            pass
