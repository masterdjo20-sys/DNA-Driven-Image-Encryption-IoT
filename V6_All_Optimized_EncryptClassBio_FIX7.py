#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASQBioCrypto2026 V6 all-in-one encryption engine.
Contains local V4 compatibility primitives and the V5.1 encryption pipeline.
No Original/ or Old/ directory is required.
"""
"""ASQBioCrypto2026_V4 - authenticated, single-grayscale-image encryption.

The original G1/G2, nuclide and Prime-equivalent DNA representation is retained.
A nonce-dependent, HKDF/HMAC-derived block DNA mapping is added. The mapped DNA
bytes are then protected using AES-256-CTR with encrypt-then-HMAC-SHA256.
All recovery information is stored in the grayscale PNG pixel stream itself.
No sidecar or intermediate files are created.
"""

import hashlib
import hmac
import json
import math
import os
import secrets
import struct
from time import perf_counter

import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SECRET_KEY = "ASQBioCrypto_2026_Secure_Key"  # Temporary experimental key only.
MAGIC = b"ASQDNA4\x00"
FORMAT_VERSION = 1
DNA_BLOCK_SIZE = 128
DNA_TO_VALUE = {"A": 0, "T": 1, "C": 2, "G": 3}
VALUE_TO_DNA = "ATCG"
#Prime Table
#The Prime Table used for cluster-indicator encoding
DNA_TO_BITS = {"A": "00", "T": "01", "C": "10", "G": "11"}
BITS_TO_DNA = {v: k for k, v in DNA_TO_BITS.items()}
#Cluster 0 and Cluster 1
#Visual representation of the proposed DNA mapping for Cluster 0
#Visual representation of the proposed DNA mapping for Cluster 1
G2_TO_DNA_PRIME = {
    "0101": ("A", 0), "0100": ("C", 0),
    "0001": ("G", 0), "0000": ("T", 0),
    "0111": ("A", 1), "0110": ("C", 1),
    "0011": ("G", 1), "0010": ("T", 1),
}
PRIME_TO_DNA = "ACGT"


def derive_subkeys(secret_key: str, nonce: bytes):
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = HKDF(
        algorithm=hashes.SHA256(), length=96, salt=nonce,
        info=b"ASQBioCrypto2026-V4-KeySchedule"
    ).derive(secret_key.encode("utf-8"))
    return material[:32], material[32:64], material[64:96]


def _block_permutation(dna_key: bytes, nonce: bytes, block_index: int):
    """Return a deterministic keyed permutation of A/T/C/G for one DNA block."""
    digest = hmac.new(
        dna_key, b"DNA-MAP-v1" + nonce + struct.pack(">Q", block_index), hashlib.sha256
    ).digest()
    # Sort by distinct digest bytes; stable index tie-break gives a permutation.
    order = sorted(range(4), key=lambda i: (digest[i], i))
    alphabet = b"ATCG"
    forward = bytes(alphabet[i] for i in order)
    inverse = bytearray(256)
    for src, dst in zip(alphabet, forward):
        inverse[dst] = src
    return bytes.maketrans(alphabet, forward), bytes(inverse)


def apply_key_dependent_dna_mapping(dna: bytes, dna_key: bytes, nonce: bytes, reverse=False) -> bytes:
    """Apply/invert a nonce- and key-dependent reversible DNA alphabet mapping."""
    if any(ch not in b"ATCG" for ch in dna):
        raise ValueError("DNA mapping input contains an invalid nucleotide.")
    out = bytearray(len(dna))
    for block_index, start in enumerate(range(0, len(dna), DNA_BLOCK_SIZE)):
        chunk = dna[start:start + DNA_BLOCK_SIZE]
        forward, inverse = _block_permutation(dna_key, nonce, block_index)
        out[start:start + len(chunk)] = chunk.translate(inverse if reverse else forward)
    return bytes(out)


def _aes_ctr(data: bytes, key: bytes, nonce: bytes) -> bytes:
    # AES-CTR uses a 128-bit initial counter. The nonce is unique per encryption.
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    return encryptor.update(data) + encryptor.finalize()


def _image_to_supported_mode(path: str):
    with Image.open(path) as source:
        source.load()
        if source.mode == "L":
            image = source.copy()
        elif source.mode == "RGB":
            image = source.copy()
        elif source.mode in ("1", "P", "LA", "RGBA", "CMYK", "YCbCr"):
            # Preserve the required grayscale case; other non-L images are normalized to RGB.
            image = source.convert("RGB")
        else:
            image = source.convert("RGB")
        return image


def _image_to_legacy_dna(image: Image.Image):
    """Reproduce the original width + three-decimal-digit + G1/G2/Prime DNA chain."""
    width, height = image.size
    if width > 99999:
        raise ValueError("Image width exceeds the legacy 5-digit width field.")
    raw = image.tobytes()
    mode = image.mode
    components = len(raw)
    decimal_text = f"{width:05d}" + "".join(f"{value:03d}" for value in raw)
    binary = "".join(f"{int(ch):04b}" for ch in decimal_text)
    bit_padding = (-len(binary)) % 3
    padded_binary = ("0" * bit_padding) + binary
    g1 = [padded_binary[i:i + 3] for i in range(0, len(padded_binary), 3)]
    g2 = ["0" + group for group in g1]
    nuclides = bytearray()
    prime_bits = []
    for group in g2:
        base, prime = G2_TO_DNA_PRIME[group]
        nuclides.extend(base.encode("ascii"))
        prime_bits.append(prime)
    prime_equivalent = bytearray()
    for i in range(0, len(prime_bits), 2):
        first = prime_bits[i]
        second = prime_bits[i + 1] if i + 1 < len(prime_bits) else 0
        prime_equivalent.extend(PRIME_TO_DNA[(first << 1) | second].encode("ascii"))
    u_position = len(prime_equivalent)
    chain = bytes(prime_equivalent) + b"U" + bytes(nuclides)
    return chain, {
        "width": width, "height": height, "mode": mode,
        "raw_length": len(raw), "component_count": components,
        "bit_padding": bit_padding, "u_position": u_position,
        "dna_length": len(chain),
        "original_sha256": hashlib.sha256(raw).hexdigest(),
    }


def _pack_dna(dna: bytes):
    padding = (-len(dna)) % 4
    padded = dna + (b"A" * padding)
    packed = bytearray()
    for i in range(0, len(padded), 4):
        value = 0
        for base in padded[i:i + 4].decode("ascii"):
            value = (value << 2) | DNA_TO_VALUE[base]
        packed.append(value)
    return bytes(packed), padding


def _make_envelope(header: dict, nonce: bytes, ciphertext: bytes, mac_key: bytes):
    # Fixed raster width makes the encrypted artifact a conventional 2-D grayscale image.
    # Padding length and raster dimensions are authenticated along with the ciphertext.
    raster_width = 1024
    header = dict(header)
    header["container_width"] = raster_width
    header["container_height"] = 1
    header["container_padding"] = 0
    for _ in range(5):
        header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(header_bytes) > 65535:
            raise ValueError("Internal header is unexpectedly large.")
        prefix_len = len(MAGIC) + 2 + len(header_bytes) + 16 + len(ciphertext)
        total_len = prefix_len + 32
        height = math.ceil(total_len / raster_width)
        padding = height * raster_width - total_len
        if header["container_height"] == height and header["container_padding"] == padding:
            break
        header["container_height"] = height
        header["container_padding"] = padding
    header_bytes = json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")
    prefix = MAGIC + struct.pack(">H", len(header_bytes)) + header_bytes + nonce + ciphertext
    padding_bytes = b"\x00" * int(header["container_padding"])
    tag = hmac.new(mac_key, prefix + padding_bytes, hashlib.sha256).digest()
    return prefix + tag + padding_bytes


def _envelope_to_grayscale_png(envelope: bytes, output_path: str):
    # The complete envelope, including authenticated padding, is carried by pixel values.
    width = 1024
    if len(envelope) % width:
        raise ValueError("Internal container length is not aligned to grayscale raster width.")
    height = len(envelope) // width
    arr = np.frombuffer(envelope, dtype=np.uint8).reshape((height, width))
    Image.fromarray(arr, mode="L").save(output_path, format="PNG", optimize=False)
    return width, height


# ============================================================
# PUBLIC ENCRYPTION FUNCTION
# ============================================================
def encrypt_image(input_path: str, output_path: str, secret_key: str = SECRET_KEY):
    """Encrypt one source image into one grayscale PNG containing all recovery data."""
    started = perf_counter()
    image = _image_to_supported_mode(input_path)
    dna_chain, metadata = _image_to_legacy_dna(image)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key, dna_key = derive_subkeys(secret_key, nonce)

    # Key-dependent DNA mapping: U is stored as authenticated position metadata.
    u_position = metadata["u_position"]
    dna_without_u = dna_chain[:u_position] + dna_chain[u_position + 1:]
    mapped_dna = apply_key_dependent_dna_mapping(dna_without_u, dna_key, nonce)
    packed_dna, dna_pack_padding = _pack_dna(mapped_dna)

    # AES-256-CTR provides confidentiality; HMAC-SHA-256 authenticates header + ciphertext.
    ciphertext = _aes_ctr(packed_dna, enc_key, nonce)
    header = {
        "version": FORMAT_VERSION,
        "cipher": "AES-256-CTR",
        "authentication": "HMAC-SHA-256",
        "key_derivation": "HKDF-SHA-256",
        "dna_mapping": "HMAC-derived block permutation",
        "dna_block_size": DNA_BLOCK_SIZE,
        "width": metadata["width"],
        "height": metadata["height"],
        "mode": metadata["mode"],
        "raw_length": metadata["raw_length"],
        "component_count": metadata["component_count"],
        "bit_padding": metadata["bit_padding"],
        "u_position": metadata["u_position"],
        "dna_length": metadata["dna_length"],
        "dna_pack_padding": dna_pack_padding,
        "ciphertext_length": len(ciphertext),
        "original_sha256": metadata["original_sha256"],
    }
    envelope = _make_envelope(header, nonce, ciphertext, mac_key)
    cipher_width, cipher_height = _envelope_to_grayscale_png(envelope, output_path)
    elapsed = perf_counter() - started
    return {
        "output_path": output_path,
        "cipher_width": cipher_width,
        "cipher_height": cipher_height,
        "original_mode": image.mode,
        "original_size": image.size,
        "ciphertext_bytes": len(ciphertext),
        "envelope_bytes": len(envelope),
        "encryption_time": elapsed,
        "dna_length": len(dna_chain),
    }


# Compatibility alias for earlier naming conventions.
encrypt_image_file = encrypt_image


# ================= V5.1 / V6 ENCRYPTION PIPELINE =================
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASQBioCrypto2026 V6 (V5.1 cryptographic format): DNA pipeline + keyed bidirectional diffusion +
AES-256-CBC + HMAC-SHA-256.

Version 3 adds reversible key-dependent bidirectional diffusion before AES-CBC.
The decryptor remains backward-compatible with V4 (v1) and V5 (v2) containers.
"""

import hashlib
import hmac
import secrets
from time import perf_counter

import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.padding import PKCS7


SECRET_KEY = SECRET_KEY
MAGIC = MAGIC                 # ASQDNA4 container marker retained for parser compatibility
FORMAT_VERSION = 3  # V5.1 container format retained for compatibility               # V5.1 envelope version
DNA_BLOCK_SIZE = DNA_BLOCK_SIZE
DNA_TO_VALUE = DNA_TO_VALUE

DNA_VALUE_LUT = np.full(256, 255, dtype=np.uint8)
for _symbol, _value in ((ord("A"), 0), (ord("T"), 1), (ord("C"), 2), (ord("G"), 3)):
    DNA_VALUE_LUT[_symbol] = _value

def derive_subkeys_v5(secret_key: str, nonce: bytes):
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = HKDF(
        algorithm=hashes.SHA256(), length=96, salt=nonce,
        info=b"ASQBioCrypto2026-V5-CBC-KeySchedule"
    ).derive(secret_key.encode("utf-8"))
    return material[:32], material[32:64], material[64:96]

def derive_subkeys_v51(secret_key: str, nonce: bytes):
    """Derive independent AES, HMAC, DNA-mapping and diffusion keys."""
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = HKDF(
        algorithm=hashes.SHA256(), length=128, salt=nonce,
        info=b"ASQBioCrypto2026-V5.1-Bidirectional-Diffusion-KeySchedule"
    ).derive(secret_key.encode("utf-8"))
    return (material[:32], material[32:64], material[64:96], material[96:128])


def _aes_ctr_keystream(key: bytes, nonce: bytes, length: int) -> np.ndarray:
    """Generate a pseudorandom byte stream using AES-CTR under a dedicated key."""
    if length == 0:
        return np.empty(0, dtype=np.uint8)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    stream = encryptor.update(bytes(length)) + encryptor.finalize()
    return np.frombuffer(stream, dtype=np.uint8)


def keyed_bidirectional_diffusion(data: bytes, forward_key: bytes,
                                  backward_key: bytes, nonce: bytes) -> bytes:
    """
    Reversible two-pass diffusion.

    Forward pass propagates a change to the right; backward pass propagates
    that changed state to the left. This is a diffusion layer, not a substitute
    for AES or authentication.
    """
    src = np.frombuffer(data, dtype=np.uint8)
    if src.size == 0:
        return data
    f_stream = _aes_ctr_keystream(forward_key, nonce, src.size)
    b_stream = _aes_ctr_keystream(backward_key, nonce, src.size)

    # uint8 cumulative sums intentionally wrap modulo 256.
    forward_input = (src + f_stream).astype(np.uint8)
    forward = np.cumsum(forward_input, dtype=np.uint8)

    backward_input = (forward + b_stream).astype(np.uint8)
    output = np.cumsum(backward_input[::-1], dtype=np.uint8)[::-1]
    return output.tobytes()


def keyed_bidirectional_diffusion_inverse(data: bytes, forward_key: bytes,
                                          backward_key: bytes, nonce: bytes) -> bytes:
    """Exact inverse of keyed_bidirectional_diffusion()."""
    src = np.frombuffer(data, dtype=np.uint8)
    if src.size == 0:
        return data
    f_stream = _aes_ctr_keystream(forward_key, nonce, src.size)
    b_stream = _aes_ctr_keystream(backward_key, nonce, src.size)

    # Undo the backward cumulative sum modulo 256.
    next_output = np.concatenate((src[1:], np.zeros(1, dtype=np.uint8)))
    forward = (src - next_output - b_stream).astype(np.uint8)

    # Undo the forward cumulative sum modulo 256.
    previous_forward = np.concatenate((np.zeros(1, dtype=np.uint8), forward[:-1]))
    original = (forward - previous_forward - f_stream).astype(np.uint8)
    return original.tobytes()


def _aes_cbc_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    padder = PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def _fix7_diffusion_keys(diffusion_key_material: bytes, nonce: bytes):
    """Derive independent FIX7 directional AES keys and IVs."""
    forward_key = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-forward-key", hashlib.sha256).digest()
    backward_key = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-backward-key", hashlib.sha256).digest()
    forward_iv = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-forward-iv" + nonce, hashlib.sha256).digest()[:16]
    backward_iv = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-backward-iv" + nonce, hashlib.sha256).digest()[:16]
    return forward_key, backward_key, forward_iv, backward_iv


def _cbc_encrypt_blocks(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(data) == 0 or len(data) % 16:
        raise ValueError("FIX7 diffusion input must be non-empty and block-aligned.")
    ctx = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return ctx.update(data) + ctx.finalize()


def _cbc_decrypt_blocks(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(data) == 0 or len(data) % 16:
        raise ValueError("FIX7 diffusion input must be non-empty and block-aligned.")
    ctx = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return ctx.update(data) + ctx.finalize()


def fix7_bidirectional_diffusion(data: bytes, diffusion_key_material: bytes, nonce: bytes):
    """
    Two-direction CBC avalanche transform.
    Returns (transformed_bytes, PKCS7_padding_length).
    This is a reversible diffusion layer; AES-CBC + HMAC remains the outer
    confidentiality/authentication construction.
    """
    padder = PKCS7(algorithms.AES.block_size).padder()
    padded = padder.update(data) + padder.finalize()
    fk, bk, fiv, biv = _fix7_diffusion_keys(diffusion_key_material, nonce)
    forward = _cbc_encrypt_blocks(padded, fk, fiv)
    blocks = [forward[i:i+16] for i in range(0, len(forward), 16)]
    reversed_stream = b"".join(reversed(blocks))
    backward_reversed = _cbc_encrypt_blocks(reversed_stream, bk, biv)
    out_blocks = [backward_reversed[i:i+16] for i in range(0, len(backward_reversed), 16)]
    return b"".join(reversed(out_blocks)), len(padded) - len(data)


def fix7_bidirectional_diffusion_inverse(data: bytes, diffusion_key_material: bytes, nonce: bytes, padding_length: int):
    """Exact inverse of fix7_bidirectional_diffusion()."""
    if padding_length < 1 or padding_length > 16:
        raise ValueError("Invalid FIX7 diffusion padding length.")
    if not data or len(data) % 16:
        raise ValueError("Invalid FIX7 diffusion data length.")
    fk, bk, fiv, biv = _fix7_diffusion_keys(diffusion_key_material, nonce)
    blocks = [data[i:i+16] for i in range(0, len(data), 16)]
    reversed_stream = b"".join(reversed(blocks))
    backward_plain_reversed = _cbc_decrypt_blocks(reversed_stream, bk, biv)
    forward_cipher = b"".join(reversed([
        backward_plain_reversed[i:i+16]
        for i in range(0, len(backward_plain_reversed), 16)
    ]))
    padded = _cbc_decrypt_blocks(forward_cipher, fk, fiv)
    if padding_length > len(padded):
        raise ValueError("FIX7 padding exceeds recovered data length.")
    pad = padded[-padding_length:]
    if pad != bytes([padding_length]) * padding_length:
        raise ValueError("FIX7 diffusion padding validation failed.")
    return padded[:-padding_length]

def optimized_image_to_legacy_dna(image: Image.Image):
    width, height = image.size
    if width > 99999:
        raise ValueError("Image width exceeds the legacy 5-digit width field.")
    raw = image.tobytes()
    raw_array = np.frombuffer(raw, dtype=np.uint8)
    width_digits = np.frombuffer(f"{width:05d}".encode("ascii"), dtype=np.uint8) - ord("0")
    decimal_digits = np.empty(raw_array.size * 3, dtype=np.uint8)
    decimal_digits[0::3] = raw_array // 100
    decimal_digits[1::3] = (raw_array // 10) % 10
    decimal_digits[2::3] = raw_array % 10
    all_digits = np.concatenate((width_digits, decimal_digits))
    digit_to_bits = np.array([[int(c) for c in f"{i:04b}"] for i in range(10)], dtype=np.uint8)
    binary_bits = digit_to_bits[all_digits].reshape(-1)
    bit_padding = (-int(binary_bits.size)) % 3
    if bit_padding:
        binary_bits = np.concatenate((np.zeros(bit_padding, dtype=np.uint8), binary_bits))
    groups = binary_bits.reshape(-1, 3)
    g1_values = (groups[:, 0] << 2) | (groups[:, 1] << 1) | groups[:, 2]
    nuclide_lut = np.frombuffer(b"TGTGCACA", dtype=np.uint8)
    prime_bit_lut = np.array([0, 0, 1, 1, 0, 0, 1, 1], dtype=np.uint8)
    nuclides = nuclide_lut[g1_values]
    prime_bits = prime_bit_lut[g1_values]
    if prime_bits.size % 2:
        prime_bits = np.concatenate((prime_bits, np.zeros(1, dtype=np.uint8)))
    prime_pairs = (prime_bits[0::2] << 1) | prime_bits[1::2]
    prime_equivalent = np.frombuffer(b"ACGT", dtype=np.uint8)[prime_pairs]
    u_position = int(prime_equivalent.size)
    chain = prime_equivalent.tobytes() + b"U" + nuclides.tobytes()
    return chain, {
        "width": width, "height": height, "mode": image.mode,
        "raw_length": len(raw), "component_count": len(raw),
        "bit_padding": bit_padding, "u_position": u_position,
        "dna_length": len(chain), "original_sha256": hashlib.sha256(raw).hexdigest(),
    }

def optimized_pack_dna(dna: bytes):
    arr = np.frombuffer(dna, dtype=np.uint8)
    padding = (-len(arr)) % 4
    if padding:
        arr = np.concatenate((arr, np.full(padding, ord("A"), dtype=np.uint8)))
    if arr.size == 0:
        return b"", padding
    values = DNA_VALUE_LUT[arr]
    if np.any(values == 255):
        raise ValueError("DNA packing input contains an invalid nucleotide.")
    groups = values.reshape(-1, 4).astype(np.uint16)
    packed = ((groups[:, 0] << 6) | (groups[:, 1] << 4) |
              (groups[:, 2] << 2) | groups[:, 3]).astype(np.uint8)
    return packed.tobytes(), padding

def encrypt_image(input_path: str, output_path: str, secret_key: str = SECRET_KEY):
    started = perf_counter()
    image = _image_to_supported_mode(input_path)
    dna_chain, metadata = optimized_image_to_legacy_dna(image)
    nonce = secrets.token_bytes(16)  # fresh random value; serves as CBC IV and HKDF salt
    enc_key, mac_key, dna_key, diffusion_key_material = derive_subkeys_v51(secret_key, nonce)
    forward_diffusion_key = diffusion_key_material[:16] + diffusion_key_material[16:32]
    backward_diffusion_key = hashlib.sha256(
        b"ASQBioCrypto2026-V5.1-backward" + diffusion_key_material
    ).digest()

    u_position = metadata["u_position"]
    dna_without_u = dna_chain[:u_position] + dna_chain[u_position + 1:]
    mapped_dna = apply_key_dependent_dna_mapping(dna_without_u, dna_key, nonce)
    packed_dna, dna_pack_padding = optimized_pack_dna(mapped_dna)
    diffused_data, diffusion_padding = fix7_bidirectional_diffusion(
        packed_dna, diffusion_key_material, nonce
    )
    ciphertext = _aes_cbc_encrypt(diffused_data, enc_key, nonce)

    header = {
        "version": FORMAT_VERSION,
        "format": "ASQBioCrypto2026-V5.1",
        "cipher": "AES-256-CBC",
        "authentication": "HMAC-SHA-256",
        "padding": "PKCS7",
        "key_derivation": "HKDF-SHA-256",
        "dna_mapping": "HMAC-derived block substitution",
        "dna_block_size": DNA_BLOCK_SIZE,
        "diffusion": "FIX7-two-direction-AES-CBC-avalanche-v1",
        "diffusion_padding": diffusion_padding,
        "diffusion_key_schedule": "HKDF-SHA-256-4-key-separation",
        "width": metadata["width"], "height": metadata["height"],
        "mode": metadata["mode"], "raw_length": metadata["raw_length"],
        "component_count": metadata["component_count"],
        "bit_padding": metadata["bit_padding"],
        "u_position": metadata["u_position"],
        "dna_length": metadata["dna_length"],
        "dna_pack_padding": dna_pack_padding,
        "ciphertext_length": len(ciphertext),
        "original_sha256": metadata["original_sha256"],
    }
    envelope = _make_envelope(header, nonce, ciphertext, mac_key)
    cipher_width, cipher_height = _envelope_to_grayscale_png(envelope, output_path)
    return {
        "output_path": output_path, "cipher_width": cipher_width,
        "cipher_height": cipher_height, "original_mode": image.mode,
        "original_size": image.size, "ciphertext_bytes": len(ciphertext),
        "envelope_bytes": len(envelope), "encryption_time": perf_counter() - started,
        "dna_length": len(dna_chain), "implementation": "FIX7 Two-Direction AES-CBC Diffusion + AES-256-CBC",
    }

encrypt_image_file = encrypt_image

if __name__ == "__main__":
    print("V5 encryption module. Launch the V5 GUI or call encrypt_image().")
