#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASQBioCrypto2026 V6 all-in-one backward-compatible decryption engine.
Supports V4, V5 and V5.1 encrypted PNG containers. Requires only the paired
V6_All_Optimized_EncryptClassBio.py module in the same folder.
"""
import json
import struct
from PIL import Image
import V6_All_Optimized_EncryptClassBio_FIX7 as _v4_enc
import json
import struct
from PIL import Image
import V6_All_Optimized_EncryptClassBio_FIX7 as _v4_enc

def _read_envelope_from_grayscale_png(path: str):
    with Image.open(path) as im:
        if im.format != "PNG" or im.mode != "L":
            raise ValueError("Encrypted container must be a grayscale (L) PNG image.")
        im.load()
        actual_raster_size = im.size
        data = im.tobytes()
    if len(data) < len(_v4_enc.MAGIC) + 2 + 16 + 32:
        raise ValueError("Encrypted image is too small or damaged.")
    if data[:len(_v4_enc.MAGIC)] != _v4_enc.MAGIC:
        raise ValueError("This PNG is not a supported ASQBioCrypto encrypted image.")
    offset = len(_v4_enc.MAGIC)
    header_len = struct.unpack(">H", data[offset:offset + 2])[0]
    offset += 2
    header_end = offset + header_len
    if header_end + 16 + 32 > len(data):
        raise ValueError("Invalid encrypted-image header length.")
    try:
        header = json.loads(data[offset:header_end].decode("utf-8"))
    except Exception as exc:
        raise ValueError("Encrypted-image header is invalid.") from exc
    nonce = data[header_end:header_end + 16]
    cipher_start = header_end + 16
    cipher_len = int(header.get("ciphertext_length", -1))
    if cipher_len < 0:
        raise ValueError("Ciphertext length is missing from the internal header.")
    cipher_end = cipher_start + cipher_len
    tag_end = cipher_end + 32
    padding_len = int(header.get("container_padding", -1))
    expected_width = int(header.get("container_width", -1))
    expected_height = int(header.get("container_height", -1))
    if padding_len < 0 or expected_width <= 0 or expected_height <= 0:
        raise ValueError("Invalid grayscale-container dimensions or padding.")
    if tag_end + padding_len != len(data):
        raise ValueError("Encrypted image length does not match its internal container description.")
    if expected_width * expected_height != len(data) or actual_raster_size != (expected_width, expected_height):
        raise ValueError("Encrypted PNG raster dimensions do not match its authenticated container header.")
    ciphertext = data[cipher_start:cipher_end]
    tag = data[cipher_end:tag_end]
    authenticated_data = data[:cipher_end] + data[tag_end:]
    return header, nonce, ciphertext, tag, authenticated_data


#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ASQBioCrypto2026 V5.1 decryption with backward V4/V5 compatibility.

Authenticates the complete envelope before decrypting. Supports V4 AES-CTR,
V5 AES-CBC and V5.1 AES-CBC with keyed bidirectional diffusion.
"""

import hashlib
import hmac
from time import perf_counter

import numpy as np
from PIL import Image
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.padding import PKCS7

import V6_All_Optimized_EncryptClassBio_FIX7 as _v4_enc

SECRET_KEY = _v4_enc.SECRET_KEY
MAGIC = _v4_enc.MAGIC
DNA_BLOCK_SIZE = _v4_enc.DNA_BLOCK_SIZE

PAIR_TO_G1 = {
    (ord("A"), 0): "101", (ord("C"), 0): "100",
    (ord("G"), 0): "001", (ord("T"), 0): "000",
    (ord("A"), 1): "111", (ord("C"), 1): "110",
    (ord("G"), 1): "011", (ord("T"), 1): "010",
}

def _derive_v4_subkeys(secret_key: str, nonce: bytes):
    return _v4_enc.derive_subkeys(secret_key, nonce)

def _derive_v5_subkeys(secret_key: str, nonce: bytes):
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = HKDF(
        algorithm=hashes.SHA256(), length=96, salt=nonce,
        info=b"ASQBioCrypto2026-V5-CBC-KeySchedule"
    ).derive(secret_key.encode("utf-8"))
    return material[:32], material[32:64], material[64:96]

def _derive_v51_subkeys(secret_key: str, nonce: bytes):
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = HKDF(
        algorithm=hashes.SHA256(), length=128, salt=nonce,
        info=b"ASQBioCrypto2026-V5.1-Bidirectional-Diffusion-KeySchedule"
    ).derive(secret_key.encode("utf-8"))
    return material[:32], material[32:64], material[64:96], material[96:128]


def _aes_ctr_keystream(key: bytes, nonce: bytes, length: int) -> np.ndarray:
    if length == 0:
        return np.empty(0, dtype=np.uint8)
    encryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).encryptor()
    stream = encryptor.update(bytes(length)) + encryptor.finalize()
    return np.frombuffer(stream, dtype=np.uint8)


def _inverse_v51_diffusion(data: bytes, diffusion_material: bytes,
                           nonce: bytes) -> bytes:
    src = np.frombuffer(data, dtype=np.uint8)
    if src.size == 0:
        return data
    forward_key = diffusion_material
    backward_key = hashlib.sha256(
        b"ASQBioCrypto2026-V5.1-backward" + diffusion_material
    ).digest()
    f_stream = _aes_ctr_keystream(forward_key, nonce, src.size)
    b_stream = _aes_ctr_keystream(backward_key, nonce, src.size)

    next_output = np.concatenate((src[1:], np.zeros(1, dtype=np.uint8)))
    forward = (src - next_output - b_stream).astype(np.uint8)
    previous_forward = np.concatenate((np.zeros(1, dtype=np.uint8), forward[:-1]))
    original = (forward - previous_forward - f_stream).astype(np.uint8)
    return original.tobytes()


def _fix7_diffusion_keys(diffusion_key_material: bytes, nonce: bytes):
    forward_key = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-forward-key", hashlib.sha256).digest()
    backward_key = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-backward-key", hashlib.sha256).digest()
    forward_iv = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-forward-iv" + nonce, hashlib.sha256).digest()[:16]
    backward_iv = hmac.new(diffusion_key_material, b"ASQBioCrypto2026-FIX7-backward-iv" + nonce, hashlib.sha256).digest()[:16]
    return forward_key, backward_key, forward_iv, backward_iv


def _fix7_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if not data or len(data) % 16:
        raise ValueError("Invalid FIX7 diffusion ciphertext length.")
    ctx = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    return ctx.update(data) + ctx.finalize()


def _inverse_fix7_diffusion(data: bytes, diffusion_material: bytes, nonce: bytes,
                            padding_length: int) -> bytes:
    if padding_length < 1 or padding_length > 16:
        raise ValueError("Invalid FIX7 diffusion padding metadata.")
    fk, bk, fiv, biv = _fix7_diffusion_keys(diffusion_material, nonce)
    blocks = [data[i:i+16] for i in range(0, len(data), 16)]
    if not blocks or any(len(block) != 16 for block in blocks):
        raise ValueError("Invalid FIX7 diffusion block structure.")
    reversed_stream = b"".join(reversed(blocks))
    backward_plain_reversed = _fix7_cbc_decrypt(reversed_stream, bk, biv)
    forward_cipher = b"".join(reversed([
        backward_plain_reversed[i:i+16]
        for i in range(0, len(backward_plain_reversed), 16)
    ]))
    padded = _fix7_cbc_decrypt(forward_cipher, fk, fiv)
    if padding_length > len(padded):
        raise ValueError("FIX7 padding length exceeds recovered data.")
    if padded[-padding_length:] != bytes([padding_length]) * padding_length:
        raise ValueError("FIX7 diffusion padding validation failed.")
    return padded[:-padding_length]


def _aes_ctr(data: bytes, key: bytes, nonce: bytes) -> bytes:
    decryptor = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
    return decryptor.update(data) + decryptor.finalize()

def _aes_cbc_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if not ciphertext or len(ciphertext) % 16:
        raise ValueError("Invalid AES-CBC ciphertext length.")
    decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = PKCS7(algorithms.AES.block_size).unpadder()
    try:
        return unpadder.update(padded) + unpadder.finalize()
    except ValueError as exc:
        raise ValueError("Invalid PKCS7 padding after authenticated decryption.") from exc

def optimized_unpack_dna(packed: bytes, padding: int) -> bytes:
    if padding < 0 or padding > 3:
        raise ValueError("Invalid DNA packing padding.")
    src = np.frombuffer(packed, dtype=np.uint8)
    symbols = np.empty(src.size * 4, dtype=np.uint8)
    symbols[0::4] = (src >> 6) & 3
    symbols[1::4] = (src >> 4) & 3
    symbols[2::4] = (src >> 2) & 3
    symbols[3::4] = src & 3
    dna = np.frombuffer(b"ATCG", dtype=np.uint8)[symbols]
    if padding:
        dna = dna[:-padding]
    return dna.tobytes()

def optimized_decode_original_dna(dna_chain: bytes, header: dict) -> bytes:
    if dna_chain.count(b"U") != 1:
        raise ValueError("Recovered DNA chain must contain exactly one U separator.")
    u = dna_chain.index(b"U")
    prime = np.frombuffer(dna_chain[:u], dtype=np.uint8)
    nuclides = np.frombuffer(dna_chain[u + 1:], dtype=np.uint8)
    if prime.size != (nuclides.size + 1) // 2:
        raise ValueError("Prime-equivalent and nuclide sequence lengths are inconsistent.")

    prime_lut = np.full(256, 255, dtype=np.uint8)
    prime_lut[ord("A")] = 0
    prime_lut[ord("C")] = 1
    prime_lut[ord("G")] = 2
    prime_lut[ord("T")] = 3
    pvals = prime_lut[prime]
    if np.any(pvals == 255):
        raise ValueError("Invalid Prime-equivalent DNA symbol.")
    pbits = np.empty(prime.size * 2, dtype=np.uint8)
    pbits[0::2] = (pvals >> 1) & 1
    pbits[1::2] = pvals & 1
    pbits = pbits[:nuclides.size]

    lut = np.full((256, 2), 255, dtype=np.uint8)
    for (base, bit), g1 in PAIR_TO_G1.items():
        lut[base, bit] = int(g1, 2)
    decoded = lut[nuclides, pbits]
    if np.any(decoded == 255):
        raise ValueError("DNA/Prime reconstruction failed.")
    bits = np.unpackbits(decoded, bitorder="big").reshape(-1, 8)[:, 5:].reshape(-1)
    bit_padding = int(header["bit_padding"])
    if bit_padding < 0 or bit_padding > 2 or bit_padding > bits.size:
        raise ValueError("Invalid original binary padding.")
    if bit_padding:
        bits = bits[bit_padding:]
    if bits.size % 4:
        raise ValueError("Recovered binary stream is not aligned to decimal nibbles.")
    nibbles = bits.reshape(-1, 4)
    decimal_values = nibbles @ np.array([8, 4, 2, 1], dtype=np.uint8)
    decimal_text = "".join(str(int(v)) for v in decimal_values)
    if len(decimal_text) < 5:
        raise ValueError("Recovered decimal stream is too short.")
    if int(decimal_text[:5]) != int(header["width"]):
        raise ValueError("Recovered image width does not match authenticated header.")
    pixel_digits = decimal_text[5:]
    if len(pixel_digits) % 3:
        raise ValueError("Recovered decimal pixel values are not grouped into triplets.")
    digits = np.frombuffer(pixel_digits.encode("ascii"), dtype=np.uint8) - ord("0")
    triplets = digits.reshape(-1, 3).astype(np.uint16)
    values = triplets[:, 0] * 100 + triplets[:, 1] * 10 + triplets[:, 2]
    if np.any(values > 255):
        raise ValueError("Recovered pixel component is outside the 8-bit range.")
    raw = values.astype(np.uint8).tobytes()
    if len(raw) != int(header["raw_length"]):
        raise ValueError("Recovered pixel-byte count does not match authenticated header.")
    return raw

def decrypt_image(encrypted_image_path: str, save_path: str, secret_key: str = SECRET_KEY):
    started = perf_counter()
    header, nonce, ciphertext, tag, authenticated_data = (
        _read_envelope_from_grayscale_png(encrypted_image_path)
    )
    version = int(header.get("version", -1))
    cipher_name = header.get("cipher")
    auth_name = header.get("authentication")
    if auth_name != "HMAC-SHA-256":
        raise ValueError("Unsupported authentication configuration.")

    # Select the version-specific key schedule and cipher from authenticated header metadata.
    if version == 1 and cipher_name == "AES-256-CTR":
        enc_key, mac_key, dna_key = _derive_v4_subkeys(secret_key, nonce)
    elif version == 2 and cipher_name == "AES-256-CBC" and header.get("padding") == "PKCS7":
        enc_key, mac_key, dna_key = _derive_v5_subkeys(secret_key, nonce)
    elif (version == 3 and cipher_name == "AES-256-CBC"
          and header.get("padding") == "PKCS7"
          and header.get("diffusion") in (
              "AES-CTR-keyed-bidirectional-additive-v1",
              "FIX7-two-direction-AES-CBC-avalanche-v1")):
        enc_key, mac_key, dna_key, diffusion_key_material = _derive_v51_subkeys(secret_key, nonce)
    else:
        raise ValueError("Unsupported encrypted-image version or cipher configuration.")

    expected_tag = hmac.new(mac_key, authenticated_data, hashlib.sha256).digest()
    if not hmac.compare_digest(expected_tag, tag):
        raise ValueError("Authentication failed: wrong key or encrypted image was modified.")

    if version == 1:
        packed_dna = _aes_ctr(ciphertext, enc_key, nonce)
    else:
        packed_dna = _aes_cbc_decrypt(ciphertext, enc_key, nonce)
        if version == 3:
            if header.get("diffusion") == "FIX7-two-direction-AES-CBC-avalanche-v1":
                packed_dna = _inverse_fix7_diffusion(
                    packed_dna, diffusion_key_material, nonce,
                    int(header.get("diffusion_padding", -1))
                )
            else:
                packed_dna = _inverse_v51_diffusion(
                    packed_dna, diffusion_key_material, nonce
                )

    mapped_dna = optimized_unpack_dna(packed_dna, int(header["dna_pack_padding"]))
    if len(mapped_dna) != int(header["dna_length"]) - 1:
        raise ValueError("Recovered DNA length does not match authenticated header.")
    original_dna_without_u = _v4_enc.apply_key_dependent_dna_mapping(
        mapped_dna, dna_key, nonce, reverse=True
    )
    u_position = int(header["u_position"])
    if u_position < 0 or u_position > len(original_dna_without_u):
        raise ValueError("Invalid authenticated U-separator position.")
    dna_chain = (
        original_dna_without_u[:u_position] + b"U"
        + original_dna_without_u[u_position:]
    )
    if len(dna_chain) != int(header["dna_length"]):
        raise ValueError("Reconstructed DNA chain length is invalid.")
    raw = optimized_decode_original_dna(dna_chain, header)

    digest = hashlib.sha256(raw).hexdigest()
    if not hmac.compare_digest(digest, str(header["original_sha256"])):
        raise ValueError("Recovered image fingerprint does not match authenticated header.")
    mode = str(header["mode"])
    if mode not in ("L", "RGB"):
        raise ValueError(f"Unsupported original image mode: {mode}")
    width, height = int(header["width"]), int(header["height"])
    expected_len = width * height * (1 if mode == "L" else 3)
    if len(raw) != expected_len:
        raise ValueError("Image dimensions, mode and recovered byte count are inconsistent.")
    Image.frombytes(mode, (width, height), raw).save(save_path, format="PNG")
    return {
        "output_path": save_path, "original_mode": mode,
        "original_size": (width, height),
        "decryption_time": perf_counter() - started,
        "integrity_verified": True, "exact_pixel_reconstruction": True,
        "decryption_format": ("V4-CTR" if version == 1 else
                              "V5-CBC" if version == 2 else "V5.1-CBC-Bidirectional-Diffusion"),
    }

decrypt_image_file = decrypt_image

if __name__ == "__main__":
    print("V5 backward-compatible decryption module. Call decrypt_image().")
