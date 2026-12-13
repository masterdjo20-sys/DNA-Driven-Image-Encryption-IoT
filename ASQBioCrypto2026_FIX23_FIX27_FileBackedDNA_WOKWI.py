# ASQBioCrypto2026 V6 - ESP32 / Wokwi MicroPython port
# FIX19: MicroPython-safe logical truncation of chunked AES plaintext; preserve chunk-native decryption.
# Based on FIX12; preserves the V6 cryptographic transformations and envelope format.
# This simulator build processes raw image bytes (L or RGB), not PNG files.
# It preserves the V5.1/V6 cryptographic pipeline and envelope authentication.

import os
import sys
import time
import json
import struct
import hashlib

try:
    import ucryptolib
except ImportError:
    import cryptolib as ucryptolib

# ---------------- Configuration ----------------
SECRET_KEY = "ASQBioCrypto_2026_Secure_Key"  # Experimental key only; replace for real use.
MAGIC = b"ASQDNA4\x00"
FORMAT_VERSION = 3
DNA_BLOCK_SIZE = 128
RASTER_WIDTH = 1024
ALLOWED_IMAGE_SIZES = ((150, 150), (512, 512))
MAX_RAW_IMAGE_BYTES = 512 * 512 * 3
MAX_ENVELOPE_BYTES = 2_000_000
ALPHABET = b"ATCG"
DNA_TO_VALUE = {65: 0, 84: 1, 67: 2, 71: 3}
VALUE_TO_DNA = b"ATCG"

# ---------------- Portable helpers ----------------
def sha256(data):
    # Accept both ordinary bytes-like objects and chunk-backed buffers.
    digest = hashlib.sha256()
    if "ChunkedByteBuffer" in globals() and isinstance(data, (ChunkedByteBuffer, ChunkedByteView, CompositeByteBuffer, FileBackedByteBuffer)):
        for chunk in data.iter_chunks():
            if chunk:
                digest.update(chunk)
    else:
        digest.update(data)
    return digest.digest()

def hmac_sha256(key, message):
    # RFC 2104 HMAC-SHA-256; incremental updates avoid concatenating large messages.
    return hmac_sha256_parts(key, (message,))

def hmac_sha256_parts(key, parts):
    block_size = 64
    if len(key) > block_size:
        key = sha256(key)
    if len(key) < block_size:
        key = key + (b"\x00" * (block_size - len(key)))
    ipad = bytes((x ^ 0x36) for x in key)
    opad = bytes((x ^ 0x5c) for x in key)
    inner = hashlib.sha256()
    inner.update(ipad)
    for part in parts:
        if isinstance(part, (ChunkedByteBuffer, ChunkedByteView, CompositeByteBuffer, FileBackedByteBuffer)):
            for chunk in part.iter_chunks():
                if chunk:
                    inner.update(chunk)
        elif part:
            inner.update(part)
    inner_digest = inner.digest()
    outer = hashlib.sha256()
    outer.update(opad)
    outer.update(inner_digest)
    return outer.digest()

def constant_time_equal(a, b):
    if len(a) != len(b):
        return False
    diff = 0
    for x, y in zip(a, b):
        diff |= x ^ y
    return diff == 0

def hkdf_sha256(ikm, salt, info, length):
    # RFC 5869 HKDF, SHA-256.
    if not salt:
        salt = b"\x00" * 32
    prk = hmac_sha256(salt, ikm)
    output = b""
    previous = b""
    counter = 1
    while len(output) < length:
        previous = hmac_sha256(prk, previous + info + bytes((counter,)))
        output += previous
        counter += 1
        if counter > 255:
            raise ValueError("HKDF output is too long.")
    return output[:length]

def derive_subkeys_v51(secret_key, nonce):
    if not isinstance(secret_key, str) or not secret_key:
        raise ValueError("The secret key must not be empty.")
    material = hkdf_sha256(
        secret_key.encode("utf-8"),
        nonce,
        b"ASQBioCrypto2026-V5.1-Bidirectional-Diffusion-KeySchedule",
        128
    )
    return (material[:32], material[32:64],
            material[64:96], material[96:128])

def _aes_constructor(key, mode, iv=None):
    # MicroPython commonly exposes ucryptolib.aes(key, mode, iv).
    constructor = getattr(ucryptolib, "aes", None)
    if constructor is None:
        constructor = getattr(ucryptolib, "AES", None)
    if constructor is None:
        raise RuntimeError("AES constructor is not available in ucryptolib.")
    if iv is None:
        return constructor(key, mode)
    return constructor(key, mode, iv)

def aes_cbc_encrypt(data, key, iv):
    pad_len = 16 - (len(data) % 16)
    padded = data + bytes((pad_len,)) * pad_len
    return _aes_constructor(key, 2, iv).encrypt(padded)


_FILE_BACKED_BUFFERS = []

class FileBackedByteBuffer:
    """Fixed-size cached file-backed byte buffer for MicroPython.

    A single 1-KiB cache bounds RAM usage. The file stores the full logical
    payload; reads/writes are exposed through the same byte-buffer interface
    used by the V6 streaming, diffusion and AES stages.
    """
    def __init__(self, length, chunk_size=1024, path="asqbio_dna_stage.bin"):
        if length < 0:
            raise ValueError("Invalid file-backed buffer length.")
        self.length = length
        self.chunk_size = chunk_size
        self.path = path
        self.file = open(path, "w+b")
        self.cache = bytearray(chunk_size)
        self.cache_index = -1
        self.cache_valid = 0
        self.dirty = False
        self.closed = False
        remaining = length
        zeros = bytes(256)
        while remaining:
            take = min(remaining, len(zeros))
            self.file.write(zeros[:take])
            remaining -= take
        self.file.flush()
        _FILE_BACKED_BUFFERS.append(self)

    def __len__(self):
        return self.length

    def _flush(self):
        if self.closed or not self.dirty or self.cache_index < 0:
            return
        offset = self.cache_index * self.chunk_size
        self.file.seek(offset)
        self.file.write(bytes(self.cache[:self.cache_valid]))
        self.file.flush()
        self.dirty = False

    def _load(self, index):
        block = index // self.chunk_size
        if block == self.cache_index:
            return
        self._flush()
        offset = block * self.chunk_size
        valid = min(self.chunk_size, self.length - offset)
        self.file.seek(offset)
        data = self.file.read(valid)
        if len(data) != valid:
            raise OSError("Short read from file-backed DNA buffer.")
        self.cache[:valid] = data
        self.cache_index = block
        self.cache_valid = valid
        self.dirty = False

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self.length)
            if step != 1:
                return bytes(self[i] for i in range(start, stop, step))
            return self.read_at(start, stop-start)
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("file-backed buffer index out of range")
        self._load(index)
        return self.cache[index % self.chunk_size]

    def __setitem__(self, index, value):
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("file-backed buffer index out of range")
        self._load(index)
        self.cache[index % self.chunk_size] = value
        self.dirty = True

    def read_at(self, offset, length):
        if offset < 0 or length < 0 or offset + length > self.length:
            raise IndexError("file-backed read outside buffer")
        self._flush()
        self.file.seek(offset)
        data = self.file.read(length)
        if len(data) != length:
            raise OSError("Short read from file-backed DNA buffer.")
        return data

    def write_at(self, offset, source):
        if offset < 0 or offset + len(source) > self.length:
            raise IndexError("file-backed write outside buffer")
        for i, value in enumerate(source):
            self[offset+i] = value

    def iter_chunks(self):
        self._flush()
        for offset in range(0, self.length, self.chunk_size):
            take = min(self.chunk_size, self.length-offset)
            self.file.seek(offset)
            data = self.file.read(take)
            if len(data) != take:
                raise OSError("Short read while iterating file-backed buffer.")
            yield data

    def __iter__(self):
        for chunk in self.iter_chunks():
            for value in chunk:
                yield value

    def extend(self, values):
        self._flush()
        self.file.seek(self.length)
        for value in values:
            self.file.write(bytes((value,)))
            self.length += 1
        self.file.flush()
        self.cache_index = -1
        self.cache_valid = 0
        self.dirty = False

    def truncate(self, new_length):
        if new_length < 0 or new_length > self.length:
            raise ValueError("Invalid file-backed buffer truncation.")
        self._flush()
        self.length = new_length
        self.cache_index = -1
        self.cache_valid = 0
        self.dirty = False

    def close(self):
        if self.closed:
            return
        try:
            self._flush()
        finally:
            self.file.close()
            self.closed = True
            try:
                os.remove(self.path)
            except Exception:
                pass

def cleanup_file_backed_buffers():
    for buffer in _FILE_BACKED_BUFFERS:
        try:
            buffer.close()
        except Exception:
            pass
    del _FILE_BACKED_BUFFERS[:]

class CompositeByteBuffer:
    """Read-only concatenation of segments; ciphertext is not copied."""
    def __init__(self, parts, chunk_size=1024):
        self.parts = tuple(p for p in parts if len(p))
        self.chunk_size = chunk_size
        self.length = sum(len(p) for p in self.parts)
        self.ends = []
        n = 0
        for p in self.parts:
            n += len(p)
            self.ends.append(n)
    def __len__(self):
        return self.length
    def __getitem__(self, index):
        if isinstance(index, slice):
            a, b, step = index.indices(self.length)
            if step != 1:
                return bytes(self[i] for i in range(a, b, step))
            return self.read_at(a, b-a)
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("composite index out of range")
        prev = 0
        for part, end in zip(self.parts, self.ends):
            if index < end:
                return part[index-prev]
            prev = end
        raise IndexError("composite index out of range")
    def read_at(self, offset, length):
        if offset < 0 or length < 0 or offset + length > self.length:
            raise IndexError("composite read out of range")
        result = bytearray(length)
        written = 0
        absolute = offset
        prev = 0
        for part, end in zip(self.parts, self.ends):
            if absolute >= end:
                prev = end
                continue
            local = max(0, absolute-prev)
            take = min(length-written, len(part)-local)
            if take:
                block = part.read_at(local, take) if hasattr(part, "read_at") else part[local:local+take]
                result[written:written+take] = block
                written += take
                absolute += take
            prev = end
            if written == length:
                break
        return bytes(result)
    def iter_chunks(self):
        for offset in range(0, self.length, self.chunk_size):
            yield self.read_at(offset, min(self.chunk_size, self.length-offset))
    def __setitem__(self, index, value):
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("composite index out of range")
        prev = 0
        for part, end in zip(self.parts, self.ends):
            if index < end:
                part[index-prev] = value
                return
            prev = end
        raise IndexError("composite index out of range")
    def __iter__(self):
        for part in self.parts:
            for value in part:
                yield value

class ChunkedByteView:
    """Read-only zero-copy window over a ChunkedByteBuffer."""
    def __init__(self, source, offset, length):
        if offset < 0 or length < 0 or offset + length > len(source):
            raise ValueError("Invalid chunked view range.")
        self.source = source
        self.offset = offset
        self.length = length
    def __len__(self):
        return self.length
    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self.length)
            if step != 1:
                return bytes(self[i] for i in range(start, stop, step))
            out = bytearray(stop - start)
            for j, i in enumerate(range(start, stop)):
                out[j] = self.source[self.offset + i]
            return bytes(out)
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("chunked view index out of range")
        return self.source[self.offset + index]
    def __setitem__(self, index, value):
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("chunked view index out of range")
        self.source[self.offset + index] = value
    def truncate(self, new_length):
        if new_length < 0 or new_length > self.length:
            raise ValueError("Invalid chunked view truncation length.")
        self.length = new_length
    def iter_chunks(self):
        pos = 0
        chunk_size = getattr(self.source, "chunk_size", 1024)
        while pos < self.length:
            absolute = self.offset + pos
            take = min(self.length - pos, chunk_size - (absolute % chunk_size))
            if isinstance(self.source, ChunkedByteBuffer):
                ci = absolute // self.source.chunk_size
                co = absolute % self.source.chunk_size
                yield memoryview(self.source.chunks[ci])[co:co + take]
            else:
                yield self.source.read_at(absolute, take)
            pos += take

def aes_cbc_decrypt(ciphertext, key, iv):
    """FIX26: authenticate first, then decrypt chunk-backed ciphertext in place.

    CBC chaining and PKCS7 validation are unchanged. The mutable ciphertext
    view is overwritten block-by-block, avoiding a second full-size plaintext
    allocation on constrained ESP32 memory.
    """
    if len(ciphertext) == 0 or (len(ciphertext) % 16) != 0:
        raise ValueError("Invalid AES-CBC ciphertext length.")
    if isinstance(ciphertext, (ChunkedByteBuffer, ChunkedByteView)):
        aes = _aes_constructor(key, 1)
        previous = iv
        for block_start in range(0, len(ciphertext), 16):
            current_bytes = bytes(ciphertext[block_start:block_start + 16])
            plain = aes.decrypt(current_bytes)
            for j in range(16):
                ciphertext[block_start + j] = plain[j] ^ previous[j]
            previous = current_bytes
            if (block_start & 1023) == 0:
                _mem_mark("fix26_aes_decrypt_in_place_block_" + str(block_start // 16))
        padded = ciphertext
    else:
        padded = _aes_constructor(key, 2, iv).decrypt(ciphertext)
    if not padded:
        raise ValueError("Invalid PKCS7 padding.")
    pad_len = padded[-1]
    if pad_len < 1 or pad_len > 16:
        raise ValueError("Invalid PKCS7 padding.")
    for i in range(1, pad_len + 1):
        if padded[-i] != pad_len:
            raise ValueError("Invalid PKCS7 padding.")
    if isinstance(padded, (ChunkedByteBuffer, ChunkedByteView)):
        padded.truncate(len(padded) - pad_len)
        _mem_mark("fix26_after_in_place_padding_trim")
        return padded
    return padded[:-pad_len]

def aes_cbc_encrypt_chunked_in_place(data, key, iv):
    """AES-CBC/PKCS7 over ChunkedByteBuffer without flattening or a second full buffer.

    AES is invoked in ECB mode one block at a time; CBC chaining is applied
    explicitly. Each ciphertext block overwrites its plaintext block in place.
    """
    if not isinstance(data, (ChunkedByteBuffer, FileBackedByteBuffer)):
        raise TypeError("FIX27 AES expects a mutable chunked buffer.")
    pad_len = 16 - (len(data) % 16)
    data.extend(bytes((pad_len,)) * pad_len)
    aes = _aes_constructor(key, 1)
    previous = iv
    block = bytearray(16)
    for start in range(0, len(data), 16):
        for j in range(16):
            block[j] = data[start + j] ^ previous[j]
        encrypted = aes.encrypt(bytes(block))
        for j in range(16):
            data[start + j] = encrypted[j]
        previous = encrypted
    return data

def aes_ctr_keystream(key, nonce, length):
    # Equivalent to AES-CTR with a 128-bit big-endian initial counter.
    # ECB block encryption avoids dependence on vendor-specific CTR APIs.
    aes = _aes_constructor(key, 1)
    counter = int.from_bytes(nonce, "big")
    output = bytearray()
    blocks = (length + 15) // 16
    for _ in range(blocks):
        counter_block = counter.to_bytes(16, "big")
        output.extend(aes.encrypt(counter_block))
        counter = (counter + 1) & ((1 << 128) - 1)
    return bytes(output[:length])

# ---------------- Original V6 DNA operations ----------------
def optimized_image_to_legacy_dna(raw, width, height, mode):
    """FIX4: exact V6 decimal/DNA conversion using one preallocated output buffer."""
    if width < 1 or width > 99999 or height < 1:
        raise ValueError("Invalid image dimensions.")
    if mode not in ("L", "RGB"):
        raise ValueError("Only L and RGB modes are supported.")
    expected = width * height * (1 if mode == "L" else 3)
    if len(raw) != expected:
        raise ValueError("Raw byte count does not match dimensions and mode.")

    # V6 source: five width digits + three decimal digits per byte, each digit
    # represented by four bits; leading zero bits align the stream to 3-bit G1 groups.
    digit_count = 5 + (3 * len(raw))
    bit_padding = (-(digit_count * 4)) % 3
    group_count = (digit_count * 4 + bit_padding) // 3
    prime_count = (group_count + 1) // 2
    u_position = prime_count
    total_length = prime_count + 1 + group_count
    chain = bytearray(total_length)
    nuclide_lut = b"TGTGCACA"
    prime_lut = b"ACGT"
    prime_bit_lut = (0, 0, 1, 1, 0, 0, 1, 1)

    group_value = 0
    group_bits = 0
    group_index = 0
    prime_pair = -1
    prime_index = 0

    def emit_group(g):
        nonlocal group_index, prime_pair, prime_index
        chain[u_position + 1 + group_index] = nuclide_lut[g]
        pb = prime_bit_lut[g]
        if prime_pair < 0:
            prime_pair = pb
        else:
            chain[prime_index] = prime_lut[(prime_pair << 1) | pb]
            prime_index += 1
            prime_pair = -1
        group_index += 1

    # The original implementation prepends zero bits before the digit stream.
    for _ in range(bit_padding):
        group_value <<= 1
        group_bits += 1
        if group_bits == 3:
            emit_group(group_value)
            group_value = 0
            group_bits = 0

    def feed_digit(d):
        nonlocal group_value, group_bits
        for shift in (3, 2, 1, 0):
            group_value = (group_value << 1) | ((d >> shift) & 1)
            group_bits += 1
            if group_bits == 3:
                emit_group(group_value)
                group_value = 0
                group_bits = 0

    for ch in ("%05d" % width):
        feed_digit(ord(ch) - 48)
    for value in raw:
        feed_digit(value // 100)
        feed_digit((value // 10) % 10)
        feed_digit(value % 10)

    if group_index != group_count:
        raise ValueError("Internal DNA conversion length mismatch.")
    if prime_pair >= 0:
        chain[prime_index] = prime_lut[prime_pair << 1]
        prime_index += 1
    if prime_index != prime_count:
        raise ValueError("Internal prime-equivalent length mismatch.")
    chain[u_position] = 85

    metadata = {
        "width": width, "height": height, "mode": mode,
        "raw_length": len(raw), "component_count": len(raw),
        "bit_padding": bit_padding, "u_position": u_position,
        "dna_length": total_length, "original_sha256": sha256(raw).hex()
    }
    return chain, metadata

def block_permutation(dna_key, nonce, block_index):
    digest = hmac_sha256(
        dna_key, b"DNA-MAP-v1" + nonce + struct.pack(">Q", block_index)
    )
    order = sorted(range(4), key=lambda i: (digest[i], i))
    forward = bytes(ALPHABET[i] for i in order)
    inverse = {}
    for src, dst in zip(ALPHABET, forward):
        inverse[dst] = src
    return forward, inverse

def block_forward_only(dna_key, nonce, block_index):
    """Return only the four-symbol forward map; avoid unused inverse-map allocations."""
    digest = hmac_sha256(
        dna_key, b"DNA-MAP-v1" + nonce + struct.pack(">Q", block_index)
    )
    order = sorted(range(4), key=lambda i: (digest[i], i))
    return bytes(ALPHABET[i] for i in order)

def apply_key_dependent_dna_mapping(dna, dna_key, nonce, reverse=False):
    """Map DNA in place when given bytearray; preserve original block semantics."""
    out = dna if isinstance(dna, bytearray) else bytearray(len(dna))
    if out is not dna:
        source = dna
    else:
        source = None
    original_len = len(dna)
    for block_index, start in enumerate(range(0, original_len, DNA_BLOCK_SIZE)):
        end = min(start + DNA_BLOCK_SIZE, original_len)
        forward, inverse = block_permutation(dna_key, nonce, block_index)
        if reverse:
            mapping = inverse
        else:
            mapping = {src: dst for src, dst in zip(ALPHABET, forward)}
        for j in range(start, end):
            symbol = source[j] if source is not None else out[j]
            mapped = mapping.get(symbol)
            if mapped is None:
                raise ValueError("DNA mapping input contains an invalid nucleotide.")
            out[j] = mapped
    return out


def map_chain_without_separator_in_place(chain, u_position, dna_key, nonce):
    """FIX4: compact/map the DNA in the same buffer; no second DNA-sized copy."""
    if u_position < 0 or u_position >= len(chain) or chain[u_position] != 85:
        raise ValueError("Invalid U separator position.")
    total = len(chain) - 1
    mapping = None
    for out_index in range(total):
        src_index = out_index if out_index < u_position else out_index + 1
        block_index = out_index // DNA_BLOCK_SIZE
        if out_index % DNA_BLOCK_SIZE == 0:
            forward, _ = block_permutation(dna_key, nonce, block_index)
            mapping = {src: dst for src, dst in zip(ALPHABET, forward)}
        symbol = chain[src_index]
        mapped = mapping.get(symbol)
        if mapped is None:
            raise ValueError("DNA mapping input contains an invalid nucleotide.")
        chain[out_index] = mapped
    # Keep the bytearray's physical length unchanged (MicroPython cannot resize
    # it in place); callers must pass logical length=total to the packer.
    return chain, total

def optimized_pack_dna(dna, logical_length=None):
    """FIX4: pack a logical prefix directly, without a padded DNA copy."""
    if logical_length is None:
        logical_length = len(dna)
    if logical_length < 0 or logical_length > len(dna):
        raise ValueError("Invalid logical DNA length.")
    padding = (-logical_length) % 4
    packed = bytearray((logical_length + padding) // 4)
    out_index = 0
    for i in range(0, logical_length + padding, 4):
        value = 0
        for j in range(4):
            pos = i + j
            symbol = 65 if pos >= logical_length else dna[pos]
            code = DNA_TO_VALUE.get(symbol)
            if code is None:
                raise ValueError("DNA packing input contains an invalid nucleotide.")
            value = (value << 2) | code
        packed[out_index] = value
        out_index += 1
    return bytes(packed), padding

def optimized_unpack_dna(packed, padding):
    """Expand packed DNA into one exact-size buffer with low temporary use."""
    if padding < 0 or padding > 3:
        raise ValueError("Invalid DNA packing padding.")
    logical_length = (len(packed) * 4) - padding
    if logical_length < 0:
        raise ValueError("Invalid DNA packing length.")

    # Reclaim unreachable objects before the largest contiguous allocation.
    try:
        import gc
        gc.collect()
        print("MEMORY_STAGE, before_dna_unpack_alloc,free_bytes,", gc.mem_free())
    except Exception:
        pass

    try:
        dna = bytearray(logical_length)
    except MemoryError:
        try:
            import gc
            print("MEMORY_STAGE, dna_unpack_alloc_failed,required_bytes,", logical_length,
                  ",free_bytes,", gc.mem_free())
        except Exception:
            pass
        raise

    try:
        import gc
        print("MEMORY_STAGE, after_dna_unpack_alloc,free_bytes,", gc.mem_free())
    except Exception:
        pass

    # Avoid a per-byte tuple and inner tuple iterator on constrained heaps.
    out_index = 0
    for value in packed:
        if out_index < logical_length:
            dna[out_index] = VALUE_TO_DNA[(value >> 6) & 3]
            out_index += 1
        if out_index < logical_length:
            dna[out_index] = VALUE_TO_DNA[(value >> 4) & 3]
            out_index += 1
        if out_index < logical_length:
            dna[out_index] = VALUE_TO_DNA[(value >> 2) & 3]
            out_index += 1
        if out_index < logical_length:
            dna[out_index] = VALUE_TO_DNA[value & 3]
            out_index += 1

    if out_index != logical_length:
        raise ValueError("DNA unpacking length mismatch.")
    try:
        import gc
        print("MEMORY_STAGE, after_dna_unpack_fill,free_bytes,", gc.mem_free())
    except Exception:
        pass
    return dna


def iter_legacy_g1_groups(raw, width):
    """Yield the exact V6 3-bit G1 groups without materializing DNA strings."""
    digit_count = 5 + (3 * len(raw))
    bit_padding = (-(digit_count * 4)) % 3
    group_value = 0
    group_bits = 0

    for _ in range(bit_padding):
        group_value <<= 1
        group_bits += 1
        if group_bits == 3:
            yield group_value
            group_value = 0
            group_bits = 0

    digits = (ord(ch) - 48 for ch in ("%05d" % width))
    def all_digits():
        for d in digits:
            yield d
        for value in raw:
            yield value // 100
            yield (value // 10) % 10
            yield value % 10

    for digit in all_digits():
        for shift in (3, 2, 1, 0):
            group_value = (group_value << 1) | ((digit >> shift) & 1)
            group_bits += 1
            if group_bits == 3:
                yield group_value
                group_value = 0
                group_bits = 0


class ChunkedByteBuffer:
    """Mutable byte sequence backed by small chunks to avoid large allocations."""
    def __init__(self, length, chunk_size=1024):
        self.length = length
        self.chunk_size = chunk_size
        self.chunks = []
        remaining = length
        while remaining:
            take = min(chunk_size, remaining)
            self.chunks.append(bytearray(take))
            remaining -= take
    def __len__(self):
        return self.length
    def _loc(self, index):
        if index < 0:
            index += self.length
        if index < 0 or index >= self.length:
            raise IndexError("buffer index out of range")
        return index // self.chunk_size, index % self.chunk_size
    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(self.length)
            if step != 1:
                return bytes(self[i] for i in range(start, stop, step))
            out = bytearray(stop-start)
            for j, i in enumerate(range(start, stop)):
                out[j] = self[i]
            return bytes(out)
        c, o = self._loc(index)
        return self.chunks[c][o]
    def __setitem__(self, index, value):
        c, o = self._loc(index)
        self.chunks[c][o] = value
    def __iter__(self):
        remaining = self.length
        for chunk in self.chunks:
            if remaining <= 0:
                break
            take = min(len(chunk), remaining)
            for i in range(take):
                yield chunk[i]
            remaining -= take
    def __eq__(self, other):
        try:
            if len(other) != self.length:
                return False
            for i in range(self.length):
                if self[i] != other[i]:
                    return False
            return True
        except Exception:
            return False
    def iter_chunks(self):
        # Yield only the logical bytes. A truncated final chunk may retain
        # unused physical capacity because MicroPython bytearray resizing is
        # not consistently supported across ports.
        remaining = self.length
        for chunk in self.chunks:
            if remaining <= 0:
                break
            take = min(len(chunk), remaining)
            if take:
                yield memoryview(chunk)[:take]
            remaining -= take
    def write_at(self, offset, source):
        """Copy source into this chunked buffer without flattening it."""
        if offset < 0 or offset + len(source) > self.length:
            raise IndexError("chunked write is outside buffer bounds")
        pos = 0
        while pos < len(source):
            absolute = offset + pos
            chunk_index = absolute // self.chunk_size
            chunk_offset = absolute % self.chunk_size
            take = min(len(source) - pos, len(self.chunks[chunk_index]) - chunk_offset)
            self.chunks[chunk_index][chunk_offset:chunk_offset + take] = source[pos:pos + take]
            pos += take

    def read_at(self, offset, length):
        """Read a bounded range; use only for small headers/tags, not payloads."""
        if offset < 0 or length < 0 or offset + length > self.length:
            raise IndexError("chunked read is outside buffer bounds")
        out = bytearray(length)
        for i in range(length):
            out[i] = self[offset + i]
        return bytes(out)

    def truncate(self, new_length):
        """Change logical length without resizing any MicroPython bytearray."""
        if new_length < 0 or new_length > self.length:
            raise ValueError("Invalid chunked buffer truncation length.")
        # Keep the allocated chunks intact. In particular, do not execute
        # del chunk[tail:] because MicroPython bytearray item deletion is not
        # supported on the Wokwi ESP32 port. All readers honor self.length.
        self.length = new_length

    def flatten(self):
        out = bytearray(self.length)
        pos = 0
        for chunk in self.chunks:
            n = len(chunk)
            out[pos:pos+n] = chunk
            pos += n
        return out
    def extend(self, values):
        """Append bytes while preserving fixed-size chunk allocation."""
        for value in values:
            if not self.chunks or len(self.chunks[-1]) >= self.chunk_size:
                self.chunks.append(bytearray())
            self.chunks[-1].append(value)
            self.length += 1

def streaming_dna_encode_map_pack(raw, width, height, mode, dna_key, nonce):
    """V6-equivalent DNA generation, keyed mapping and 2-bit packing in streams.

    The prime-equivalent prefix is generated in one pass; the nuclide suffix
    is regenerated in a second pass. This preserves the original concatenated
    order (Prime || U || Nuclide) and the 128-symbol mapping block boundaries.
    No full DNA chain, mapped DNA buffer, or expanded symbol list is allocated.
    """
    if width < 1 or width > 99999 or height < 1:
        raise ValueError("Invalid image dimensions.")
    if mode not in ("L", "RGB"):
        raise ValueError("Only L and RGB modes are supported.")
    expected = width * height * (1 if mode == "L" else 3)
    if len(raw) != expected:
        raise ValueError("Raw byte count does not match dimensions and mode.")

    digit_count = 5 + (3 * len(raw))
    bit_padding = (-(digit_count * 4)) % 3
    group_count = (digit_count * 4 + bit_padding) // 3
    prime_count = (group_count + 1) // 2
    logical_length = prime_count + group_count
    dna_length = logical_length + 1  # Include the conceptual U separator.
    # Diagnose the exact allocation boundary on the constrained ESP32 heap.
    _mem_mark("stream_before_gc")
    try:
        import gc
        gc.collect()
    except Exception:
        pass
    _mem_mark("stream_after_gc")
    packed_size = (logical_length + 3) // 4
    print("DNA_PACKED_FILE_BYTES:", packed_size)
    _mem_mark("stream_before_packed_alloc")
    packed = FileBackedByteBuffer(packed_size, 1024)
    _mem_mark("stream_after_packed_alloc")
    out_byte = 0
    accumulator = 0
    symbols_in_byte = 0
    stream_index = 0
    active_block = -1
    forward_map = None
    nuclide_lut = b"TGTGCACA"
    prime_lut = b"ACGT"
    prime_bit_lut = (0, 0, 1, 1, 0, 0, 1, 1)

    def push_symbol(symbol):
        nonlocal out_byte, accumulator, symbols_in_byte
        nonlocal stream_index, active_block, forward_map
        block_index = stream_index // DNA_BLOCK_SIZE
        if block_index != active_block:
            forward_map = block_forward_only(dna_key, nonce, block_index)
            active_block = block_index
            # Mapping creates short-lived digest/dict objects. Periodic collection
            # limits heap fragmentation on constrained MicroPython builds.
            if (block_index & 31) == 31:
                try:
                    import gc
                    gc.collect()
                except Exception:
                    pass
        source_code = DNA_TO_VALUE.get(symbol)
        if source_code is None:
            raise ValueError("Generated DNA contains an invalid nucleotide.")
        mapped = forward_map[source_code]
        code = DNA_TO_VALUE[mapped]
        accumulator = (accumulator << 2) | code
        symbols_in_byte += 1
        stream_index += 1
        if symbols_in_byte == 4:
            packed[out_byte] = accumulator
            out_byte += 1
            accumulator = 0
            symbols_in_byte = 0

    # Pass 1: produce the prime-equivalent prefix from paired G1 bits.
    pending_bit = -1
    seen_groups = 0
    for group in iter_legacy_g1_groups(raw, width):
        bit = prime_bit_lut[group]
        if pending_bit < 0:
            pending_bit = bit
        else:
            push_symbol(prime_lut[(pending_bit << 1) | bit])
            pending_bit = -1
        seen_groups += 1
    if pending_bit >= 0:
        push_symbol(prime_lut[pending_bit << 1])
    _mem_mark("stream_after_prime_pass")
    if seen_groups != group_count:
        raise ValueError("Internal streaming G1 group count mismatch.")

    # Pass 2: regenerate the G1 groups and emit the nuclide suffix.
    emitted_groups = 0
    for group in iter_legacy_g1_groups(raw, width):
        push_symbol(nuclide_lut[group])
        emitted_groups += 1
    _mem_mark("stream_after_nuclide_pass")
    if emitted_groups != group_count or stream_index != logical_length:
        raise ValueError("Internal streaming DNA length mismatch.")

    if symbols_in_byte:
        accumulator <<= (4 - symbols_in_byte) * 2  # V6 padding uses A (00).
        packed[out_byte] = accumulator
        out_byte += 1
    if out_byte != len(packed):
        raise ValueError("Internal packed DNA length mismatch.")

    metadata = {
        "width": width, "height": height, "mode": mode,
        "raw_length": len(raw), "component_count": len(raw),
        "bit_padding": bit_padding, "u_position": prime_count,
        "dna_length": dna_length, "original_sha256": sha256(raw).hex()
    }
    return packed, (-(logical_length)) % 4, metadata

# ---------------- V6 keyed bidirectional diffusion ----------------
def keyed_bidirectional_diffusion(data, forward_key, backward_key, nonce):
    if not data:
        return data
    f_stream = aes_ctr_keystream(forward_key, nonce, len(data))
    b_stream = aes_ctr_keystream(backward_key, nonce, len(data))
    forward = bytearray(len(data))
    running = 0
    for i in range(len(data)):
        running = (running + data[i] + f_stream[i]) & 255
        forward[i] = running
    output = bytearray(len(data))
    running = 0
    for i in range(len(data) - 1, -1, -1):
        running = (running + forward[i] + b_stream[i]) & 255
        output[i] = running
    return bytes(output)

def keyed_bidirectional_diffusion_in_place(data, forward_key, backward_key, nonce):
    """FIX10: exact V6 bidirectional diffusion using one mutable data buffer.

    The forward and backward additive passes are performed in place. AES-CTR
    keystream blocks are generated on demand, avoiding full-size keystream,
    intermediate-forward, and output buffers.
    """
    if not isinstance(data, (bytearray, ChunkedByteBuffer, FileBackedByteBuffer)):
        raise TypeError("FIX27 diffusion requires a mutable byte buffer.")
    length = len(data)
    if not length:
        return data

    f_aes = _aes_constructor(forward_key, 1)
    b_aes = _aes_constructor(backward_key, 1)
    initial_counter = int.from_bytes(nonce, "big")

    # Forward cumulative pass: original packed bytes -> forward diffusion.
    running = 0
    for block_start in range(0, length, 16):
        block_index = block_start // 16
        counter_value = (initial_counter + block_index) & ((1 << 128) - 1)
        stream = f_aes.encrypt(counter_value.to_bytes(16, "big"))
        block_end = min(block_start + 16, length)
        for i in range(block_start, block_end):
            running = (running + data[i] + stream[i - block_start]) & 255
            data[i] = running

    # Backward cumulative pass: forward diffusion -> final diffusion.
    running = 0
    block_start = ((length - 1) // 16) * 16
    while block_start >= 0:
        block_index = block_start // 16
        counter_value = (initial_counter + block_index) & ((1 << 128) - 1)
        stream = b_aes.encrypt(counter_value.to_bytes(16, "big"))
        block_end = min(block_start + 16, length)
        for i in range(block_end - 1, block_start - 1, -1):
            running = (running + data[i] + stream[i - block_start]) & 255
            data[i] = running
        block_start -= 16
    return data


def keyed_bidirectional_diffusion_inverse(data, forward_key, backward_key, nonce):
    """Memory-reduced inverse: generate CTR keystream one AES block at a time.

    Algebraically identical to the V6 two-pass inverse, but avoids allocating
    two full keystreams plus a full intermediate forward-diffusion buffer.
    """
    if not data:
        return bytearray()
    f_aes = _aes_constructor(forward_key, 1)
    b_aes = _aes_constructor(backward_key, 1)
    initial_counter = int.from_bytes(nonce, "big")
    # FIX20: inverse diffusion is safe in-place when the input is mutable.
    # The recurrence reads data[i + 1] before that next byte is overwritten,
    # so a forward pass can replace data[i] without changing later inputs.
    # This avoids a second full-size chunk allocation at 128x128.
    if isinstance(data, (ChunkedByteBuffer, ChunkedByteView)):
        output = data
    else:
        output = ChunkedByteBuffer(len(data), 1024)
        for copy_index in range(len(data)):
            output[copy_index] = data[copy_index]
    previous_forward = 0

    for block_start in range(0, len(output), 16):
        block_index = block_start // 16
        counter_value = (initial_counter + block_index) & ((1 << 128) - 1)
        counter_block = counter_value.to_bytes(16, "big")
        f_block = f_aes.encrypt(counter_block)
        b_block = b_aes.encrypt(counter_block)
        block_end = min(block_start + 16, len(output))

        for i in range(block_start, block_end):
            offset = i - block_start
            next_value = output[i + 1] if i + 1 < len(output) else 0
            current_forward = (output[i] - next_value - b_block[offset]) & 255
            output[i] = (current_forward - previous_forward - f_block[offset]) & 255
            previous_forward = current_forward

    return output

# ---------------- Envelope creation and parsing ----------------
def canonical_json_bytes(obj):
    # MicroPython's json.dumps may not support sort_keys/separators.
    # Build the same sorted, compact JSON representation used by CPython.
    parts = []
    for key in sorted(obj.keys()):
        value = obj[key]
        key_text = json.dumps(key)
        if isinstance(value, str):
            value_text = json.dumps(value)
        elif value is True:
            value_text = "true"
        elif value is False:
            value_text = "false"
        elif value is None:
            value_text = "null"
        else:
            value_text = str(value)
        parts.append(key_text + ":" + value_text)
    return ("{" + ",".join(parts) + "}").encode("utf-8")

def make_envelope(header, nonce, ciphertext, mac_key):
    """FIX24: zero-copy segmented V3 envelope; wire format is unchanged."""
    _mem_mark("fix24_envelope_enter")
    header = dict(header)
    header["container_width"] = RASTER_WIDTH
    header["container_height"] = 1
    header["container_padding"] = 0
    for _ in range(5):
        header_bytes = canonical_json_bytes(header)
        if len(header_bytes) > 65535:
            raise ValueError("Internal header is unexpectedly large.")
        prefix_len = len(MAGIC) + 2 + len(header_bytes) + 16 + len(ciphertext)
        total_len = prefix_len + 32
        height = (total_len + RASTER_WIDTH - 1) // RASTER_WIDTH
        padding = height * RASTER_WIDTH - total_len
        if header["container_height"] == height and header["container_padding"] == padding:
            break
        header["container_height"] = height
        header["container_padding"] = padding
    header_bytes = canonical_json_bytes(header)
    prefix = MAGIC + struct.pack(">H", len(header_bytes)) + header_bytes + nonce
    padding_len = int(header["container_padding"])
    _mem_mark("fix24_before_hmac")
    tag = hmac_sha256_parts(mac_key, (prefix, ciphertext, b"\x00" * padding_len))
    _mem_mark("fix24_after_hmac")
    padding = b"\x00" * padding_len
    result = CompositeByteBuffer((prefix, ciphertext, tag, padding), 1024)
    _mem_mark("fix24_after_segmented_envelope")
    return result

def parse_envelope(data):
    """Parse contiguous or chunked envelope without flattening its payload."""
    chunked = isinstance(data, (ChunkedByteBuffer, CompositeByteBuffer))
    _mem_mark("fix16_parse_enter_chunked" if chunked else "fix16_parse_enter_contiguous")
    total_len = len(data)
    if total_len > MAX_ENVELOPE_BYTES:
        raise ValueError("Encrypted container exceeds configured maximum size.")
    if total_len < len(MAGIC) + 2 + 16 + 32:
        raise ValueError("Encrypted container is too small.")
    def small_read(offset, length):
        return data.read_at(offset, length) if chunked else data[offset:offset + length]
    if small_read(0, len(MAGIC)) != MAGIC:
        raise ValueError("Not an ASQBioCrypto encrypted container.")
    offset = len(MAGIC)
    header_len = struct.unpack(">H", small_read(offset, 2))[0]
    offset += 2
    header_end = offset + header_len
    if header_end + 16 + 32 > total_len:
        raise ValueError("Invalid encrypted-image header length.")
    header = json.loads(small_read(offset, header_len).decode("utf-8"))
    nonce = small_read(header_end, 16)
    cipher_start = header_end + 16
    cipher_len = int(header.get("ciphertext_length", -1))
    if cipher_len < 0:
        raise ValueError("Missing ciphertext length.")
    cipher_end = cipher_start + cipher_len
    tag_end = cipher_end + 32
    padding_len = int(header.get("container_padding", -1))
    if padding_len < 0 or tag_end + padding_len != total_len:
        raise ValueError("Container length does not match header.")
    if int(header.get("container_width", -1)) * int(header.get("container_height", -1)) != total_len:
        raise ValueError("Container dimensions do not match payload.")
    if chunked:
        ciphertext = ChunkedByteView(data, cipher_start, cipher_len)
        tag = small_read(cipher_end, 32)
        authenticated_parts = (ChunkedByteView(data, 0, cipher_end),
                               ChunkedByteView(data, tag_end, padding_len))
    else:
        view = memoryview(data)
        ciphertext = view[cipher_start:cipher_end]
        tag = view[cipher_end:tag_end]
        authenticated_parts = (view[:cipher_end], view[tag_end:])
    _mem_mark("fix16_parse_complete")
    return header, nonce, ciphertext, tag, authenticated_parts

# ---------------- Public V6 encryption/decryption ----------------
def encrypt_raw_image(raw, width, height, mode="L", secret_key=SECRET_KEY, nonce=None):
    started = time.ticks_ms() if hasattr(time, "ticks_ms") else 0
    _mem_mark("encrypt_start")
    if (width, height) not in ALLOWED_IMAGE_SIZES or mode not in ("L", "RGB"):
        raise ValueError("Only approved dataset dimensions and L/RGB modes are accepted.")
    expected_raw = width * height * (1 if mode == "L" else 3)
    if expected_raw > MAX_RAW_IMAGE_BYTES or len(raw) != expected_raw:
        raise ValueError("Raw byte count does not match approved dimensions and mode.")
    if nonce is None:
        nonce = os.urandom(16)
    if len(nonce) != 16:
        raise ValueError("Nonce/IV must be exactly 16 bytes.")

    _mem_mark("encrypt_before_key_schedule")
    enc_key, mac_key, dna_key, diffusion_material = derive_subkeys_v51(secret_key, nonce)
    _mem_mark("encrypt_after_key_schedule")
    backward_diffusion_key = sha256(
        b"ASQBioCrypto2026-V5.1-backward" + diffusion_material
    )

    # FIX8: generate G1, prime and nuclide streams, apply keyed mapping and pack
    # directly. No full DNA chain or mapped-DNA bytearray is created.
    _mem_mark("encrypt_before_stream_encoder")
    packed_dna, dna_pack_padding, metadata = streaming_dna_encode_map_pack(
        raw, width, height, mode, dna_key, nonce
    )
    _mem_mark("after_stream_dna_encode_map_pack")
    dna_length = metadata["dna_length"]
    try:
        import gc
        gc.collect()
    except Exception:
        pass

    # FIX10: mutate the packed buffer in place; do not allocate full-size
    # keystreams, forward intermediate, or a second diffusion output buffer.
    diffused_chunks = keyed_bidirectional_diffusion_in_place(
        packed_dna, diffusion_material, backward_diffusion_key, nonce
    )
    _mem_mark("after_diffusion_chunks")
    # FIX13: keep ciphertext in the existing chunked buffer. Perform CBC
    # block-by-block with explicit chaining and overwrite each plaintext block.
    # This avoids flatten() plus a second full-size AES ciphertext allocation.
    del packed_dna
    try:
        import gc
        gc.collect()
    except Exception:
        pass
    _mem_mark("before_aes_cbc_chunked")
    ciphertext = aes_cbc_encrypt_chunked_in_place(diffused_chunks, enc_key, nonce)
    ciphertext_length = len(ciphertext)
    _mem_mark("after_aes_cbc_chunked")
    _mem_mark("fix14_before_header_build")
    try:
        import gc
        gc.collect()
    except Exception:
        pass

    header = {
        "version": FORMAT_VERSION,
        "format": "ASQBioCrypto2026-V5.1",
        "cipher": "AES-256-CBC",
        "authentication": "HMAC-SHA-256",
        "padding": "PKCS7",
        "key_derivation": "HKDF-SHA-256",
        "dna_mapping": "HMAC-derived block substitution",
        "dna_block_size": DNA_BLOCK_SIZE,
        "diffusion": "AES-CTR-keyed-bidirectional-additive-v1",
        "diffusion_key_schedule": "HKDF-SHA-256-4-key-separation",
        "width": metadata["width"], "height": metadata["height"],
        "mode": metadata["mode"], "raw_length": metadata["raw_length"],
        "component_count": metadata["component_count"],
        "bit_padding": metadata["bit_padding"],
        "u_position": metadata["u_position"],
        "dna_length": dna_length,
        "dna_pack_padding": dna_pack_padding,
        "ciphertext_length": ciphertext_length,
        "original_sha256": metadata["original_sha256"]
    }
    envelope = make_envelope(header, nonce, ciphertext, mac_key)
    _mem_mark("after_hmac_envelope")
    del ciphertext
    del diffused_chunks
    try:
        import gc
        gc.collect()
    except Exception:
        pass
    elapsed = 0
    if hasattr(time, "ticks_ms"):
        elapsed = time.ticks_diff(time.ticks_ms(), started) / 1000
    return envelope, {
        "ciphertext_bytes": ciphertext_length,
        "envelope_bytes": len(envelope),
        "dna_length": dna_length,
        "encryption_time_s": elapsed
    }

PAIR_TO_G1 = {
    (65, 0): 0b101, (67, 0): 0b100,
    (71, 0): 0b001, (84, 0): 0b000,
    (65, 1): 0b111, (67, 1): 0b110,
    (71, 1): 0b011, (84, 1): 0b010
}

def decode_original_dna(dna_chain, header):
    if dna_chain.count(b"U") != 1:
        raise ValueError("Recovered DNA must contain exactly one U separator.")
    u = dna_chain.index(b"U")
    prime = dna_chain[:u]
    nuclides = dna_chain[u + 1:]
    if len(prime) != (len(nuclides) + 1) // 2:
        raise ValueError("DNA/Prime sequence lengths are inconsistent.")

    bit_padding = int(header["bit_padding"])
    if bit_padding < 0 or bit_padding > 2:
        raise ValueError("Invalid original binary padding.")
    raw = bytearray()
    digit_count = 0
    digit_acc = 0
    width_value = 0
    pixel_digits = 0
    pixel_value = 0
    pending_pixel = 0
    raw_expected = int(header["raw_length"])
    bits_seen = 0
    nibble = 0
    nibble_bits = 0

    for i, nuclide in enumerate(nuclides):
        pair_index = i // 2
        pval = b"ACGT".index(bytes((prime[pair_index],)))
        prime_bit = (pval >> 1) & 1 if i % 2 == 0 else pval & 1
        try:
            g1 = PAIR_TO_G1[(nuclide, prime_bit)]
        except KeyError:
            raise ValueError("DNA/Prime reconstruction failed.")
        for shift in (2, 1, 0):
            bit = (g1 >> shift) & 1
            if bits_seen < bit_padding:
                bits_seen += 1
                continue
            nibble = (nibble << 1) | bit
            nibble_bits += 1
            if nibble_bits == 4:
                if nibble > 9:
                    raise ValueError("Invalid decimal digit in recovered stream.")
                if digit_count < 5:
                    width_value = width_value * 10 + nibble
                else:
                    pending_pixel = pending_pixel * 10 + nibble
                    pixel_digits += 1
                    if pixel_digits == 3:
                        if pending_pixel > 255:
                            raise ValueError("Recovered pixel component is outside 8-bit range.")
                        raw.append(pending_pixel)
                        pending_pixel = 0
                        pixel_digits = 0
                digit_count += 1
                nibble = 0
                nibble_bits = 0
            bits_seen += 1

    if digit_count < 5 or nibble_bits or pixel_digits:
        raise ValueError("Recovered decimal stream is incomplete.")
    if width_value != int(header["width"]):
        raise ValueError("Recovered width does not match authenticated header.")
    if len(raw) != raw_expected:
        raise ValueError("Recovered raw byte count does not match header.")
    return bytes(raw)

def decode_original_dna_without_separator(dna_without_u, header):
    """Decode V6 DNA without constructing a second buffer containing U."""
    u_position = int(header["u_position"])
    if u_position < 0 or u_position > len(dna_without_u):
        raise ValueError("Invalid U-separator position.")

    prime_count = u_position
    nuclide_count = len(dna_without_u) - u_position
    if prime_count != (nuclide_count + 1) // 2:
        raise ValueError("DNA/Prime sequence lengths are inconsistent.")

    bit_padding = int(header["bit_padding"])
    if bit_padding < 0 or bit_padding > 2:
        raise ValueError("Invalid original binary padding.")

    raw = bytearray()
    digit_count = 0
    width_value = 0
    pixel_digits = 0
    pending_pixel = 0
    raw_expected = int(header["raw_length"])
    bits_seen = 0
    nibble = 0
    nibble_bits = 0
    prime_values = {65: 0, 67: 1, 71: 2, 84: 3}

    for i in range(nuclide_count):
        pair_index = i // 2
        prime_symbol = dna_without_u[pair_index]
        pval = prime_values.get(prime_symbol)
        if pval is None:
            raise ValueError("Invalid prime-equivalent nucleotide.")
        prime_bit = (pval >> 1) & 1 if i % 2 == 0 else pval & 1
        nuclide = dna_without_u[u_position + i]
        g1 = PAIR_TO_G1.get((nuclide, prime_bit))
        if g1 is None:
            raise ValueError("DNA/Prime reconstruction failed.")

        for shift in (2, 1, 0):
            bit = (g1 >> shift) & 1
            if bits_seen < bit_padding:
                bits_seen += 1
                continue
            nibble = (nibble << 1) | bit
            nibble_bits += 1
            if nibble_bits == 4:
                if nibble > 9:
                    raise ValueError("Invalid decimal digit in recovered stream.")
                if digit_count < 5:
                    width_value = width_value * 10 + nibble
                else:
                    pending_pixel = pending_pixel * 10 + nibble
                    pixel_digits += 1
                    if pixel_digits == 3:
                        if pending_pixel > 255:
                            raise ValueError("Recovered pixel component is outside 8-bit range.")
                        raw.append(pending_pixel)
                        pending_pixel = 0
                        pixel_digits = 0
                digit_count += 1
                nibble = 0
                nibble_bits = 0
            bits_seen += 1

    if digit_count < 5 or nibble_bits or pixel_digits:
        raise ValueError("Recovered decimal stream is incomplete.")
    if width_value != int(header["width"]):
        raise ValueError("Recovered width does not match authenticated header.")
    if len(raw) != raw_expected:
        raise ValueError("Recovered raw byte count does not match header.")
    return raw



def decode_original_from_packed_stream(packed, padding, header, dna_key, nonce):
    """Stream unpack + inverse DNA substitution directly into raw-byte decoding.

    No expanded DNA bytearray is allocated. Packed symbols are decoded one at
    a time, reverse-mapped using the original 128-symbol block boundaries,
    then consumed by the original DNA/Prime reconstruction logic.
    """
    if padding < 0 or padding > 3:
        raise ValueError("Invalid DNA packing padding.")
    logical_length = len(packed) * 4 - padding
    if logical_length < 0 or logical_length != int(header["dna_length"]) - 1:
        raise ValueError("Packed DNA length does not match authenticated header.")

    u_position = int(header["u_position"])
    nuclide_count = logical_length - u_position
    if u_position < 0 or nuclide_count < 0:
        raise ValueError("Invalid U-separator position.")
    if u_position != (nuclide_count + 1) // 2:
        raise ValueError("DNA/Prime sequence lengths are inconsistent.")

    bit_padding = int(header["bit_padding"])
    if bit_padding < 0 or bit_padding > 2:
        raise ValueError("Invalid original binary padding.")

    # FIX21: allocate the exact recovered payload once. Repeated append()
    # growth can fragment the MicroPython heap for 128x128 and larger payloads.
    raw_expected = int(header["raw_length"])
    try:
        import gc
        gc.collect()
        print("MEMORY_STAGE, fix23_before_chunked_raw_alloc,free_bytes,", gc.mem_free())
    except Exception:
        pass
    # Use smaller chunks than the 1-KiB benchmark input: this reduces the
    # largest contiguous allocation required on a fragmented ESP32 heap.
    raw = ChunkedByteBuffer(raw_expected, 256)
    raw_write_index = 0
    try:
        import gc
        print("MEMORY_STAGE, fix23_after_chunked_raw_alloc,free_bytes,", gc.mem_free())
    except Exception:
        pass
    digit_count = 0
    width_value = 0
    pixel_digits = 0
    pending_pixel = 0
    bits_seen = 0
    nibble = 0
    nibble_bits = 0
    prime_values = {65: 0, 67: 1, 71: 2, 84: 3}
    pair_lut = PAIR_TO_G1
    active_block = -1
    reverse_mapping = None
    prime_active_block = -1
    prime_reverse_mapping = None
    stream_index = 0

    for packed_value in packed:
        code = (packed_value >> 6) & 3
        for shift in (6, 4, 2, 0):
            if stream_index >= logical_length:
                break
            if shift != 6:
                code = (packed_value >> shift) & 3
            block_index = stream_index // DNA_BLOCK_SIZE
            if block_index != active_block:
                _, reverse_mapping = block_permutation(dna_key, nonce, block_index)
                active_block = block_index
            mapped_symbol = VALUE_TO_DNA[code]
            original_symbol = reverse_mapping.get(mapped_symbol)
            if original_symbol is None:
                raise ValueError("DNA mapping input contains an invalid nucleotide.")

            if stream_index < u_position:
                # Prime-equivalent sequence is stored before the U separator.
                pass
            else:
                nuclide_index = stream_index - u_position
                pair_index = nuclide_index // 2
                prime_symbol = None
                # The paired prime symbol is already present at pair_index.
                # For streaming, retrieve it from the packed source without
                # retaining a second DNA buffer.
                prime_stream_index = pair_index
                prime_packed_index = prime_stream_index // 4
                prime_shift = 6 - 2 * (prime_stream_index % 4)
                prime_code = (packed[prime_packed_index] >> prime_shift) & 3
                prime_block = prime_stream_index // DNA_BLOCK_SIZE
                if prime_block != prime_active_block:
                    _, prime_reverse_mapping = block_permutation(dna_key, nonce, prime_block)
                    prime_active_block = prime_block
                prime_symbol = prime_reverse_mapping.get(VALUE_TO_DNA[prime_code])
                if prime_symbol not in prime_values:
                    raise ValueError("Invalid prime-equivalent nucleotide.")
                pval = prime_values[prime_symbol]
                prime_bit = ((pval >> 1) & 1) if (nuclide_index % 2 == 0) else (pval & 1)
                g1 = pair_lut.get((original_symbol, prime_bit))
                if g1 is None:
                    raise ValueError("DNA/Prime reconstruction failed.")
                for bit_shift in (2, 1, 0):
                    bit = (g1 >> bit_shift) & 1
                    if bits_seen < bit_padding:
                        bits_seen += 1
                        continue
                    nibble = (nibble << 1) | bit
                    nibble_bits += 1
                    if nibble_bits == 4:
                        if nibble > 9:
                            raise ValueError("Invalid decimal digit in recovered stream.")
                        if digit_count < 5:
                            width_value = width_value * 10 + nibble
                        else:
                            pending_pixel = pending_pixel * 10 + nibble
                            pixel_digits += 1
                            if pixel_digits == 3:
                                if pending_pixel > 255:
                                    raise ValueError("Recovered pixel component is outside 8-bit range.")
                                if raw_write_index >= raw_expected:
                                    raise ValueError("Recovered output exceeds authenticated length.")
                                raw[raw_write_index] = pending_pixel
                                raw_write_index += 1
                                pending_pixel = 0
                                pixel_digits = 0
                        digit_count += 1
                        nibble = 0
                        nibble_bits = 0
                    bits_seen += 1
            stream_index += 1

    if stream_index != logical_length:
        raise ValueError("DNA stream length mismatch.")
    if digit_count < 5 or nibble_bits or pixel_digits:
        raise ValueError("Recovered decimal stream is incomplete.")
    if width_value != int(header["width"]):
        raise ValueError("Recovered width does not match authenticated header.")
    if raw_write_index != raw_expected:
        raise ValueError("Recovered raw byte count does not match header.")
    return raw

def decrypt_raw_image(envelope, secret_key=SECRET_KEY):
    _mem_mark("decrypt_start")
    header, nonce, ciphertext, tag, authenticated_data = parse_envelope(envelope)
    _mem_mark("after_envelope_parse")
    if header.get("authentication") != "HMAC-SHA-256":
        raise ValueError("Unsupported authentication configuration.")
    if (int(header.get("version", -1)) != 3 or
        header.get("cipher") != "AES-256-CBC" or
        header.get("padding") != "PKCS7" or
        header.get("diffusion") != "AES-CTR-keyed-bidirectional-additive-v1"):
        raise ValueError("This simulator build accepts V6/V5.1 version-3 containers only.")

    enc_key, mac_key, dna_key, diffusion_material = derive_subkeys_v51(secret_key, nonce)
    expected_tag = hmac_sha256_parts(mac_key, authenticated_data)
    if not constant_time_equal(expected_tag, tag):
        raise ValueError("Authentication failed: wrong key or modified data.")
    _mem_mark("after_hmac_verify")

    # Authentication is verified before any decryption operation.
    backward_key = sha256(
        b"ASQBioCrypto2026-V5.1-backward" + diffusion_material
    )
    _mem_mark("fix16_before_blockwise_aes_decrypt")
    diffused = aes_cbc_decrypt(ciphertext, enc_key, nonce)
    _mem_mark("fix16_after_blockwise_aes_decrypt")
    _mem_mark("after_aes_decrypt")
    _mem_mark("fix17_before_chunked_inverse_diffusion")
    packed_dna = keyed_bidirectional_diffusion_inverse(
        diffused, diffusion_material, backward_key, nonce
    )
    del diffused
    try:
        import gc
        gc.collect()
    except Exception:
        pass
    _mem_mark("fix17_after_chunked_inverse_diffusion")
    _mem_mark("after_diffusion_inverse")
    # FIX7: stream packed symbols through inverse mapping and DNA/Prime
    # reconstruction. No expanded DNA buffer or reverse-mapped copy is made.
    try:
        import gc
        gc.collect()
        print("MEMORY_STAGE, before_stream_dna_decode,free_bytes,", gc.mem_free())
    except Exception:
        pass
    raw = decode_original_from_packed_stream(
        packed_dna, int(header["dna_pack_padding"]), header, dna_key, nonce
    )
    del packed_dna
    _mem_mark("after_stream_dna_decode")
    _mem_mark("after_original_reconstruction")
    if sha256(raw).hex() != str(header["original_sha256"]):
        raise ValueError("Recovered image fingerprint does not match header.")
    mode = str(header["mode"])
    width = int(header["width"])
    height = int(header["height"])
    expected = width * height * (1 if mode == "L" else 3 if mode == "RGB" else 0)
    if expected == 0 or len(raw) != expected:
        raise ValueError("Image mode, dimensions and recovered data are inconsistent.")
    return raw, {"width": width, "height": height, "mode": mode,
                 "integrity_verified": True, "exact_reconstruction": True}

# ---------------- Wokwi scalability benchmark ----------------
def _elapsed_seconds(start):
    if hasattr(time, "ticks_ms"):
        return time.ticks_diff(time.ticks_ms(), start) / 1000
    return 0.0

def _free_memory():
    try:
        import gc
        gc.collect()
        return gc.mem_free()
    except Exception:
        return -1

def _mem_mark(stage):
    """Diagnostic memory snapshot; deliberately does not force GC."""
    try:
        import gc
        print("MEMORY_STAGE,", stage, ",free_bytes,", gc.mem_free())
    except Exception:
        print("MEMORY_STAGE,", stage, ",free_bytes,NA")

def run_benchmark():
    print("\\n====================================================")
    print(" ASQBioCrypto2026 V6 - ESP32 / Wokwi FIX27")
    print(" Original V5.1/V6 crypto + file-backed DNA buffer + zero-copy envelope")
    print("====================================================")
    print("Platform:", sys.platform)
    print("MicroPython:", sys.version)
    print("Free memory at start:", _free_memory())
    print("\\nTests use deterministic raw pixel payloads. Packed DNA stage is file-backed.")
    print("Allowed sizes: 150x150 and 512x512; modes: L and RGB.")
    print("\\nCSV_HEADER,width,height,mode,raw_bytes,encrypt_s,decrypt_s,throughput_Bps,free_before,free_after,roundtrip,tamper,status")
    cases = ((150,150,"L"), (150,150,"RGB"), (512,512,"L"), (512,512,"RGB"))
    results = []
    for width, height, mode in cases:
        raw_length = width * height * (1 if mode == "L" else 3)
        print("\\n----------------------------------------------------")
        print("TEST:", width, "x", height, "| Mode:", mode, "| Raw bytes:", raw_length)
        free_before = _free_memory()
        original = encrypted = recovered = tampered = None
        try:
            original = ChunkedByteBuffer(raw_length, 1024)
            for i in range(raw_length):
                original[i] = (i * 37 + 11) & 255
            encrypted, enc_info = encrypt_raw_image(original, width, height, mode)
            t0 = time.ticks_ms() if hasattr(time, "ticks_ms") else 0
            recovered, dec_info = decrypt_raw_image(encrypted)
            decrypt_s = _elapsed_seconds(t0)
            roundtrip = recovered == original
            hlen = struct.unpack(">H", encrypted[len(MAGIC):len(MAGIC)+2])[0]
            cipher_offset = len(MAGIC) + 2 + hlen + 16
            # Modify one ciphertext byte temporarily; HMAC must reject it
            # before AES decryption. Restore it before the real round trip.
            original_cipher_byte = encrypted[cipher_offset]
            encrypted[cipher_offset] = original_cipher_byte ^ 1
            tamper_ok = False
            try:
                decrypt_raw_image(encrypted)
            except ValueError as exc:
                tamper_ok = ("Authentication failed" in str(exc))
            finally:
                encrypted[cipher_offset] = original_cipher_byte
            throughput = raw_length / enc_info["encryption_time_s"] if enc_info["encryption_time_s"] > 0 else 0
            free_after = _free_memory()
            status = "PASS" if roundtrip and tamper_ok else "FAIL"
            row = (width,height,mode,raw_length,enc_info["encryption_time_s"],decrypt_s,
                   throughput,free_before,free_after,roundtrip,tamper_ok,status)
            results.append(row)
            print("DNA length:", enc_info["dna_length"])
            print("Ciphertext bytes:", enc_info["ciphertext_bytes"])
            print("Envelope bytes:", enc_info["envelope_bytes"])
            print("Encryption time (s):", enc_info["encryption_time_s"])
            print("Decryption time (s):", decrypt_s)
            print("HMAC + exact reconstruction:", "PASS" if roundtrip else "FAIL")
            print("Tamper detection:", "PASS" if tamper_ok else "FAIL")
            print("Free memory before/after:", free_before, "/", free_after)
            print("RESULT:", status)
            print("CSV_ROW,", ",".join(str(x) for x in row))
        except MemoryError:
            free_after = _free_memory()
            print("RESULT: MEMORY_LIMIT")
            results.append((width,height,mode,raw_length,"NA","NA","NA",free_before,free_after,False,False,"MEMORY_LIMIT"))
        except Exception as exc:
            free_after = _free_memory()
            print("RESULT: ERROR")
            print("Error:", repr(exc))
            results.append((width,height,mode,raw_length,"NA","NA","NA",free_before,free_after,False,False,"ERROR"))
        finally:
            original = encrypted = recovered = tampered = None
            cleanup_file_backed_buffers()
            try:
                import gc
                gc.collect()
            except Exception:
                pass
    print("\\n================ FINAL SUMMARY ================")
    print("width,height,mode,raw_bytes,encrypt_s,decrypt_s,throughput_Bps,free_before,free_after,roundtrip,tamper,status")
    for row in results:
        print(",".join(str(x) for x in row))
    print("Free memory at end:", _free_memory())
    print("================================================")

run_benchmark()
