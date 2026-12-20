#!/usr/bin/env python3
import argparse
import base64
import hashlib
import lzma
import marshal
import os
import re
import sys
import zlib

AUTHOR = "SahrulGunawanID"
DEFAULT_KEY = "SG-ID-LOCK-2026"
DEFAULT_LAYERS = 3


def xor_bytes(data: bytes, key: bytes) -> bytes:
    if not data or not key:
        return data
    full_key = (key * (len(data) // len(key) + 1))[: len(data)]
    return (
        int.from_bytes(data, "big") ^ int.from_bytes(full_key, "big")
    ).to_bytes(len(data), "big")


def encode_payload(raw: bytes, key: str, layers: int) -> bytes:
    data = raw
    for i in range(layers):
        layer_key = hashlib.sha256(f"{key}|L{i}".encode("utf-8")).digest()
        data = xor_bytes(data[::-1], layer_key)
        data = zlib.compress(data, level=9)
        data = lzma.compress(data)
        data = base64.b85encode(data)
    return data


def decode_payload(data: bytes, key: str, layers: int) -> bytes:
    out = data
    for i in reversed(range(layers)):
        layer_key = hashlib.sha256(f"{key}|L{i}".encode("utf-8")).digest()
        out = base64.b85decode(out)
        out = lzma.decompress(out)
        out = zlib.decompress(out)
        out = xor_bytes(out, layer_key)[::-1]
    return out


def build_stub(payload: bytes, key: str, layers: int) -> str:
    key_hash = hashlib.sha256(key.encode("utf-8")).digest()
    sig = hashlib.sha256(payload + key_hash + str(layers).encode()).hexdigest()

    # Logika loader disembunyikan dalam marshal + zlib + b85
    loader_code = f"""
import base64 as _b, hashlib as _h, lzma as _l, sys as _s, zlib as _z
def _x(d, k):
    if not d: return d
    f = (k * (len(d) // len(k) + 1))[:len(d)]
    return (int.from_bytes(d, 'big') ^ int.from_bytes(f, 'big')).to_bytes(len(d), 'big')
def _run(p, key, layers, expected_sig):
    kh = _h.sha256(key.encode('utf-8')).digest()
    if _h.sha256(p + kh + str(layers).encode()).hexdigest() != expected_sig:
        _s.stderr.write("[!] ERROR: File rusak, key salah, atau telah dimodifikasi!\\n")
        _s.exit(1)
    try:
        out = p
        for i in reversed(range(layers)):
            lk = _h.sha256(f"{{key}}|L{{i}}".encode('utf-8')).digest()
            out = _x(_z.decompress(_l.decompress(_b.b85decode(out))), lk)[::-1]
        code = compile(out.decode('utf-8'), "<{AUTHOR}>", "exec")
        exec(code, globals())
    except Exception:
        _s.stderr.write("[!] ERROR: Gagal mendekripsi payload (integritas gagal)!\\n")
        _s.exit(1)
_run(_P, _K, _L, _S)
"""
    compiled_loader = compile(loader_code, f"<{AUTHOR}_loader>", "exec")
    marshaled = base64.b85encode(
        zlib.compress(marshal.dumps(compiled_loader), level=9)
    )

    return (
        f"# Protected by {AUTHOR} | PyCrypt Multi-Layer\n"
        f"# Warning: Modifying this file will break integrity verification!\n"
        f"_K = {key!r}\n"
        f"_L = {layers}\n"
        f"_S = {sig!r}\n"
        f"_P = {payload!r}\n"
        f"_M = {marshaled!r}\n"
        f"import base64, marshal, zlib\n"
        f"exec(marshal.loads(zlib.decompress(base64.b85decode(_M))), globals())\n"
    )


def extract_encoded(content: str):
    m_k = re.search(r"^_K = (.+)$", content, re.MULTILINE)
    m_l = re.search(r"^_L = (\d+)$", content, re.MULTILINE)
    m_s = re.search(r"^_S = (.+)$", content, re.MULTILINE)
    m_p = re.search(r"^_P = (b.+)$", content, re.MULTILINE)

    if not all([m_k, m_l, m_s, m_p]):
        raise ValueError("Format file bukan hasil encode PyCrypt!")

    import ast
    key = ast.literal_eval(m_k.group(1))
    layers = int(m_l.group(1))
    sig = ast.literal_eval(m_s.group(1))
    payload = ast.literal_eval(m_p.group(1))
    return key, layers, sig, payload


def cmd_encode(args):
    if not os.path.isfile(args.file):
        print(f"[!] File tidak ditemukan: {args.file}")
        sys.exit(1)

    with open(args.file, "rb") as f:
        raw = f.read()

    key = args.key or DEFAULT_KEY
    layers = max(1, min(args.layers, 10))
    payload = encode_payload(raw, key, layers)
    output_text = build_stub(payload, key, layers)

    with open(args.output, "w", encoding="utf-8") as f:
        f.write(output_text)

    print(f"[+] ENCODE SUKSES: {args.file} -> {args.output}")
    print(f"    Layer: {layers} | Ukuran awal: {len(raw)} B -> Akhir: {len(output_text)} B")


def cmd_decode(args):
    if not os.path.isfile(args.file):
        print(f"[!] File tidak ditemukan: {args.file}")
        sys.exit(1)

    with open(args.file, "r", encoding="utf-8") as f:
        content = f.read()

    try:
        stored_key, layers, sig, payload = extract_encoded(content)
    except Exception as e:
        print(f"[!] ERROR: {e}")
        sys.exit(1)

    key = args.key or stored_key
    key_hash = hashlib.sha256(key.encode("utf-8")).digest()
    if hashlib.sha256(payload + key_hash + str(layers).encode()).hexdigest() != sig:
        print("[!] ERROR: Integritas gagal! File telah dimodifikasi atau key salah.")
        sys.exit(1)

    try:
        raw = decode_payload(payload, key, layers)
    except Exception:
        print("[!] ERROR: Gagal decode payload (data rusak / key salah).")
        sys.exit(1)

    with open(args.output, "wb") as f:
        f.write(raw)

    print(f"[+] DECODE SUKSES: {args.file} -> {args.output}")
    print(f"    Ukuran dipulihkan: {len(raw)} B")


def main():
    parser = argparse.ArgumentParser(
        description=f"PyCrypt Encode/Decode ({AUTHOR})"
    )
    sub = parser.add_subparsers(dest="mode", required=True)

    p_enc = sub.add_parser("encode", help="Encode & proteksi file Python")
    p_enc.add_argument("-f", "--file", required=True, help="File input (.py)")
    p_enc.add_argument("-o", "--output", required=True, help="File output (.py)")
    p_enc.add_argument("-l", "--layers", type=int, default=DEFAULT_LAYERS, help="Jumlah layer (default: 3, max: 10)")
    p_enc.add_argument("-k", "--key", help="Custom key (opsional)")
    p_enc.set_defaults(func=cmd_encode)

    p_dec = sub.add_parser("decode", help="Decode file hasil encode")
    p_dec.add_argument("-f", "--file", required=True, help="File input ter-encode")
    p_dec.add_argument("-o", "--output", required=True, help="File output (.py)")
    p_dec.add_argument("-k", "--key", help="Custom key (jika saat encode pakai -k)")
    p_dec.set_defaults(func=cmd_decode)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
