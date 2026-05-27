#!/usr/bin/env python3
"""
decrypt_tool.py — VaultPDF Standalone Decryption Utility
=========================================================
Convert any AES-256-CBC encrypted .enc file back to its original PDF
without needing to run the Flask web server.

Usage:
    python decrypt_tool.py <input.enc> [output.pdf] [--key-file PATH] [--key-hex HEX]

Examples:
    # Use the server's auto-generated key (default)
    python decrypt_tool.py uploads/abc123.enc

    # Specify output path
    python decrypt_tool.py uploads/abc123.enc ~/Desktop/recovered.pdf

    # Use a custom key file
    python decrypt_tool.py uploads/abc123.enc --key-file /path/to/.server.key

    # Use a raw hex key (64 hex chars = 32 bytes = AES-256)
    python decrypt_tool.py uploads/abc123.enc --key-hex 0011aabb...

    # Batch decrypt all .enc files in a folder
    python decrypt_tool.py --batch uploads/ --out-dir recovered/
"""

import os
import sys
import struct
import argparse
import tempfile
from pathlib import Path

# ── Dependency check ─────────────────────────────────────────────────────────
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
except ImportError:
    print("ERROR: 'cryptography' package not found.")
    print("Install it with:  pip install cryptography")
    sys.exit(1)

# ── Constants ─────────────────────────────────────────────────────────────────
IV_SIZE    = 16          # AES block size / IV length
KEY_SIZE   = 32          # AES-256 = 32 bytes
CHUNK_SIZE = 64 * 1024   # 64 KB streaming chunks
PDF_MAGIC  = b'%PDF'     # PDF magic bytes for output validation

# Default key file path (same as app.py uses)
DEFAULT_KEY_FILE = Path(__file__).parent / '.server.key'


# ── Key loading ───────────────────────────────────────────────────────────────

def load_key_from_file(key_path: str) -> bytes:
    """Load a 32-byte AES-256 key from a binary key file."""
    path = Path(key_path)
    if not path.exists():
        raise FileNotFoundError(f"Key file not found: {key_path}")
    key = path.read_bytes()
    if len(key) != KEY_SIZE:
        raise ValueError(
            f"Key file must be exactly {KEY_SIZE} bytes. "
            f"Got {len(key)} bytes from '{key_path}'."
        )
    return key


def load_key_from_hex(hex_str: str) -> bytes:
    """Parse a 64-character hex string into a 32-byte AES-256 key."""
    hex_str = hex_str.strip()
    if len(hex_str) != KEY_SIZE * 2:
        raise ValueError(
            f"Hex key must be exactly {KEY_SIZE * 2} hex characters (= 32 bytes). "
            f"Got {len(hex_str)} characters."
        )
    try:
        return bytes.fromhex(hex_str)
    except ValueError as e:
        raise ValueError(f"Invalid hex key: {e}")


# ── Core decrypt ──────────────────────────────────────────────────────────────

def decrypt_enc_to_pdf(input_path: str, output_path: str, key: bytes) -> int:
    """
    Decrypt an AES-256-CBC .enc file back to a PDF file.

    .enc file format (written by encrypt_file in crypto.py):
        [16 bytes IV] [8 bytes original file size, little-endian uint64] [encrypted data]

    Args:
        input_path:  Path to the encrypted .enc file.
        output_path: Path where the decrypted PDF will be written.
        key:         32-byte AES-256 key.

    Returns:
        Number of bytes written to output_path.

    Raises:
        ValueError:      If the .enc header is malformed or key is wrong size.
        FileNotFoundError: If input_path does not exist.
    """
    input_path  = Path(input_path)
    output_path = Path(output_path)

    if not input_path.exists():
        raise FileNotFoundError(f"Encrypted file not found: {input_path}")

    if len(key) != KEY_SIZE:
        raise ValueError(f"Key must be {KEY_SIZE} bytes for AES-256. Got {len(key)}.")

    enc_size = input_path.stat().st_size
    min_size = IV_SIZE + 8  # IV + size header, before any data
    if enc_size < min_size:
        raise ValueError(
            f"File too small to be a valid .enc file "
            f"(need ≥ {min_size} bytes, got {enc_size})."
        )

    with open(input_path, 'rb') as fin:
        # ── Read header ──
        iv = fin.read(IV_SIZE)
        if len(iv) != IV_SIZE:
            raise ValueError("Truncated .enc file: could not read IV.")

        size_bytes = fin.read(8)
        if len(size_bytes) != 8:
            raise ValueError("Truncated .enc file: could not read original size.")
        original_size = struct.unpack('<Q', size_bytes)[0]

        if original_size == 0:
            raise ValueError("Invalid .enc file: stored original size is 0.")

        # ── Set up AES-256-CBC decryptor ──
        cipher = Cipher(
            algorithms.AES(key),
            modes.CBC(iv),
            backend=default_backend()
        )
        decryptor = cipher.decryptor()

        # ── Decrypt to a temp file first, then move (atomic-ish) ──
        tmp_fd, tmp_path = tempfile.mkstemp(suffix='.pdf.tmp',
                                             dir=output_path.parent)
        try:
            bytes_written = 0
            with os.fdopen(tmp_fd, 'wb') as fout:
                while True:
                    chunk = fin.read(CHUNK_SIZE)
                    if not chunk:
                        break

                    decrypted = decryptor.update(chunk)

                    # Trim padding on last write so we restore exactly original_size bytes
                    remaining = original_size - bytes_written
                    if len(decrypted) >= remaining:
                        decrypted = decrypted[:remaining]

                    fout.write(decrypted)
                    bytes_written += len(decrypted)

                # Flush any remaining buffered bytes from the decryptor
                final_bytes = decryptor.finalize()
                remaining = original_size - bytes_written
                if remaining > 0 and final_bytes:
                    fout.write(final_bytes[:remaining])
                    bytes_written += min(len(final_bytes), remaining)

            # ── Validate output is a real PDF ──
            with open(tmp_path, 'rb') as check:
                magic = check.read(4)
            if magic != PDF_MAGIC:
                raise ValueError(
                    "Decryption produced invalid output — the first 4 bytes are not "
                    f"'%PDF'. Got: {magic!r}. Check that you are using the correct key."
                )

            # ── Move temp → final output ──
            output_path.parent.mkdir(parents=True, exist_ok=True)
            os.replace(tmp_path, output_path)
            return bytes_written

        except Exception:
            # Clean up temp on any failure
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise


# ── Batch mode ────────────────────────────────────────────────────────────────

def batch_decrypt(input_dir: str, output_dir: str, key: bytes) -> tuple[int, int]:
    """
    Decrypt all .enc files in input_dir, writing PDFs to output_dir.

    Returns:
        (success_count, failure_count)
    """
    input_dir  = Path(input_dir)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    enc_files = sorted(input_dir.glob('*.enc'))
    if not enc_files:
        print(f"  No .enc files found in '{input_dir}'.")
        return 0, 0

    ok = 0
    fail = 0
    for enc_file in enc_files:
        out_name = enc_file.stem + '.pdf'
        out_path = output_dir / out_name
        try:
            size = decrypt_enc_to_pdf(str(enc_file), str(out_path), key)
            kb = size / 1024
            print(f"  ✓  {enc_file.name}  →  {out_path.name}  ({kb:.1f} KB)")
            ok += 1
        except Exception as e:
            print(f"  ✗  {enc_file.name}  FAILED: {e}")
            fail += 1

    return ok, fail


# ── CLI ───────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='decrypt_tool.py',
        description='VaultPDF — Decrypt AES-256 .enc files back to PDF',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )

    # Single-file mode
    p.add_argument(
        'input',
        nargs='?',
        metavar='INPUT.enc',
        help='Path to the encrypted .enc file (omit when using --batch).',
    )
    p.add_argument(
        'output',
        nargs='?',
        metavar='OUTPUT.pdf',
        help=(
            'Destination PDF path. '
            'Defaults to INPUT with the .enc extension replaced by .pdf '
            'in the current working directory.'
        ),
    )

    # Batch mode
    p.add_argument(
        '--batch',
        metavar='DIR',
        help='Decrypt all .enc files in this directory.',
    )
    p.add_argument(
        '--out-dir',
        metavar='DIR',
        default='decrypted',
        help='Output directory for --batch mode (default: ./decrypted/).',
    )

    # Key source (mutually exclusive)
    key_group = p.add_mutually_exclusive_group()
    key_group.add_argument(
        '--key-file',
        metavar='PATH',
        help=(
            f'Path to the binary 32-byte key file '
            f'(default: {DEFAULT_KEY_FILE}).'
        ),
    )
    key_group.add_argument(
        '--key-hex',
        metavar='HEX',
        help='AES-256 key as a 64-character hex string.',
    )

    return p


def main():
    parser = build_parser()
    args   = parser.parse_args()

    # ── Must have either single-file or batch input ──
    if not args.input and not args.batch:
        parser.print_help()
        sys.exit(0)

    if args.input and args.batch:
        parser.error("Specify either INPUT.enc or --batch, not both.")

    # ── Load key ──
    try:
        if args.key_hex:
            key = load_key_from_hex(args.key_hex)
            key_source = 'hex argument'
        elif args.key_file:
            key = load_key_from_file(args.key_file)
            key_source = args.key_file
        else:
            # Default: auto-detect the server key
            key = load_key_from_file(str(DEFAULT_KEY_FILE))
            key_source = str(DEFAULT_KEY_FILE)
    except (FileNotFoundError, ValueError) as e:
        print(f"\n  ERROR loading key: {e}\n")
        print("  Tip: run from the project root so the default .server.key is found,")
        print("       or pass --key-file / --key-hex explicitly.\n")
        sys.exit(1)

    print(f"\n  🔐 VaultPDF Decryption Tool")
    print(f"  Key source : {key_source}")

    # ── Batch mode ──
    if args.batch:
        print(f"  Mode       : batch")
        print(f"  Input dir  : {args.batch}")
        print(f"  Output dir : {args.out_dir}")
        print()
        ok, fail = batch_decrypt(args.batch, args.out_dir, key)
        print()
        print(f"  Done — {ok} succeeded, {fail} failed.")
        sys.exit(1 if fail else 0)

    # ── Single-file mode ──
    input_path = Path(args.input)

    if args.output:
        output_path = Path(args.output)
    else:
        # Replace .enc with .pdf in the current directory
        output_path = Path.cwd() / (input_path.stem + '.pdf')

    print(f"  Mode       : single file")
    print(f"  Input      : {input_path}")
    print(f"  Output     : {output_path}")
    print()

    try:
        size = decrypt_enc_to_pdf(str(input_path), str(output_path), key)
        kb = size / 1024
        print(f"  ✓  Decryption successful — {kb:.1f} KB written to:")
        print(f"     {output_path.resolve()}\n")
    except FileNotFoundError as e:
        print(f"  ✗  File not found: {e}\n")
        sys.exit(1)
    except ValueError as e:
        print(f"  ✗  Decryption error: {e}\n")
        print("  Common causes:")
        print("    • Wrong key — you must use the same .server.key that encrypted the file.")
        print("    • Corrupted .enc file — the file may be incomplete or modified.")
        print("    • Wrong file — the input may not be a VaultPDF .enc file.\n")
        sys.exit(1)
    except Exception as e:
        print(f"  ✗  Unexpected error: {e}\n")
        sys.exit(1)


if __name__ == '__main__':
    main()
