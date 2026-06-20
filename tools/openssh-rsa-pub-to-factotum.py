#!/usr/bin/env python3
import argparse
import base64
import struct
import sys


def read_string(buf, off):
    if off + 4 > len(buf):
        raise ValueError("truncated SSH string")
    n = struct.unpack(">I", buf[off : off + 4])[0]
    off += 4
    if off + n > len(buf):
        raise ValueError("truncated SSH string")
    return buf[off : off + n], off + n


def read_mpint(buf, off):
    raw, off = read_string(buf, off)
    return int.from_bytes(raw, "big"), off


def main():
    p = argparse.ArgumentParser(
        description="Convert an OpenSSH ssh-rsa public key to a Plan 9 factotum verifier key."
    )
    p.add_argument("pubkey", nargs="?", help="OpenSSH .pub file, defaults to stdin")
    p.add_argument("--user", default="glenda")
    p.add_argument("--service", default="ssh")
    args = p.parse_args()

    text = open(args.pubkey, encoding="utf-8").read() if args.pubkey else sys.stdin.read()
    parts = text.strip().split()
    if len(parts) < 2 or parts[0] != "ssh-rsa":
        raise SystemExit("expected an OpenSSH ssh-rsa public key")

    blob = base64.b64decode(parts[1])
    kind, off = read_string(blob, 0)
    if kind != b"ssh-rsa":
        raise SystemExit("expected an ssh-rsa key blob")
    e, off = read_mpint(blob, off)
    n, off = read_mpint(blob, off)
    if off != len(blob):
        raise SystemExit("unexpected trailing data in key blob")

    size = (n.bit_length() + 7) // 8 * 8
    print(
        "key proto=rsa role=verify "
        f"service={args.service} user={args.user} size={size} "
        f"ek={e:X} n={n:X}"
    )


if __name__ == "__main__":
    main()

