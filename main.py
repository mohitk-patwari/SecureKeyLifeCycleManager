#!/usr/bin/env python3
"""
SecureKeyLifeCycleManager - Command Line Interface (CLI)
--------------------------------------------------------
This CLI provides operational access to the Secure Key Manager:
    - Generate AES-256-GCM keys wrapped with RSA-OAEP
    - Retrieve (unwrap) keys using password-protected RSA private key
    - Rotate keys
    - View metadata
    - Demo encryption/decryption

This file intentionally contains NO cryptographic logic.
All cryptographic functions are implemented in key_manager.py.
"""

import argparse
import base64
import json
import os
import traceback

from getpass import getpass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from key_manager import KeyManager


# ---------------------------------------------------------------------
# Utility Functions
# ---------------------------------------------------------------------

def prompt_passphrase_bytes():
    """
    Securely reads the RSA private key passphrase.
    Returns passphrase as UTF-8 encoded bytes.
    """
    return getpass("RSA private key passphrase: ").encode("utf-8")


def encrypt_sample_data(aes_key: bytes, plaintext: bytes) -> str:
    """
    Demonstration helper for encrypted sample text.
    AES-GCM requires:
        - 256-bit key
        - 96-bit nonce (12 bytes)

    Returns Base64(nonce + ciphertext).
    """
    aesgcm = AESGCM(aes_key)
    nonce = os.urandom(12)
    ct = aesgcm.encrypt(nonce, plaintext, None)
    return base64.b64encode(nonce + ct).decode("utf-8")


def decrypt_sample_data(aes_key: bytes, b64blob: str) -> bytes:
    """
    Demonstration helper for decrypting sample text.
    Expects Base64(nonce + ciphertext).
    """
    data = base64.b64decode(b64blob)
    nonce = data[:12]
    ct = data[12:]

    aesgcm = AESGCM(aes_key)
    return aesgcm.decrypt(nonce, ct, None)


# ---------------------------------------------------------------------
# Main CLI Processing
# ---------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="SecureKeyLifeCycleManager CLI")

    sub = parser.add_subparsers(dest="cmd", required=True)

    # -----------------------------------------------------------------
    # Subcommands
    # -----------------------------------------------------------------

    sub.add_parser("generate", help="Generate and wrap a new AES key")

    sub.add_parser("list", help="List all key IDs in keystore")

    p_retrieve = sub.add_parser("retrieve", help="Retrieve and unwrap AES key")
    p_retrieve.add_argument("--key-id", required=True)

    p_rotate = sub.add_parser("rotate", help="Rotate key")
    p_rotate.add_argument("--old-key-id", required=False)

    p_meta = sub.add_parser("meta", help="Show key metadata (no wrapped key)")
    p_meta.add_argument("--key-id", required=True)

    p_encrypt = sub.add_parser("demo-encrypt",
                               help="Demo encryption using securely unwrapped AES key")
    p_encrypt.add_argument("--key-id", required=True)
    p_encrypt.add_argument("--text", required=True)

    p_decrypt = sub.add_parser("demo-decrypt",
                               help="Demo decryption using securely unwrapped AES key")
    p_decrypt.add_argument("--key-id", required=True)
    p_decrypt.add_argument("--blob", required=True)

    args = parser.parse_args()

    # Initialize manager
    manager = KeyManager()

    # -----------------------------------------------------------------
    # Command Routing
    # -----------------------------------------------------------------

    if args.cmd == "generate":
        kid = manager.generate_and_encrypt_aes_key()
        print(f"Generated key_id: {kid}")

    elif args.cmd == "list":
        keys = manager.list_keys()
        if not keys:
            print("No keys found.")
        else:
            print("\nAvailable Keys:")
            for k in keys:
                print(f" - {k}")

    elif args.cmd == "retrieve":
        try:
            aes_key = manager.retrieve_and_decrypt_aes_key(args.key_id, prompt_passphrase_bytes)
            print("AES key successfully retrieved (in memory only).")
            del aes_key
        except Exception as e:
            print(f"Error: {e}")

    elif args.cmd == "rotate":
        try:
            new_id = manager.rotate_key(args.old_key_id if hasattr(args, "old_key_id") else None)
            print(f"Key rotation successful. New key_id: {new_id}")
        except Exception as e:
            print(f"Error: {e}")

    elif args.cmd == "meta":
        try:
            meta = manager.export_key_metadata(args.key_id)
            print(json.dumps(meta, indent=2))
        except Exception as e:
            print(f"Error: {e}")

    elif args.cmd == "demo-encrypt":
        try:
            aes_key = manager.retrieve_and_decrypt_aes_key(args.key_id, prompt_passphrase_bytes)
            blob = encrypt_sample_data(aes_key, args.text.encode("utf-8"))
            print(blob)
            del aes_key
        except Exception as e:
            print(f"Error: {e}")

    elif args.cmd == "demo-decrypt":
        try:
            aes_key = manager.retrieve_and_decrypt_aes_key(args.key_id, prompt_passphrase_bytes)
            plaintext = decrypt_sample_data(aes_key, args.blob)
            print(plaintext.decode("utf-8"))
            del aes_key
        except Exception as e:
            print("Error occurred:")
            traceback.print_exc()



if __name__ == "__main__":
    main()
