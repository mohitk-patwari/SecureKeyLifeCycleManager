# C:\CSE STUFF\College Project\CNS PROJECT\SecureKeyLifeCycleManager\generate_rsa_keys.py
#!/usr/bin/env python3
from getpass import getpass
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from pathlib import Path

KEY_DIR = Path(".")
PRIVATE_PEM = KEY_DIR / "RSA_PRIVATE.pem"
PUBLIC_PEM = KEY_DIR / "RSA_PUBLIC.pem"

def main():
    passphrase = getpass("Enter a strong passphrase for the RSA private key: ").encode("utf-8")
    confirm = getpass("Confirm passphrase: ").encode("utf-8")
    if passphrase != confirm:
        print("Passphrases do not match. Aborting.")
        return

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    private_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(passphrase),
    )

    public_key = private_key.public_key()
    public_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    with open(PRIVATE_PEM, "wb") as f:
        f.write(private_bytes)
    PRIVATE_PEM.chmod(0o600)

    with open(PUBLIC_PEM, "wb") as f:
        f.write(public_bytes)
    PUBLIC_PEM.chmod(0o644)

    print(f"Wrote encrypted private key to {PRIVATE_PEM}")
    print(f"Wrote public key to {PUBLIC_PEM}")

if __name__ == "__main__":
    main()
