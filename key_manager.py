"""
Secure Key Lifecycle Manager - CNS Project
-----------------------------------------
Features included:
✔ AES-256-GCM symmetric key generation
✔ RSA-OAEP (SHA-256) wrapping & unwrapping
✔ Encrypted keystore with atomic writes and file permission hardening
✔ Full audit logging for compliance (generate, retrieve, rotate)
✔ Key rotation + metadata export
✔ Professionally structured, future-proof code
✔ Fully commented for academic submission and extension
"""

from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import os
import json
import base64
import uuid
import tempfile
import datetime


# Default storage paths
KEYSTORE_PATH = Path("keystore.json")
RSA_PUBLIC_PATH = Path("RSA_PUBLIC.pem")
RSA_PRIVATE_PATH = Path("RSA_PRIVATE.pem")


class KeyManager:

    """
    Core class for managing secure key lifecycle:
    - Generation
    - Wrapping (RSA)
    - Storage
    - Retrieval
    - Rotation
    - Auditing
    """

    def __init__(self,
                 keystore_path: str = None,
                 rsa_public_path: str = None,
                 rsa_private_path: str = None):

        # Resolve paths
        self.keystore = Path(keystore_path) if keystore_path else KEYSTORE_PATH
        self.rsa_public_path = Path(rsa_public_path) if rsa_public_path else RSA_PUBLIC_PATH
        self.rsa_private_path = Path(rsa_private_path) if rsa_private_path else RSA_PRIVATE_PATH

        # Initialize keystore if not present
        if not self.keystore.exists():
            initial = {"keys": {}, "audit": []}
            self._atomic_write(self.keystore, json.dumps(initial, indent=2).encode("utf-8"))


    # ------------------------------------------------------------------------------------
    #  UTILITY METHODS
    # ------------------------------------------------------------------------------------

    def _atomic_write(self, path: Path, data: bytes):
        """
        Safely writes to a file using a temporary file.
        Ensures no corruption even if the system crashes.
        Applies secure file permissions (600) for confidentiality.
        """
        dirpath = path.parent
        with tempfile.NamedTemporaryFile(dir=dirpath, delete=False) as tmp:
            tmp.write(data)
            tmp_path = tmp.name

        os.replace(tmp_path, str(path))

        try:
            os.chmod(path, 0o600)   # Linux/Mac only
        except Exception:
            pass


    def _load_public_key(self):
        """Loads RSA public key for wrapping AES keys."""
        data = self.rsa_public_path.read_bytes()
        return serialization.load_pem_public_key(data)


    def _load_private_key(self, passphrase: bytes):
        """Loads RSA private key (password-protected)."""
        data = self.rsa_private_path.read_bytes()
        return serialization.load_pem_private_key(data, password=passphrase)


    def _append_audit(self, action: str, key_id: str, detail: str):
        """
        Writes an audit entry to keystore.json.
        Maintains traceability for all key operations.
        """
        content = json.loads(self.keystore.read_bytes())

        audit_entry = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "action": action,
            "key_id": key_id,
            "detail": detail,
        }

        content.setdefault("audit", []).append(audit_entry)

        self._atomic_write(self.keystore, json.dumps(content, indent=2).encode("utf-8"))


    # ------------------------------------------------------------------------------------
    #  KEY GENERATION + WRAPPING
    # ------------------------------------------------------------------------------------

    def generate_and_encrypt_aes_key(self):
        """
        Generates AES-256-GCM symmetric key.
        Wraps it using RSA-OAEP (public key).
        Stores encrypted key in keystore and logs operation.
        """
        aes_key = AESGCM.generate_key(bit_length=256)

        public_key = self._load_public_key()

        wrapped_key = public_key.encrypt(
            aes_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        key_id = str(uuid.uuid4())

        entry = {
            "key_id": key_id,
            "wrapped_key": base64.b64encode(wrapped_key).decode("utf-8"),
            "wrap_algorithm": "RSA-OAEP-SHA256",
            "symmetric_algorithm": "AES-256-GCM",
            "created_at": datetime.datetime.utcnow().isoformat() + "Z",
        }

        # save entry
        self._store_key_entry(key_id, entry)

        # audit entry
        self._append_audit("GENERATE", key_id, "Generated and wrapped AES key")

        return key_id


    def _store_key_entry(self, key_id: str, entry: dict):
        """Stores a new key entry in keystore.json."""
        content = json.loads(self.keystore.read_bytes())
        content["keys"][key_id] = entry
        self._atomic_write(self.keystore, json.dumps(content, indent=2).encode("utf-8"))


    # ------------------------------------------------------------------------------------
    #  RETRIEVAL + UNWRAPPING
    # ------------------------------------------------------------------------------------

    def retrieve_and_decrypt_aes_key(self, key_id: str, passphrase_callback):
        """
        Retrieves wrapped AES key from keystore and unwraps it
        using RSA private key (password-protected).
        """
        content = json.loads(self.keystore.read_bytes())

        if key_id not in content.get("keys", {}):
            raise KeyError("key_id not found in keystore")

        wrapped_b64 = content["keys"][key_id]["wrapped_key"]
        wrapped = base64.b64decode(wrapped_b64)

        private_key = self._load_private_key(passphrase_callback())

        aes_key = private_key.decrypt(
            wrapped,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        self._append_audit("RETRIEVE", key_id, "Retrieved and unwrapped AES key")

        return aes_key


    # ------------------------------------------------------------------------------------
    #  KEY ROTATION
    # ------------------------------------------------------------------------------------

    def rotate_key(self, key_id_to_rotate=None):
        """
        Rotate an existing AES key OR simply create a new one if no old key is provided.
        Rotation includes:
        - Generating a new AES key
        - Updating metadata on the old key (revoked_at, rotated_to)
        - Appending audit log entry
        """
        # 1. Generate a fresh AES key (already wrapped using RSA)
        new_key_id = self.generate_and_encrypt_aes_key()
        # use the datetime class from the module (module doesn't expose `now` directly)
        timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()

        # 2. If old key provided, update its metadata
        # Load current keystore content (keep consistent with other methods)
        content = json.loads(self.keystore.read_bytes())

        if key_id_to_rotate:
            if key_id_to_rotate not in content.get("keys", {}):
                raise ValueError("Old key ID does not exist.")

            content["keys"][key_id_to_rotate]["revoked_at"] = timestamp
            content["keys"][key_id_to_rotate]["rotated_to"] = new_key_id

        # 3. Append audit entry (keystore uses `audit` array elsewhere)
        content.setdefault("audit", []).append({
            "event": "key_rotated",
            "old_key": key_id_to_rotate,
            "new_key": new_key_id,
            "timestamp": timestamp
        })

        # 4. Persist updated keystore
        self._atomic_write(self.keystore, json.dumps(content, indent=2).encode("utf-8"))

        return new_key_id

    # ------------------------------------------------------------------------------------
    #  QUERY OPERATIONS
    # ------------------------------------------------------------------------------------

    def list_keys(self):
        """Returns list of all key_ids in keystore."""
        content = json.loads(self.keystore.read_bytes())
        return list(content.get("keys", {}).keys())


    def export_key_metadata(self, key_id: str):
        """
        Returns metadata WITHOUT revealing wrapped key.
        Used for reporting, debugging, or external systems.
        """
        content = json.loads(self.keystore.read_bytes())

        if key_id not in content.get("keys", {}):
            raise KeyError("key_id not found")

        meta = content["keys"][key_id].copy()
        meta.pop("wrapped_key", None)

        return meta
