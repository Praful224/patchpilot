import base64
import hashlib
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

# Deterministic KMS/Vault Transit simulation keypair loaded in memory for the node.
# In production Zone 3, signing requests cross an isolated mTLS call to Vault Transit / AWS KMS.
_SEED = hashlib.sha256(b"patchpilot-vault-transit-ed25519-v3").digest()
_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(_SEED)
_PUBLIC_KEY: Ed25519PublicKey = _PRIVATE_KEY.public_key()


def compute_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def sign_artifact_ed25519(content: str) -> str:
    sig_bytes = _PRIVATE_KEY.sign(content.encode("utf-8"))
    return base64.b64encode(sig_bytes).decode("ascii")


def verify_artifact_ed25519(content: str, b64_signature: str) -> bool:
    try:
        sig_bytes = base64.b64decode(b64_signature)
        _PUBLIC_KEY.verify(sig_bytes, content.encode("utf-8"))
        return True
    except Exception:
        return False


def get_public_key_pem() -> str:
    return _PUBLIC_KEY.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")
