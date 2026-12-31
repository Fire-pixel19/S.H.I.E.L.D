"""Token Vault with AES-256-GCM encryption and authorized detokenization (VLT-01..05)."""

from shield.vault.crypto import (
    EncryptedSecret,
    decrypt_secret,
    encrypt_secret,
    generate_master_key,
)
from shield.vault.detectors import detect_secret_matches, scan_for_known_secrets
from shield.vault.service import TokenVault, VaultAuthorizationError, VaultSecretMeta
from shield.vault.store import VaultStore, vault_secrets_table

__all__ = [
    "EncryptedSecret",
    "TokenVault",
    "VaultAuthorizationError",
    "VaultSecretMeta",
    "VaultStore",
    "decrypt_secret",
    "detect_secret_matches",
    "encrypt_secret",
    "generate_master_key",
    "scan_for_known_secrets",
    "vault_secrets_table",
]
