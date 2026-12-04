import pytest
from cryptography.fernet import Fernet
from fastapi import HTTPException

from app.backup import _validate_backup_encryption, encryption_key_fingerprint
from app.config import encrypt


def test_restore_accepts_matching_encrypted_payload():
    payload = {"projects": [{"env_text_encrypted": encrypt("MYSQL_PASSWORD=secret")}]}

    _validate_backup_encryption({"encryption_key_fingerprint": encryption_key_fingerprint()}, payload)


def test_restore_rejects_mismatched_encryption_key_before_database_change():
    foreign_value = Fernet(Fernet.generate_key()).encrypt(b"MYSQL_PASSWORD=secret").decode()

    with pytest.raises(HTTPException) as error:
        _validate_backup_encryption({}, {"projects": [{"env_text_encrypted": foreign_value}]})

    assert error.value.status_code == 409
    assert "加密配置" in str(error.value.detail)
