"""Data models and safe JSON serialization used by the demo."""

from __future__ import annotations

import base64
import json
from dataclasses import asdict, dataclass
from typing import Any


def _b64encode(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _b64decode(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


@dataclass(frozen=True, slots=True)
class PatientRecord:
    """A deliberately small example of a medical record."""

    patient_id: str
    full_name: str
    date_of_birth: str
    diagnosis: str
    medication: list[str]
    blood_type: str

    def to_bytes(self) -> bytes:
        """Return deterministic UTF-8 JSON suitable for encryption."""
        return json.dumps(
            asdict(self), ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    @classmethod
    def from_bytes(cls, value: bytes) -> "PatientRecord":
        data: dict[str, Any] = json.loads(value.decode("utf-8"))
        required = {
            "patient_id",
            "full_name",
            "date_of_birth",
            "diagnosis",
            "medication",
            "blood_type",
        }
        if set(data) != required or not isinstance(data["medication"], list):
            raise ValueError("Patient record has an invalid schema")
        return cls(**data)


@dataclass(frozen=True, slots=True)
class EncryptedEnvelope:
    """Transport object containing public metadata and encrypted patient data.

    ``ciphertext`` includes the 16-byte GCM authentication tag because the
    high-level AESGCM API appends it to the encrypted bytes.
    """

    version: int
    algorithm: str
    salt: bytes
    nonce: bytes
    aad: bytes
    ciphertext: bytes

    def to_json(self, *, indent: int | None = 2) -> str:
        payload = {
            "version": self.version,
            "algorithm": self.algorithm,
            "salt": _b64encode(self.salt),
            "nonce": _b64encode(self.nonce),
            "aad": _b64encode(self.aad),
            "ciphertext": _b64encode(self.ciphertext),
        }
        return json.dumps(payload, indent=indent, sort_keys=True)

    @classmethod
    def from_json(cls, value: str) -> "EncryptedEnvelope":
        payload = json.loads(value)
        required = {"version", "algorithm", "salt", "nonce", "aad", "ciphertext"}
        if set(payload) != required:
            raise ValueError("Encrypted envelope has an invalid schema")
        return cls(
            version=int(payload["version"]),
            algorithm=str(payload["algorithm"]),
            salt=_b64decode(payload["salt"]),
            nonce=_b64decode(payload["nonce"]),
            aad=_b64decode(payload["aad"]),
            ciphertext=_b64decode(payload["ciphertext"]),
        )

