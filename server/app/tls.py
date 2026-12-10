"""TLS for the agent port.

On first start the server makes its own key and a long-lived self-signed
certificate and keeps them in the database (server_secrets), so they
survive restarts and upgrades with the rest of the data. Agents do not
trust it through a certificate authority: the install command carries
the SHA-256 hash of the public key ("pin") and agents accept exactly that
key. Set VW_TLS_CERT and VW_TLS_KEY to use your own certificate instead.
"""
import base64
import hashlib
import ipaddress
import os
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .config import config
from .models import ServerSecret

CERT_KEY, PRIVATE_KEY = "agent_tls_cert", "agent_tls_key"


@dataclass
class TlsMaterial:
    cert_pem: bytes
    key_pem: bytes
    source: str  # "generated" or "provided"

    @property
    def pin(self) -> str:
        """base64 SHA-256 of the certificate's SubjectPublicKeyInfo, as curl's
        --pinnedpubkey and the agent expect it (without the sha256// prefix)."""
        cert = x509.load_pem_x509_certificate(self.cert_pem)
        spki = cert.public_key().public_bytes(serialization.Encoding.DER,
                                              serialization.PublicFormat.SubjectPublicKeyInfo)
        return base64.b64encode(hashlib.sha256(spki).digest()).decode()

    @property
    def not_after(self) -> datetime:
        return x509.load_pem_x509_certificate(self.cert_pem).not_valid_after_utc.replace(tzinfo=None)

    def write_files(self) -> tuple[str, str]:
        """uvicorn wants files; write them somewhere private for this process."""
        d = tempfile.mkdtemp(prefix="vw-tls-")
        cert, key = os.path.join(d, "cert.pem"), os.path.join(d, "key.pem")
        for path, data in ((cert, self.cert_pem), (key, self.key_pem)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        return cert, key


def generate(hostnames: list[str]) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VulnWarden agent endpoint")])
    sans: list[x509.GeneralName] = []
    for h in dict.fromkeys(["localhost", "vulnwarden", *hostnames]):
        try:
            sans.append(x509.IPAddress(ipaddress.ip_address(h)))
        except ValueError:
            sans.append(x509.DNSName(h))
    now = datetime.now(UTC)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            # Agents pin the key, not the certificate, so a long life is fine;
            # it only matters to clients that check dates, like browsers.
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    return (cert.public_bytes(serialization.Encoding.PEM),
            key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()))


def load_or_create(session: Session) -> TlsMaterial:
    if config.tls_cert and config.tls_key:
        with open(config.tls_cert, "rb") as c, open(config.tls_key, "rb") as k:
            return TlsMaterial(c.read(), k.read(), "provided")
    cert, key = session.get(ServerSecret, CERT_KEY), session.get(ServerSecret, PRIVATE_KEY)
    if cert and key:
        return TlsMaterial(cert.value.encode(), key.value.encode(), "generated")
    cert_pem, key_pem = generate(config.tls_hostnames)
    now = datetime.now(UTC).replace(tzinfo=None)
    try:
        session.add_all([ServerSecret(key=CERT_KEY, value=cert_pem.decode(), created_at=now),
                         ServerSecret(key=PRIVATE_KEY, value=key_pem.decode(), created_at=now)])
        session.commit()
    except IntegrityError:  # another replica got there first; use theirs
        session.rollback()
        return load_or_create(session)
    return TlsMaterial(cert_pem, key_pem, "generated")
