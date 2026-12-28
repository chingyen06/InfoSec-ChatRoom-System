"""Persistent TLS material for the isolated Member 2 desktop deployment."""

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import os
from pathlib import Path
import stat

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


PRIVATE_ROOT = Path("/run/desktop-tls-private")
PUBLIC_ROOT = Path("/run/desktop-tls-public")
CERTIFICATE = "server.crt"
PRIVATE_KEY = "server.key"


class DesktopTLSError(ValueError):
    """The existing trust material must be preserved for manual investigation."""


def _inspect(path, mode, *, directory=False):
    info = path.lstat()
    expected_type = stat.S_ISDIR if directory else stat.S_ISREG
    if (not expected_type(info.st_mode) or (not directory and info.st_nlink != 1)
            or (os.name == "posix" and
                (info.st_uid != os.getuid() or stat.S_IMODE(info.st_mode) != mode))):
        raise DesktopTLSError("Desktop TLS storage permissions or file type are invalid")


def _read(path, mode):
    _inspect(path, mode)
    with path.open("rb") as handle:
        data = handle.read(16385)
    if not data or len(data) > 16384:
        raise DesktopTLSError("Desktop TLS file is invalid")
    return data


def _write_new(path, data, mode):
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())


def validate(private_root=PRIVATE_ROOT, public_root=PUBLIC_ROOT, *, now=None):
    """Check the original pair; never silently replace keys or trusted certificates."""
    private_root, public_root = Path(private_root), Path(public_root)
    now = datetime.now(timezone.utc) if now is None else now
    try:
        _inspect(private_root, 0o700, directory=True)
        _inspect(public_root, 0o755, directory=True)
        pem = _read(private_root / CERTIFICATE, 0o644)
        if _read(public_root / CERTIFICATE, 0o644) != pem:
            raise DesktopTLSError("Desktop TLS public certificate does not match")
        certificate = x509.load_pem_x509_certificate(pem)
        key = serialization.load_pem_private_key(_read(private_root / PRIVATE_KEY, 0o600), password=None)
        if (not isinstance(key, ec.EllipticCurvePrivateKey)
                or not isinstance(key.curve, ec.SECP256R1)
                or certificate.public_key().public_bytes(serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo) != key.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
                or certificate.issuer != certificate.subject):
            raise DesktopTLSError("Desktop TLS key and certificate do not match")
        key.public_key().verify(certificate.signature, certificate.tbs_certificate_bytes,
                                ec.ECDSA(certificate.signature_hash_algorithm))
        if not certificate.not_valid_before_utc <= now < certificate.not_valid_after_utc:
            raise DesktopTLSError("Desktop TLS certificate is not currently valid")
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        if (not {"server", "localhost"} <= set(san.get_values_for_type(x509.DNSName))
                or ip_address("127.0.0.1") not in san.get_values_for_type(x509.IPAddress)):
            raise DesktopTLSError("Desktop TLS certificate hostnames are invalid")
        return certificate
    except DesktopTLSError:
        raise
    except Exception:
        raise DesktopTLSError("Desktop TLS material is missing or invalid; preserve its volumes") from None


def initialize(private_root=PRIVATE_ROOT, public_root=PUBLIC_ROOT, *, now=None):
    """Generate once in empty volumes. Partial, corrupt or expired state fails closed."""
    private_root, public_root = Path(private_root), Path(public_root)
    now = datetime.now(timezone.utc) if now is None else now
    private_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    public_root.mkdir(mode=0o755, parents=True, exist_ok=True)
    _inspect(private_root, 0o700, directory=True)
    _inspect(public_root, 0o755, directory=True)
    if any(private_root.iterdir()) or any(public_root.iterdir()):
        return validate(private_root, public_root, now=now)
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Member 2 desktop Backend")])
    certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName([
            x509.DNSName("server"), x509.DNSName("localhost"), x509.IPAddress(ip_address("127.0.0.1"))]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .sign(key, hashes.SHA256()))
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    _write_new(private_root / PRIVATE_KEY, key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), 0o600)
    _write_new(private_root / CERTIFICATE, pem, 0o644)
    _write_new(public_root / CERTIFICATE, pem, 0o644)
    return validate(private_root, public_root, now=now)
