"""Disposable TLS origin for the real recovery API. Only the certificate is shared."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory

import uvicorn
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def main():
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "relay")])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1)).not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("relay")]), critical=False)
            .sign(key, hashes.SHA256()))
    pem = Path("/evidence/relay.pem")
    pem.parent.chmod(0o711)
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem.chmod(0o644)
    with TemporaryDirectory() as folder:
        private = Path(folder) / "private.pem"
        private.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                              serialization.NoEncryption()))
        uvicorn.run("app.main:app", host="0.0.0.0", port=8443, ssl_keyfile=str(private),
                    ssl_certfile=str(pem), access_log=False, log_level="warning")


if __name__ == "__main__":
    main()
