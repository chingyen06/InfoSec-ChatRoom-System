
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes


def test_x25519_available():
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()

    assert public_key is not None


def test_ed25519_available():
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    assert public_key is not None


def test_aesgcm_available():
    key = AESGCM.generate_key(bit_length=256)
    assert len(key) == 32


def test_hkdf_available():
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"environment-test",
    )

    derived_key = hkdf.derive(b"test-shared-secret")

    assert len(derived_key) == 32
