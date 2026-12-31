"""Desktop trust persists across starts; invalid trust never gets silently replaced."""

from contextlib import redirect_stderr
from datetime import datetime, timedelta, timezone
from io import StringIO
import os
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import AsyncMock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from client.config import ConfigurationError
from client.container import desktop_config, desktop_preflight, desktop_server, desktop_tls


class DesktopTLSTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.private = Path(self.directory.name) / "private"
        self.public = Path(self.directory.name) / "public"
        self.now = datetime.now(timezone.utc).replace(microsecond=0)
        self.cert = desktop_tls.initialize(self.private, self.public, now=self.now)

    def snapshot(self):
        return {str(p.relative_to(self.directory.name)): p.read_bytes()
                for root in (self.private, self.public) for p in root.iterdir()}

    def test_generated_certificate_can_be_trusted_by_standard_tls(self):
        context = ssl.create_default_context(cafile=str(self.public / "server.crt"))
        context.load_cert_chain(str(self.private / "server.crt"), str(self.private / "server.key"))
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertEqual(list(p.name for p in self.public.iterdir()), ["server.crt"])
        self.assertEqual(self.cert.not_valid_after_utc, self.now + timedelta(days=365))

    def test_restart_keeps_the_original_certificate_and_private_key(self):
        original = self.snapshot()
        certificate = desktop_tls.initialize(self.private, self.public, now=self.now + timedelta(days=1))
        self.assertEqual(certificate.serial_number, self.cert.serial_number)
        self.assertEqual(original, self.snapshot())

    def test_missing_key_or_public_certificate_is_not_recreated(self):
        for path in (self.private / "server.key", self.public / "server.crt"):
            original = path.read_bytes()
            path.unlink()
            remaining = self.snapshot()
            with self.subTest(path=path.name), self.assertRaises(desktop_tls.DesktopTLSError):
                desktop_tls.initialize(self.private, self.public)
            self.assertEqual(remaining, self.snapshot())
            path.write_bytes(original)
            path.chmod(0o600 if path.suffix == ".key" else 0o644)

    def test_corrupt_or_different_public_certificate_is_not_replaced(self):
        for path in (self.private / "server.key", self.public / "server.crt"):
            original = path.read_bytes()
            path.write_bytes(b"invalid-private-material")
            broken = self.snapshot()
            with self.subTest(path=path.name), self.assertRaises(desktop_tls.DesktopTLSError):
                desktop_tls.initialize(self.private, self.public)
            self.assertEqual(broken, self.snapshot())
            path.write_bytes(original)

    def test_expired_and_not_yet_valid_certificates_are_not_rotated(self):
        original = self.snapshot()
        for now in (self.now - timedelta(days=1), self.now + timedelta(days=366)):
            with self.subTest(now=now), self.assertRaises(desktop_tls.DesktopTLSError):
                desktop_tls.initialize(self.private, self.public, now=now)
            self.assertEqual(original, self.snapshot())

    def test_mismatched_private_key_is_rejected_without_repair(self):
        key = ec.generate_private_key(ec.SECP256R1())
        (self.private / "server.key").write_bytes(key.private_bytes(serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        broken = self.snapshot()
        with self.assertRaises(desktop_tls.DesktopTLSError):
            desktop_tls.initialize(self.private, self.public)
        self.assertEqual(broken, self.snapshot())

    def test_wrong_certificate_hostname_is_rejected(self):
        key = serialization.load_pem_private_key((self.private / "server.key").read_bytes(), password=None)
        certificate = (x509.CertificateBuilder().subject_name(self.cert.subject).issuer_name(self.cert.issuer)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(self.now - timedelta(minutes=1)).not_valid_after(self.now + timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("other.test")]), critical=False)
            .sign(key, hashes.SHA256()))
        for root in (self.private, self.public):
            (root / "server.crt").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        with self.assertRaises(desktop_tls.DesktopTLSError):
            desktop_tls.validate(self.private, self.public)

    def test_private_key_permissions_are_checked_on_container_platform(self):
        if os.name != "posix":
            return
        (self.private / "server.key").chmod(0o644)
        with self.assertRaises(desktop_tls.DesktopTLSError):
            desktop_tls.initialize(self.private, self.public)

    def test_linked_certificate_is_rejected_on_container_platform(self):
        if os.name != "posix":
            return
        (self.public / "server.crt").unlink()
        (self.public / "server.crt").symlink_to(self.private / "server.crt")
        with self.assertRaises(desktop_tls.DesktopTLSError):
            desktop_tls.initialize(self.private, self.public)

    def test_server_does_not_launch_with_invalid_tls(self):
        with patch.object(desktop_server, "validate", side_effect=desktop_tls.DesktopTLSError("private")), \
                patch.object(desktop_server.os, "execvp") as launch:
            with self.assertRaises(SystemExit) as error:
                desktop_server.main()
        self.assertNotIn("private", str(error.exception))
        launch.assert_not_called()

    def test_server_launch_uses_only_its_private_volume_certificate(self):
        root = Path(self.directory.name)
        (root / "postgres-password").write_text("p" * 48)
        (root / "jwt-secret").write_text("s" * 48)
        with patch.object(desktop_server, "validate"), patch.object(desktop_server, "ROOT", root), \
                patch.dict(os.environ), patch.object(desktop_server.os, "execvp") as launch:
            desktop_server.main()
        args = launch.call_args.args[1]
        self.assertEqual(args[args.index("--ssl-certfile") + 1], "/run/desktop-tls-private/server.crt")
        self.assertEqual(args[args.index("--ssl-keyfile") + 1], "/run/desktop-tls-private/server.key")
        self.assertIn("app.main:app", args)

    def test_credential_initializer_reports_tls_failure_without_secret_details(self):
        root = Path(self.directory.name) / "credentials"
        with patch.object(desktop_config, "ROOT", root), \
                patch.object(desktop_config, "initialize", side_effect=desktop_tls.DesktopTLSError("private-value")):
            with self.assertRaises(SystemExit) as error:
                desktop_config.main()
        self.assertNotIn("private-value", str(error.exception))


class DesktopPreflightTests(unittest.IsolatedAsyncioTestCase):
    async def test_plaintext_desktop_is_rejected_before_network_io(self):
        with patch.dict(os.environ, {"CHAT_CLIENT_REST_URL": "http://localhost:8000",
                "CHAT_CLIENT_WS_URL": "ws://localhost:8000/ws"}, clear=True), \
                patch.object(desktop_preflight, "HttpClient") as transport:
            with self.assertRaises(ConfigurationError):
                await desktop_preflight.check()
        transport.assert_not_called()

    async def test_explicit_ca_and_health_check_are_required(self):
        env = {"CHAT_CLIENT_REST_URL": "https://server:8000", "CHAT_CLIENT_WS_URL": "wss://server:8000/ws",
               "SSL_CERT_FILE": "/public/server.crt"}
        with patch.dict(os.environ, env, clear=True), \
                patch.object(desktop_preflight.ssl, "create_default_context") as trust, \
                patch.object(desktop_preflight, "HttpClient") as transport:
            transport.return_value.request = AsyncMock()
            await desktop_preflight.check()
        trust.assert_called_once_with(cafile="/public/server.crt")
        transport.return_value.request.assert_awaited_once_with("GET", "/health/db")

    async def test_unreadable_ca_blocks_health_request(self):
        env = {"CHAT_CLIENT_REST_URL": "https://server:8000", "CHAT_CLIENT_WS_URL": "wss://server:8000/ws",
               "SSL_CERT_FILE": "/missing-cert.pem"}
        with patch.dict(os.environ, env, clear=True), \
                patch.object(desktop_preflight, "HttpClient") as transport:
            with self.assertRaises(OSError):
                await desktop_preflight.check()
        transport.assert_not_called()


class DesktopPreflightNoticeTests(unittest.TestCase):
    def test_startup_failure_does_not_print_arbitrary_exception_details(self):
        output = StringIO()
        with patch.object(desktop_preflight, "check", new=AsyncMock(side_effect=OSError("private-token"))), \
                redirect_stderr(output):
            self.assertEqual(desktop_preflight.main(), 2)
        self.assertIn("Desktop TLS preflight failed", output.getvalue())
        self.assertNotIn("private-token", output.getvalue())
