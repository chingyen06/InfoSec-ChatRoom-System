import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from client.config import ClientSettings, ConfigurationError


class ClientSettingsTests(unittest.TestCase):
    def test_defaults_are_independent_of_server_configuration(self):
        settings = ClientSettings.from_env({"POSTGRES_HOST": "unused", "SERVER_PORT": "9999"})
        self.assertEqual(settings.rest_url, "http://localhost:8000")
        self.assertEqual(settings.ws_url, "ws://localhost:8000/ws")
        self.assertTrue(settings.data_dir.is_absolute())
        self.assertFalse(settings.data_dir.is_relative_to(Path.cwd()))

    def test_environment_and_explicit_overrides(self):
        with tempfile.TemporaryDirectory() as directory:
            settings = ClientSettings.from_env(
                {
                    "CHAT_CLIENT_REST_URL": "https://example.test/api/",
                    "CHAT_CLIENT_WS_URL": "wss://example.test/socket",
                    "CHAT_CLIENT_DATA_DIR": directory,
                    "CHAT_CLIENT_LOG_LEVEL": "warning",
                },
                rest_url="https://localhost:9000",
                log_level="debug",
            )
            self.assertEqual(settings.rest_url, "https://localhost:9000")
            self.assertEqual(settings.ws_url, "wss://example.test/socket")
            self.assertEqual(settings.data_dir, Path(directory).resolve())
            self.assertEqual(settings.log_level, "DEBUG")

    def test_derived_websocket_preserves_base_path_and_tls(self):
        settings = ClientSettings.from_env({"CHAT_CLIENT_REST_URL": "https://example.test/api/"})
        self.assertEqual(settings.ws_url, "wss://example.test/api/ws")

    def test_remote_plaintext_is_rejected_without_resolving_names(self):
        hosts = ("chat.example.test", "192.168.1.20", "10.0.0.2", "8.8.8.8", "[::]",
                 "server", "localhost.example.test", "localhost.", "127.0.0.1.example.test", "2130706433")
        with patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS lookup")):
            for host in hosts:
                with self.subTest(host=host), self.assertRaises(ConfigurationError):
                    ClientSettings.from_env({}, rest_url=f"http://{host}:8000")

    def test_only_literal_loopback_and_exact_localhost_allow_plaintext(self):
        for host in ("localhost", "LOCALHOST", "127.0.0.1", "127.0.0.2", "[::1]"):
            with self.subTest(host=host):
                settings = ClientSettings.from_env({}, rest_url=f"http://{host}:8000/api")
                self.assertEqual(settings.ws_url, f"ws://{host}:8000/api/ws")

    def test_direct_constructor_and_websocket_override_cannot_bypass_policy(self):
        for rest, websocket in (("http://server:8000", "ws://server:8000/ws"),
                                ("https://chat.example.test", "ws://chat.example.test/ws")):
            with self.subTest(rest=rest), self.assertRaises(ConfigurationError):
                ClientSettings(rest, websocket, Path("."))
        with self.assertRaises(ConfigurationError):
            ClientSettings.from_env({"CHAT_CLIENT_WS_URL": "ws://server:8000/ws"})

    def test_tls_and_plaintext_endpoints_cannot_be_mixed_even_on_loopback(self):
        for rest, websocket in (("https://localhost:8000", "ws://localhost:8000/ws"),
                                ("http://localhost:8000", "wss://localhost:8000/ws")):
            with self.subTest(rest=rest), self.assertRaises(ConfigurationError):
                ClientSettings(rest, websocket, Path("."))

    def test_invalid_endpoints_are_rejected_without_echoing_input(self):
        urls = (
            "https://user:private-password@example.test",
            "https://example.test?token=private-token",
            "https://example.test#private-fragment",
            "https://example.test:99999",
            "https://example.test:invalid",
            "https://[invalid",
            "https://exa\nmple.test",
            "file:///private-file",
            "/relative/private-path",
            "",
        )
        for url in urls:
            with self.subTest(url=url):
                with self.assertRaises(ConfigurationError) as caught:
                    ClientSettings.from_env({"CHAT_CLIENT_REST_URL": url})
                self.assertNotIn("private-", str(caught.exception))
        for url in ("https://example.test/ws", "ws://example.test/ws?token=private-token", ""):
            with self.subTest(ws_url=url), self.assertRaises(ConfigurationError):
                ClientSettings.from_env({"CHAT_CLIENT_WS_URL": url})

    def test_empty_path_and_invalid_log_level_are_rejected(self):
        for env in ({"CHAT_CLIENT_DATA_DIR": " "}, {"CHAT_CLIENT_LOG_LEVEL": "private-token"}):
            with self.subTest(env=env), self.assertRaises(ConfigurationError) as caught:
                ClientSettings.from_env(env)
            self.assertNotIn("private-token", str(caught.exception))

    def test_loading_settings_does_not_create_directories(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-created"
            ClientSettings.from_env({}, data_dir=str(path))
            self.assertFalse(path.exists())
