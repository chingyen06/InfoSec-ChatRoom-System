from pathlib import Path
from tempfile import TemporaryDirectory

import pytest


@pytest.fixture
def vault_root():
    with TemporaryDirectory(prefix="device-vault-") as folder:
        yield Path(folder)
