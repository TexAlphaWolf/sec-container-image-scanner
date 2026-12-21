from __future__ import annotations

from pathlib import Path

import pytest

from imgscan import demo, osv


@pytest.fixture(scope="session")
def demo_root(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Path]:
    return demo.write(tmp_path_factory.mktemp("demo"))


@pytest.fixture(scope="session")
def demo_db(demo_root: dict[str, Path]) -> osv.Database:
    return osv.load(demo_root["db"])
