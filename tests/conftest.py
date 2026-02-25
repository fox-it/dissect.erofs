import gzip
from collections.abc import Iterator
from pathlib import Path

import pytest


def absolute_path(filename: str) -> Path:
    return Path(__file__).parent.resolve() / filename


@pytest.fixture
def image() -> Iterator[gzip.GzipFile]:
    return absolute_path("_data/vendor.erofs").open("rb")


@pytest.fixture
def legacy_image() -> Iterator[gzip.GzipFile]:
    return absolute_path("_data/legacy_compression_new.erofs").open("rb")
