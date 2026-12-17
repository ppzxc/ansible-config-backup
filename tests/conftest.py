"""Shared fixtures: fake OpenBao with schema-checked pseudonymous documents."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from ansible_collections.ppzxc.configuration_backup.plugins.module_utils import openbao

from tests.openbao_fake import NAMESPACE, FakeOpenBao


@pytest.fixture(autouse=True)
def _clean_openbao_login_cache() -> None:
    openbao._LOGIN_CACHE.clear()


@pytest.fixture
def fake_openbao() -> Iterator[FakeOpenBao]:
    with FakeOpenBao.with_schemas(namespace=NAMESPACE, approle=True) as fake:
        yield fake
        assert fake.violations == [], f"read outside schema index: {fake.violations}"
