import hashlib
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import Request

from src.modules.authentication.infrastructure.database.repositories.authentication_uow import (
    SQLAuthUnitOfWork,
)
from src.modules.authentication.presentation.api.dependencies.project import (
    get_optional_project_id,
)
from src.modules.projects.infrastructure.database.repositories.project_query_repository import (
    SQLProjectQueryRepositoryAdapter,
)
from src.shared.application.ports.cache import CachePort
from src.shared.application.ports.encryption import EncryptionPort


@pytest.mark.asyncio
async def test_sql_auth_uow_initializes_project_query_and_key_repos():
    mock_session = AsyncMock()
    uow = SQLAuthUnitOfWork(
        encryption_adapter=MagicMock(spec=EncryptionPort),
        cache=MagicMock(spec=CachePort),
        session_factory=lambda: mock_session,
    )

    async with uow:
        assert isinstance(uow.project_query_repo, SQLProjectQueryRepositoryAdapter)
        assert isinstance(uow.project_key_repo, SQLProjectQueryRepositoryAdapter)
        assert uow.project_key_repo is uow.project_query_repo


@pytest.mark.asyncio
async def test_get_optional_project_id_with_sql_auth_uow():
    project_id = uuid4()
    api_key = "cerb_test_api_key"
    expected_hash = hashlib.sha256(api_key.encode()).hexdigest()

    mock_project_model = MagicMock()
    mock_project_model.id = project_id
    mock_project_model.tenant_id = uuid4()
    mock_project_model.name = "Test Project"
    mock_project_model.private_key = None
    mock_project_model.public_key = "pub"
    mock_project_model.api_key_hash = expected_hash
    mock_project_model.oauth_config = {}
    mock_project_model.allowed_origins = []
    mock_project_model.default_claims = {}
    mock_project_model.environment = "development"
    mock_project_model.frontend_url = None
    mock_project_model.created_at = None
    mock_project_model.updated_at = None

    mock_result = MagicMock()
    mock_result.scalars.return_value.first.return_value = mock_project_model

    mock_session = AsyncMock()
    mock_session.execute.return_value = mock_result

    mock_cache = MagicMock(spec=CachePort)
    mock_cache.get_string = AsyncMock(return_value=None)
    mock_cache.set_string = AsyncMock()

    uow = SQLAuthUnitOfWork(
        encryption_adapter=MagicMock(spec=EncryptionPort),
        cache=mock_cache,
        session_factory=lambda: mock_session,
    )

    result = await get_optional_project_id(
        request=MagicMock(spec=Request),
        cache_adapter=mock_cache,
        uow=uow,
        api_key=api_key,
    )

    assert result == project_id
    mock_cache.set_string.assert_awaited_once_with(
        f"api_key_hash:{expected_hash}", str(project_id), ttl=600
    )
