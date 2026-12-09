from datetime import datetime, UTC
from uuid import uuid4

from src.modules.projects.domain.entities.project_user import ProjectUser
from src.modules.projects.presentation.api.schemas.paginated_project_users_res import (
    ProjectUserRes,
)
from src.modules.users.domain.entities import UserProfile
from src.modules.users.presentation.api.schemas.user_profile_res import UserProfileRes
from src.shared.domain.value_objects import EmailAddress, HttpsUrl, PersonName


def test_user_profile_res_includes_last_login_and_omits_is_active():
    last_login = datetime(2026, 12, 9, 15, 30, tzinfo=UTC)
    profile = UserProfile(
        id=uuid4(),
        email=EmailAddress("Avneesh@Example.com"),
        name=PersonName("Avneesh Mahajan"),
        picture=HttpsUrl("https://lh3.googleusercontent.com/a/example"),
        role="user",
        is_active=False,
        last_login=last_login,
        receive_updates=True,
        login_methods=["google"],
    )

    res = UserProfileRes.model_validate(profile)
    dumped = res.model_dump()

    assert res.email == "avneesh@example.com"
    assert res.name == "Avneesh Mahajan"
    assert res.picture == "https://lh3.googleusercontent.com/a/example"
    assert res.last_login == last_login
    assert "is_active" not in dumped


def test_project_user_res_includes_is_active_and_last_login():
    project_id = uuid4()
    last_login = datetime(2026, 12, 9, 15, 30, tzinfo=UTC)
    profile = ProjectUser(
        id=uuid4(),
        email=EmailAddress("Avneesh@Example.com"),
        project_id=project_id,
        name=PersonName("Avneesh Mahajan"),
        picture=HttpsUrl("https://lh3.googleusercontent.com/a/example"),
        role="user",
        is_active=False,
        last_login=last_login,
        receive_updates=True,
        login_methods=["google"],
    )

    res = ProjectUserRes.model_validate(profile)

    assert res.email == "avneesh@example.com"
    assert res.project_id == project_id
    assert res.name == "Avneesh Mahajan"
    assert res.picture == "https://lh3.googleusercontent.com/a/example"
    assert res.is_active is False
    assert res.last_login == last_login


def test_user_profile_res_preserves_none_optional_fields():
    profile = UserProfile(
        id=uuid4(),
        email=EmailAddress("user@example.com"),
        name=None,
        picture=None,
        is_active=False,
        receive_updates=False,
        login_methods=["local"],
    )

    res = UserProfileRes.model_validate(profile)

    assert res.name is None
    assert res.picture is None
