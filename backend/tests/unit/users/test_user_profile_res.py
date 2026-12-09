from datetime import datetime, UTC
from uuid import uuid4

from src.modules.projects.domain.entities.project_user import ProjectUser
from src.modules.users.domain.entities import UserProfile
from src.modules.users.presentation.api.schemas.user_profile_res import UserProfileRes
from src.shared.domain.value_objects import EmailAddress, HttpsUrl, PersonName


def test_user_profile_res_unwraps_domain_value_objects():
    project_id = uuid4()
    profile = ProjectUser(
        id=uuid4(),
        email=EmailAddress("Avneesh@Example.com"),
        project_id=project_id,
        name=PersonName("Avneesh Mahajan"),
        picture=HttpsUrl("https://lh3.googleusercontent.com/a/example"),
        role="user",
        is_active=True,
        last_login=datetime(2026, 12, 9, 15, 30, tzinfo=UTC),
        receive_updates=True,
        login_methods=["google"],
    )

    res = UserProfileRes.model_validate(profile)

    assert res.email == "avneesh@example.com"
    assert res.project_id == project_id
    assert res.name == "Avneesh Mahajan"
    assert res.picture == "https://lh3.googleusercontent.com/a/example"
    assert res.is_active is True
    assert res.last_login == datetime(2026, 12, 9, 15, 30, tzinfo=UTC)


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
    assert res.is_active is False
    assert res.last_login is None
