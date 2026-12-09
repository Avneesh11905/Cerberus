from pydantic import BaseModel

from src.modules.users.presentation.api.schemas.user_profile_res import UserProfileRes


class ProjectUserRes(UserProfileRes):
    is_active: bool = True


class PaginatedProjectUsersRes(BaseModel):
    items: list[ProjectUserRes]
    total: int
    page: int
    size: int
