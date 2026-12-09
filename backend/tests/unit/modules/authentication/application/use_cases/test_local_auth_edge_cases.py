import pytest
from unittest.mock import AsyncMock, MagicMock

from src.modules.authentication.application.use_cases.local_resend_verification import (
    LocalResendVerificationUseCase,
    LocalResendVerificationCommand,
)
from src.modules.authentication.application.use_cases.local_verify_email import (
    LocalVerifyEmailUseCase,
    LocalVerifyEmailCommand,
)
from src.modules.authentication.application.commands import ClientMetadata
from src.core.exceptions import TurnstileVerificationFailed, RateLimitExceededException
from src.modules.authentication.domain.exceptions import (
    InvalidCredentialsException,
    InvalidTokenException,
)
import time


@pytest.fixture
def resend_mocks():
    uow = AsyncMock()
    uow.__aenter__.return_value = uow
    return {
        "uow": uow,
        "logger": AsyncMock(),
        "email_sender": AsyncMock(),
        "rate_limiter": AsyncMock(),
        "turnstile": AsyncMock(),
        "cache": AsyncMock(),
    }


@pytest.fixture
def verify_mocks(resend_mocks):
    mocks = resend_mocks.copy()
    mocks["analytics"] = MagicMock()
    return mocks


@pytest.mark.asyncio
async def test_resend_turnstile_missing(resend_mocks):
    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="",
    )
    with pytest.raises(TurnstileVerificationFailed):
        await usecase.execute(cmd)


@pytest.mark.asyncio
async def test_resend_turnstile_invalid(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = False
    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="invalid",
    )
    with pytest.raises(TurnstileVerificationFailed):
        await usecase.execute(cmd)


@pytest.mark.asyncio
async def test_resend_cooldown_challenged(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = True
    resend_mocks["cache"].get_dict.return_value = True  # is_cooling_down
    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="valid",
    )
    with pytest.raises(RateLimitExceededException):
        await usecase.execute(cmd)


@pytest.mark.asyncio
async def test_resend_user_not_found_challenged(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = True
    resend_mocks["cache"].get_dict.return_value = False  # Not cooling down
    resend_mocks["uow"].user_query_repo.find_by_email.return_value = None
    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="valid",
    )

    res = await usecase.execute(cmd)
    assert res[0] > 0
    resend_mocks["rate_limiter"].record_success.assert_called_once()


@pytest.mark.asyncio
async def test_resend_user_verified_challenged(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = True
    resend_mocks["cache"].get_dict.return_value = False  # Not cooling down

    user = MagicMock()
    user.is_verified = True
    user.deleted_at = None
    resend_mocks["uow"].user_query_repo.find_by_email.return_value = user

    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="valid",
    )

    res = await usecase.execute(cmd)
    assert res[0] > 0
    resend_mocks["rate_limiter"].record_success.assert_called_once()


@pytest.mark.asyncio
async def test_resend_rate_limit_exceeded_challenged(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = True
    resend_mocks["cache"].get_dict.return_value = False  # Not cooling down

    user = MagicMock()
    user.is_verified = False
    resend_mocks["uow"].user_query_repo.find_by_email.return_value = user

    resend_mocks["cache"].incr.return_value = 4  # resends > 3

    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="valid",
    )

    res = await usecase.execute(cmd)
    assert res[0] > 0
    resend_mocks["rate_limiter"].record_failure.assert_called_once()


@pytest.mark.asyncio
async def test_resend_pending_reg_expired_challenged(resend_mocks):
    resend_mocks["turnstile"].verify_token.return_value = True

    # First get_dict call is cooldown (False), second is pending reg (None)
    resend_mocks["cache"].get_dict.side_effect = [False, None]

    user = MagicMock()
    user.is_verified = False
    resend_mocks["uow"].user_query_repo.find_by_email.return_value = user

    resend_mocks["cache"].incr.return_value = 1  # resends <= 3

    usecase = LocalResendVerificationUseCase(**resend_mocks)
    cmd = LocalResendVerificationCommand(
        email="test@example.com",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
        turnstile_token="valid",
    )

    res = await usecase.execute(cmd)
    assert res[0] > 0
    resend_mocks["rate_limiter"].record_failure.assert_called_once()


# Local Verify Email
@pytest.mark.asyncio
async def test_verify_user_not_found_challenged(verify_mocks):
    verify_mocks["uow"].user_query_repo.find_by_email.return_value = None
    usecase = LocalVerifyEmailUseCase(**verify_mocks)
    cmd = LocalVerifyEmailCommand(
        email="test@example.com",
        otp="123456",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
    )
    with pytest.raises(InvalidCredentialsException):
        await usecase.execute(cmd)
    verify_mocks["rate_limiter"].record_captcha_success.assert_called_once()


@pytest.mark.asyncio
async def test_verify_user_already_verified_challenged(verify_mocks):
    user = MagicMock()
    user.is_verified = True
    user.deleted_at = None
    verify_mocks["uow"].user_query_repo.find_by_email.return_value = user
    usecase = LocalVerifyEmailUseCase(**verify_mocks)
    cmd = LocalVerifyEmailCommand(
        email="test@example.com",
        otp="123456",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
    )
    with pytest.raises(InvalidCredentialsException):
        await usecase.execute(cmd)
    verify_mocks["rate_limiter"].record_captcha_success.assert_called_once()


@pytest.mark.asyncio
async def test_verify_pending_reg_expired_challenged(verify_mocks):
    user = MagicMock()
    user.is_verified = False
    verify_mocks["uow"].user_query_repo.find_by_email.return_value = user
    verify_mocks["cache"].get_dict.return_value = None
    verify_mocks["cache"].increment_and_check_exceeds.return_value = False
    usecase = LocalVerifyEmailUseCase(**verify_mocks)
    cmd = LocalVerifyEmailCommand(
        email="test@example.com",
        otp="123456",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
    )
    with pytest.raises(InvalidTokenException):
        await usecase.execute(cmd)
    verify_mocks["rate_limiter"].record_captcha_success.assert_called_once()


@pytest.mark.asyncio
async def test_verify_otp_mismatch_challenged(verify_mocks):
    user = MagicMock()
    user.is_verified = False
    verify_mocks["uow"].user_query_repo.find_by_email.return_value = user
    verify_mocks["cache"].get_dict.return_value = {
        "otp": "000000",
        "otp_expires_at": time.time() + 300,
    }
    verify_mocks["cache"].increment_and_check_exceeds.return_value = False
    usecase = LocalVerifyEmailUseCase(**verify_mocks)
    cmd = LocalVerifyEmailCommand(
        email="test@example.com",
        otp="123456",
        client_meta=ClientMetadata(ip_address="1.1.1.1", user_agent="abc"),
        is_challenged=True,
    )
    with pytest.raises(InvalidTokenException):
        await usecase.execute(cmd)
    verify_mocks["rate_limiter"].record_captcha_success.assert_called_once()


@pytest.mark.asyncio
async def test_local_register_allows_soft_deleted_verified_user():
    from datetime import datetime, UTC
    from uuid import uuid4

    from src.modules.authentication.application.commands import LocalRegisterCommand
    from src.modules.authentication.application.use_cases.local_register import (
        LocalRegisterUseCase,
    )
    from src.modules.authentication.domain.entities import UserIdentity
    from src.shared.domain.value_objects import EmailAddress

    uow = AsyncMock()
    uow.__aenter__.return_value = uow
    deleted_user = UserIdentity(
        id=uuid4(),
        email=EmailAddress("deleted@example.com"),
        is_verified=True,
        project_id=uuid4(),
        deleted_at=datetime.now(UTC),
    )
    uow.user_query_repo.find_by_email.return_value = deleted_user

    hasher = AsyncMock()
    hasher.hash_password.return_value = "hashed_pw"
    email_sender = AsyncMock()
    cache = AsyncMock()
    role_provisioning = AsyncMock()
    role_provisioning.determine_default_role.return_value = "user"

    usecase = LocalRegisterUseCase(
        uow=uow,
        hasher=hasher,
        logger=AsyncMock(),
        email_sender=email_sender,
        cache=cache,
        rate_limiter=AsyncMock(),
        turnstile=AsyncMock(),
        analytics=MagicMock(),
        role_provisioning=role_provisioning,
    )

    expires_in = await usecase.execute(
        LocalRegisterCommand(
            email="deleted@example.com",
            password="StrongPassword123!",
            name="Test User",
            project_id=deleted_user.project_id,
            client_meta=None,
            is_challenged=False,
        )
    )

    assert expires_in > 0
    uow.user_command_repo.create_user_with_password.assert_not_called()
    cache.set_dict.assert_called_once()
    email_sender.send_verification_email.assert_called_once()
