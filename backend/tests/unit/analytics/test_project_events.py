import json
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest
from fastapi import Request

from src.modules.analytics.presentation.api.routes.project_events import (
    project_analytics_stream,
)


@pytest.mark.asyncio
async def test_project_analytics_stream_emits_named_events():
    project_id = str(uuid4())
    metrics_result = SimpleNamespace(
        metrics=[
            {
                "date": "2026-12-09",
                "api_requests": 4,
                "login_successes": 2,
                "login_failures": 0,
                "registrations": 1,
                "active_users": 1,
            }
        ],
        totals={
            "api_requests": 4,
            "login_successes": 2,
            "login_failures": 0,
            "registrations": 1,
            "active_users": 1,
        },
    )
    get_metrics_use_case = AsyncMock()
    get_metrics_use_case.execute.return_value = metrics_result

    async def fake_subscribe(_channel: str):
        yield {"event_type": "LOGIN_SUCCESS", "project_id": project_id}

    subscriber = MagicMock()
    subscriber.subscribe = fake_subscribe

    response = await project_analytics_stream(
        project_id=project_id,
        request=MagicMock(spec=Request),
        subscriber=subscriber,
        get_metrics_use_case=get_metrics_use_case,
    )

    events = [ev async for ev in response.body_iterator]
    assert len(events) == 2
    assert events[0].event == "project_metrics_update"
    assert json.loads(events[0].data)["totals"]["login_successes"] == 2
    assert events[1].event == "project_metrics_update"
    assert json.loads(events[1].data)["event_type"] == "LOGIN_SUCCESS"
