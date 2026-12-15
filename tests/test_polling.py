# Copyright (c) 2026 Splunk Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import Mock

import httpx2
import pytest
from soar_sdk.shims.phantom_common.encryption.encryption_manager_factory import (
    platform_encryption_backend,
)

from src import polling
from src.app import app

ASSET_ID = "217"
CONSOLE = "https://sentinelone.invalid"
FIXTURE_TOKEN = "fixture-token"
START = datetime(2026, 12, 15, 6, tzinfo=UTC)
LEGACY_CHECKPOINT = int((START - timedelta(minutes=2)).timestamp())
FILE_HASH = "a" * 40


def threat(threat_id, *, confidence="malicious", fileless=False):
    return {
        "id": threat_id,
        "agentRealtimeInfo": {"agentComputerName": "endpoint-1"},
        "threatInfo": {
            "threatId": threat_id,
            "threatName": "Fixture threat",
            "identifiedAt": "2026-12-15T05:59:00Z",
            "confidenceLevel": confidence,
            "isFileless": fileless,
            "sha1": FILE_HASH,
        },
        "vendorField": {"value": "preserved"},
    }


def page(*threats, cursor=None):
    return {"data": list(threats), "pagination": {"nextCursor": cursor}}


class PollRun:
    def __init__(self):
        self.manager = app.actions_manager
        self.now = START
        self.pages = {None: page()}
        self.queries = []
        self.saves = Mock()
        self.saves.container.side_effect = lambda _: (
            True,
            "Container saved",
            1000 + self.saves.container.call_count,
        )
        self.saves.artifacts.return_value = (True, "Artifacts saved", [2001])

    def request(self, request):
        assert request.url.host == "sentinelone.invalid"
        assert request.url.path == "/web/api/v2.1/threats"
        assert request.headers["Authorization"] == f"APIToken {FIXTURE_TOKEN}"
        query = dict(request.url.params)
        self.queries.append(query)
        response = self.pages[query.get("cursor")]
        if isinstance(response, int):
            return httpx2.Response(response)
        return httpx2.Response(200, json=response)

    def run(self, **params):
        # Each SOAR invocation constructs its asset, then reads the persisted state.
        app.__dict__.pop("_asset", None)
        before = len(self.manager.get_results())
        app.handle(
            json.dumps(
                {
                    "identifier": "on_poll",
                    "asset_id": ASSET_ID,
                    "config": {
                        "app_version": "2.2.13",
                        "directory": "sentinelone",
                        "main_module": "src.app:app",
                        "sentinelone_console_url": CONSOLE,
                        "sentinelone_api_token": platform_encryption_backend.encrypt(
                            FIXTURE_TOKEN, ASSET_ID
                        ),
                        "max_containers": 1,
                    },
                    "parameters": [params],
                }
            )
        )
        results = self.manager.get_results()[before:]
        assert len(results) == 1
        return results[0]


@pytest.fixture
def poll(monkeypatch, tmp_path):
    run = PollRun()
    manager = run.manager
    monkeypatch.setattr(manager, "get_state_dir", lambda: str(tmp_path))
    monkeypatch.setattr(
        manager, "load_state", lambda: manager.load_state_from_file(ASSET_ID)
    )
    monkeypatch.setattr(
        manager, "save_state", lambda state: manager.save_state_to_file(ASSET_ID, state)
    )
    monkeypatch.setattr(manager, "save_container", run.saves.container)
    monkeypatch.setattr(manager, "save_artifacts", run.saves.artifacts)
    monkeypatch.setattr(app, "_asset", None, raising=False)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return run.now

    monkeypatch.setattr(polling, "datetime", Clock)
    client = httpx2.Client
    monkeypatch.setattr(
        httpx2,
        "Client",
        lambda **args: client(transport=httpx2.MockTransport(run.request), **args),
    )
    return run


def test_scheduled_poll_creates_one_linked_pair_per_threat(poll):
    first = threat("threat-a")
    fileless = threat("threat-b", confidence="suspicious", fileless=True)
    poll.pages = {None: page(first, cursor="next"), "next": page(first, fileless)}

    assert poll.run().get_status()

    assert [query.get("cursor") for query in poll.queries] == [None, "next"]
    assert poll.queries[0] == {
        "createdAt__gte": "2026-12-14T06:00:00.000000Z",
        "createdAt__lte": "2026-12-15T06:00:00.000000Z",
        "limit": "1",
    }
    assert [call[0] for call in poll.saves.mock_calls] == [
        "container",
        "artifacts",
        "container",
        "artifacts",
    ]
    container = poll.saves.container.call_args_list[0].args[0]
    assert container == {
        "name": "malicious activity on endpoint-1 (Fixture threat)",
        "label": "sentinelone",
        "source_data_identifier": "threat-a",
        "severity": "high",
        "tags": ["identified_at=2026-12-15T05:59:00Z"],
        "run_automation": False,
    }
    artifact = poll.saves.artifacts.call_args_list[0].args[0][0]
    assert artifact == {
        "name": "artifact for malicious activity on endpoint-1 (Fixture threat)",
        "label": "sentinelone",
        "source_data_identifier": "threat-a",
        "container_id": 1001,
        "run_automation": True,
        "cef": {
            **first,
            "sourceHostName": "endpoint-1",
            "s1_threat_id": "threat-a",
            "fileHashSha1": FILE_HASH,
        },
        "cef_types": {
            "sourceHostName": ["host name"],
            "s1_threat_id": ["sentinelone s1 threat id"],
            "fileHashSha1": ["sha1"],
        },
    }
    other_container = poll.saves.container.call_args.args[0]
    other_artifact = poll.saves.artifacts.call_args.args[0][0]
    assert other_container["severity"] == "medium"
    assert (
        other_artifact["source_data_identifier"]
        == other_container["source_data_identifier"]
    )
    assert other_artifact["container_id"] == 1002
    assert other_artifact["cef"]["threatInfo"]["sha1"] == FILE_HASH
    assert "fileHashSha1" not in other_artifact["cef"]
    assert "fileHashSha1" not in other_artifact["cef_types"]
    assert app.asset.ingest_state[polling.CHECKPOINT] == int(START.timestamp())


@pytest.mark.parametrize("failed_save", ["container", "artifacts", "checkpoint"])
def test_failed_first_sdk_poll_resumes_legacy_checkpoint(
    poll, monkeypatch, failed_save
):
    legacy_state = {
        "app_version": "2.2.13",
        "first_run": False,
        polling.CHECKPOINT: LEGACY_CHECKPOINT,
        "other_state": {"keep": True},
    }
    poll.manager.save_state(legacy_state)
    poll.pages = {None: page(threat("threat-a"))}

    with monkeypatch.context() as overrides:
        if failed_save == "container":
            overrides.setattr(
                poll.manager,
                "save_container",
                lambda _: (False, "container write failed", None),
            )
        elif failed_save == "artifacts":
            overrides.setattr(
                poll.manager,
                "save_artifacts",
                lambda _: (False, "artifacts write failed", None),
            )
        else:
            overrides.setattr(
                poll.manager,
                "save_state",
                Mock(side_effect=OSError("checkpoint write failed")),
            )
        result = poll.run()

    assert not result.get_status()
    assert f"{failed_save} write failed" in result.get_message()
    assert poll.queries[-1]["createdAt__gte"] == "2026-12-15T05:58:00.000000Z"
    assert poll.manager.load_state() == legacy_state
    if failed_save == "container":
        poll.saves.artifacts.assert_not_called()
    else:
        poll.saves.container.side_effect = None
        poll.saves.container.return_value = (False, "Duplicate container found", 1001)

    poll.now += timedelta(minutes=1)
    assert poll.run().get_status()
    assert poll.queries[-1]["createdAt__gte"] == "2026-12-15T05:58:00.000000Z"
    assert poll.saves.artifacts.call_args.args[0][0]["container_id"] == 1001
    assert app.asset.ingest_state[polling.CHECKPOINT] == int(poll.now.timestamp())
    assert poll.manager.load_state()["other_state"] == legacy_state["other_state"]

    poll.now += timedelta(minutes=1)
    poll.pages = {None: page()}
    assert poll.run().get_status()
    assert poll.queries[-1]["createdAt__gte"] == "2026-12-15T06:01:00.000000Z"
    assert app.asset.ingest_state[polling.CHECKPOINT] == int(poll.now.timestamp())


@pytest.mark.parametrize(
    "later_page",
    [429, page(threat("threat-b"), cursor="next"), page({"threatInfo": {}})],
    ids=["api-error", "repeated-cursor", "missing-threat-id"],
)
def test_later_page_failure_does_not_save_or_advance(poll, later_page):
    state = {"ingest": {polling.CHECKPOINT: LEGACY_CHECKPOINT}}
    poll.manager.save_state(state)
    poll.pages = {None: page(threat("threat-a"), cursor="next"), "next": later_page}

    assert not poll.run().get_status()
    assert [query.get("cursor") for query in poll.queries] == [None, "next"]
    assert not poll.saves.mock_calls
    assert poll.manager.load_state() == state


@pytest.mark.parametrize("migrated", [False, True], ids=["legacy-state", "sdk-state"])
def test_poll_now_caps_containers_and_leaves_scheduled_checkpoint(poll, migrated):
    state = {"first_run": False, polling.CHECKPOINT: LEGACY_CHECKPOINT}
    if migrated:
        state["ingest"] = {polling.CHECKPOINT: LEGACY_CHECKPOINT}
    poll.manager.save_state(state)
    first = threat("threat-a")
    poll.pages = {
        None: page(first, cursor="next"),
        "next": page(first, threat("threat-b"), threat("threat-c"), cursor="unused"),
    }

    assert poll.run(container_count=2).get_status()
    assert [query.get("cursor") for query in poll.queries] == [None, "next"]
    assert poll.queries[0]["createdAt__gte"] == "2026-12-14T06:00:00.000000Z"
    assert [
        [a["source_data_identifier"] for a in call.args[0]]
        for call in poll.saves.artifacts.call_args_list
    ] == [
        ["threat-a"],
        ["threat-b"],
    ]
    assert poll.manager.load_state()[polling.CHECKPOINT] == LEGACY_CHECKPOINT
    assert app.asset.ingest_state.get(polling.CHECKPOINT) == (
        LEGACY_CHECKPOINT if migrated else None
    )

    poll.pages = {None: page()}
    assert poll.run().get_status()
    assert poll.queries[-1]["createdAt__gte"] == "2026-12-15T05:58:00.000000Z"
    assert app.asset.ingest_state[polling.CHECKPOINT] == int(START.timestamp())


def test_boundary_replay_submits_identical_artifact_to_existing_container(poll):
    poll.pages = {None: page(threat("boundary-threat"))}
    assert poll.run().get_status()
    original = poll.saves.artifacts.call_args.args[0]
    poll.now += timedelta(minutes=1)
    poll.saves.container.side_effect = None
    poll.saves.container.return_value = (False, "Duplicate container found", 1001)

    assert poll.run().get_status()
    assert poll.queries[-1]["createdAt__gte"] == "2026-12-15T06:00:00.000000Z"
    assert poll.saves.artifacts.call_args.args[0] == original
