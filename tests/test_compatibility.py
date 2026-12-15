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

import httpx2
import pytest
from soar_sdk import action_results
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import OnPollParams

from src import polling
from src.actions.common import find_download
from src.app import app
from src.asset import Asset
from src.client import SentinelOneClient

CONSOLE = "https://sentinelone.invalid"


@pytest.fixture
def asset():
    return Asset(sentinelone_console_url=CONSOLE, sentinelone_api_token="fixture-token")


@pytest.fixture
def transport(monkeypatch):
    real_client = httpx2.Client

    def route(handler):
        def client(**kwargs):
            return real_client(transport=httpx2.MockTransport(handler), **kwargs)

        monkeypatch.setattr(httpx2, "Client", client)

    return route


def run_action(identifier, asset, monkeypatch, **params):
    monkeypatch.setattr(app, "_asset", asset, raising=False)
    handler = app.actions_manager.get_action(identifier)
    handler(handler.params_class.model_validate(params))
    return app.actions_manager.get_results()[-1]


def test_read_follows_same_console_redirect(transport, asset):
    paths = []

    def handler(request):
        paths.append(request.url.path)
        assert request.headers["Authorization"] == "APIToken fixture-token"
        if len(paths) == 1:
            return httpx2.Response(
                302, headers={"Location": f"{CONSOLE}:443/api/accounts?active=true"}
            )
        assert request.url.params.multi_items() == [("active", "true")]
        return httpx2.Response(200, json={"data": []})

    transport(handler)
    with SentinelOneClient(asset) as client:
        assert client.api("/accounts", params={"first": "only"}) == {"data": []}
    assert paths == ["/web/api/v2.1/accounts", "/api/accounts"]


@pytest.mark.parametrize(
    ("method", "location", "message"),
    [
        ("GET", "https://outside.invalid/accounts", "outside the configured console"),
        (
            "GET",
            "http://sentinelone.invalid/accounts",
            "outside the configured console",
        ),
        ("GET", f"{CONSOLE}/repeat", "limit for console redirects"),
        ("POST", f"{CONSOLE}/other", "HTTP 307"),
    ],
)
def test_redirect_limits(transport, asset, method, location, message):
    requests = []

    def handler(request):
        requests.append(request)
        assert request.url.host == "sentinelone.invalid"
        assert request.url.scheme == "https"
        return httpx2.Response(307, headers={"Location": location})

    transport(handler)
    with (
        SentinelOneClient(asset) as client,
        pytest.raises(ActionFailure, match=message),
    ):
        client.api("/accounts", method)
    assert len(requests) == (6 if location.endswith("/repeat") else 1)


def test_structured_error_is_redacted(transport, asset):
    archive_phrase = "redacted-fixture"
    transport(
        lambda _: httpx2.Response(
            429,
            headers={"Retry-After": "15"},
            json={
                "errors": [
                    {
                        "code": 4000110,
                        "detail": (
                            "Too many requests for fixture-token.\n"
                            f"Archive phrase {archive_phrase}.\n"
                            "Authorization: Bearer unrelated-value"
                        ),
                    }
                ]
            },
        )
    )
    with SentinelOneClient(asset) as client, pytest.raises(ActionFailure) as error:
        client.api("/test", "POST", json={"data": {"password": archive_phrase}})
    message = error.value.message
    assert "4000110" in message
    assert "Too many requests" in message
    assert "Retry after 15 seconds" in message
    for secret in ("fixture-token", archive_phrase, "unrelated-value", "\n"):
        assert secret not in message


@pytest.mark.parametrize("body", [b"<html>Untrusted body</html>", b"{invalid json"])
def test_failure_omits_unstructured_response_body(transport, asset, body):
    transport(lambda _: httpx2.Response(400, content=body))
    with SentinelOneClient(asset) as client, pytest.raises(ActionFailure) as error:
        client.api("/accounts")
    assert error.value.message == "SentinelOne returned HTTP 400."


def test_make_request_decodes_query_values_separately(transport, monkeypatch, asset):
    def handler(request):
        assert request.url.params.get_list("name") == ["x#y", "z"]
        return httpx2.Response(200, json={"data": []})

    transport(handler)
    result = run_action(
        "make_request",
        asset,
        monkeypatch,
        http_method="GET",
        endpoint="/web/api/v2.1/accounts?name=x%23y",
        query_parameters="name=z",
    )
    assert result.get_status()
    assert result.get_data()[0]["status_code"] == 200


def test_partial_hash_block_preserves_site_outcomes(transport, monkeypatch, asset):
    sites = ["site-a", "site-b", "site-c"]
    writes = []

    def handler(request):
        if request.url.path.endswith("/sites"):
            return httpx2.Response(
                200, json={"data": {"sites": [{"id": site} for site in sites]}}
            )
        if request.method == "GET":
            return httpx2.Response(
                200, json={"pagination": {"totalItems": 0}, "data": []}
            )
        site = json.loads(request.content)["filter"]["siteIds"][0]
        writes.append(site)
        return (
            httpx2.Response(201, json={}) if site == sites[0] else httpx2.Response(503)
        )

    transport(handler)
    result = run_action("block_hash", asset, monkeypatch, hash="fixture-hash")
    assert not result.get_status()
    assert writes == sites[:2]
    summary = result.get_summary()
    assert summary["completed_site_ids"] == sites[:1]
    assert summary["failed_site_id"] == sites[1]
    assert summary["unattempted_site_ids"] == sites[2:]


@pytest.mark.parametrize(
    ("identifier", "params"),
    [
        ("broadcast_message", {"ip_hostname": "host.example"}),
        ("fetch_firewall_logs", {"ip_hostname": "host.example"}),
        ("fetch_firewall_rules", {"ip_hostname": "host.example"}),
    ],
)
def test_commands_fail_when_no_endpoint_was_affected(
    transport, monkeypatch, asset, identifier, params
):
    def handler(request):
        if request.url.path.endswith("/agents"):
            return httpx2.Response(200, json={"data": [{"id": "fixture-agent"}]})
        return httpx2.Response(200, json={"data": {"affected": 0}})

    transport(handler)
    result = run_action(identifier, asset, monkeypatch, **params)
    assert not result.get_status()
    assert result.get_summary()["agent_id"] == "fixture-agent"


def test_firewall_rule_collections_match_v21(transport, monkeypatch, asset):
    warnings = []
    monkeypatch.setattr(action_results, "warning", warnings.append)
    response = {
        "data": [
            {
                "application": {"type": "path", "values": ["/usr/bin/example"]},
                "localHost": {"type": "addresses", "values": ["192.0.2.1", None]},
                "localPort": {"type": "ports", "values": [443]},
                "location": {
                    "type": "specific",
                    "values": [{"id": "location-1", "name": "Office", "scope": "site"}],
                },
                "osTypes": ["linux", "windows"],
                "remoteHost": {"type": "addresses", "values": ["192.0.2.2"]},
                "remoteHosts": [{"type": "fqdn", "values": ["example.test"]}],
                "remotePort": {"type": "ports", "values": [8080, 8443]},
                "tagIds": ["tag-1"],
                "tagNames": ["Sample tag"],
            },
            {"application": None, "osTypes": [], "tagIds": None, "tagNames": []},
        ],
        "pagination": {"nextCursor": None, "totalItems": 2},
    }

    def handler(request):
        if request.url.path == "/web/api/v2.1/sites":
            return httpx2.Response(200, json={"data": {"sites": [{"id": "site-1"}]}})
        assert request.url.path == "/web/api/v2.1/firewall-control"
        return httpx2.Response(200, json=response)

    transport(handler)
    result = run_action("get_firewall_rules", asset, monkeypatch)
    assert result.get_status()
    assert result.get_data() == [response]
    assert warnings == []


def test_threat_timeline_activity_and_site_id_match_v21(transport, monkeypatch, asset):
    warnings = []
    monkeypatch.setattr(action_results, "warning", warnings.append)
    response = {
        "data": [
            {"activityType": 4003, "siteId": "225494730938493804"},
            {"activityType": 80, "siteId": None},
        ],
        "pagination": {"nextCursor": None, "totalItems": 2},
    }

    def handler(request):
        if request.url.path == "/web/api/v2.1/threats":
            return httpx2.Response(200, json={"data": [{"id": "fixture-threat"}]})
        assert request.url.path == "/web/api/v2.1/threats/fixture-threat/timeline"
        return httpx2.Response(200, json=response)

    transport(handler)
    result = run_action(
        "get_threat_timeline", asset, monkeypatch, s1_threat_id="fixture-threat"
    )
    assert result.get_status()
    assert result.get_data() == [response]
    assert warnings == []


def test_cloud_threat_download_returns_a_single_object(transport, monkeypatch, asset):
    warnings = []
    monkeypatch.setattr(action_results, "warning", warnings.append)
    response = {
        "data": {
            "fileName": "fixture.zip",
            "downloadUrl": "https://example.test/fixture.zip",
        },
    }

    def handler(request):
        assert (
            request.url.path
            == "/web/api/v2.1/threats/fixture-threat/download-from-cloud"
        )
        return httpx2.Response(200, json=response)

    transport(handler)
    result = run_action(
        "download_from_cloud", asset, monkeypatch, s1_threat_id="fixture-threat"
    )
    assert result.get_status()
    assert result.get_data() == [response]
    assert warnings == []


@pytest.mark.parametrize("score", [8.4, "8.4"])
def test_cve_preserves_vendor_score_representation(
    transport, monkeypatch, asset, score
):
    response = {"data": [{"score": score}], "pagination": {"totalItems": 1}}

    def handler(request):
        assert request.url.path == "/web/api/v2.1/installed-applications/cves"
        return httpx2.Response(200, json=response)

    transport(handler)
    result = run_action("get_cves", asset, monkeypatch)
    assert result.get_status()
    assert result.get_data() == [response]


def test_file_lookup_rejects_stale_and_ambiguous_results():
    started = datetime(2026, 1, 1, tzinfo=UTC)

    def activity(name, time):
        return {
            "agentId": "agent",
            "data": {"downloadUrl": f"/agents/agent/uploads/{name}"},
            "createdAt": time.isoformat(),
        }

    old = activity("old", started - timedelta(seconds=1))
    one = activity("one", started + timedelta(seconds=1))
    two = activity("two", started + timedelta(seconds=2))
    assert (
        find_download({"data": [old, one, one]}, started) == one["data"]["downloadUrl"]
    )
    with pytest.raises(ActionFailure, match="not returned a new download"):
        find_download({"data": [old]}, started)
    with pytest.raises(ActionFailure, match="multiple candidate download"):
        find_download({"data": [one, two]}, started, agent_id="agent")


def test_mitigation_report_uses_first_available_link(transport, monkeypatch, asset):
    def handler(request):
        if request.url.path.endswith("/analysis"):
            return httpx2.Response(
                200,
                json={
                    "data": {
                        "mitigationStatus": [
                            {"latestReport": None},
                            {"latestReport": "/reports/1"},
                        ]
                    }
                },
            )
        return httpx2.Response(
            200, json={"data": [{"threatInfo": {"mitigationStatus": "mitigated"}}]}
        )

    transport(handler)
    result = run_action(
        "export_mitigation_report", asset, monkeypatch, s1_threat_id="threat"
    )
    assert result.get_status()
    assert result.get_data() == [{"url": f"{CONSOLE}/web/api/v2.1/reports/1"}]


def test_manual_poll_caps_distinct_containers_across_pages(transport, asset):
    cursors = []

    def threat(threat_id):
        return {"threatInfo": {"threatId": threat_id}}

    def handler(request):
        cursor = request.url.params.get("cursor")
        cursors.append(cursor)
        assert request.url.params["limit"] == "2"
        if cursor is None:
            return httpx2.Response(
                200, json={"data": [threat("a")], "pagination": {"nextCursor": "next"}}
            )
        return httpx2.Response(
            200,
            json={
                "data": [threat("a"), threat("b"), threat("c")],
                "pagination": {"nextCursor": "unused"},
            },
        )

    transport(handler)
    items = list(
        polling.on_poll.__wrapped__(OnPollParams(container_count=2), None, asset)
    )
    assert [item.source_data_identifier for item in items] == ["a", "a", "b", "b"]
    assert cursors == [None, "next"]


@pytest.mark.parametrize("old_value", [None, "", " "])
def test_legacy_empty_polling_value_only_blocks_scheduled_poll(old_value):
    asset = Asset(sentinelone_api_token="fixture", max_containers=old_value)
    assert asset.max_containers is None
    assert Asset(sentinelone_api_token="fixture").max_containers == 100
    with pytest.raises(ActionFailure, match="before running scheduled polling"):
        list(polling.on_poll.__wrapped__(OnPollParams(), None, asset))
