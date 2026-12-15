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
from collections.abc import Iterator
from datetime import UTC, datetime

from soar_sdk.abstract import SOARClient
from soar_sdk.exceptions import ActionFailure
from soar_sdk.models.artifact import Artifact
from soar_sdk.models.container import Container
from soar_sdk.params import OnPollParams

from .asset import Asset
from .client import SentinelOneClient, object_field, object_rows, required_text
from .registration import app

THREAT_LABEL = "sentinelone"
POLL_WINDOW_SECONDS = 86_400
MAX_PAGE_SIZE = 1000
CHECKPOINT = "last_ingestion_time"


def format_timestamp(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, UTC).strftime("%Y-%m-%dT%H:%M:%S.000000Z")


def scheduled_start(asset: Asset, fallback: int) -> int:
    state = asset.ingest_state
    checkpoint = state.get(CHECKPOINT)
    if checkpoint is None:
        legacy = state.backend.load_state() or {}
        if not legacy.get("first_run", True):
            checkpoint = legacy.get(CHECKPOINT)
    if checkpoint is None:
        return fallback
    if not isinstance(checkpoint, int):
        raise ActionFailure("The stored SentinelOne polling checkpoint is invalid")
    return checkpoint


def threat_items(threat: dict) -> tuple[Container, Artifact]:
    info = object_field(threat, "threatInfo")
    agent = object_field(threat, "agentRealtimeInfo")
    threat_id = required_text(info, "threatId")
    hostname = agent.get("agentComputerName")
    confidence = info.get("confidenceLevel")
    name = (
        f"{confidence} activity on {hostname or 'unknown'} ({info.get('threatName')})"
    )
    identified_at = info.get("identifiedAt")
    severity = "high" if confidence == "malicious" else "medium"
    container = Container(
        name=name,
        label=THREAT_LABEL,
        source_data_identifier=threat_id,
        severity=severity,
        tags=[f"identified_at={identified_at}"] if identified_at is not None else [],
    )
    cef = {**threat, "sourceHostName": hostname, "s1_threat_id": threat_id}
    cef_types = {
        "sourceHostName": ["host name"],
        "s1_threat_id": ["sentinelone s1 threat id"],
    }
    if (
        info.get("isFileless") is not True
        and info.get("maliciousProcessArguments") != ""
        and info.get("sha1")
    ):
        cef["fileHashSha1"] = info["sha1"]
        cef_types["fileHashSha1"] = ["sha1"]
    artifact = Artifact(
        name=f"artifact for {name}",
        source_data_identifier=threat_id,
        label=THREAT_LABEL,
        cef=cef,
        cef_types=cef_types,
    )
    return container, artifact


@app.on_poll()
def on_poll(
    params: OnPollParams, soar: SOARClient, asset: Asset
) -> Iterator[Container | Artifact]:
    """Ingest SentinelOne threats. Poll Now honors container count. Source ID, time filters, and artifact count are ignored."""
    manual = params.is_manual_poll()
    manual_limit = params.container_count if manual else None
    if manual_limit is not None and manual_limit < 1:
        raise ActionFailure("Poll Now container count must be greater than zero")
    if not manual and asset.max_containers is None:
        raise ActionFailure(
            "Set the SentinelOne API page size before running scheduled polling"
        )
    end = int(datetime.now(UTC).timestamp())
    fallback = end - POLL_WINDOW_SECONDS
    start = fallback if manual else scheduled_start(asset, fallback)
    limit = manual_limit if manual else asset.max_containers
    # The scheduled value is a vendor page size. A manual limit can span pages.
    page_size = (
        min(limit, MAX_PAGE_SIZE) if limit is not None and limit >= 1 else MAX_PAGE_SIZE
    )
    filters = {
        "createdAt__gte": format_timestamp(start),
        "createdAt__lte": format_timestamp(end),
        "limit": page_size,
    }
    records: dict[str, tuple[Container, Artifact]] = {}
    with SentinelOneClient(asset) as client:
        for page in client.pages("/threats", filters):
            for row in object_rows(page):
                container, artifact = threat_items(row)
                records[container.source_data_identifier] = (container, artifact)
                if manual_limit is not None and len(records) == manual_limit:
                    break
            if manual_limit is not None and len(records) == manual_limit:
                break

    for container, artifact in records.values():
        yield container
        yield artifact
    if not manual:
        asset.ingest_state[CHECKPOINT] = end
