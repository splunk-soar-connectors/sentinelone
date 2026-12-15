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
from datetime import datetime

from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.exceptions import ActionFailure

from ..client import object_field, object_rows

FILE_READY_DELAY = 30


class ExportUrlOutput(ActionOutput):
    url: str = OutputField(cef_types=["url"], column_name="Download URL")


def require_affected(response: dict, message: str) -> None:
    if object_field(response, "data").get("affected") == 0:
        raise ActionFailure(message)


def split_values(value: str, parameter: str) -> list[str]:
    items = [item.strip() for item in value.split(",") if item.strip()]
    if not items:
        raise ActionFailure(
            f"Please provide a valid value in the '{parameter}' action parameter"
        )
    return items


def activity_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        timestamp = datetime.fromisoformat(value)
    except ValueError:
        return None
    return timestamp if timestamp.tzinfo is not None else None


def find_download(
    response: dict, started_at: datetime, *, agent_id: str | None = None
) -> str:
    prefix = f"/agents/{agent_id}/" if agent_id is not None else "/agents/"
    candidates = set()
    for row in object_rows(response):
        if agent_id is not None and str(row.get("agentId")) != agent_id:
            continue
        details = row.get("data")
        if not isinstance(details, dict) or not isinstance(
            endpoint := details.get("downloadUrl"), str
        ):
            continue
        if not endpoint.startswith(prefix):
            continue
        created_at = activity_time(row.get("createdAt"))
        if created_at is not None and created_at < started_at:
            continue
        if agent_id is not None and created_at is None:
            continue
        candidates.add(endpoint)
    if len(candidates) > 1:
        raise ActionFailure(
            "SentinelOne returned multiple candidate download URLs for this file request"
        )
    if not candidates:
        raise ActionFailure(
            "SentinelOne has not returned a new download URL for this file request"
        )
    return next(iter(candidates))
