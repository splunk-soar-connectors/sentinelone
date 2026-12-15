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
from datetime import UTC, datetime
from time import sleep

from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param

from ..asset import Asset
from ..client import SentinelOneClient, path_segment
from ..registration import app
from ..results import ActionResponse, APIOutput, FilePasswordParams
from .common import FILE_READY_DELAY, find_download
from .summaries import FetchThreatFileSummary


class FetchThreatFileParams(FilePasswordParams):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )
    password: str = Param(description="Password", sensitive=True)


@app.action(
    description="Fetch a file associated with the threat",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=APIOutput,
    summary_type=FetchThreatFileSummary,
)
def fetch_threat_file(params: FetchThreatFileParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        summary = FetchThreatFileSummary(s1_threat_id=params.s1_threat_id)
        result.summary = summary
        started_at = datetime.now(UTC).replace(microsecond=0)
        response = client.api(
            "/threats/fetch-file",
            "POST",
            json={
                "data": {"password": params.password},
                "filter": {"ids": params.s1_threat_id, "tenant": "true"},
            },
        )
        result.rows.append(APIOutput(**response))
        sleep(FILE_READY_DELAY)
        timeline = client.api(
            f"/threats/{path_segment(params.s1_threat_id)}/timeline",
            params={"skip": 0, "limit": 30, "sortOrder": "desc"},
        )
        summary.threat_file_download_url = client.download_url(
            find_download(timeline, started_at)
        )
        result.message = "Successfully fetched threat file."
    return result.finish()
