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
from ..client import SentinelOneClient, path_segment, required_text
from ..registration import app
from ..results import ActionResponse, APIOutput, FilePasswordParams
from .common import (
    FILE_READY_DELAY,
    find_download,
)
from .summaries import FetchFilesSummary


class FetchFilesParams(FilePasswordParams):
    file_path: str = Param(
        description="The file path of an endpoint",
        primary=True,
        cef_types=["file path"],
        column_name="File Path",
    )
    password: str = Param(description="Password", sensitive=True)
    ip_hostname: str = Param(
        description="The IP or hostname of an endpoint to fetch file",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


@app.action(
    description="Fetch files from endpoints to analyze the root of threats",
    action_type="investigate",
    name="get file",
    read_only=True,
    render_as="table",
    output_class=APIOutput,
    summary_type=FetchFilesSummary,
)
def fetch_files(params: FetchFilesParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        agent_id = required_text(client.agent(params.ip_hostname), "id")
        summary = FetchFilesSummary(
            ip_hostname=params.ip_hostname,
            agent_id=agent_id,
            file_path=params.file_path,
        )
        result.summary = summary
        started_at = datetime.now(UTC).replace(microsecond=0)
        client.api(
            f"/agents/{path_segment(agent_id)}/actions/fetch-files",
            "POST",
            json={"data": {"files": [params.file_path], "password": params.password}},
        )
        sleep(FILE_READY_DELAY)
        activity = client.api(
            "/activities",
            params={
                "limit": 100,
                "sortBy": "createdAt",
                "sortOrder": "desc",
                "skip": 0,
            },
        )
        result.rows.append(APIOutput(**activity))
        summary.download_url = client.download_url(
            find_download(activity, started_at, agent_id=agent_id)
        )
    return result.finish()
