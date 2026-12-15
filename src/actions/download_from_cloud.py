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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient, path_segment
from ..registration import app
from ..results import ActionResponse, APIOutput
from .summaries import ThreatSummary


class DownloadFromCloudParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )


class DownloadFromCloudDataRecord(APIOutput):
    fileName: str | None = OutputField(cef_types=["file name"], column_name="File Name")
    downloadUrl: str | None = OutputField(cef_types=["url"], column_name="Download URL")


class DownloadFromCloudOutput(APIOutput):
    data: DownloadFromCloudDataRecord | None = None


@app.action(
    description="Download threat file from cloud",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=DownloadFromCloudOutput,
    summary_type=ThreatSummary,
)
def download_from_cloud(
    params: DownloadFromCloudParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        response = client.api(
            f"/threats/{path_segment(params.s1_threat_id)}/download-from-cloud"
        )
        result.rows.append(DownloadFromCloudOutput(**response))
        result.message = "Successfully downloaded threat file from cloud"
    return result.finish()
