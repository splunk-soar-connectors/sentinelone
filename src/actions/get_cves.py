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
from soar_sdk.params import Params

from ..asset import Asset
from ..client import SentinelOneClient, object_field
from ..registration import app
from ..results import ActionResponse, APIOutput


class GetCvesDataRecord(APIOutput):
    description: str | None = OutputField(column_name="Description")
    publishedAt: str | None = OutputField(column_name="Published At")
    link: str | None = OutputField(column_name="Link")
    updatedAt: str | None = OutputField(column_name="Updated At")
    score: float | None = OutputField(column_name="Score")
    createdAt: str | None = OutputField(column_name="Created At")
    riskLevel: str | None = OutputField(column_name="Risk Level")
    cveId: str | None = OutputField(column_name="CVE ID")
    id: str | None = OutputField(column_name="ID")


class GetCvesOutput(APIOutput):
    data: list[GetCvesDataRecord] | None = None


@app.action(
    description="Get known CVEs for applications that are installed on endpoints with Application Risk-enabled Agents",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetCvesOutput,
)
def get_cves(params: Params, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        response = client.api("/installed-applications/cves")
        result.rows.append(GetCvesOutput(**response))
        if object_field(response, "pagination").get("totalItems") == 0:
            result.message = "No CVEs are found"
    return result.finish()
