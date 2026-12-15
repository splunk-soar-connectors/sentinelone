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
from ..client import SentinelOneClient, required_text
from ..registration import app
from ..results import ActionResponse, APIOutput
from .summaries import AgentSummary


class GetEndpointInfoParams(Params):
    ip_hostname: str = Param(
        description="The IP or hostname of an endpoint to get information",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


class GetEndpointInfoDataRecord(APIOutput):
    agentVersion: str | None = OutputField(column_name="Agent Version")
    scanStatus: str | None = OutputField(
        example_values=["finished"], column_name="Scan Status"
    )
    scanStartedAt: str | None = OutputField(column_name="Scan Started At")
    scanFinishedAt: str | None = OutputField(column_name="Scan Finished At")
    infected: bool | None = OutputField(
        example_values=[True, False], column_name="Infected"
    )
    isActive: bool | None = OutputField(
        example_values=[True, False], column_name="Is Active"
    )
    isUpToDate: bool | None = OutputField(
        example_values=[True, False], column_name="Is Up To Date"
    )
    updatedAt: str | None = OutputField(column_name="Updated At")
    threatRebootRequired: bool | None = OutputField(
        example_values=[True, False], column_name="Threat Reboot Required"
    )
    networkStatus: str | None = OutputField(column_name="Network Status")
    activeThreats: int | None = OutputField(column_name="Active Threats")
    domain: str | None = OutputField(cef_types=["domain"], column_name="Domain")


class GetEndpointInfoOutput(APIOutput):
    data: list[GetEndpointInfoDataRecord] | None = None


@app.action(
    description="Get detailed information about an endpoint/agent",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetEndpointInfoOutput,
    summary_type=AgentSummary,
)
def get_endpoint_info(params: GetEndpointInfoParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        agent_id = required_text(client.agent(params.ip_hostname), "id")
        result.summary = AgentSummary(ip_hostname=params.ip_hostname, agent_id=agent_id)
        result.rows.append(
            GetEndpointInfoOutput(**client.api("/agents", params={"ids": [agent_id]}))
        )
    return result.finish()
