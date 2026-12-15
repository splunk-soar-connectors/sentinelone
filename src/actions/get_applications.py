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
from .summaries import GetApplicationsSummary


class GetApplicationsParams(Params):
    ip_hostname: str | None = Param(
        description="The IP or hostname of an endpoint to get applications",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


class GetApplicationsDataRecord(APIOutput):
    agentComputerName: str | None = OutputField(
        cef_types=["host name"], column_name="Agent Computer Name"
    )
    agentDomain: str | None = OutputField(
        cef_types=["domain"], column_name="Agent Domain"
    )
    agentId: str | None = OutputField(column_name="Agent ID")
    agentInfected: bool | None = OutputField(
        example_values=[True, False], column_name="Agent Infected"
    )
    agentIsActive: bool | None = OutputField(
        example_values=[True, False], column_name="Is Agent Active"
    )
    agentIsDecommissioned: bool | None = OutputField(
        example_values=[True, False], column_name="Is Decommissioned Agent"
    )
    agentMachineType: str | None = OutputField(column_name="Agent Machine Type")
    agentNetworkStatus: str | None = OutputField(column_name="Agent Network Status")
    agentOperationalState: str | None = OutputField(
        column_name="Agent Operational State"
    )
    agentOsType: str | None = OutputField(column_name="Agent OS Type")
    agentUuid: str | None = OutputField(column_name="Agent UUID")
    agentVersion: str | None = OutputField(column_name="Agent Version")
    createdAt: str | None = OutputField(column_name="Created At")
    id: str | None = OutputField(column_name="ID")
    installedAt: str | None = OutputField(column_name="Installed At")
    name: str | None = OutputField(column_name="Name")
    osType: str | None = OutputField(column_name="OS Type")
    publisher: str | None = OutputField(column_name="Publisher")
    riskLevel: str | None = OutputField(column_name="Risk Level")
    signed: bool | None = OutputField(
        example_values=[True, False], column_name="Signed"
    )
    size: int | None = OutputField(column_name="Size")
    type: str | None = OutputField(column_name="Type")
    updatedAt: str | None = OutputField(column_name="Updated At")


class GetApplicationsOutput(APIOutput):
    data: list[GetApplicationsDataRecord] | None = None


@app.action(
    description="Get the applications, and their data, installed on endpoints",
    action_type="investigate",
    name="list applications",
    read_only=True,
    render_as="table",
    output_class=GetApplicationsOutput,
    summary_type=GetApplicationsSummary,
)
def get_applications(params: GetApplicationsParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        filters = None
        if params.ip_hostname:
            name = required_text(client.agent(params.ip_hostname), "computerName")
            result.summary = GetApplicationsSummary(
                ip_hostname=params.ip_hostname, computer_name=name
            )
            filters = {"agentComputerName__contains": name}
        result.rows.append(
            GetApplicationsOutput(
                **client.api("/installed-applications", params=filters)
            )
        )
    return result.finish()
