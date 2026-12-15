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


class GetDeviceControlEventsParams(Params):
    ip_hostname: str = Param(
        description="The IP or hostname of an endpoint to get information",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


class GetDeviceControlEventsDataRecord(APIOutput):
    agentId: str | None = OutputField(column_name="Agent ID")
    computerName: str | None = OutputField(column_name="Computer Name")
    createdAt: str | None = OutputField(column_name="Created At")
    deviceClass: str | None = OutputField(column_name="Device Class")
    deviceName: str | None = OutputField(column_name="Device Name")
    eventId: str | None = OutputField(column_name="Event ID")
    eventTime: str | None = OutputField(column_name="Event Time")
    eventType: str | None = OutputField(column_name="Event Type")
    id: str | None = OutputField(column_name="ID")
    interface: str | None = OutputField(column_name="Interface")
    lastLoggedInUserName: str | None = OutputField(
        cef_types=["user name"], column_name="Last Logged In Username"
    )
    lmpVersion: str | None = OutputField(column_name="Lmp Version")
    minorClass: str | None = OutputField(column_name="Minor Class")
    productId: str | None = OutputField(column_name="Product ID")
    profileUuids: str | None = OutputField(column_name="Profile UUIDs")
    ruleId: str | None = OutputField(column_name="Rule ID")
    serviceClass: str | None = OutputField(column_name="Service Class")
    uId: str | None = OutputField(column_name="UID")
    updatedAt: str | None = OutputField(column_name="Updated At")
    vendorId: str | None = OutputField(column_name="Vendor ID")


class GetDeviceControlEventsOutput(APIOutput):
    data: list[GetDeviceControlEventsDataRecord] | None = None


@app.action(
    description="Get the data of Device Control events on Windows and macOS endpoints",
    action_type="investigate",
    name="get devicecontrol events",
    read_only=True,
    render_as="table",
    output_class=GetDeviceControlEventsOutput,
    summary_type=AgentSummary,
)
def get_device_control_events(
    params: GetDeviceControlEventsParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        agent_id = required_text(client.agent(params.ip_hostname), "id")
        result.summary = AgentSummary(ip_hostname=params.ip_hostname, agent_id=agent_id)
        result.rows.append(
            GetDeviceControlEventsOutput(
                **client.api("/device-control/events", params={"agentIds": agent_id})
            )
        )
    return result.finish()
