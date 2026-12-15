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
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params

from ..asset import Asset
from ..client import SentinelOneClient, object_field
from ..registration import app
from ..results import ActionResponse, APIOutput
from .summaries import GetFirewallRulesSummary


class ApplicationRecord(APIOutput):
    type: str | None = OutputField(column_name="Application Type")
    values: list[str] | None = OutputField(column_name="Application Value")


class LocalHostRecord(APIOutput):
    type: str | None = OutputField(column_name="Localhost Type")
    values: list[str | None] | None = OutputField(column_name="Localhost Value")


class LocalPortRecord(APIOutput):
    type: str | None = OutputField(column_name="Localport Type")
    values: list[int] | None = OutputField(column_name="Localport Values")


class LocationValueRecord(APIOutput):
    id: str | None = OutputField(column_name="Location ID")
    name: str | None = OutputField(column_name="Location Name")
    scope: str | None = OutputField(column_name="Location Scope")


class LocationRecord(APIOutput):
    type: str | None = OutputField(column_name="Location Type")
    values: list[LocationValueRecord] | None = None


class RemoteHostRecord(APIOutput):
    type: str | None = OutputField(column_name="RemoteHost Type")
    values: list[str | None] | None = OutputField(column_name="RemoteHost Values")


class RemoteHostsRecord(APIOutput):
    type: str | None = OutputField(column_name="RemoteHosts Type")
    values: list[str | None] | None = OutputField(column_name="RemoteHosts Values")


class RemotePortRecord(APIOutput):
    type: str | None = OutputField(column_name="RemotePort Type")
    values: list[int] | None = OutputField(column_name="RemotePort Values")


class GetFirewallRulesDataRecord(APIOutput):
    action: str | None = OutputField(column_name="Action")
    application: ApplicationRecord | None = None
    createdAt: str | None = OutputField(column_name="Created At")
    creator: str | None = OutputField(column_name="Creator")
    creatorId: str | None = OutputField(column_name="Creator ID")
    description: str | None = OutputField(column_name="Description")
    direction: str | None = OutputField(column_name="Direction")
    editable: bool | None = OutputField(
        example_values=[True, False], column_name="Editable"
    )
    id: str | None = OutputField(column_name="ID")
    localHost: LocalHostRecord | None = None
    localPort: LocalPortRecord | None = None
    location: LocationRecord | None = None
    name: str | None = OutputField(
        cef_types=["firewall rule name"], column_name="Rule Name"
    )
    order: int | None = OutputField(column_name="Order")
    osType: str | None = OutputField(column_name="OS Type")
    osTypes: list[str] | None = OutputField(column_name="OS Types")
    protocol: str | None = OutputField(column_name="Protocol")
    remoteHost: RemoteHostRecord | None = None
    remoteHosts: list[RemoteHostsRecord] | None = None
    remotePort: RemotePortRecord | None = None
    ruleCategory: str | None = OutputField(column_name="Rule Category")
    scope: str | None = OutputField(column_name="Scope")
    scopeId: str | None = OutputField(column_name="Scope ID")
    status: str | None = OutputField(column_name="Status")
    tag: str | None = OutputField(column_name="Tag")
    tagIds: list[str] | None = OutputField(column_name="Tag IDs")
    tagNames: list[str] | None = OutputField(column_name="Tag Names")
    updatedAt: str | None = OutputField(column_name="Updated At")


class GetFirewallRulesOutput(APIOutput):
    data: list[GetFirewallRulesDataRecord] | None = None


@app.action(
    description="Get the Firewall Control rules for a scope specified",
    action_type="investigate",
    name="list firewall rules",
    read_only=True,
    render_as="table",
    output_class=GetFirewallRulesOutput,
    summary_type=GetFirewallRulesSummary,
)
def get_firewall_rules(params: Params, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        for site_id in client.site_ids():
            result.summary = GetFirewallRulesSummary(site_id=site_id)
            for response in client.pages("/firewall-control", {"siteIds": site_id}):
                result.rows.append(GetFirewallRulesOutput(**response))
            if object_field(response, "pagination").get("totalItems") == 0:
                raise ActionFailure("Firewall rules not found")
    return result.finish()
