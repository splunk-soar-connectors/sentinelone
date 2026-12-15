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
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient
from ..registration import app
from ..results import ActionResponse, APIOutput
from .common import split_values
from .summaries import CreateFirewallRuleSummary


class CreateFirewallRuleParams(Params):
    rule_name: str = Param(
        description="The name of the firewall rule",
        primary=True,
        cef_types=["firewall rule name"],
        column_name="Rule Name",
    )
    tag_ids: str | None = Param(
        description="Tag ID (comma separated values)", column_name="Tag ID"
    )
    description: str = Param(
        description="Description",
        default="Added via Phantom",
        required=True,
        column_name="Description",
    )
    type: str = Param(
        description="Type of the remote host",
        default="fqdn",
        value_list=["fqdn", "addresses", "cidr"],
        required=True,
        column_name="Type Of Remote Host",
    )
    value: str = Param(
        description="Value of the remote host", column_name="Value Of Remote Host"
    )


@app.action(
    description="Create a Firewall Control rule",
    action_type="generic",
    read_only=False,
    render_as="table",
    output_class=APIOutput,
    summary_type=CreateFirewallRuleSummary,
)
def create_firewall_rule(
    params: CreateFirewallRuleParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        site_ids = client.site_ids()
        result.summary = CreateFirewallRuleSummary(
            rule_name=params.rule_name,
            description=params.description,
            type=params.type,
            value=params.value,
            site_ids=site_ids,
            tag_ids=params.tag_ids,
        )
        tags = split_values(params.tag_ids, "tag_ids") if params.tag_ids else []
        response = client.api(
            "/firewall-control",
            "POST",
            json={
                "data": {
                    "name": params.rule_name,
                    "status": "Enabled",
                    "tagIds": tags,
                    "action": "Block",
                    "osTypes": ["windows_legacy", "macos", "linux", "windows"],
                    "description": params.description,
                    "remoteHosts": [{"type": params.type, "values": [params.value]}],
                },
                "filter": {"siteIds": site_ids, "tenant": "true"},
            },
        )
        result.rows.append(APIOutput(**response))
        result.message = "Successfully created firewall rule"
    return result.finish()
