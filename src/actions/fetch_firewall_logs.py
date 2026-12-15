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
from soar_sdk.action_results import ActionOutput
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient, required_text
from ..registration import app
from ..results import ActionResponse
from .common import require_affected
from .summaries import AgentSummary


class FetchFirewallLogsParams(Params):
    ip_hostname: str = Param(
        description="The IP or hostname of the endpoint whose firewall event reporting to enable",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


@app.action(
    description="Enable endpoint firewall event reporting to the local log and SentinelOne console",
    action_type="investigate",
    read_only=False,
    render_as="table",
    output_class=ActionOutput,
    summary_type=AgentSummary,
)
def fetch_firewall_logs(
    params: FetchFirewallLogsParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        agent_id = required_text(client.agent(params.ip_hostname), "id")
        result.summary = AgentSummary(ip_hostname=params.ip_hostname, agent_id=agent_id)
        response = client.api(
            "/agents/actions/firewall-logging",
            "POST",
            json={
                "data": {"reportLog": "true", "reportMgmt": "true"},
                "filter": {"ids": agent_id},
            },
        )
        require_affected(
            response,
            "SentinelOne did not accept firewall event reporting for the endpoint",
        )
        result.message = "Successfully requested firewall event reporting"
    return result.finish()
