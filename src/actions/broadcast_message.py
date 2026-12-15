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
from .summaries import BroadcastMessageSummary


class BroadcastMessageParams(Params):
    ip_hostname: str = Param(
        description="The IP or hostname of an endpoint to broadcast Message",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )
    message: str = Param(
        description="Message", default="Added via Phantom", required=True
    )


@app.action(
    description="Send a Message through the Agents that users can see",
    action_type="generic",
    read_only=False,
    render_as="table",
    output_class=ActionOutput,
    summary_type=BroadcastMessageSummary,
)
def broadcast_message(params: BroadcastMessageParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        agent_id = required_text(client.agent(params.ip_hostname), "id")
        result.summary = BroadcastMessageSummary(
            ip_hostname=params.ip_hostname, agent_id=agent_id, message=params.message
        )
        response = client.api(
            "/agents/actions/broadcast",
            "POST",
            json={"data": {"message": params.message}, "filter": {"ids": agent_id}},
        )
        require_affected(
            response, "SentinelOne did not accept the broadcast for the endpoint"
        )
    return result.finish()
