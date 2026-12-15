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
from urllib.parse import urlencode

from soar_sdk.abstract import SOARClient
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient, required_text
from ..registration import app
from ..results import ActionResponse
from .common import ExportUrlOutput
from .summaries import AgentSummary


class ExportThreatsParams(Params):
    ip_hostname: str | None = Param(
        description="The IP or hostname of an endpoint",
        primary=True,
        cef_types=["host name", "ip"],
        column_name="IP Host Name",
    )


@app.action(
    description="Export data of threats",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=ExportUrlOutput,
    summary_type=AgentSummary,
)
def export_threats(params: ExportThreatsParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        endpoint = "/threats/export"
        result.message = "Action executed successfully"
        if params.ip_hostname:
            agent_id = required_text(client.agent(params.ip_hostname), "id")
            result.summary = AgentSummary(
                ip_hostname=params.ip_hostname, agent_id=agent_id
            )
            endpoint = f"{endpoint}?{urlencode({'agentIds': agent_id})}"
            result.message = "Successfully exported threats"
        result.rows.append(ExportUrlOutput(url=client.download_url(endpoint)))
    return result.finish()
