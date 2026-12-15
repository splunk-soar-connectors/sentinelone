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
from .common import require_affected
from .summaries import ThreatSummary


class UpdateThreatIncidentParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )
    analyst_verdict: str = Param(
        description="Analyst verdict",
        default="undefined",
        value_list=["undefined", "true_positive", "false_positive", "suspicious"],
        required=True,
    )
    incident_status: str = Param(
        description="A specific incident status",
        default="unresolved",
        value_list=["unresolved", "in_progress", "resolved"],
        required=True,
    )


@app.action(
    description="Update the incident details of a threat",
    action_type="generic",
    read_only=False,
    render_as="table",
    output_class=APIOutput,
    summary_type=ThreatSummary,
)
def update_threat_incident(
    params: UpdateThreatIncidentParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        response = client.api(
            "/threats/incident",
            "POST",
            json={
                "data": {
                    "analystVerdict": params.analyst_verdict,
                    "incidentStatus": params.incident_status,
                },
                "filter": {"ids": params.s1_threat_id, "tenant": "true"},
            },
        )
        result.rows.append(APIOutput(**response))
        require_affected(response, "Given threat incident status is already present")
        result.message = "Successfully updated threat incident status"
    return result.finish()
