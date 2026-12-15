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


class UpdateThreatAnalystVerdictParams(Params):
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


@app.action(
    description="Change the verdict of a threat, as determined by a Console user",
    action_type="generic",
    name="update threat analystverdict",
    read_only=False,
    render_as="table",
    output_class=APIOutput,
    summary_type=ThreatSummary,
)
def update_threat_analyst_verdict(
    params: UpdateThreatAnalystVerdictParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        response = client.api(
            "/threats/analyst-verdict",
            "POST",
            json={
                "data": {"analystVerdict": params.analyst_verdict},
                "filter": {"ids": params.s1_threat_id, "tenant": "true"},
            },
        )
        result.rows.append(APIOutput(**response))
        require_affected(response, "Given analyst verdict is already present")
        result.message = "Successfully updated threat analyst verdict"
    return result.finish()
