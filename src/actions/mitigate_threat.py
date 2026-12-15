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
from ..client import SentinelOneClient, path_segment
from ..registration import app
from ..results import ActionResponse, APIOutput
from .common import require_affected
from .summaries import MitigateThreatSummary


class MitigateThreatParams(Params):
    s1_threat_id: str = Param(
        description="The threat ID",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )
    action: str = Param(
        description="Allowed values include: kill, quarantine, un-quarantine, remediate and rollback-remediation",
        default="quarantine",
        value_list=[
            "kill",
            "quarantine",
            "un-quarantine",
            "remediate",
            "rollback-remediation",
        ],
        required=True,
        column_name="Action",
    )


@app.action(
    description="Mitigate an identified threat",
    action_type="generic",
    read_only=False,
    verbose="Mitigate threats such as <b>kill</b>, <b>quarantine</b>, <b>remediate</b>, or <b>rollback-remediation</b>.",
    render_as="table",
    output_class=APIOutput,
    summary_type=MitigateThreatSummary,
)
def mitigate_threat(params: MitigateThreatParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = MitigateThreatSummary(
            s1_threat_id=params.s1_threat_id, action=params.action
        )
        response = client.api(
            f"/threats/mitigate/{path_segment(params.action)}",
            "POST",
            json={"data": {}, "filter": {"ids": [params.s1_threat_id]}},
        )
        result.rows.append(APIOutput(**response))
        require_affected(response, "Failed to mitigate threat. Threat ID not found")
        result.message = "Successfully mitigated threat"
    return result.finish()
