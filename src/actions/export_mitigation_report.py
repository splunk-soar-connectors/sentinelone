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
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient, object_field, path_segment, required_text
from ..registration import app
from ..results import ActionResponse
from .common import ExportUrlOutput
from .summaries import ThreatSummary


class ExportMitigationReportParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )


@app.action(
    description="Export the mitigation report of threat",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=ExportUrlOutput,
    summary_type=ThreatSummary,
)
def export_mitigation_report(
    params: ExportMitigationReportParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        threat = client.threat(params.s1_threat_id)
        status = required_text(object_field(threat, "threatInfo"), "mitigationStatus")
        if status == "not_mitigated":
            raise ActionFailure("Threat is not mitigated")
        response = client.api(
            f"/private/threats/{path_segment(params.s1_threat_id)}/analysis"
        )
        mitigations = object_field(response, "data").get("mitigationStatus")
        if not isinstance(mitigations, list):
            raise ActionFailure("SentinelOne did not return a mitigation report")
        for mitigation in mitigations:
            endpoint = (
                mitigation.get("latestReport") if isinstance(mitigation, dict) else None
            )
            if isinstance(endpoint, str) and endpoint:
                try:
                    url = client.download_url(endpoint)
                except ActionFailure:
                    continue
                result.rows.append(ExportUrlOutput(url=url))
                break
        else:
            raise ActionFailure(
                "SentinelOne did not return an available mitigation report"
            )
        result.message = "Successfully exported mitigation report"
    return result.finish()
