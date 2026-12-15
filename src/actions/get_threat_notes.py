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
from ..client import SentinelOneClient, path_segment
from ..registration import app
from ..results import ActionResponse, APIOutput
from .summaries import ThreatSummary


class GetThreatNotesParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )


class GetThreatNotesDataRecord(APIOutput):
    createdAt: str | None = OutputField(column_name="Created At")
    creator: str | None = OutputField(column_name="Creator")
    creatorId: str | None = OutputField(column_name="Creator ID")
    edited: bool | None = OutputField(
        example_values=[True, False], column_name="Edited"
    )
    id: str | None = OutputField(column_name="ID")
    text: str | None = OutputField(column_name="Text")
    updatedAt: str | None = OutputField(column_name="Updated At")


class GetThreatNotesOutput(APIOutput):
    data: list[GetThreatNotesDataRecord] | None = None


@app.action(
    description="Get the threat notes",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetThreatNotesOutput,
    summary_type=ThreatSummary,
)
def get_threat_notes(params: GetThreatNotesParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        result.rows.append(
            GetThreatNotesOutput(
                **client.api(f"/threats/{path_segment(params.s1_threat_id)}/notes")
            )
        )
    return result.finish()
