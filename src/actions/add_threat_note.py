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
from .summaries import AddThreatNoteSummary


class AddThreatNoteParams(Params):
    s1_threat_ids: str = Param(
        description="The S1 Threat IDs for specific threats (comma separated values)",
        primary=True,
        cef_types=["sentinelone s1 threat ids"],
        column_name="S1 Threat IDs",
    )
    note: str = Param(
        description="Threat Note text", default="Added via Phantom", required=True
    )


@app.action(
    description="Add a threat note to multiple threats",
    action_type="generic",
    read_only=False,
    render_as="table",
    output_class=APIOutput,
    summary_type=AddThreatNoteSummary,
)
def add_threat_note(params: AddThreatNoteParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = AddThreatNoteSummary(
            s1_threat_ids=params.s1_threat_ids, note=params.note
        )
        ids = split_values(params.s1_threat_ids, "s1_threat_ids")
        response = client.api(
            "/threats/notes",
            "POST",
            json={
                "data": {"text": params.note},
                "filter": {"ids": ids, "tenant": "true"},
            },
        )
        result.rows.append(APIOutput(**response))
        result.message = "Successfully added note to multiple threats"
    return result.finish()
