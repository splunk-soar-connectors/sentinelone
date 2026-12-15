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


class GetThreatTimelineParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )


class GetThreatTimelineDataDataRecord(APIOutput):
    accountName: str | None = OutputField(column_name="Account Name")
    description: str | None = OutputField(column_name="Description")
    fileContentHash: str | None = OutputField(cef_types=["hash"], column_name="Engines")
    fullScopeDetails: str | None = OutputField(column_name="Full Scope Details")
    groupName: str | None = OutputField(column_name="Group Name")
    osFamily: str | None = OutputField(column_name="OS Family")
    scopeLevel: str | None = OutputField(column_name="Scope Level")
    scopeName: str | None = OutputField(column_name="Scope Name")
    siteName: str | None = OutputField(column_name="Site Name")
    username: str | None = OutputField(cef_types=["user name"], column_name="Username")


class GetThreatTimelineDataRecord(APIOutput):
    accountId: str | None = OutputField(column_name="Account ID")
    activityType: int | None = OutputField(column_name="Activity Type")
    agentId: str | None = OutputField(column_name="Agent ID")
    agentUpdatedVersion: str | None = OutputField(column_name="Agent Updated Version")
    createdAt: str | None = OutputField(column_name="Created At")
    data: GetThreatTimelineDataDataRecord | None = None
    groupId: str | None = OutputField(column_name="Group ID")
    hash: str | None = OutputField(cef_types=["hash"], column_name="Hash")
    id: str | None = OutputField(column_name="ID")
    osFamily: str | None = OutputField(column_name="OS Family")
    primaryDescription: str | None = OutputField(column_name="Primary Description")
    secondaryDescription: str | None = OutputField(column_name="Secondary Description")
    siteId: str | None = OutputField(column_name="Site ID")
    threatId: str | None = OutputField(column_name="Threat ID")
    updatedAt: str | None = OutputField(column_name="Updated At")
    userId: str | None = OutputField(column_name="User ID")


class GetThreatTimelineOutput(APIOutput):
    data: list[GetThreatTimelineDataRecord] | None = None


@app.action(
    description="Get a threat's timeline",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetThreatTimelineOutput,
    summary_type=ThreatSummary,
)
def get_threat_timeline(
    params: GetThreatTimelineParams, soar: SOARClient, asset: Asset
):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        client.threat(params.s1_threat_id)
        for response in client.pages(
            f"/threats/{path_segment(params.s1_threat_id)}/timeline"
        ):
            result.rows.append(GetThreatTimelineOutput(**response))
    return result.finish()
