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
from ..client import SentinelOneClient
from ..registration import app
from ..results import ActionResponse, APIOutput
from .summaries import ThreatSummary


class GetThreatInfoParams(Params):
    s1_threat_id: str = Param(
        description="The S1 Threat ID for a specific threat",
        primary=True,
        cef_types=["sentinelone s1 threat id"],
        column_name="S1 Threat ID",
    )


class ThreatInfoRecord(APIOutput):
    mitigationStatusDescription: str | None = OutputField(column_name="Status")
    threatName: str | None = OutputField(column_name="Threat Name")
    confidenceLevel: str | None = OutputField(column_name="AI Confidence Level")
    incidentStatusDescription: str | None = OutputField(column_name="Incident Status")
    analystVerdictDescription: str | None = OutputField(column_name="Analyst Verdict")
    createdAt: str | None = OutputField(column_name="Reported At")
    engines: list[str] | None = OutputField(column_name="Engines")
    initiatedByDescription: str | None = OutputField(column_name="Initiated By")
    classification: str | None = OutputField(column_name="Classification")
    pendingActions: bool | None = OutputField(
        example_values=[True, False], column_name="Pending Actions"
    )
    rebootRequired: bool | None = OutputField(
        example_values=[True, False], column_name="Reboot Required"
    )
    failedActions: bool | None = OutputField(
        example_values=[True, False], column_name="Failed Actions"
    )
    mitigatedPreemptively: bool | None = OutputField(
        example_values=[True, False], column_name="Mitigated Preemptively"
    )
    externalTicketExists: bool | None = OutputField(
        example_values=[True, False], column_name="External Ticket"
    )
    sha1: str | None = OutputField(cef_types=["sha1"], column_name="Hash")
    automaticallyResolved: bool | None = OutputField(
        example_values=[True, False], column_name="Automatically Resolved"
    )
    detectionType: str | None = OutputField(column_name="Detection Type")
    filePath: str | None = OutputField(cef_types=["file path"], column_name="File Path")
    maliciousProcessArguments: str | None = OutputField(
        column_name="Malicious Process Arguments"
    )
    storyline: str | None = OutputField(column_name="Story Line")


class AgentRealtimeInfoRecord(APIOutput):
    agentComputerName: str | None = OutputField(
        cef_types=["host name"], column_name="Endpoint"
    )
    agentVersion: str | None = OutputField(column_name="Realtime Agent Version")
    agentOsRevision: str | None = OutputField(column_name="Agent OS Revision")


class AgentDetectionInfoRecord(APIOutput):
    agentVersion: str | None = OutputField(column_name="Agent Version On Detection")
    agentMitigationMode: str | None = OutputField(column_name="Policy At Detection")


class MitigationStatusRecord(APIOutput):
    action: str | None = OutputField(column_name="Completed Actions")


class GetThreatInfoDataRecord(APIOutput):
    threatInfo: ThreatInfoRecord | None = None
    agentRealtimeInfo: AgentRealtimeInfoRecord | None = None
    agentDetectionInfo: AgentDetectionInfoRecord | None = None
    mitigationStatus: list[MitigationStatusRecord] | None = None


class GetThreatInfoOutput(APIOutput):
    data: list[GetThreatInfoDataRecord] | None = None


@app.action(
    description="Get detailed information about a threat",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=GetThreatInfoOutput,
    summary_type=ThreatSummary,
)
def get_threat_info(params: GetThreatInfoParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = ThreatSummary(s1_threat_id=params.s1_threat_id)
        result.rows.append(
            GetThreatInfoOutput(
                **client.api("/threats", params={"ids": [params.s1_threat_id]})
            )
        )
    return result.finish()
