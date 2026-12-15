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
from soar_sdk.action_results import ActionOutput, OutputField


class AgentSummary(ActionOutput):
    ip_hostname: str
    agent_id: str


class ThreatSummary(ActionOutput):
    s1_threat_id: str


class BlockHashSummary(ActionOutput):
    hash: str
    description: str
    site_id: str
    completed_site_ids: list[str] | None = None
    failed_site_id: str | None = None
    unattempted_site_ids: list[str] | None = None


class UnblockHashSummary(ActionOutput):
    hash: str


class MitigateThreatSummary(ThreatSummary):
    action: str


class BroadcastMessageSummary(AgentSummary):
    message: str


class FetchFilesSummary(AgentSummary):
    file_path: str
    download_url: str | None = OutputField(cef_types=["url"])


class GetApplicationsSummary(ActionOutput):
    ip_hostname: str
    computer_name: str


class GetFirewallRulesSummary(ActionOutput):
    site_id: str


class CreateFirewallRuleSummary(ActionOutput):
    rule_name: str
    description: str
    type: str
    value: str
    site_ids: list[str]
    tag_ids: str | None


class HashReputationSummary(ActionOutput):
    hash: str


class AddThreatNoteSummary(ActionOutput):
    s1_threat_ids: str
    note: str


class FetchThreatFileSummary(ThreatSummary):
    threat_file_download_url: str | None = OutputField(
        cef_types=["url"], column_name="Download URL"
    )
