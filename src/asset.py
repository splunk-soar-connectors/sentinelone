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
from pydantic import model_validator
from soar_sdk.asset import AssetField, BaseAsset, FieldCategory


DEFAULT_POLL_PAGE_SIZE = 100


class Asset(BaseAsset):
    sentinelone_console_url: str = AssetField(
        description="SentinelOne Console URL",
        default="https://your-mgmt.sentinelone.net",
        required=True,
    )
    sentinelone_api_token: str = AssetField(
        description="SentinelOne API Token", sensitive=True
    )
    verify_server_cert: bool | None = AssetField(
        description="Verify server SSL certificate", default=True
    )
    max_containers: int | None = AssetField(
        description="SentinelOne API page size for scheduled polling (up to 1000)",
        default=DEFAULT_POLL_PAGE_SIZE,
        required=True,
        category=FieldCategory.INGEST,
    )

    @model_validator(mode="before")
    @classmethod
    def normalize_legacy_poll_limit(cls, values: object) -> object:
        if not isinstance(values, dict):
            return values
        # The SDK fills absent nullable fields with None before field defaults.
        limit = values.get("max_containers", DEFAULT_POLL_PAGE_SIZE)
        if isinstance(limit, str) and not limit.strip():
            limit = None
        return {**values, "max_containers": limit}
