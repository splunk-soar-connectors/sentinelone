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
from soar_sdk.action_results import ActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Param, Params

from ..asset import Asset
from ..client import SentinelOneClient, object_field, object_rows, required_text
from ..registration import app
from ..results import ActionResponse
from .summaries import UnblockHashSummary


class UnblockHashParams(Params):
    hash: str = Param(
        description="Hash of a file to remove from the blocklist",
        primary=True,
        cef_types=["sha1"],
        column_name="Hash",
    )


@app.action(
    description="Remove a hash from the global blocklist",
    action_type="correct",
    read_only=False,
    render_as="table",
    output_class=ActionOutput,
    summary_type=UnblockHashSummary,
)
def unblock_hash(params: UnblockHashParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = UnblockHashSummary(hash=params.hash)
        filters = {"value": params.hash, "type": "black_hash"}
        response = client.api("/restrictions", params=filters)
        rows = object_rows(response)
        total = object_field(response, "pagination").get("totalItems", len(rows))
        if total == 0 or not rows:
            raise ActionFailure("Hash not found")
        if total != 1 or len(rows) != 1:
            raise ActionFailure(f"Multiple IDs for {params.hash}: {total}")
        restriction_id = required_text(rows[0], "id")
        client.api(
            "/restrictions",
            "DELETE",
            params=filters,
            json={"data": {"ids": [restriction_id], "type": "black_hash"}},
        )
        result.message = "Successfully deleted hash"
    return result.finish()
