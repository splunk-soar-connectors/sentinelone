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
from ..client import SentinelOneClient, object_field
from ..registration import app
from ..results import ActionResponse
from .summaries import BlockHashSummary


class BlockHashParams(Params):
    hash: str = Param(
        description="Hash of a file to block",
        primary=True,
        cef_types=["sha1"],
        column_name="Hash",
    )
    description: str = Param(
        description="Description", default="Added via Phantom", required=True
    )
    os_family: str = Param(
        description="OS Family",
        default="windows",
        value_list=["windows", "osx", "linux"],
        required=True,
    )


@app.action(
    description="Add a file hash to the global blocklist",
    action_type="contain",
    read_only=False,
    render_as="table",
    output_class=ActionOutput,
    summary_type=BlockHashSummary,
)
def block_hash(params: BlockHashParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        site_ids = client.site_ids()
        summary = BlockHashSummary(
            hash=params.hash, description=params.description, site_id=site_ids[0]
        )
        result.summary = summary
        response = client.api(
            "/restrictions", params={"value": params.hash, "type": "black_hash"}
        )
        total = object_field(response, "pagination").get("totalItems")
        if total is None:
            raise ActionFailure(
                "SentinelOne did not return the number of matching restrictions"
            )
        if total != 0:
            raise ActionFailure("Hash already exists")
        completed = []
        for index, site_id in enumerate(site_ids):
            summary.site_id = site_id
            try:
                client.api(
                    "/restrictions",
                    "POST",
                    json={
                        "data": {
                            "description": params.description,
                            "osType": params.os_family,
                            "type": "black_hash",
                            "value": params.hash,
                            "source": "phantom",
                        },
                        "filter": {"siteIds": [site_id], "tenant": "true"},
                    },
                )
            except ActionFailure as error:
                summary.completed_site_ids = completed
                summary.failed_site_id = site_id
                summary.unattempted_site_ids = site_ids[index + 1 :]
                raise ActionFailure(
                    f"Block hash failed at site {site_id} after {len(completed)} confirmed site writes. {error.message}"
                ) from None
            completed.append(site_id)
        result.message = "Successfully added hash to Block List"
    return result.finish()
