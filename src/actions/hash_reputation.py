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
from .summaries import HashReputationSummary


class HashReputationParams(Params):
    hash: str = Param(
        description="Hash of a file to get the reputation",
        primary=True,
        cef_types=["sha1"],
        column_name="Hash",
    )


class HashReputationDataRecord(APIOutput):
    rank: str | None = OutputField(column_name="Rank")


class HashReputationOutput(APIOutput):
    data: HashReputationDataRecord | None = None


@app.action(
    description="Get the reputation of a hash, given the required SHA1",
    action_type="investigate",
    read_only=True,
    render_as="table",
    output_class=HashReputationOutput,
    summary_type=HashReputationSummary,
)
def hash_reputation(params: HashReputationParams, soar: SOARClient, asset: Asset):
    result = ActionResponse(params, soar)
    with result.capture_failure(), SentinelOneClient(asset) as client:
        result.validate_params()
        result.summary = HashReputationSummary(hash=params.hash)
        result.rows.append(
            HashReputationOutput(
                **client.api(f"/hashes/{path_segment(params.hash)}/reputation")
            )
        )
    return result.finish()
