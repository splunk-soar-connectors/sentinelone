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
import json
from urllib.parse import parse_qsl

from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import MakeRequestOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import MakeRequestParams

from . import (
    actions,  # noqa: F401  # Registers the product actions.
    polling,  # noqa: F401  # Registers scheduled ingestion.
)
from .asset import Asset
from .client import REQUEST_TIMEOUT, SentinelOneClient, validate_relative_endpoint
from .registration import app


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    with SentinelOneClient(asset) as client:
        client.api("/accounts")


def request_headers(raw: str | None) -> dict[str, str]:
    if not raw:
        return {}
    try:
        headers = json.loads(raw)
    except ValueError:
        raise ActionFailure("Headers must be a JSON object of string values") from None
    if not isinstance(headers, dict) or any(
        not isinstance(value, str) for value in headers.values()
    ):
        raise ActionFailure("Headers must be a JSON object of string values")
    if {
        "host",
        "authorization",
        "proxy-authorization",
        "content-length",
        "transfer-encoding",
    }.intersection(key.lower() for key in headers):
        raise ActionFailure(
            "The connector sets authentication, destination, and transport headers"
        )
    return headers


def query_parameters(
    raw: str | None,
) -> list[tuple[str, str | int | float | bool | None]]:
    if not raw:
        return []
    if not raw.lstrip().startswith("{"):
        return parse_qsl(raw.lstrip("?"), keep_blank_values=True)
    try:
        values = json.loads(raw)
    except ValueError:
        raise ActionFailure(
            "Query parameters must be a JSON object or URL query string"
        ) from None
    pairs = []
    for key, value in values.items():
        items = value if isinstance(value, list) else [value]
        for item in items:
            if item is not None and not isinstance(item, (str, int, float, bool)):
                raise ActionFailure(
                    "Query parameter values must be scalars or lists of scalars"
                )
            pairs.append((key, item))
    return pairs


@app.make_request()
def make_request(params: MakeRequestParams, asset: Asset) -> MakeRequestOutput:
    """Send an authenticated HTTP request to the configured SentinelOne console."""
    method = params.http_method.upper()
    if method not in {"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"}:
        raise ActionFailure("Unsupported HTTP method")
    validate_relative_endpoint(params.endpoint)
    endpoint, _, inline_query = params.endpoint.partition("?")
    query = parse_qsl(inline_query, keep_blank_values=True)
    query.extend(query_parameters(params.query_parameters))
    timeout = REQUEST_TIMEOUT if params.timeout is None else params.timeout
    if timeout <= 0:
        raise ActionFailure("Timeout must be greater than zero")
    with SentinelOneClient(
        asset, timeout=timeout, verify_ssl=params.verify_ssl is not False
    ) as client:
        response = client.request(
            method,
            endpoint,
            headers=request_headers(params.headers),
            params=query,
            content=params.body,
        )
    return MakeRequestOutput(
        status_code=response.status_code, response_body=response.text
    )


if __name__ == "__main__":
    app.cli()
