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
import re
from collections.abc import Iterator
from email.utils import parsedate_to_datetime
from urllib.parse import SplitResult, quote, unquote, urljoin, urlsplit

import httpx2
from soar_sdk.auth.httpx_auth import StaticTokenAuth
from soar_sdk.exceptions import ActionFailure

from .asset import Asset

API_PREFIX = "/web/api/v2.1"
REQUEST_TIMEOUT = 120
MAX_READ_REDIRECTS = 5
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
MAX_ERROR_BODY_BYTES = 32_768
CREDENTIAL = re.compile(
    r"(?i)\b((?:api[ _-]?token|token|password|authorization|secret|cookie)\s*[:=]\s*(?:(?:APIToken|Bearer|Basic)\s+)?|"
    r"(?:APIToken|Bearer|Basic)\s+)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
)


def _http_origin(parsed: SplitResult) -> tuple[str, str | None, int]:
    port = parsed.port
    return (
        parsed.scheme,
        parsed.hostname,
        port if port is not None else (443 if parsed.scheme == "https" else 80),
    )


def _vendor_error(response: httpx2.Response, redactions: tuple[str, ...]) -> str:
    if len(response.content) > MAX_ERROR_BODY_BYTES:
        return ""
    try:
        body = response.json()
    except ValueError:
        return ""
    errors = body.get("errors") if isinstance(body, dict) else None
    if not isinstance(errors, list):
        return ""
    details = []
    for entry in errors[:2]:
        if not isinstance(entry, dict):
            continue
        code = entry.get("code")
        code = str(code) if isinstance(code, (int, str)) else ""
        message = next(
            (
                entry[key]
                for key in ("detail", "message", "title")
                if isinstance(entry.get(key), str) and entry[key].strip()
            ),
            "",
        )
        for secret in redactions:
            if secret:
                code = code.replace(secret, "[redacted]")
                message = message.replace(secret, "[redacted]")
        message = CREDENTIAL.sub(r"\1[redacted]", message)
        message = " ".join(
            "".join(char if char.isprintable() else " " for char in message).split()
        )[:240]
        if code and re.fullmatch(r"[a-zA-Z0-9_.-]{1,40}", code):
            message = (
                f"Vendor error {code}. {message}"
                if message
                else f"Vendor error {code}."
            )
        if message:
            details.append(message)
    return " | ".join(details)


def _retry_after_message(value: str) -> str:
    if re.fullmatch(r"[0-9]{1,10}", value):
        return f" Retry after {value} seconds."
    try:
        retry_at = parsedate_to_datetime(value)
    except (TypeError, ValueError, OverflowError):
        return ""
    return f" Retry at {retry_at.isoformat()}." if retry_at.tzinfo is not None else ""


def path_segment(value: str) -> str:
    if value in {"", ".", ".."}:
        raise ActionFailure(
            "An identifier used in the request path is missing or invalid"
        )
    return quote(value, safe="")


def object_rows(response: dict) -> list[dict]:
    rows = response.get("data")
    if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
        raise ActionFailure("SentinelOne returned an invalid list of records")
    return rows


def object_field(response: dict, key: str) -> dict:
    value = response.get(key, {})
    if not isinstance(value, dict):
        raise ActionFailure(f"SentinelOne returned an invalid {key} object")
    return value


class SentinelOneClient:
    def __init__(
        self, asset: Asset, timeout: int = REQUEST_TIMEOUT, verify_ssl: bool = True
    ):
        raw_url = asset.sentinelone_console_url.strip().rstrip("/")
        try:
            parsed = urlsplit(raw_url)
            origin = _http_origin(parsed)
            valid = (
                parsed.scheme in {"http", "https"}
                and parsed.hostname
                and parsed.username is None
                and parsed.password is None
                and not parsed.query
                and not parsed.fragment
                and not any(char.isspace() or char == "\\" for char in raw_url)
            )
        except ValueError:
            valid = False
        if not valid:
            raise ActionFailure(
                "Configure a valid HTTP or HTTPS SentinelOne Console URL"
            )
        if not asset.sentinelone_api_token.strip():
            raise ActionFailure("Configure a SentinelOne API token")
        self.base_url = raw_url
        self.origin = origin
        self.token = asset.sentinelone_api_token
        self.session = httpx2.Client(
            auth=StaticTokenAuth(self.token, token_type="APIToken"),  # noqa: S106  # SentinelOne authorization scheme.
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            verify=asset.verify_server_cert is not False and verify_ssl,
            timeout=timeout,
            follow_redirects=False,
        )

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.session.close()

    def request(self, method: str, endpoint: str, **kwargs) -> httpx2.Response:
        if not endpoint.startswith("/") or endpoint.startswith("//"):
            raise ActionFailure(
                "Use a relative SentinelOne endpoint beginning with one slash"
            )
        return self._send(method, f"{self.base_url}{endpoint}", **kwargs)

    def _send(self, method: str, url: str, **kwargs) -> httpx2.Response:
        try:
            return self.session.request(method, url, **kwargs)
        except (httpx2.RequestError, httpx2.InvalidURL, ValueError) as error:
            raise ActionFailure(
                f"Could not connect to SentinelOne ({type(error).__name__})"
            ) from None

    def _follow_read_redirects(self, response: httpx2.Response) -> httpx2.Response:
        for redirects in range(MAX_READ_REDIRECTS + 1):
            location = response.headers.get("Location")
            if response.status_code not in REDIRECT_STATUSES or not location:
                return response
            if redirects == MAX_READ_REDIRECTS:
                break
            try:
                target = urljoin(str(response.request.url), location)
                parsed = urlsplit(target)
                allowed = (
                    _http_origin(parsed) == self.origin
                    and parsed.username is None
                    and parsed.password is None
                    and not any(char in location for char in "\\\r\n\t")
                )
            except ValueError:
                allowed = False
            if not allowed:
                raise ActionFailure(
                    "SentinelOne redirected outside the configured console origin"
                )
            response = self._send("GET", target)
        raise ActionFailure("SentinelOne exceeded the limit for console redirects")

    def api(self, endpoint: str, method: str = "GET", **kwargs) -> dict:
        response = self.request(method, f"{API_PREFIX}{endpoint}", **kwargs)
        if method == "GET":
            response = self._follow_read_redirects(response)
        if not 200 <= response.status_code < 300:
            error_detail = {
                401: " Check the configured API token.",
                403: " Check the API token permissions.",
                404: " Check the endpoint or requested record.",
                429: " The SentinelOne API rate limit was reached.",
            }.get(response.status_code, "")
            message = f"SentinelOne returned HTTP {response.status_code}.{error_detail}"
            body = kwargs.get("json")
            data = body.get("data") if isinstance(body, dict) else None
            password = data.get("password") if isinstance(data, dict) else None
            redactions = (
                (self.token, password) if isinstance(password, str) else (self.token,)
            )
            if detail := _vendor_error(response, redactions):
                message += f" {detail}"
            if retry_after := response.headers.get("Retry-After"):
                message += _retry_after_message(retry_after)
            raise ActionFailure(message)
        if not response.content:
            return {}
        try:
            payload = response.json()
        except ValueError:
            raise ActionFailure(
                "SentinelOne returned a response that could not be parsed as JSON"
            ) from None
        if not isinstance(payload, dict):
            raise ActionFailure("SentinelOne returned an unexpected JSON response")
        return payload

    def pages(self, endpoint: str, params: dict | None = None) -> Iterator[dict]:
        params = dict(params or {})
        cursors = set()
        while True:
            page = self.api(endpoint, params=params)
            yield page
            cursor = object_field(page, "pagination").get("nextCursor")
            if cursor is None or cursor == "":
                return
            if not isinstance(cursor, str) or cursor in cursors:
                raise ActionFailure(
                    "SentinelOne returned an invalid or repeated pagination cursor"
                )
            cursors.add(cursor)
            params["cursor"] = cursor

    def agent(self, query: str) -> dict:
        rows = object_rows(self.api("/agents", params={"query": query}))
        if not rows:
            raise ActionFailure("Endpoint not found")
        if len(rows) > 1:
            raise ActionFailure("More than one endpoint found")
        return rows[0]

    def site_ids(self) -> list[str]:
        sites = object_field(self.api("/sites"), "data").get("sites")
        if not isinstance(sites, list):
            raise ActionFailure("SentinelOne returned an invalid list of sites")
        ids = [
            str(site["id"])
            for site in sites
            if isinstance(site, dict) and site.get("id")
        ]
        if not ids:
            raise ActionFailure("Site ID not found")
        return ids

    def threat(self, threat_id: str) -> dict:
        rows = object_rows(self.api("/threats", params={"ids": threat_id}))
        if not rows:
            raise ActionFailure("Threat ID is invalid")
        return rows[0]

    def download_url(self, endpoint: str) -> str:
        if not isinstance(endpoint, str):
            raise ActionFailure("SentinelOne did not return a download URL")
        validate_relative_endpoint(endpoint)
        return f"{self.base_url}{API_PREFIX}{endpoint}"


def validate_relative_endpoint(endpoint: str) -> None:
    path = endpoint.partition("?")[0]
    decoded_path = unquote(path)
    if (
        not path.startswith("/")
        or decoded_path.startswith("//")
        or any(char in endpoint or char in decoded_path for char in "\\#\r\n\t")
        or {".", ".."}.intersection(decoded_path.split("/"))
    ):
        raise ActionFailure(
            "Use a relative SentinelOne endpoint beginning with one slash and without path traversal"
        )


def required_text(data: dict, key: str) -> str:
    value = data.get(key)
    if not isinstance(value, (str, int)) or not str(value).strip():
        raise ActionFailure(f"SentinelOne did not return {key}")
    return str(value)
