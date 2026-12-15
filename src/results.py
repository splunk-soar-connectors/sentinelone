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
from collections.abc import Iterator
from contextlib import contextmanager

from pydantic import ConfigDict, field_serializer
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, PermissiveActionOutput
from soar_sdk.exceptions import ActionFailure
from soar_sdk.params import Params


class APIOutput(PermissiveActionOutput):
    # SentinelOne returns tenant-specific fields. Keep raw payloads and suppress
    # field values if SDK validation diagnostics are emitted.
    model_config = ConfigDict(hide_input_in_errors=True)


class FilePasswordParams(Params):
    # The SDK stores model_dump() in action-result parameters on both paths.
    @field_serializer("password", check_fields=False)
    def redact_password(self, value: str) -> str:
        return "[redacted]"


class ActionResponse:
    def __init__(self, params: Params, soar: SOARClient):
        self.params = params
        self.soar = soar
        self.rows: list[ActionOutput] = []
        self.summary: ActionOutput | None = None
        self.message = ""
        self.error: str | None = None

    @contextmanager
    def capture_failure(self) -> Iterator[None]:
        try:
            yield
        except ActionFailure as error:
            self.error = error.message

    def validate_params(self) -> None:
        for field, spec in type(self.params).model_fields.items():
            value = getattr(self.params, field)
            metadata = spec.json_schema_extra or {}
            if (
                isinstance(value, str)
                and not value.strip()
                and (spec.is_required() or metadata.get("required"))
            ):
                raise ActionFailure(
                    f"Please provide a valid value in the '{field}' action parameter"
                )
            if (allowed := metadata.get("value_list")) and value not in allowed:
                raise ActionFailure(f"'{field}' must be one of: {', '.join(allowed)}")

    def finish(self) -> list[ActionOutput] | ActionResult:
        if self.error is not None:
            result = ActionResult(False, self.error, self.params.model_dump())
            if self.summary is not None:
                result.set_summary(self.summary.model_dump(by_alias=True))
            for row in self.rows:
                result.add_data(row.model_dump(by_alias=True))
            return result
        self.soar.set_summary(
            self.summary if self.summary is not None else ActionOutput()
        )
        self.soar.set_message(self.message)
        return self.rows
