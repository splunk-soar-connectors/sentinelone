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
from soar_sdk.app import App

from .asset import Asset

app = App(
    name="SentinelOne",
    app_type="endpoint",
    appid="bb05c97e-dc37-4fbf-9366-d69c542e187a",
    product_vendor="SentinelOne",
    product_name="SentinelOne",
    publisher="SentinelOne",
    logo="logo_sentinelone.svg",
    logo_dark="logo_sentinelone_dark.svg",
    python_version="3.13",
    fips_compliant=True,
    asset_cls=Asset,
)
