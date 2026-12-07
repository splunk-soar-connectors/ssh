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

from soar_sdk.asset import AssetField, BaseAsset


class Asset(BaseAsset):
    username: str = AssetField(description="Username")
    root: bool | None = AssetField(description="User is root")
    password: str | None = AssetField(
        description="Password for SSH authentication (required unless rsa_key_file is configured)"
    )
    rsa_key_file: str | None = AssetField(
        description="RSA key file for SSH authentication (required unless password is configured)"
    )
    ip_hostname: str | None = AssetField(
        description="Device IP/Hostname (for test connectivity only)"
    )
    timeout: float | None = AssetField(
        description="Seconds before timeout (will be applicable for all actions)",
        default=120.0,
    )
    pseudo_terminal: bool | None = AssetField(
        description="Enable pseudo-terminal when running sudo commands"
    )
    disable_sha2: bool | None = AssetField(
        description="Disable SHA2 Algorithms (For Older SSH instances)"
    )
    powerbroker: bool | None = AssetField(
        description="Enable support for PowerBroker (pbrun) root delegation"
    )
    ssh_host_key: str | None = AssetField(
        description="Expected SSH server public host key in OpenSSH format (optional; actions can override)"
    )
