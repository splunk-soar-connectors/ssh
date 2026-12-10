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
from soar_sdk.exceptions import ActionFailure

from .asset import Asset
from .client import SSHFailure, connected_client, run_command


def run_test_connectivity(soar: SOARClient, asset: Asset) -> None:
    endpoint = asset.ip_hostname
    if not endpoint:
        raise ActionFailure(
            "Please specify either a hostname or IP to establish the connection"
        )
    try:
        with connected_client(asset, endpoint) as client:
            run_command(
                client,
                "uname -a",
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
                suppress=True,
            )
    except SSHFailure as error:
        raise ActionFailure(str(error)) from error
