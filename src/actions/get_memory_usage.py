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

from ..asset import Asset
from ..client import SSHFailure, connected_client, run_command
from ._io_utils import _parse_generic
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionResult, PermissiveActionOutput
from soar_sdk.params import Param
from soar_sdk.params import Params


class GetMemoryUsageParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class GetMemoryUsageOutput(PermissiveActionOutput):
    """Keep the legacy nested row output while leaving its schema undeclared."""


def get_memory_usage(
    params: GetMemoryUsageParams, soar: SOARClient, asset: Asset
) -> GetMemoryUsageOutput:
    param = params.model_dump()
    password = None if asset.root or asset.rsa_key_file else asset.password
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            output, exit_status = run_command(
                client,
                "free -m -l",
                password=password,
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
    except SSHFailure as error:
        return ActionResult(False, str(error), param)

    if exit_status:
        message = (
            "Shell returned an error. No shell output returned"
            if not output
            else f"Shell returned an error. Shell output: '{output}'"
        )
        result = ActionResult(False, message, param)
        result.add_data({"output": output})
        return result

    rows = _parse_generic(
        output,
        ["", "total", "used", "free", "shared", "buff/cache", "available"],
        best_fit=False,
        new_header_names=[
            "Type",
            "Total",
            "Used",
            "Free",
            "Shared",
            "Buff/Cache",
            "Available",
        ],
    )
    result = ActionResult(True, "Successfully executed command", param)
    result.add_data(rows)
    result.set_summary({"exit_status": exit_status})
    return result
