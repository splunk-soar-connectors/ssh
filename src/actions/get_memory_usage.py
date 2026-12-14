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
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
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


class MemoryUsageRowOutput(ActionOutput):
    type: str = OutputField(alias="Type", column_name="Type")
    ip_hostname: str = OutputField(column_name="IP/Hostname")
    available: str = OutputField(
        alias="Available", example_values=["3.1G"], column_name="Available"
    )
    used: str = OutputField(alias="Used", example_values=["1.9G"], column_name="Used")
    free: str = OutputField(alias="Free", example_values=["1.1G"], column_name="Free")
    buffer_cache: str = OutputField(
        alias="Buff/Cache", example_values=["2.7G"], column_name="Buff/Cache"
    )
    shared: str = OutputField(
        alias="Shared", example_values=["306M"], column_name="Shared"
    )
    total: str = OutputField(
        alias="Total", example_values=["5.7G"], column_name="Total"
    )
    raw: str = OutputField(example_values=["Mem: 5.7G 1.9G 1.1G 306M 2.7G 3.1G"])


class GetMemoryUsageOutput(ActionOutput):
    rows: list[MemoryUsageRowOutput]


class GetMemoryUsageSummary(ActionOutput):
    exit_status: int = OutputField(example_values=[0])
    result_message: str = OutputField(
        example_values=["Successfully executed command"],
        column_name="Result Message",
    )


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
    message = "Successfully executed command"
    soar.set_message(message)
    soar.set_summary(
        GetMemoryUsageSummary(exit_status=exit_status, result_message=message)
    )
    return GetMemoryUsageOutput(
        rows=[
            MemoryUsageRowOutput(ip_hostname=params.ip_hostname, **row) for row in rows
        ]
    )
