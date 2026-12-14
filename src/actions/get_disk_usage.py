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


class GetDiskUsageParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class DiskUsageRowOutput(ActionOutput):
    mounted_on: str = OutputField(alias="Mounted on", column_name="Mount Point")
    filesystem: str = OutputField(
        alias="Filesystem",
        example_values=["/dev/mapper/centos-root"],
        column_name="Filesystem",
    )
    use_percent: str = OutputField(alias="Use%", column_name="Use%")
    used: str = OutputField(alias="Used", example_values=["7.2G"], column_name="Used")
    available: str = OutputField(
        alias="Avail", example_values=["43G"], column_name="Avail"
    )
    size: str = OutputField(alias="Size", example_values=["50G"], column_name="Size")
    raw: str = OutputField(example_values=["/dev/mapper/centos-root 50G 7.2G 43G 15 /"])


class GetDiskUsageOutput(ActionOutput):
    rows: list[DiskUsageRowOutput]


class GetDiskUsageSummary(ActionOutput):
    exit_status: int = OutputField(example_values=[0])
    result_message: str = OutputField(
        example_values=["Successfully executed command"],
        column_name="Result Message",
    )


def get_disk_usage(
    params: GetDiskUsageParams, soar: SOARClient, asset: Asset
) -> GetDiskUsageOutput:
    param = params.model_dump()
    password = None if asset.root or asset.rsa_key_file else asset.password
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            output, exit_status = run_command(
                client,
                "df -hP",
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
        output.replace("%", ""),
        ["Filesystem", "Size", "Used", "Avail", "Use%", "Mounted on"],
    )
    message = "Successfully executed command"
    soar.set_message(message)
    soar.set_summary(
        GetDiskUsageSummary(exit_status=exit_status, result_message=message)
    )
    return GetDiskUsageOutput(rows=[DiskUsageRowOutput(**row) for row in rows])
