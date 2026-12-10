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
from ._helpers import _run_action
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class RebootSystemParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of server to reboot",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class RebootSystemOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell returned no errors"])


def ssh_reboot_server(
    params: RebootSystemParams, soar: SOARClient, asset: Asset
) -> RebootSystemOutput:
    command = "sudo -S shutdown -r now"
    error, output, exit_status = _run_action(params, asset, command, privileged=True)
    if error:
        return error
    param = params.model_dump()
    if exit_status == -1:
        result = ActionResult(
            True,
            "Exit status: -1. Please refer the docs to verify the last reboot time",
            param,
        )
        data = output
    elif exit_status:
        result = ActionResult(False, output, param)
        data = output
    else:
        result = ActionResult(
            True, "Command successfully executed and shell returned no errors", param
        )
        data = "Shell returned no errors"
    result.add_data({"output": data})
    result.set_summary({"exit_status": exit_status})
    return result
