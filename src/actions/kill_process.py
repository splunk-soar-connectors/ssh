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
from ._helpers import _exit_status_result
from ._helpers import _run_action
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class TerminateProcessParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of endpoint",
        primary=True,
        cef_types=["ip", "host name"],
    )
    pid: float = Param(
        description="PID of process to terminate", primary=True, cef_types=["pid"]
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class TerminateProcessOutput(ActionOutput):
    output: str = OutputField(example_values=["Successfully terminated pid <pid>"])


def ssh_kill_process(
    params: TerminateProcessParams, soar: SOARClient, asset: Asset
) -> TerminateProcessOutput:
    pid = params.pid
    if pid < 0 or not float(pid).is_integer():
        return ActionResult(
            False,
            "Please provide a valid integer value in the 'pid' parameter",
            params.model_dump(),
        )
    command = f"sudo -S kill -SIGKILL {int(pid)}"
    error, output, exit_status = _run_action(params, asset, command, privileged=True)
    if error:
        return error
    return _exit_status_result(
        params,
        output,
        exit_status,
        f"Successfully terminated pid {int(pid)}",
        success_output=f"Successfully terminated pid {int(pid)}",
    )
