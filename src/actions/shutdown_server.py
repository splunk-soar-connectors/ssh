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
from ..client import SSHFailure
from ..client import connected_client
from ._helpers import _exit_status_result
from ._helpers import _run_action
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params
import time


class ShutdownSystemParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of server to shutdown",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class ShutdownSystemOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell returned no errors"])


def ssh_shutdown_server(
    params: ShutdownSystemParams, soar: SOARClient, asset: Asset
) -> ShutdownSystemOutput:
    command = "sudo -S shutdown -h now"
    error, output, exit_status = _run_action(params, asset, command, privileged=True)
    if error:
        return error
    # Legacy behavior treats a failed reconnect after 15 seconds as proof that shutdown completed.
    time.sleep(15)
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key):
            pass
    except SSHFailure:
        result = ActionResult(
            True,
            "Endpoint successfully shutdown. Command successfully executed and shell returned no errors",
            params.model_dump(),
        )
        result.add_data({"output": "Shell returned no errors"})
        result.set_summary({"exit_status": exit_status})
        return result
    return _exit_status_result(
        params,
        output,
        exit_status,
        "Shell returned no errors",
        success_output="Shell returned no errors",
    )
