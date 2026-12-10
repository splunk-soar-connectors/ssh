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
from ._validators import quote_shell_argument
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class LogoffUserParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of endpoint",
        primary=True,
        cef_types=["ip", "host name"],
    )
    user_name: str = Param(
        description="Name of user to logout", primary=True, cef_types=["user name"]
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class LogoffUserOutput(ActionOutput):
    output: str = OutputField(example_values=["Successfully logged off  user: <user>"])


def ssh_logout_user(
    params: LogoffUserParams, soar: SOARClient, asset: Asset
) -> LogoffUserOutput:
    try:
        user_name = quote_shell_argument(params.user_name, "user_name")
    except ValueError as error:
        return ActionResult(False, str(error), params.model_dump())
    command = f"sudo -S pkill -SIGKILL -u {user_name}"
    error, output, exit_status = _run_action(params, asset, command, privileged=True)
    if error:
        return error
    return _exit_status_result(
        params,
        output,
        exit_status,
        f"Successfully logged off user: '{params.user_name}'",
        success_output=f"Successfully logged off user: '{params.user_name}'",
    )
