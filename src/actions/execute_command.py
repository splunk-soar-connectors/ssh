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
from ..client import run_command
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class ExecuteProgramParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    command: str | None = Param(
        description="Command to be executed on endpoint; required when script_file is not provided. If both are provided, script_file is used."
    )
    script_file: str | None = Param(
        description="Vault ID of a shell script attached to the current container; when provided, it is used instead of command.",
        cef_types=["vault id"],
    )
    timeout: float | None = Param(
        description="Seconds before timeout. If an invalid value or 0 is entered, the timeout specified in the asset configuration will be used (default: 0)",
        default=0,
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class ExecuteProgramOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell Output"])


def ssh_execute_command(
    params: ExecuteProgramParams, soar: SOARClient, asset: Asset
) -> ExecuteProgramOutput:
    param = params.model_dump()
    endpoint = params.ip_hostname
    timeout = params.timeout
    if timeout is None or timeout <= 0 or not float(timeout).is_integer():
        timeout = asset.timeout or 120
    timeout = int(timeout)

    try:
        command = params.command
        if params.script_file:
            try:
                attachments = soar.vault.get_attachment(vault_id=params.script_file)
                if not attachments:
                    raise SSHFailure("Unable to retreive vault item details")
                with attachments[0].open() as script:
                    command = script.read()
            except SSHFailure:
                raise
            except Exception as error:
                raise SSHFailure(
                    f"Error occurred while reading '{params.script_file}' script file. "
                    f"{error}"
                ) from error
        if not command:
            return ActionResult(
                False,
                "Please provide either a 'command' or 'script_file' to be executed on endpoint",
                param,
            )

        authentication_password = None if asset.rsa_key_file else asset.password
        if (
            not asset.root
            and command.split()
            and (
                command.split()[0] == "sudo"
                or (asset.powerbroker and command.split()[0] == "pbrun")
            )
        ):
            if authentication_password is None:
                return ActionResult(
                    False,
                    "Unable to run commands that require root without a specified password",
                    param,
                )
            password = authentication_password
        else:
            password = None

        with connected_client(asset, endpoint, params.ssh_host_key) as client:
            try:
                output, exit_status = run_command(
                    client,
                    command,
                    password=password,
                    pseudo_terminal=bool(asset.pseudo_terminal),
                    powerbroker=bool(asset.powerbroker),
                    timeout=timeout,
                )
            except SSHFailure as error:
                result = ActionResult(False, str(error), param)
                result.add_data({"output": error.output})
                return result
    except SSHFailure as error:
        return ActionResult(False, str(error), param)

    succeeded = exit_status == 0
    result = ActionResult(
        succeeded,
        "Command successfully executed and shell returned no errors"
        if succeeded
        else output,
        param,
    )
    result.add_data({"output": output})
    result.set_summary({"exit_status": exit_status})
    return result
