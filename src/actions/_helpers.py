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

from soar_sdk.action_results import ActionResult

from ..asset import Asset
from ..client import SSHFailure, connected_client, run_command


def _run_action(
    params,
    asset: Asset,
    command: str,
    *,
    privileged: bool = False,
    linux_only: bool = False,
):
    param = params.model_dump()
    authentication_password = None if asset.rsa_key_file else asset.password
    if privileged and not asset.root and authentication_password is None:
        return (
            ActionResult(
                False,
                "Unable to run commands that require root without a specified password",
                param,
            ),
            None,
            None,
        )
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            if linux_only:
                system, _ = run_command(client, "uname -s", timeout=asset.timeout)
                if system.strip() == "Darwin":
                    return (
                        ActionResult(
                            False,
                            "Firewall actions are not supported for OS X",
                            param,
                        ),
                        None,
                        None,
                    )
            output, exit_status = run_command(
                client,
                command,
                password=authentication_password
                if privileged and not asset.root
                else None,
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
    except SSHFailure as error:
        return ActionResult(False, str(error), param), None, None
    return None, output, exit_status


def _exit_status_result(
    params,
    output: str,
    exit_status: int,
    success_message: str,
    *,
    success_output: str | None = None,
    failure_message: str | None = None,
) -> ActionResult:
    succeeded = exit_status == 0
    result = ActionResult(
        succeeded,
        success_message if succeeded else (failure_message or output),
        params.model_dump(),
    )
    result.add_data(
        {
            "output": (success_output if success_output is not None else output)
            if succeeded
            else output
        }
    )
    result.set_summary({"exit_status": exit_status})
    return result


def _save_iptables(client, params, asset, password) -> ActionResult:
    try:
        output, exit_status = run_command(
            client,
            "sudo -S service iptables save",
            password=password,
            pseudo_terminal=bool(asset.pseudo_terminal),
            powerbroker=bool(asset.powerbroker),
            timeout=asset.timeout,
        )
    except SSHFailure as error:
        return ActionResult(False, str(error), params.model_dump())
    return _exit_status_result(
        params,
        f"{output} Is the iptables service running?",
        exit_status,
        "Shell returned no errors",
        success_output="Shell returned no errors",
    )
