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


class ListProcessesParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of endpoint",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class ProcessesOutput(ActionOutput):
    command: str = OutputField(example_values=["systemd"], column_name="Name")
    pid: str = OutputField(
        cef_types=["pid"], example_values=["12345"], column_name="PID"
    )
    ppid: str = OutputField(cef_types=["pid"], example_values=["2"], column_name="PPID")
    stime: str = OutputField(example_values=["05:00"], column_name="Process Start Time")
    user: str = OutputField(
        cef_types=["user name"], example_values=["testuser"], column_name="User"
    )
    uid: str = OutputField(example_values=["0"], column_name="UID")


class ListProcessesOutput(ActionOutput):
    processes: list[ProcessesOutput]


class ListProcessesSummary(ActionOutput):
    total_processes: int = OutputField(example_values=[1])


def ssh_list_processes(
    params: ListProcessesParams, soar: SOARClient, asset: Asset
) -> ListProcessesOutput:
    param = params.model_dump()
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            system, _ = run_command(
                client,
                "uname -s",
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
            user_field = "user" if system.strip() == "Darwin" else "user:32"
            command = f"ps c -Ao {user_field},uid,pid,ppid,stime,command"
            output, exit_status = run_command(
                client,
                command,
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
    except SSHFailure as error:
        return ActionResult(False, str(error), param)

    if exit_status:
        result = ActionResult(False, output, param)
        result.add_data({"output": output})
        result.set_summary({"exit_status": exit_status})
        return result
    try:
        lines = output.splitlines()
        headers = lines[0].split()
        processes = []
        for line in lines[1:]:
            values = line.split()
            process = {}
            for index, header in enumerate(headers):
                process[header.lower()] = (
                    " ".join(values[index:])
                    if index == len(headers) - 1
                    else values[index]
                )
            processes.append(process)
    except Exception:
        return ActionResult(
            False,
            f"Could not parse output of command '{command}'",
            param,
        )
    soar.set_summary(ListProcessesSummary(total_processes=len(processes)))
    return ListProcessesOutput(
        processes=[ProcessesOutput(**process) for process in processes]
    )
