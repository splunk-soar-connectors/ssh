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


class ListConnectionsParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to list network connections on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    local_addr: str | None = Param(
        description="Local IP to filter on", primary=True, cef_types=["ip"]
    )
    local_port: float | None = Param(
        description="Local port to match", primary=True, cef_types=["port"]
    )
    remote_addr: str | None = Param(
        description="Remote IP to filter on", primary=True, cef_types=["ip"]
    )
    remote_port: float | None = Param(
        description="Remote port to match", primary=True, cef_types=["port"]
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class ConnectionsOutput(ActionOutput):
    cmd: str = OutputField(example_values=["sshd:"], column_name="Name")
    pid: str = OutputField(
        cef_types=["pid"], example_values=["17903"], column_name="PID"
    )
    local_ip: str = OutputField(
        cef_types=["ip"], example_values=["10.1.16.18"], column_name="Local IP"
    )
    local_port: str = OutputField(
        cef_types=["port"], example_values=["8888"], column_name="Local Port"
    )
    remote_ip: str = OutputField(
        cef_types=["ip"], example_values=["10.1.19.21"], column_name="Remote IP"
    )
    remote_port: str = OutputField(
        cef_types=["port"], example_values=["52678"], column_name="Remote Port"
    )
    state: str = OutputField(example_values=["ESTABLISHED"], column_name="State")
    uid: str = OutputField(example_values=["0"], column_name="User")
    inode: str = OutputField(example_values=["159395"])
    protocol: str = OutputField(example_values=["tcp"])
    rec_q: str = OutputField(example_values=["0"])
    send_q: str = OutputField(example_values=["0"])


class ListConnectionsOutput(ActionOutput):
    connections: list[ConnectionsOutput]


class ListConnectionsSummary(ActionOutput):
    exit_status: int = OutputField(example_values=[0])


def ssh_list_conn(
    params: ListConnectionsParams, soar: SOARClient, asset: Asset
) -> ListConnectionsOutput:
    for name, value in (
        ("local_port", params.local_port),
        ("remote_port", params.remote_port),
    ):
        if value is not None and (value <= 0 or not float(value).is_integer()):
            return ActionResult(
                False,
                f"Please provide a valid non-zero positive integer value in the '{name}' parameter",
                params.model_dump(),
            )
    authentication_password = None if asset.rsa_key_file else asset.password
    if not asset.root and authentication_password is None:
        return ActionResult(
            False,
            "Unable to run commands that require root without a specified password",
            params.model_dump(),
        )
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            system, _ = run_command(
                client,
                "uname -s",
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
            command = (
                "sudo -S lsof -nP -i"
                if system.strip() == "Darwin"
                else "sudo -S netstat -etnp"
            )
            output, exit_status = run_command(
                client,
                command,
                password=authentication_password if not asset.root else None,
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
    except SSHFailure as error:
        return ActionResult(False, str(error), params.model_dump())
    if exit_status:
        suffix = ". Is netstat installed?" if system.strip() != "Darwin" else ""
        message = (
            "Shell returned an error. No shell output returned"
            if not output
            else f"Shell returned an error. Shell output: '{output}'"
        )
        result = ActionResult(False, f"{message}{suffix}", params.model_dump())
        result.add_data({"output": output})
        result.set_summary({"exit_status": exit_status})
        return result
    connections = (
        _parse_connections_mac(output, params)
        if system.strip() == "Darwin"
        else _parse_connections_linux(output, params)
    )
    soar.set_message("Command successfully executed and shell returned no errors")
    soar.set_summary(ListConnectionsSummary(exit_status=exit_status))
    return ListConnectionsOutput(
        connections=[ConnectionsOutput(**connection) for connection in connections]
    )


def _parse_address(value: str) -> tuple[str, str]:
    address, separator, port = value.rpartition(":")
    return (address, port) if separator else ("", "")


def _parse_connections_linux(output: str, params) -> list[dict[str, str]]:
    local_port = str(int(params.local_port)) if params.local_port else ""
    remote_port = str(int(params.remote_port)) if params.remote_port else ""
    connections = []
    for line in output.splitlines()[2:]:
        fields = line.split()
        if len(fields) < 9:
            continue
        local_ip, current_local_port = _parse_address(fields[3])
        remote_ip, current_remote_port = _parse_address(fields[4])
        if local_port and current_local_port != local_port:
            continue
        if params.local_addr and local_ip != params.local_addr:
            continue
        if remote_port and current_remote_port != remote_port:
            continue
        if params.remote_addr and remote_ip != params.remote_addr:
            continue
        process = fields[8].split("/", 1)
        connections.append(
            {
                "protocol": fields[0],
                "rec_q": fields[1],
                "send_q": fields[2],
                "local_ip": local_ip,
                "local_port": current_local_port,
                "remote_ip": remote_ip,
                "remote_port": current_remote_port,
                "state": fields[5],
                "uid": fields[6],
                "inode": fields[7],
                "pid": process[0] if fields[8] != "-" else "",
                "cmd": process[1] if len(process) > 1 else "",
            }
        )
    return connections


def _parse_connections_mac(output: str, params) -> list[dict[str, str]]:
    local_port = str(int(params.local_port)) if params.local_port else ""
    remote_port = str(int(params.remote_port)) if params.remote_port else ""
    connections = []
    for line in output.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 9:
            continue
        endpoints = fields[8].split("->", 1)
        local_ip, current_local_port = _parse_address(endpoints[0])
        if local_port and current_local_port != local_port:
            continue
        if params.local_addr and local_ip != params.local_addr:
            continue
        remote_ip, current_remote_port = "", ""
        if len(endpoints) == 2:
            remote_ip, current_remote_port = _parse_address(endpoints[1])
            if remote_port and current_remote_port != remote_port:
                continue
            if params.remote_addr and remote_ip != params.remote_addr:
                continue
        elif remote_port or params.remote_addr:
            continue
        connections.append(
            {
                "cmd": fields[0],
                "pid": fields[1],
                "uid": fields[2],
                "protocol": fields[7],
                "local_ip": local_ip,
                "local_port": current_local_port,
                "remote_ip": remote_ip,
                "remote_port": current_remote_port,
                "state": fields[9][1:-1] if len(fields) > 9 else "",
            }
        )
    return connections
