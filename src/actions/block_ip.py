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
from ._helpers import _run_action
from ._helpers import _save_iptables
from ._validators import quote_iptables_comment
from ._validators import quote_shell_argument
from ._validators import validate_iptables_protocol
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class BlockIpParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to add firewall rule to",
        primary=True,
        cef_types=["ip", "host name"],
    )
    remote_ip: str | None = Param(
        description="Remote IP to block; required when remote_port is not provided",
        primary=True,
        cef_types=["ip", "host name"],
    )
    remote_port: float | None = Param(
        description="Remote port to block; required when remote_ip is not provided",
        primary=True,
        cef_types=["port"],
    )
    protocol: str = Param(
        description="Protocol to block",
        value_list=["all", "tcp", "udp", "udplite", "icmp", "esp", "ah", "sctp"],
    )
    direction: str = Param(description="Inbound or outbound", value_list=["In", "Out"])
    comment: str | None = Param(description="Leave a comment")
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class BlockIpOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell Output"])


def ssh_block_ip(
    params: BlockIpParams, soar: SOARClient, asset: Asset
) -> BlockIpOutput:
    try:
        protocol = validate_iptables_protocol(params.protocol)
    except ValueError as error:
        return ActionResult(False, str(error), params.model_dump())
    direction_value = params.direction.strip().lower()
    if direction_value == "in":
        direction = "INPUT"
    elif direction_value == "out":
        direction = "OUTPUT"
    else:
        return ActionResult(
            False,
            f"Invalid value {params.direction!r} for 'direction'. Accepted values: 'In', 'Out'",
            params.model_dump(),
        )

    remote_ip = ""
    if params.remote_ip:
        try:
            remote_ip_value = quote_shell_argument(params.remote_ip, "remote_ip")
        except ValueError as error:
            return ActionResult(False, str(error), params.model_dump())
        remote_ip = f"{'-s' if direction == 'INPUT' else '-d'} {remote_ip_value}"
    remote_port = params.remote_port
    if remote_port is not None and (
        remote_port < 0 or not float(remote_port).is_integer()
    ):
        return ActionResult(
            False,
            "Please provide a valid non-negative integer value in the 'remote_port' parameter",
            params.model_dump(),
        )
    port = f"--destination-port {int(remote_port)}" if remote_port else ""
    if not remote_ip and not port:
        return ActionResult(
            False,
            "Please specify either a remote ip or port to block",
            params.model_dump(),
        )
    comment = f"-m comment --comment {quote_iptables_comment(params.comment)}"
    command = f"sudo -S iptables -I {direction} -p {protocol} {remote_ip} {port} -j DROP {comment}"
    authentication_password = (
        None if asset.root or asset.rsa_key_file else asset.password
    )
    error, output, exit_status = _run_action(
        params, asset, command, privileged=True, linux_only=True
    )
    if error:
        return error
    if exit_status:
        message = (
            "Shell returned an error. No shell output returned"
            if not output
            else f"Shell returned an error. Shell output: '{output}'"
        )
        result = ActionResult(False, message, params.model_dump())
        result.add_data({"output": output})
        return result
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            return _save_iptables(client, params, asset, authentication_password)
    except SSHFailure as error:
        return ActionResult(False, str(error), params.model_dump())
