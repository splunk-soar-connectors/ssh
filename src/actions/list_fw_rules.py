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
from ._validators import quote_iptables_chain
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class ListFirewallRulesParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to list firewall rules on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    protocol: str | None = Param(description="Protocol to match")
    port: float | None = Param(
        description="Port to match", primary=True, cef_types=["port"]
    )
    chain: str | None = Param(description="Chain to match (INPUT, OUTPUT, etc.)")
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class RulesOutput(ActionOutput):
    chain: str = OutputField(example_values=["INPUT"], column_name="Chain")
    num: str = OutputField(example_values=["1"], column_name="Number")
    target: str = OutputField(example_values=["DOCKER"], column_name="Target")
    protocol: str = OutputField(example_values=["tcp"], column_name="Protocol")
    source: str = OutputField(example_values=["0.0.0.0/0"], column_name="Source")
    destination: str = OutputField(
        example_values=["0.0.0.0/0"], column_name="Destination"
    )
    options: str = OutputField(
        example_values=["ctstate RELATED,ESTABLISHED"], column_name="Options"
    )


class ListFirewallRulesOutput(ActionOutput):
    rules: list[RulesOutput]


class ListFirewallRulesSummary(ActionOutput):
    exit_status: int = OutputField(example_values=[0])


def ssh_list_fw_rules(
    params: ListFirewallRulesParams, soar: SOARClient, asset: Asset
) -> ListFirewallRulesOutput:
    if params.port is not None and (
        params.port <= 0 or not float(params.port).is_integer()
    ):
        return ActionResult(
            False,
            "Please provide a valid non-zero positive integer value in the 'port' parameter",
            params.model_dump(),
        )
    try:
        chain = quote_iptables_chain(params.chain) if params.chain else ""
    except ValueError as error:
        return ActionResult(False, str(error), params.model_dump())
    authentication_password = (
        None if asset.root or asset.rsa_key_file else asset.password
    )
    if not asset.root and authentication_password is None:
        return ActionResult(
            False,
            "Unable to run commands that require root without a specified password",
            params.model_dump(),
        )
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            system, _ = run_command(client, "uname -s", timeout=asset.timeout)
            if system.strip() == "Darwin":
                return ActionResult(
                    False,
                    "Firewall actions are not supported for OS X",
                    params.model_dump(),
                )
            output, exit_status = run_command(
                client,
                f"sudo -S iptables -L {chain} --line-numbers -n",
                password=authentication_password if not asset.root else None,
                pseudo_terminal=bool(asset.pseudo_terminal),
                powerbroker=bool(asset.powerbroker),
                timeout=asset.timeout,
            )
    except SSHFailure as error:
        return ActionResult(False, str(error), params.model_dump())
    if exit_status:
        message = (
            "Shell returned an error. No shell output returned"
            if not output
            else f"Shell returned an error. Shell output: '{output}'"
        )
        result = ActionResult(False, message, params.model_dump())
        result.add_data({"output": output})
        result.set_summary({"exit_status": exit_status})
        return result
    rules = _parse_firewall_rules(
        output, params.protocol or "", str(int(params.port)) if params.port else ""
    )
    soar.set_message("Command successfully executed and shell returned no errors")
    soar.set_summary(ListFirewallRulesSummary(exit_status=exit_status))
    return ListFirewallRulesOutput(rules=[RulesOutput(**rule) for rule in rules])


def _parse_firewall_rules(
    output: str, protocol: str, port: str
) -> list[dict[str, str]]:
    rules = []
    current_chain = ""
    rows = output.splitlines()
    index = 0
    while index < len(rows):
        fields = rows[index].split()
        if len(fields) < 2:
            index += 1
            continue
        current_chain = fields[1]
        index += 2
        while index < len(rows) and rows[index]:
            fields = rows[index].split()
            if len(fields) >= 6:
                options = " ".join(fields[6:])
                if (not protocol or fields[2] == protocol) and (
                    not port or port in options
                ):
                    rules.append(
                        {
                            "chain": current_chain,
                            "num": fields[0],
                            "target": fields[1],
                            "protocol": fields[2],
                            "source": fields[4],
                            "destination": fields[5],
                            "options": options,
                        }
                    )
            index += 1
        index += 1
    return rules
