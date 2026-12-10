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
from ._validators import quote_iptables_chain
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput
from soar_sdk.action_results import ActionResult
from soar_sdk.action_results import OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class DeleteFirewallRuleParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of endpoint",
        primary=True,
        cef_types=["ip", "host name"],
    )
    chain: str = Param(description="Name of chain (INPUT, OUTPUT, etc.)")
    number: float = Param(description="Number of rule to delete")
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class DeleteFirewallRuleOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell Output"])


def ssh_delete_fw_rule(
    params: DeleteFirewallRuleParams, soar: SOARClient, asset: Asset
) -> DeleteFirewallRuleOutput:
    try:
        chain = quote_iptables_chain(params.chain)
    except ValueError as error:
        return ActionResult(False, str(error), params.model_dump())
    if params.number < 0 or not float(params.number).is_integer():
        return ActionResult(
            False,
            "Please provide a valid non-negative integer value in the 'number' parameter",
            params.model_dump(),
        )
    authentication_password = (
        None if asset.root or asset.rsa_key_file else asset.password
    )
    error, output, exit_status = _run_action(
        params,
        asset,
        f"sudo -S iptables -D {chain} {int(params.number)}",
        privileged=True,
        linux_only=True,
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
