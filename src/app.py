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
from soar_sdk.abstract import SOARClient
from soar_sdk.app import App
from soar_sdk.params import Param, Params
from soar_sdk.action_results import ActionOutput, OutputField
from soar_sdk.asset import BaseAsset, AssetField
from soar_sdk.logging import getLogger

logger = getLogger()


class Asset(BaseAsset):
    username: str = AssetField(description="Username")
    root: bool | None = AssetField(description="User is root")
    password: str | None = AssetField(
        description="Password for SSH authentication (required unless rsa_key_file is configured)"
    )
    rsa_key_file: str | None = AssetField(
        description="RSA key file for SSH authentication (required unless password is configured)"
    )
    ip_hostname: str | None = AssetField(
        description="Device IP/Hostname (for test connectivity only)"
    )
    timeout: float | None = AssetField(
        description="Seconds before timeout (will be applicable for all actions)",
        default=120.0,
    )
    pseudo_terminal: bool | None = AssetField(
        description="Enable pseudo-terminal when running sudo commands"
    )
    disable_sha2: bool | None = AssetField(
        description="Disable SHA2 Algorithms (For Older SSH instances)"
    )
    powerbroker: bool | None = AssetField(
        description="Enable support for PowerBroker (pbrun) root delegation"
    )
    ssh_host_key: str | None = AssetField(
        description="Expected SSH server public host key in OpenSSH format (optional; actions can override)"
    )


app = App(
    name="ssh",
    app_type="endpoint",
    logo="logo_splunk.svg",
    logo_dark="logo_splunk_dark.svg",
    product_vendor="Generic",
    product_name="SSH",
    publisher="Splunk",
    appid="d37aa7fe-c973-44ee-a164-2ca5bf321b1f",
    fips_compliant=True,
    encrypt_cache_state=True,
    encrypt_ingest_state=True,
    asset_cls=Asset,
)


@app.test_connectivity()
def test_connectivity(soar: SOARClient, asset: Asset) -> None:
    raise NotImplementedError()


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


@app.action(
    description="Executes a program on the remote machine",
    action_type="generic",
    read_only=False,
    verbose="Please provide a value for the 'timeout' parameter when executing continuous commands such as 'ping' so that the action does not keep running indefinitely.",
)
def ssh_execute_command(
    params: ExecuteProgramParams, soar: SOARClient, asset: Asset
) -> ExecuteProgramOutput:
    raise NotImplementedError()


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
    cmd: str = OutputField(example_values=["sshd:"])
    inode: str = OutputField(example_values=["159395"])
    local_ip: str = OutputField(cef_types=["ip"], example_values=["10.1.16.18"])
    local_port: str = OutputField(cef_types=["port"], example_values=["8888"])
    pid: str = OutputField(cef_types=["pid"], example_values=["17903"])
    protocol: str = OutputField(example_values=["tcp"])
    rec_q: str = OutputField(example_values=["0"])
    remote_ip: str = OutputField(cef_types=["ip"], example_values=["10.1.19.21"])
    remote_port: str = OutputField(cef_types=["port"], example_values=["52678"])
    send_q: str = OutputField(example_values=["0"])
    state: str = OutputField(example_values=["ESTABLISHED"])
    uid: str = OutputField(example_values=["0"])


class ListConnectionsOutput(ActionOutput):
    connections: list[ConnectionsOutput]


@app.action(
    description="Lists all the network connections. Requires root privileges. Requires netstat to be installed",
    action_type="investigate",
    verbose="Executes the following command<br><code>sudo -S netstat -etnp</code><br>On OS X the following command is executed instead<br><code>sudo -S  lsof -nP -i</code><br>Note that the name of the command in the output is limited to 9 characters.",
)
def ssh_list_conn(
    params: ListConnectionsParams, soar: SOARClient, asset: Asset
) -> ListConnectionsOutput:
    raise NotImplementedError()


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


@app.action(
    description="Add an iptables rule to the Linux server. Requires root privileges. Not supported on OS X",
    action_type="contain",
    read_only=False,
    verbose="Need to specify either an IP or a port to block.<br>Executes the following command<br><code>sudo -S iptables -I &lt;DIRECTION&gt; -p &lt;PROTOCOL&gt; &lt;IP&gt; &lt;PORT&gt; -j DROP -m &lt;COMMENT&gt;</code><br>where the IP and PORT fields will block either source or destination based on the DIRECTION.<br>Only iptables is supported.",
)
def ssh_block_ip(
    params: BlockIpParams, soar: SOARClient, asset: Asset
) -> BlockIpOutput:
    raise NotImplementedError()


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
    chain: str = OutputField(example_values=["INPUT"])
    destination: str = OutputField(example_values=["0.0.0.0/0"])
    num: str = OutputField(example_values=["1"])
    options: str = OutputField(example_values=["ctstate RELATED,ESTABLISHED"])
    protocol: str = OutputField(example_values=["tcp"])
    source: str = OutputField(example_values=["0.0.0.0/0"])
    target: str = OutputField(example_values=["DOCKER"])


class ListFirewallRulesOutput(ActionOutput):
    rules: list[RulesOutput]


@app.action(
    description="Lists the rules in iptables. Requires root privileges. Not supported on OS X",
    action_type="investigate",
    verbose="Executes the following command<br><code>sudo -S iptables -L &lt;CHAIN&gt; --line-numbers -n</code><br>Only iptables is supported.",
)
def ssh_list_fw_rules(
    params: ListFirewallRulesParams, soar: SOARClient, asset: Asset
) -> ListFirewallRulesOutput:
    raise NotImplementedError()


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


@app.action(
    description="Delete a firewall rule. Requires root privileges. Not supported on OS X",
    action_type="correct",
    read_only=False,
    verbose="Executes the following command<br><code>sudo -S iptables -D &lt;CHAIN&gt; &lt;NUMBER&gt;</code><br>Only iptables is supported.",
)
def ssh_delete_fw_rule(
    params: DeleteFirewallRuleParams, soar: SOARClient, asset: Asset
) -> DeleteFirewallRuleOutput:
    raise NotImplementedError()


class RebootSystemParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP of server to reboot",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class RebootSystemOutput(ActionOutput):
    output: str = OutputField(example_values=["Shell returned no errors"])


@app.action(
    description="Reboot the endpoint (Requires root privileges)",
    action_type="contain",
    read_only=False,
    verbose="Executes the following command<br><code>sudo -S shutdown -r now</code>",
)
def ssh_reboot_server(
    params: RebootSystemParams, soar: SOARClient, asset: Asset
) -> RebootSystemOutput:
    raise NotImplementedError()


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


@app.action(
    description="Shutdown the endpoint(Requires root privileges)",
    action_type="contain",
    read_only=False,
    verbose="Executes the following command<br><code>sudo -S shutdown -h now</code>",
)
def ssh_shutdown_server(
    params: ShutdownSystemParams, soar: SOARClient, asset: Asset
) -> ShutdownSystemOutput:
    raise NotImplementedError()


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


@app.action(
    description="Terminate a process (Requires root privileges)",
    action_type="contain",
    read_only=False,
    verbose="Executes the following command<br><code>sudo -S kill -SIGKILL &lt;PID&gt;</code>",
)
def ssh_kill_process(
    params: TerminateProcessParams, soar: SOARClient, asset: Asset
) -> TerminateProcessOutput:
    raise NotImplementedError()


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


@app.action(
    description="Logout a user on endpoint (Requires root privileges)",
    action_type="contain",
    read_only=False,
    verbose="Executes the following command<br><code>sudo -S pkill -SIGKILL &lt;USER_NAME&gt;</code><br>This will terminate any sessions with this user as well as any other processes which they are running. Be careful when running this with certain users (i.e. root).",
)
def ssh_logout_user(
    params: LogoffUserParams, soar: SOARClient, asset: Asset
) -> LogoffUserOutput:
    raise NotImplementedError()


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
    command: str = OutputField(example_values=["systemd"])
    pid: str = OutputField(cef_types=["pid"], example_values=["12345"])
    ppid: str = OutputField(cef_types=["pid"], example_values=["2"])
    stime: str = OutputField(example_values=["05:00"])
    uid: str = OutputField(example_values=["0"])
    user: str = OutputField(cef_types=["user name"], example_values=["testuser"])


class ListProcessesOutput(ActionOutput):
    processes: list[ProcessesOutput]


@app.action(
    description="List processes on endpoint",
    action_type="investigate",
    verbose="Executes the following command<br><code>ps c -Ao user,uid,pid,ppid,stime,command</code>",
)
def ssh_list_processes(
    params: ListProcessesParams, soar: SOARClient, asset: Asset
) -> ListProcessesOutput:
    raise NotImplementedError()


class GetDiskUsageParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


@app.action(description="Retrieve disk usage from endpoint", action_type="investigate")
def get_disk_usage(
    params: GetDiskUsageParams, soar: SOARClient, asset: Asset
) -> ActionOutput:
    raise NotImplementedError()


class GetMemoryUsageParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


@app.action(
    description="Retrieve memory usage from endpoint", action_type="investigate"
)
def get_memory_usage(
    params: GetMemoryUsageParams, soar: SOARClient, asset: Asset
) -> ActionOutput:
    raise NotImplementedError()


class GetFileParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    file_path: str = Param(
        description="Full path of the file to download (include filename)",
        primary=True,
        cef_types=["file path"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


@app.action(
    description="Retrieve a file from the endpoint and save it to the vault",
    action_type="investigate",
    verbose="The file path needs to be an absolute path. For example, <b>/home/USER/file.tgz</b> instead of <b>~/file.tgz</b>.",
)
def ssh_get_file(params: GetFileParams, soar: SOARClient, asset: Asset) -> ActionOutput:
    raise NotImplementedError()


class PutFileParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    vault_id: str = Param(
        description="Vault ID of file", primary=True, cef_types=["vault id"]
    )
    file_destination: str = Param(
        description="File destination path (exclude filename)",
        primary=True,
        cef_types=["file path"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


@app.action(
    description="Put a file from the vault to another location",
    action_type="generic",
    read_only=False,
    verbose="The file path needs to be an absolute path. For example, <b>/home/USER/</b> instead of <b>~/USER</b>.",
)
def ssh_put_file(params: PutFileParams, soar: SOARClient, asset: Asset) -> ActionOutput:
    raise NotImplementedError()


if __name__ == "__main__":
    app.cli()
