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

from soar_sdk.app import App

from .execute_command import ssh_execute_command
from .list_conn import ListConnectionsSummary, ssh_list_conn
from .block_ip import ssh_block_ip
from .list_fw_rules import ListFirewallRulesSummary, ssh_list_fw_rules
from .delete_fw_rule import ssh_delete_fw_rule
from .reboot_server import ssh_reboot_server
from .shutdown_server import ssh_shutdown_server
from .kill_process import ssh_kill_process
from .logout_user import ssh_logout_user
from .list_processes import ListProcessesSummary, ssh_list_processes
from .get_disk_usage import GetDiskUsageSummary, get_disk_usage
from .get_memory_usage import GetMemoryUsageSummary, get_memory_usage
from .get_file import GetFileSummary, ssh_get_file
from .put_file import PutFileSummary, ssh_put_file


def register_actions(app: App) -> App:
    app.register_action(
        action=ssh_execute_command,
        name="execute program",
        description="Executes a program on the remote machine",
        action_type="generic",
        read_only=False,
        verbose="Please provide a value for the 'timeout' parameter when executing continuous commands such as 'ping' so that the action does not keep running indefinitely.",
    )

    app.register_action(
        action=ssh_list_conn,
        name="list connections",
        description="Lists all the network connections. Requires root privileges. Requires netstat to be installed",
        action_type="investigate",
        render_as="table",
        summary_type=ListConnectionsSummary,
        verbose="Executes the following command<br><code>sudo -S netstat -etnp</code><br>On OS X the following command is executed instead<br><code>sudo -S  lsof -nP -i</code><br>Note that the name of the command in the output is limited to 9 characters.",
    )

    app.register_action(
        action=ssh_block_ip,
        name="block ip",
        description="Add an iptables rule to the Linux server. Requires root privileges. Not supported on OS X",
        action_type="contain",
        render_as="table",
        read_only=False,
        verbose="Need to specify either an IP or a port to block.<br>Executes the following command<br><code>sudo -S iptables -I &lt;DIRECTION&gt; -p &lt;PROTOCOL&gt; &lt;IP&gt; &lt;PORT&gt; -j DROP -m &lt;COMMENT&gt;</code><br>where the IP and PORT fields will block either source or destination based on the DIRECTION.<br>Only iptables is supported.",
    )

    app.register_action(
        action=ssh_list_fw_rules,
        name="list firewall rules",
        description="Lists the rules in iptables. Requires root privileges. Not supported on OS X",
        action_type="investigate",
        render_as="table",
        summary_type=ListFirewallRulesSummary,
        verbose="Executes the following command<br><code>sudo -S iptables -L &lt;CHAIN&gt; --line-numbers -n</code><br>Only iptables is supported.",
    )

    app.register_action(
        action=ssh_delete_fw_rule,
        name="delete firewall rule",
        description="Delete a firewall rule. Requires root privileges. Not supported on OS X",
        action_type="correct",
        render_as="table",
        read_only=False,
        verbose="Executes the following command<br><code>sudo -S iptables -D &lt;CHAIN&gt; &lt;NUMBER&gt;</code><br>Only iptables is supported.",
    )

    app.register_action(
        action=ssh_reboot_server,
        name="reboot system",
        description="Reboot the endpoint (Requires root privileges)",
        action_type="contain",
        render_as="table",
        read_only=False,
        verbose="Executes the following command<br><code>sudo -S shutdown -r now</code>",
    )

    app.register_action(
        action=ssh_shutdown_server,
        name="shutdown system",
        description="Shutdown the endpoint(Requires root privileges)",
        action_type="contain",
        render_as="table",
        read_only=False,
        verbose="Executes the following command<br><code>sudo -S shutdown -h now</code>",
    )

    app.register_action(
        action=ssh_kill_process,
        name="terminate process",
        description="Terminate a process (Requires root privileges)",
        action_type="contain",
        render_as="table",
        read_only=False,
        verbose="Executes the following command<br><code>sudo -S kill -SIGKILL &lt;PID&gt;</code>",
    )

    app.register_action(
        action=ssh_logout_user,
        name="logoff user",
        description="Logout a user on endpoint (Requires root privileges)",
        action_type="contain",
        render_as="table",
        read_only=False,
        verbose="Executes the following command<br><code>sudo -S pkill -SIGKILL &lt;USER_NAME&gt;</code><br>This will terminate any sessions with this user as well as any other processes which they are running. Be careful when running this with certain users (i.e. root).",
    )

    app.register_action(
        action=ssh_list_processes,
        name="list processes",
        description="List processes on endpoint",
        action_type="investigate",
        render_as="table",
        summary_type=ListProcessesSummary,
        verbose="Executes the following command<br><code>ps c -Ao user,uid,pid,ppid,stime,command</code>",
    )

    app.register_action(
        action=get_disk_usage,
        name="get disk usage",
        description="Retrieve disk usage from endpoint",
        action_type="investigate",
        render_as="table",
        summary_type=GetDiskUsageSummary,
    )

    app.register_action(
        action=get_memory_usage,
        name="get memory usage",
        description="Retrieve memory usage from endpoint",
        action_type="investigate",
        render_as="table",
        summary_type=GetMemoryUsageSummary,
    )

    app.register_action(
        action=ssh_get_file,
        name="get file",
        description="Retrieve a file from the endpoint and save it to the vault",
        action_type="investigate",
        render_as="table",
        summary_type=GetFileSummary,
        verbose="The file path needs to be an absolute path. For example, <b>/home/USER/file.tgz</b> instead of <b>~/file.tgz</b>.",
    )

    app.register_action(
        action=ssh_put_file,
        name="put file",
        description="Put a file from the vault to another location",
        action_type="generic",
        render_as="table",
        read_only=False,
        summary_type=PutFileSummary,
        verbose="The file path needs to be an absolute path. For example, <b>/home/USER/</b> instead of <b>~/USER</b>.",
    )
    return app
