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
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


class PutFileParams(Params):
    ip_hostname: str = Param(
        description="Hostname/IP to execute command on",
        primary=True,
        cef_types=["ip", "host name"],
    )
    vault_id: str = Param(
        description="Vault ID of file",
        primary=True,
        cef_types=["vault id"],
        column_name="Vault ID",
    )
    file_destination: str = Param(
        description="File destination path (exclude filename)",
        primary=True,
        cef_types=["file path"],
    )
    ssh_host_key: str | None = Param(
        description="Expected SSH server public host key in OpenSSH format; overrides the asset value when supplied"
    )


class PutFileOutput(ActionOutput):
    """The legacy put-file action has no data rows."""


class PutFileSummary(ActionOutput):
    file_sent: str = OutputField(column_name="File Transferred")
    result_message: str = OutputField(
        example_values=["File sent: /home/testuser/file.csv"],
        column_name="Result Message",
    )


def ssh_put_file(
    params: PutFileParams, soar: SOARClient, asset: Asset
) -> list[PutFileOutput]:
    param = params.model_dump()
    try:
        attachments = soar.vault.get_attachment(vault_id=params.vault_id)
        if not attachments:
            return ActionResult(False, "Unable to retreive vault item details.", param)
        attachment = attachments[0]
    except Exception as error:
        return ActionResult(
            False,
            f"Unable to retreive vault item details. Error Code: Error code unavailable. Error Message: {error}",
            param,
        )

    if attachment.name in params.file_destination:
        return ActionResult(
            False, "Error: Do not include filename in the file destination", param
        )
    destination = f"{params.file_destination}{'' if params.file_destination.endswith('/') else '/'}{attachment.name}"
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            sftp = client.open_sftp()
            try:
                sftp.put(attachment.path, destination)
            finally:
                sftp.close()
    except SSHFailure as error:
        return ActionResult(False, str(error), param)
    except FileNotFoundError as error:
        return ActionResult(
            False,
            f"Error putting file. {error}. Please verify that the provided file destination exists and make sure the filename is not included in it",
            param,
        )
    except Exception as error:
        return ActionResult(False, f"Error putting file. {error}", param)
    message = f"File sent: {destination}"
    soar.set_message(message)
    soar.set_summary(PutFileSummary(file_sent=destination, result_message=message))
    return []
