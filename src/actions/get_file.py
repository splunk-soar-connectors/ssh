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
from pathlib import Path
from soar_sdk.abstract import SOARClient
from soar_sdk.action_results import ActionOutput, ActionResult, OutputField
from soar_sdk.params import Param
from soar_sdk.params import Params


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


class GetFileOutput(ActionOutput):
    """The legacy get-file action has no data rows."""


class GetFileSummary(ActionOutput):
    result_message: str = OutputField(
        example_values=["Transferred file"], column_name="Result Message"
    )
    vault_id: str = OutputField(column_name="Vault ID")
    name: str
    size: int


def ssh_get_file(
    params: GetFileParams, soar: SOARClient, asset: Asset
) -> list[GetFileOutput]:
    file_name = Path(params.file_path).name
    vault_path = str(Path(soar.vault.get_vault_tmp_dir()) / file_name)
    try:
        with connected_client(asset, params.ip_hostname, params.ssh_host_key) as client:
            sftp = client.open_sftp()
            try:
                sftp.get(params.file_path.encode("utf-8"), vault_path)
            finally:
                sftp.close()
    except SSHFailure as error:
        return ActionResult(False, str(error), params.model_dump())
    except Exception as error:
        return ActionResult(False, f"Error getting file. {error}", params.model_dump())

    file_size = Path(vault_path).stat().st_size
    try:
        vault_id = soar.vault.add_attachment(
            soar.get_executing_container_id(),
            vault_path,
            file_name=file_name,
        )
    except Exception as error:
        return ActionResult(
            False, f"Failed to add file to vault: {error}", params.model_dump()
        )
    message = "Transferred file"
    soar.set_message(message)
    soar.set_summary(
        GetFileSummary(
            result_message=message,
            vault_id=vault_id,
            name=file_name,
            size=file_size,
        )
    )
    return []
