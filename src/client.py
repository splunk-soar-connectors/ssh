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

import base64
import contextlib
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from socket import gaierror

import paramiko


FIRST_RECV_TIMEOUT = 30
SEND_TIMEOUT = 2


class SSHFailure(Exception):
    """An SSH failure with the message shown by the legacy connector."""

    def __init__(self, message: str, output: str | None = None):
        super().__init__(message)
        self.output = output


def _exception_detail(error: Exception) -> str:
    error_code = "Error code unavailable"
    error_message = "Error message unavailable. Please check the asset configuration and|or action parameters."
    if len(error.args) > 1:
        error_code, error_message = error.args[:2]
    elif error.args:
        error_message = error.args[0]
    return f"Error Code: {error_code}. Error Message: {error_message}"


@contextmanager
def connected_client(
    asset, server: str, action_host_key: str | None = None
) -> Iterator[paramiko.SSHClient]:
    if asset.rsa_key_file is None and asset.password is None:
        raise SSHFailure(
            "Please specify either a password or RSA key to establish the connection"
        )

    key = None
    password = asset.password
    if asset.rsa_key_file:
        key_path = asset.rsa_key_file
        if not Path(key_path).exists():
            candidates = (
                f"/home/phantom-worker/.ssh/{key_path}",
                f"/home/phanru/.ssh/{key_path}",
            )
            key_path = next(
                (candidate for candidate in candidates if Path(candidate).exists()), ""
            )
        try:
            if not key_path:
                raise FileNotFoundError("No such file or directory")
            key = paramiko.RSAKey.from_private_key_file(key_path)
            password = None
        except Exception as error:
            raise SSHFailure(
                f"Could not establish SSH connection to server. {_exception_detail(error)}"
            ) from error

    client = paramiko.SSHClient()
    try:
        try:
            configure_host_key_verification(
                client, server, asset.ssh_host_key, action_host_key
            )
        except ValueError as error:
            raise SSHFailure(str(error)) from error

        try:
            connect_args = {
                "hostname": server,
                "username": asset.username,
                "pkey": key,
                "password": password,
                "allow_agent": False,
                "look_for_keys": True,
                "timeout": FIRST_RECV_TIMEOUT,
            }
            if asset.disable_sha2:
                connect_args["disabled_algorithms"] = {
                    "pubkeys": ["rsa-sha2-512", "rsa-sha2-256"]
                }
            client.connect(**connect_args)
        except paramiko.AuthenticationException as error:
            raise SSHFailure(
                "Authentication failed, please verify your credentials"
            ) from error
        except paramiko.BadHostKeyException as error:
            raise SSHFailure(
                f"Unable to verify server's host key. {_exception_detail(error)}"
            ) from error
        except gaierror as error:
            raise SSHFailure(
                "Could not establish SSH connection to server. "
                f"Error occurred while resolving '{server}'"
            ) from error
        except Exception as error:
            raise SSHFailure(
                f"Could not establish SSH connection to server. {_exception_detail(error)}"
            ) from error
        yield client
    finally:
        client.close()


def run_command(
    client: paramiko.SSHClient,
    command: str,
    *,
    password: str | None = None,
    pseudo_terminal: bool = False,
    powerbroker: bool = False,
    timeout: int | float | None = None,
    suppress: bool = False,
) -> tuple[str, int]:
    channel = None
    try:
        channel = client.get_transport().open_session()
        channel.set_combine_stderr(True)
        if pseudo_terminal:
            channel.get_pty()
        channel.settimeout(SEND_TIMEOUT)
        channel.exec_command(command)
        output = ""
        send_password = True
        started = int(time.time())
        while True:
            if timeout and int(time.time()) - started >= timeout:
                raise SSHFailure(f"Error: Timeout after {timeout} seconds", output)
            if channel.recv_ready():
                output += channel.recv(8192).decode("utf-8")
                if send_password and password:
                    with contextlib.suppress(OSError):
                        channel.send(f"{password}\n")
                        if not pseudo_terminal:
                            output += "\n"
                    send_password = False
            elif channel.exit_status_ready() and not channel.recv_ready():
                break
            else:
                time.sleep(1)

        lines = []
        for line in output.splitlines():
            if (
                (password and password in line)
                or "[sudo] password for" in line
                or (powerbroker and "Password:" in line)
            ):
                continue
            lines.append(line)
        return "\n".join(lines), channel.recv_exit_status()
    except SSHFailure:
        raise
    except Exception as error:
        raise SSHFailure(
            f"On device execution of command '{command}' failed. {_exception_detail(error)}"
        ) from error
    finally:
        if channel is not None:
            channel.close()


def configure_host_key_verification(client, server, asset_key, action_key=None):
    """Pin an optional OpenSSH public host key, preserving legacy trust otherwise."""
    expected_key = action_key if action_key not in (None, "") else asset_key
    if expected_key is None or expected_key == "":
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        return

    try:
        if (
            not isinstance(expected_key, str)
            or "\n" in expected_key
            or "\r" in expected_key
        ):
            raise ValueError("Expected one public host key")
        key_type, key_data, *_comment = expected_key.split()
        host_key = paramiko.PKey.from_type_string(
            key_type, base64.b64decode(key_data, validate=True)
        )
    except Exception as error:
        raise ValueError(
            "Invalid ssh_host_key. Use OpenSSH public-key format: "
            "<key-type> <base64-key> [comment]"
        ) from error

    client.get_host_keys().add(server, host_key.get_name(), host_key)
    client.set_missing_host_key_policy(paramiko.RejectPolicy())
