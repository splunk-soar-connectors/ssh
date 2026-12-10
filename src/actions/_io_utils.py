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


def _mb_to_gb(value: str) -> str:
    if value.isnumeric():
        gigabytes = float(value) / 1024
        return f"{gigabytes:.2f}G" if gigabytes >= 1 else f"{value}M"
    return value


def _parse_generic(
    data: str,
    headers: list[str],
    *,
    best_fit: bool = True,
    new_header_names: list[str] | None = None,
) -> list[dict[str, str]]:
    results = []
    for line in data.split("\n"):
        if any(header and header in line for header in headers):
            continue
        if not line.split():
            continue
        values = line.strip().split()
        if best_fit and len(values) != len(headers):
            continue

        row = {}
        for index, header in enumerate(headers):
            output_name = new_header_names[index] if new_header_names else header
            if not output_name and not header:
                continue
            try:
                value = values[index]
            except IndexError:
                value = ""
            row[output_name] = _mb_to_gb(value)
        row["raw"] = line
        results.append(row)
    return results
