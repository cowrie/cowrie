# SPDX-FileCopyrightText: 2026 Perfee123
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import configparser
import getopt
import re
import stat
import time
from time import monotonic
from typing import TYPE_CHECKING, NamedTuple
from uuid import UUID

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from cowrie.shell.fs import HoneyPotFilesystem


GPU_UUID = "GPU-61c61e61-027b-49ce-9af3-5af297e005d1"
GPU_BUS_ID = "00000000:01:00.0"


class GPUProfile(NamedTuple):
    name: str
    memory: int  # MiB
    power_limit: int  # W
    idle_power: int  # W
    fan: str
    ecc: str
    mig: str
    driver: str
    cuda: str
    bus_id: str = GPU_BUS_ID
    uuid: str = GPU_UUID


class GPUSample(NamedTuple):
    temperature: int
    power: int
    fan: int | None
    memory_used: int
    utilization: int | None
    memory_utilization: int | None
    pstate: str


PATH = "/usr/bin/nvidia-smi"
GPU_INDEX = 0
TELEMETRY_FIELDS = frozenset(
    {
        "temperature.gpu",
        "utilization.gpu",
        "utilization.memory",
        "power.draw",
        "fan.speed",
        "memory.used",
        "pstate",
    }
)
UNAVAILABLE_FIELDS = {
    "clocks.current.graphics": "MHz",
    "clocks.current.memory": "MHz",
    "voltage.graphics": "mV",
}
CLOCK_ALIASES = {
    "clocks.gr": "clocks.current.graphics",
    "clocks.mem": "clocks.current.memory",
}
CSV_UNITS = {
    "memory.total": "MiB",
    "memory.used": "MiB",
    "utilization.gpu": "%",
    "utilization.memory": "%",
    "power.draw": "W",
    "fan.speed": "%",
    **UNAVAILABLE_FIELDS,
}
_log = Logger()

SUMMARY = """{timestamp}
+-----------------------------------------------------------------------------------------+
| NVIDIA-SMI {profile.driver:<10}             Driver Version: {profile.driver:<10}     CUDA Version: {profile.cuda:<9}|
|-----------------------------------------+------------------------+----------------------|
| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |
| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |
|                                         |                        |               MIG M. |
|=========================================+========================+======================|
| {index:>3}  {profile.name:<30.30} Off |   {profile.bus_id} Off | {profile.ecc:>20} |
| {fan:>4} {sample.temperature:>2}C    {sample.pstate}   {power:>22} | {memory:>22} |    {utilization:>4}      Default |
|                                         |                        | {profile.mig:>20} |
+-----------------------------------------+------------------------+----------------------+

+-----------------------------------------------------------------------------------------+
| Processes:                                                                              |
|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |
|        ID   ID                                                               Usage      |
|=========================================================================================|
|  {process_status:<87}|
+-----------------------------------------------------------------------------------------+
"""


def custom_profile() -> GPUProfile:
    """Read and validate the operator's GPU specifications."""
    section = "nvidia_smi"
    uuid = CowrieConfig.get(section, "uuid", fallback=GPU_UUID).strip()
    profile = GPUProfile(
        name=CowrieConfig.get(section, "name").strip(),
        memory=CowrieConfig.getint(section, "memory_mib"),
        power_limit=CowrieConfig.getint(section, "power_limit_w"),
        idle_power=CowrieConfig.getint(section, "idle_power_w"),
        fan=CowrieConfig.get(section, "fan", fallback="N/A").strip(),
        ecc=CowrieConfig.get(section, "ecc_errors", fallback="N/A").strip(),
        mig=CowrieConfig.get(section, "mig_mode", fallback="N/A").strip(),
        driver=CowrieConfig.get(section, "driver_version").strip(),
        cuda=CowrieConfig.get(section, "cuda_version").strip(),
        bus_id=CowrieConfig.get(section, "pci_bus_id", fallback=GPU_BUS_ID)
        .strip()
        .upper(),
        uuid=f"GPU-{UUID(uuid.removeprefix('GPU-'))}",
    )
    # Keep custom fields safe for the fixed-width table and CSV output.
    name = profile.name
    if (
        not name
        or not name.isascii()
        or not name.isprintable()
        or any(c in name for c in ',"')
    ):
        msg = "name must be printable ASCII and cannot contain commas or quotes"
        raise ValueError(msg)
    if not (
        0 < profile.memory <= 999_999_999
        and 0 < profile.power_limit <= 999_999
        and 0 <= profile.idle_power <= profile.power_limit
    ):
        msg = "memory and power limit must be positive and idle power must be within the limit"
        raise ValueError(msg)
    for option, value, pattern in (
        ("driver_version", profile.driver, r"[0-9]{1,3}\.[0-9]{1,3}(?:\.[0-9]{1,2})?"),
        ("cuda_version", profile.cuda, r"[0-9]{1,2}\.[0-9]{1,2}"),
        ("fan", profile.fan, r"N/A|(?:[0-9]{1,2}|100)%"),
        ("ecc_errors", profile.ecc, r"N/A|[0-9]{1,10}"),
        ("mig_mode", profile.mig, r"N/A|Enabled|Disabled"),
        ("pci_bus_id", profile.bus_id, r"[0-9A-F]{8}:[0-9A-F]{2}:[01][0-9A-F]\.[0-7]"),
    ):
        if not re.fullmatch(pattern, value):
            msg = f"invalid {option} value {value!r}"
            raise ValueError(msg)
    return profile


def install(filesystem: HoneyPotFilesystem) -> GPUProfile | None:
    """Add the executable to an opted-in connection's virtual filesystem."""
    try:
        if not CowrieConfig.getboolean("shell", "nvidia_smi_enabled", fallback=False):
            return None
        profile = custom_profile()
    except (configparser.Error, ValueError) as error:
        _log.warn("Invalid nvidia-smi configuration: {error}", error=error)
        return None
    if filesystem.exists(PATH):
        return profile if filesystem.isfile(PATH) else None
    if filesystem.isdir("/usr/bin") and filesystem.mkfile(
        PATH, 0, 0, 0, stat.S_IFREG | 0o755
    ):
        return profile
    return None


class Command_nvidia_smi(HoneyPotCommand):
    def call(self) -> None:
        profile: GPUProfile = self.protocol.user.server.gpu_profile
        if not self.args:
            self.summary(profile)
        elif self.args == ["-L"]:
            self.write(f"GPU {GPU_INDEX}: {profile.name} (UUID: {profile.uuid})\n")
        else:
            self.query(profile)

    def sample(self, profile: GPUProfile) -> GPUSample:
        """Sample a workload cycle at the connection's current elapsed second."""
        server = self.protocol.user.server
        now = monotonic()
        if server.gpu_started_at is None:
            server.gpu_started_at = now
        second = int(now - server.gpu_started_at) % 44
        # Load ramps up, holds, then stops. Heat builds more slowly and lingers.
        load = max(0.0, min(1.0, (second - 4) / 8, (26 - second) / 6))
        heat = max(0.0, min(1.0, (second - 5) / 15, (44 - second) / 24))
        temperature = round(34 + 24 * heat)
        fan: int | None = None
        if profile.fan != "N/A":
            speed = int(profile.fan.removesuffix("%"))
            fan = min(100, speed + max(0, temperature - 40))
        # NVIDIA's aggregate utilization counters are unavailable in MIG mode.
        utilization = None if profile.mig == "Enabled" else round(70 * load)
        memory_utilization = None if profile.mig == "Enabled" else round(42 * load)
        return GPUSample(
            temperature,
            round(
                profile.idle_power
                + (profile.power_limit - profile.idle_power) * 0.7 * load
            ),
            fan,
            round(profile.memory * 0.4 * load),
            utilization,
            memory_utilization,
            "P2" if load else "P8",
        )

    def query(self, profile: GPUProfile) -> None:
        try:
            options, operands = getopt.getopt(self.args, "", ["query-gpu=", "format="])
        except getopt.GetoptError:
            options, operands = [], []
        flags = dict(options)
        output_format, *modifiers = flags.get("--format", "").split(",")
        if (
            operands
            or len(options) != 2
            or output_format != "csv"
            or set(modifiers) - {"noheader", "nounits"}
            or len(modifiers) != len(set(modifiers))
            or "--query-gpu" not in flags
        ):
            self.errorWrite("nvidia-smi: unsupported arguments\n")
            self.exit_code = 2
            return

        fields = [field.strip() for field in flags["--query-gpu"].split(",")]
        fields = [CLOCK_ALIASES.get(field, field) for field in fields]
        values = {
            "index": str(GPU_INDEX),
            "name": profile.name,
            "memory.total": f"{profile.memory} MiB",
            **dict.fromkeys(UNAVAILABLE_FIELDS, "N/A"),
        }
        for field in fields:
            if field not in values and field not in TELEMETRY_FIELDS:
                self.errorWrite(f'Field "{field}" is not a valid field to query.\n')
                self.exit_code = 2
                return
        if TELEMETRY_FIELDS.intersection(fields):
            sample = self.sample(profile)
            values.update(
                {
                    "temperature.gpu": str(sample.temperature),
                    "power.draw": f"{sample.power:.2f} W",
                    "fan.speed": percent(sample.fan, " "),
                    "memory.used": f"{sample.memory_used} MiB",
                    "utilization.gpu": percent(sample.utilization, " "),
                    "utilization.memory": percent(sample.memory_utilization, " "),
                    "pstate": sample.pstate,
                }
            )
        if "noheader" not in modifiers:
            headers = (
                f"{field} [{CSV_UNITS[field]}]" if field in CSV_UNITS else field
                for field in fields
            )
            self.write(", ".join(headers) + "\n")
        if "nounits" in modifiers:
            for field in CSV_UNITS.keys() & values.keys():
                values[field] = values[field].removesuffix(f" {CSV_UNITS[field]}")
        self.write(", ".join(values[field] for field in fields) + "\n")

    def summary(self, profile: GPUProfile) -> None:
        sample = self.sample(profile)
        self.write(
            SUMMARY.format(
                timestamp=time.asctime(),
                index=GPU_INDEX,
                profile=profile,
                sample=sample,
                power=f"{sample.power}W / {profile.power_limit}W",
                fan=percent(sample.fan),
                memory=f"{sample.memory_used}MiB / {profile.memory}MiB",
                utilization=percent(sample.utilization),
                process_status="Process information unavailable"
                if sample.pstate == "P2"
                else "No running processes found",
            )
        )


def percent(value: int | None, space: str = "") -> str:
    return "N/A" if value is None else f"{value}{space}%"


commands = {PATH: Command_nvidia_smi}
