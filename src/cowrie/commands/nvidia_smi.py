# SPDX-FileCopyrightText: 2026 Perfee123
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import configparser
import getopt
import random
import re
import stat
import time
from typing import TYPE_CHECKING, NamedTuple
from uuid import UUID

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from cowrie.shell.fs import HoneyPotFilesystem


DRIVER_VERSION = "550.163.01"
CUDA_VERSION = "12.4"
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
    driver: str = DRIVER_VERSION
    cuda: str = CUDA_VERSION
    bus_id: str = GPU_BUS_ID
    uuid: str = GPU_UUID


PROFILES = {
    "t4": GPUProfile("Tesla T4", 15360, 70, 10, "N/A", "0", "N/A"),
    "rtx 3090": GPUProfile(
        "NVIDIA GeForce RTX 3090", 24576, 350, 25, "0%", "N/A", "N/A"
    ),
    "rtx 4090": GPUProfile(
        "NVIDIA GeForce RTX 4090", 24564, 450, 25, "0%", "N/A", "N/A"
    ),
    "a100": GPUProfile("NVIDIA A100-PCIE-40GB", 40536, 250, 35, "N/A", "0", "Disabled"),
}
PATH = "/usr/bin/nvidia-smi"
GPU_INDEX = 0
MIN_TEMP, MAX_TEMP = 30, 50
CSV_UNITS = {
    "memory.total": "MiB",
    "utilization.gpu": "%",
    "power.draw": "W",
    "fan.speed": "%",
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
| {fan:>4} {temperature:>2}C    P8   {power:>22} | {memory:>22} |      0%      Default |
|                                         |                        | {profile.mig:>20} |
+-----------------------------------------+------------------------+----------------------+

+-----------------------------------------------------------------------------------------+
| Processes:                                                                              |
|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |
|        ID   ID                                                               Usage      |
|=========================================================================================|
|  No running processes found                                                             |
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
        name = CowrieConfig.get("shell", "nvidia_smi_profile", fallback="T4")
        key = name.strip().lower()
        profile = custom_profile() if key == "custom" else PROFILES.get(key)
    except (configparser.Error, ValueError) as error:
        _log.warn("Invalid nvidia-smi configuration: {error}", error=error)
        return None
    if profile is None:
        _log.warn("Unknown nvidia-smi GPU profile {profile!r}", profile=name)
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

    def sample(self, profile: GPUProfile) -> tuple[int, int, int | None]:
        """Return temperature, idle power, and supported fan speed together."""
        server = self.protocol.user.server
        previous = server.gpu_temperature
        temperature = (
            random.randint(35, 40)
            if previous is None
            else max(MIN_TEMP, min(MAX_TEMP, previous + random.choice((-1, 1))))
        )
        server.gpu_temperature = temperature
        power = max(
            0, min(profile.power_limit, profile.idle_power + (temperature - 35) // 5)
        )
        fan = None
        if profile.fan != "N/A":
            speed = int(profile.fan.removesuffix("%"))
            fan = min(100, speed + max(0, temperature - 40))
        return temperature, power, fan

    def query(self, profile: GPUProfile) -> None:
        try:
            options, operands = getopt.getopt(self.args, "", ["query-gpu=", "format="])
        except getopt.GetoptError:
            options, operands = [], []
        flags = dict(options)
        output_format = flags.get("--format")
        if (
            operands
            or len(options) != 2
            or output_format not in {"csv", "csv,noheader"}
            or "--query-gpu" not in flags
        ):
            self.errorWrite("nvidia-smi: unsupported arguments\n")
            self.exit_code = 2
            return

        fields = [field.strip() for field in flags["--query-gpu"].split(",")]
        values = {
            "index": str(GPU_INDEX),
            "name": profile.name,
            "memory.total": f"{profile.memory} MiB",
            "temperature.gpu": "",
            "utilization.gpu": "0 %",
            "power.draw": "",
            "fan.speed": "",
        }
        for field in fields:
            if field not in values:
                self.errorWrite(f'Field "{field}" is not a valid field to query.\n')
                self.exit_code = 2
                return
        if {"temperature.gpu", "power.draw", "fan.speed"}.intersection(fields):
            temperature, power, fan = self.sample(profile)
            values["temperature.gpu"] = str(temperature)
            values["power.draw"] = f"{power:.2f} W"
            values["fan.speed"] = "N/A" if fan is None else f"{fan} %"
        if output_format == "csv":
            headers = (
                f"{field} [{CSV_UNITS[field]}]" if field in CSV_UNITS else field
                for field in fields
            )
            self.write(", ".join(headers) + "\n")
        self.write(", ".join(values[field] for field in fields) + "\n")

    def summary(self, profile: GPUProfile) -> None:
        temperature, power, fan = self.sample(profile)
        self.write(
            SUMMARY.format(
                timestamp=time.asctime(),
                index=GPU_INDEX,
                profile=profile,
                temperature=temperature,
                power=f"{power}W / {profile.power_limit}W",
                fan="N/A" if fan is None else f"{fan}%",
                memory=f"0MiB / {profile.memory}MiB",
            )
        )


commands = {PATH: Command_nvidia_smi}
