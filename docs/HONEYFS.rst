.. SPDX-FileCopyrightText: 2020-2025 Michel Oosterhof <michel@oosterhof.net>
..
.. SPDX-License-Identifier: BSD-3-Clause

Changing the Cowrie file system
###############################

Introduction
************

Part of Cowrie is an emulated file system. Each honeypot visitor
will get their own personal copy of this file system and this will
be deleted when they log off. They can delete or change any file,
nothing will be preserved.

The file system implementation consists of two parts: the `pickle`
file, which mostly holds metadata for the files (filename, directory,
permissions, owner, size, file type, etc) but has contents for a
few files. Most files have no content.

The `honeyfs` directory holds user created file contents. It overrides
content from the pickle file and is a quick way to have custom content.

To show the contents of a file, it needs both a metadata entry (pickle)
and a honeyfs file.

Creating a new pickle file
**************************

Create a directory holding all files you'd like to show in your filesystem,
then create the pickle file::

  $ source cowrie-env/bin/activate
  (cowrie-env) $ createfs -l YOUR-DIR -d DEPTH -o custom.pickle

Make sure your config picks up custom.pickle, by referencing it in `cowrie.cfg`::

  [shell]
  filesystem = custom.pickle

Or set an environment variable::

  $ export COWRIE_SHELL_FILESYSTEM=custom.pickle

Customizing text command output
*******************************

Some commands in Cowrie are implemented as simple text output files under
``txtcmds``. Operators can point Cowrie at a custom directory with
``[honeypot] txtcmds_path``::

  [honeypot]
  txtcmds_path = /opt/cowrie/txtcmds

The command path below that directory must match the path in the virtual
filesystem. For example, to customize ``/usr/bin/lscpu`` output, create::

  /opt/cowrie/txtcmds/usr/bin/lscpu

The command still needs an entry in the virtual filesystem pickle, the same
way files in ``honeyfs`` need matching metadata. If a command is not present
under ``txtcmds_path``, Cowrie falls back to the bundled ``cowrie.data/txtcmds``
output.

Emulating an NVIDIA GPU
***********************

Enable one emulated GPU in ``cowrie.cfg`` for the shell backend::

  [shell]
  nvidia_smi_enabled = true

  [nvidia_smi]
  name = NVIDIA Example GPU
  memory_mib = 24576
  power_limit_w = 300
  idle_power_w = 25
  driver_version = 550.163.01
  cuda_version = 12.4

The feature is disabled by default. Replace the example specifications with
those of the GPU you want to emulate. Existing installations that selected a
preset must provide these values under ``[nvidia_smi]``. Configurations that
already define their GPU there continue to work.

The name must be printable ASCII without commas or double quotes. Memory and
power limits must be positive integers, and idle power must be between zero
and the limit. Optional ``fan`` sets the baseline from ``0%`` through ``100%``.
Optional ``ecc_errors`` takes a nonnegative integer and ``mig_mode`` accepts
``Enabled`` or ``Disabled``. The three fields default to ``N/A``. The optional
``pci_bus_id`` and ``uuid`` override the emulated PCI address and GPU UUID.
Missing or invalid specifications leave GPU emulation disabled.

The command supports the default summary, ``-L``, and queries such as::

  nvidia-smi --query-gpu=index,name,memory.total --format=csv

Use ``--format=csv,noheader`` to omit the header. Use ``--format=csv,nounits``
to omit units from numeric values. Headers, GPU names and ``N/A`` stay unchanged.
Combine the modifiers in either order with ``--format=csv,noheader,nounits``
or ``--format=csv,nounits,noheader``.

The query fields include
``index``, ``name``, ``memory.total``, ``memory.used``, ``temperature.gpu``,
``utilization.gpu``, ``utilization.memory``, ``power.draw``, ``fan.speed``,
and ``pstate``. ``clocks.current.graphics``, ``clocks.current.memory`` and
their aliases ``clocks.gr`` and ``clocks.mem`` report ``N/A`` because the
emulator has no clock specifications. The optional ``voltage.graphics``
query also reports ``N/A``. Unsupported fans and aggregate utilization in
MIG mode report ``N/A``.

The first telemetry read starts a cycle for that connection. Idle, ramp-up,
sustained load, and cooldown are sampled by elapsed seconds. Utilization,
memory use, power, and performance state follow the same synthetic activity.
Temperature gradually rises and cools, and a supported fan responds to it.
Summary and CSV reads within the same elapsed second use the same values.
During an emulated workload the summary reports process information as
unavailable because the aggregate readings have no corresponding process.

With emulation enabled, the exact path ``/usr/bin/nvidia-smi`` runs the
registered command directly. When Cowrie resolves ``nvidia-smi`` through
``PATH``, or finds it through an alternate path such as ``/bin/nvidia-smi``
on a merged ``/usr`` filesystem, it uses matching ``txtcmds`` output first.
Move any existing static ``nvidia-smi`` output outside ``txtcmds_path`` to use
the emulation for those invocations as well.
