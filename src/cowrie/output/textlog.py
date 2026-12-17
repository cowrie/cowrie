# SPDX-FileCopyrightText: 2015-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import json

import cowrie.core.cef
import cowrie.core.ocsf
import cowrie.core.output
from cowrie.core.config import CowrieConfig
from cowrie.core.events import printable


class Output(cowrie.core.output.Output):
    """
    textlog output
    """

    def start(self):
        self.format = CowrieConfig.get("output_textlog", "format")
        self.outfile = open(
            CowrieConfig.get("output_textlog", "logfile"), "a", encoding="utf-8"
        )

    def stop(self):
        pass

    def write(self, event):
        # The message and the CEF line carry attacker input (passwords,
        # environment values). Non-printing characters are written as
        # escapes, as in cowrie.log, so one event stays one line and the
        # file cannot drive the terminal of whoever reads it.
        if self.format == "cef":
            self.outfile.write("{} ".format(event["timestamp"]))
            self.outfile.write(f"{printable(cowrie.core.cef.formatCef(event))}\n")
        elif self.format == "ocsf":
            ocsf_event = cowrie.core.ocsf.formatOCSF(event)
            self.outfile.write(f"{json.dumps(ocsf_event)}\n")
        else:
            self.outfile.write("{} ".format(event["timestamp"]))
            self.outfile.write("{} ".format(event["session"]))
            self.outfile.write("{}\n".format(printable(event["message"])))
        self.outfile.flush()
