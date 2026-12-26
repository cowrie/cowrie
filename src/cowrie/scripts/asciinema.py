#!/usr/bin/env python

# SPDX-FileCopyrightText: 2016-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

import getopt
import json
import os
import struct
import sys
from typing import Any

OP_OPEN, OP_CLOSE, OP_WRITE, OP_EXEC = 1, 2, 3, 4
TYPE_INPUT, TYPE_OUTPUT, TYPE_INTERACT = 1, 2, 3

COLOR_INTERACT = "\033[36m"
COLOR_INPUT = "\033[33m"
COLOR_RESET = "\033[0m"


def playlog(fd, settings):
    thelog: dict[str, Any] = {}
    thelog["version"] = 1
    thelog["width"] = 80
    thelog["height"] = 24
    thelog["duration"] = 0.0
    thelog["command"] = "/bin/bash"
    thelog["title"] = "Cowrie Recording"
    theenv = {}
    theenv["TERM"] = "xterm256-color"
    theenv["SHELL"] = "/bin/bash"
    thelog["env"] = theenv
    stdout: list[Any] = []
    thelog["stdout"] = stdout

    ssize = struct.calcsize("<iLiiLL")

    currtty, prefdir = 0, 0
    prevtime: float = 0.0
    sleeptime = 0.0

    color = None

    while 1:
        try:
            (op, tty, length, direction, sec, usec) = struct.unpack(
                "<iLiiLL", fd.read(ssize)
            )
            data = fd.read(length)
        except struct.error:
            break

        if currtty == 0:
            currtty = tty

        if str(tty) == str(currtty) and op == OP_WRITE:
            # the first stream seen is considered 'output'
            # TYPE_INTERACT is for exec commands, don't use it to set prefdir
            if prefdir == 0 and direction != TYPE_INTERACT:
                prefdir = direction
            if direction == TYPE_INTERACT:
                color = COLOR_INTERACT
            elif direction == TYPE_INPUT:
                color = COLOR_INPUT
            # TYPE_INTERACT (exec command) is always shown
            if direction == prefdir or direction == TYPE_INTERACT:
                curtime = float(sec) + float(usec) / 1000000
                if prevtime != 0:
                    sleeptime = curtime - prevtime
                prevtime = curtime
                if settings["colorify"] and color:
                    sys.stdout.write(color)

                # rtrox: While playback works properly
                #        with the asciinema client, upload
                #        causes mangling of the data due to
                #        newlines being misinterpreted without
                #        carriage returns.
                # A ttylog holds the raw bytes of a session: binary program
                # output, odd escape sequences and pasted junk are all normal
                # and need not be valid UTF-8. Decode lossily so one such byte
                # does not abort the conversion of this log and every log
                # still to come.
                data = data.replace(b"\n", b"\r\n").decode("UTF-8", errors="replace")

                thedata = [sleeptime, data]
                thelog["duration"] += sleeptime
                stdout.append(thedata)

                if settings["colorify"] and color:
                    sys.stdout.write(COLOR_RESET)
                    color = None

        elif str(tty) == str(currtty) and op == OP_CLOSE:
            break

    if settings["output"] == "":
        json.dump(thelog, sys.stdout, indent=4)
    else:
        with open(settings["output"], "w") as outfp:
            json.dump(thelog, outfp, indent=4)


def printhelp(verbose=False):
    print(
        f"usage: {os.path.basename(sys.argv[0])} [-c] [-o output] <tty-log-file> <tty-log-file>..."
    )

    if verbose:
        print(
            "  -c             colorify the output based on what streams are being received"
        )
        print("  -h             display this help")
        print("  -o             write to the specified output file")


def run():
    settings = {"colorify": 0, "output": ""}

    try:
        optlist, args = getopt.getopt(sys.argv[1:], "hco:")
    except getopt.GetoptError as error:
        sys.stderr.write(f"{sys.argv[0]}: {error}\n")
        printhelp()
        sys.exit(1)

    for o, a in optlist:
        if o == "-h":
            printhelp()
        if o == "-c":
            settings["colorify"] = True
        if o == "-o":
            settings["output"] = a

    if len(args) < 1:
        printhelp()
        sys.exit(2)

    for logfile in args:
        try:
            logfd = open(logfile, "rb")
            playlog(logfd, settings)
        except OSError as e:
            sys.stderr.write(f"{sys.argv[0]}: {e}\n")


if __name__ == "__main__":
    run()
