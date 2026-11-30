"""Focus one named Chromium fixture window on the caller's private Xvfb."""
import ctypes
import os
import re
import subprocess
import sys

if len(sys.argv) != 2 or sys.argv[1] not in {'Signstead Focus A', 'Signstead Focus B'}:
    raise SystemExit('expected one of the two fixture window titles')
if not re.fullmatch(r':\d+(?:\.\d+)?', os.environ.get('DISPLAY', '')):
    raise SystemExit('expected a local Xvfb display')
windows = subprocess.check_output(['xwininfo', '-root', '-tree'], text=True)
matches = re.findall(r'^\s*(0x[0-9a-f]+) "' + re.escape(sys.argv[1]) + r'(?: - [^"]+)?":', windows, re.M)
if len(matches) != 1:
    raise SystemExit(f'{sys.argv[1]} matches {len(matches)} X11 windows')
x = ctypes.CDLL('libX11.so.6')
x.XOpenDisplay.argtypes = [ctypes.c_char_p]
x.XOpenDisplay.restype = ctypes.c_void_p
x.XRaiseWindow.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x.XSetInputFocus.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
x.XSync.argtypes = [ctypes.c_void_p, ctypes.c_int]
x.XCloseDisplay.argtypes = [ctypes.c_void_p]
display = x.XOpenDisplay(None)
if not display:
    raise SystemExit('cannot connect to the private display')
window = int(matches[0], 16)
x.XRaiseWindow(display, window)
x.XSetInputFocus(display, window, 2, 0)
x.XSync(display, 0)
x.XCloseDisplay(display)
