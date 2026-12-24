"""Starts Second Opinion from any folder. Windows uses this when "Start with Windows" is on."""
import os, subprocess, sys

folder = os.path.dirname(os.path.abspath(__file__))
subprocess.Popen([sys.executable, "-m", "secondopinion", *sys.argv[1:]], cwd=folder)
