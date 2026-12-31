"""Run local replay CLIs in isolated Python subprocesses."""
from pathlib import Path
import subprocess
import sys


def run_cli(module_name, arguments):
    repository = Path(__file__).resolve().parents[2]
    launcher = 'import runpy,sys; sys.path.insert(0,sys.argv.pop(1)); runpy.run_module(sys.argv.pop(1),run_name="__main__")'
    command = [sys.executable, '-I', '-c', launcher, str(repository), module_name]
    for argument in arguments:
        command.append(str(argument))
    return subprocess.run(command, cwd=repository, text=True, capture_output=True, check=True)
