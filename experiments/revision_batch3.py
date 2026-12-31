"""Run the four offline revision analyses in a new directory."""
from contextlib import redirect_stdout
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter

from experiments.revision_admission_flow import run_admissions
from experiments.revision_batch3_inputs import OUTPUT, prepare_rules
from experiments.revision_batch3_rankings import run_rankings
from experiments.revision_batch3_report import write_report
from experiments.revision_batch3_statistics import analyze_candidates, analyze_dispersion
from experiments.revision_batch3_terminal import prepare_terminal
from vulnasof.signals.files import write_json


def suite(stage, environment):
    with (OUTPUT / f'tests_{stage}.log').open('x') as log:
        subprocess.run([sys.executable, '-m', 'unittest', 'discover', '-s', 'tests'],
                       env=environment, stdout=log, stderr=subprocess.STDOUT, check=True)


def figure(environment):
    start = perf_counter()
    subprocess.run([sys.executable, '-m', 'experiments.revision_figures', str(OUTPUT / 'B3'), '--admission-flow'],
                   env=environment, check=True)
    write_json(OUTPUT / 'B3/figure.json', {'seconds': perf_counter() - start})


def main():
    if OUTPUT.exists():
        raise FileExistsError(f'Refusing to run in existing output directory {OUTPUT}')
    OUTPUT.mkdir()
    with TemporaryDirectory(dir=OUTPUT) as cache:
        root = str(Path(cache).resolve())
        environment = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', GIT_NO_LAZY_FETCH='1', GIT_ALLOW_PROTOCOL='file',
                           TMPDIR=root, MPLCONFIGDIR=root, XDG_CACHE_HOME=root)
        suite('before', environment)
        (OUTPUT / 'B3').mkdir()
        (OUTPUT / 'C1').mkdir()
        for name, step in (('B3/matching', prepare_rules), ('C1/terminal', prepare_terminal),
                           ('C1/replay', run_rankings), ('B3/replay', run_admissions)):
            print(f'Running {name}', flush=True)
            with (OUTPUT / f'{name}.log').open('x') as log, redirect_stdout(log):
                step()
        figure(environment)
        analyze_candidates()
        analyze_dispersion()
        suite('after', environment)
    write_report()


if __name__ == '__main__':
    main()
