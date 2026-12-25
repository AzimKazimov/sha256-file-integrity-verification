# SHA-256 File Integrity Verification

A command-line tool that records SHA-256 digests of files and later reports
each file as intact, modified, missing or new (or error, if it cannot be read).

Course project (Topic 11), Cryptography & Network Security.
Authors: Azim Kazimov, Aykhan Guliyev

## Repository contents
- `integrity_tool.py`: the verification tool
- `run_experiments.py`: reproduces the experiments in the report
- `results/`: recorded results (`results.json`, `summary.txt`, `env.json`, figures)

## Requirements
- Python 3.9 or later (tested with 3.9.6)
- The tool uses only the standard library
- The experiments also need numpy, matplotlib and scipy:

      pip install numpy matplotlib scipy

## Usage
    python integrity_tool.py generate some_folder -o baseline.json
    python integrity_tool.py verify some_folder -b baseline.json

`verify` exits with code 0 if every file is intact and 1 otherwise.

Paths are stored as you type them, so run `verify` from the same directory and
with the same folder path as `generate`. Keep the baseline file outside the
protected folder, otherwise it is reported as a new file.

## Reproducing the experiments
    python run_experiments.py --quick --out results_quick   # short test run, about 1 minute
    python run_experiments.py                               # full run, about 10-20 minutes

The full run creates temporary files of up to 1000 MiB and writes its output to
`results/`, replacing the recorded files. Use `--out another_folder` to keep them.

Test files are generated from random seed 42. Timings will differ between
computers.

## Limitations
- The baseline file must be stored where an attacker cannot change it.
- Only file content is checked, not permissions, ownership or other metadata.

## License
MIT, see `LICENSE`.
