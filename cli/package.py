"""Install a self-contained manual alongside the command dispatch code."""
from pathlib import Path
import sys
import tempfile

source = Path(__file__).parent
destination = Path(sys.argv[1])
with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
    executable = Path(tmp)/'mesh'
    with executable.open('wb') as out:
        for line in (source/'mesh').read_bytes().splitlines(keepends=True):
            if line.startswith(b'SKILL = None'):
                line = b'SKILL = ' + repr((source/'SKILL.md').read_bytes()).encode() + b'\n'
            out.write(line)
    executable.chmod(0o755)
    executable.replace(destination)
