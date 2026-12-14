#!/usr/bin/env python3
"""admit_run.py RUN OUT: the suite's admissions check (admit_write.write) over one COMPLETE full run's own report, written to
the absolute file OUT. Exit 0 only when the tally was written; a refusal or a failed check prints its reason and exits 1."""
import os, sys, importlib.util
spec = importlib.util.spec_from_file_location('admit_write', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'admit_write.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
if len(sys.argv) != 3:
    print('usage: admit_run.py RUN OUT', file=sys.stderr)
    sys.exit(2)
msg = a.write(sys.argv[1], sys.argv[2])
print(msg)
sys.exit(0 if msg.startswith('admit: wrote ') else 1)
