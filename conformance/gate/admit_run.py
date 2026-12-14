#!/usr/bin/env python3
"""admit_run.py <full run>: the suite's admissions check (admit_write.write) over one COMPLETE full run's own report,
written to lead/admit-runs/<run>.txt instead of lead/admit.txt. No interim overlay."""
import sys, importlib.util
spec = importlib.util.spec_from_file_location('admit_write', '/home/tnunamak/.tmp/endgame/admit/admit_write.py')
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
run = sys.argv[1]
a.OUT = '/home/tnunamak/.local/state/pdpp-conformance/lead/admit-runs/' + run + '.txt'
print(a.write(run, None, force=True))
