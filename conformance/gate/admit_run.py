#!/usr/bin/env python3
"""admit_run.py <full run>: the suite's admissions check (admit_write.write) over one COMPLETE full run's own report,
written to lead/admit-runs/<run>.txt instead of lead/admit.txt. No interim overlay. PDPP_GATE_LEAD names the lead folder."""
import os, sys, importlib.util
spec = importlib.util.spec_from_file_location('admit_write', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'admit_write.py'))
a = importlib.util.module_from_spec(spec); spec.loader.exec_module(a)
run = sys.argv[1]
a.OUT = os.path.join(a.LEAD, 'admit-runs', run + '.txt')
print(a.write(run, None, force=True))
