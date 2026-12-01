"""Rebuilds the sample packages in this folder from ../project (planted issues: ESQL, msgflow, policyxml, txt,
own jar, library jar, .NET DLL, copied-in jQuery):   python3 make_samples.py"""
import os, shutil, subprocess, sys, zipfile
here = os.path.dirname(os.path.abspath(__file__))
project = os.path.join(here, "..", "project")
tmp = os.path.join(here, "_tmp")
shutil.rmtree(tmp, ignore_errors=True)
shutil.copytree(project, os.path.join(tmp, "SelfTestApp"))
with zipfile.ZipFile(os.path.join(here, "selftest_package.zip"), "w", zipfile.ZIP_DEFLATED) as z:
    for root, _d, files in os.walk(os.path.join(tmp, "SelfTestApp")):
        for f in files:
            full = os.path.join(root, f)
            z.write(full, os.path.relpath(full, tmp))
subprocess.check_call([sys.executable, os.path.join(here, "mkrar5.py"), os.path.join(here, "selftest_package.rar"), tmp])
shutil.copy(os.path.join(project, "lib", "customer-jcn.jar"), os.path.join(here, "customer-jcn.jar"))
shutil.rmtree(tmp, ignore_errors=True)
print("written: selftest_package.zip, selftest_package.rar (RAR5, stored), customer-jcn.jar")
