Sample packages to try the scanner on (all contain planted issues):

  selftest_package.zip   same content as ../project, zipped
  selftest_package.rar   same, as a RAR5 archive (files stored, not compressed)
  customer-jcn.jar       an own-code jar (decompiled + SpotBugs bytecode scan)

Run from the scanner folder:

  python3 main.py scan installer/selftest/samples/selftest_package.zip --no-ai
  python3 main.py scan installer/selftest/samples/selftest_package.rar --no-ai
  python3 main.py scan installer/selftest/samples/customer-jcn.jar     --no-ai
  python3 main.py scan installer/selftest/project                      --no-ai   (a folder with a .dll in it)

Expected: status COMPLETED, ~50-60 code problems, a vulnerable jar library, the copied-in jQuery 1.12.4 CVEs,
and findings inside bin/CustomerService.dll!/... (the .NET DLL decompiled to C#). Read SUMMARY.txt in the
report folder first. mkrar5.py writes the RAR file (needed only because no RAR tool is installed).
