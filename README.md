Usage:  refdump.exe <PID> [output_file]
 *           (output_file defaults to dump.bin)
 *
 *   Build (Visual Studio Developer Command Prompt):
 *           cl /O2 /W4 refdump.c /link dbghelp.lib
 *   or add refdump.c to a console project and add dbghelp.lib to Linker > Input.
