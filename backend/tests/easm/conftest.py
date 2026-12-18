"""External ASM tests (ported from the standalone EASM server's own suite).

They run against a throw-away SQLite file (tests/conftest.py sets EASM_DB_PATH) and never reach the internet:
passive lookups (RDAP, BGP, InternetDB, crt.sh ...) are refused here, the same way a scan engine that is not
installed is reported as skipped. The refusal is installed for the whole run, not per test, because a scan a test
starts keeps running in its own thread after that test ends."""
from tests import easm_offline  # noqa: F401  (installs the refusal)
