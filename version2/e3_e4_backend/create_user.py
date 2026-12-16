"""Create a login.  Usage:  python create_user.py <username> <email> "<Role name>" [database file]
Roles: System Admin | Security Analyst | NetOps Admin.  The password is asked for (not shown)."""
import getpass
import sys
from pathlib import Path

_backend_root = Path(__file__).resolve().parent
_workspace_root = _backend_root.parent
if str(_backend_root) not in sys.path:
    sys.path.insert(0, str(_backend_root))

from app.engines.e3_data_management import DataManagementService
from app.engines.e4_api_dashboard.security import hash_password

if len(sys.argv) < 4:
    sys.exit(__doc__)
username, email, role = sys.argv[1:4]
db = sys.argv[4] if len(sys.argv) > 4 else str(_workspace_root / "network_monitor.db")
pw = getpass.getpass("Password (min 8 characters): ")
if len(pw) < 8:
    sys.exit("Password too short.")
uid = DataManagementService(db).create_user(role, username, email, hash_password(pw))
print(f"Created {username} ({role}), user id {uid}")
