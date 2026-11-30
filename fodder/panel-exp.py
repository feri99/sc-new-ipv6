#!/usr/bin/env python3
"""Reaper harian: hapus akun xray + ssh yang sudah kadaluarsa."""
import datetime, json, os, subprocess, sys
sys.path.insert(0, "/usr/local/bin")
import importlib.util
spec = importlib.util.spec_from_file_location("panel6", "/usr/local/bin/panel6.py")
m = importlib.util.module_from_spec(spec)
sys.argv = ["panel6"]
spec.loader.exec_module(m)

today = datetime.date.today().isoformat()
db = m.db_load()
changed = False
for proto in list(db.keys()):
    keep = []
    for a in db[proto]:
        if a["exp"] < today:
            m.delete_txt(proto, a["user"])
            print("hapus xray kadaluarsa:", proto, a["user"], a["exp"])
            changed = True
        else:
            keep.append(a)
    db[proto] = keep
if changed:
    m.xray_apply(db)
    m.db_save(db)
for u in m.ssh_users():
    if u["exp"] != "-" and u["exp"] < today:
        subprocess.run(f"pkill -u {u['user']} 2>/dev/null; userdel -r {u['user']} 2>/dev/null", shell=True)
        m.delete_txt("ssh", u["user"])
        print("hapus ssh kadaluarsa:", u["user"], u["exp"])
print("reaper selesai")
