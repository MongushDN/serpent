from __future__ import annotations

import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
PY = sys.executable
RESULTS: list[tuple[str, bool]] = []


def section(title: str) -> None:
    print()
    print("=" * 72)
    print(f"  {title}")
    print("=" * 72)


def run(cmd: list[str], label: str) -> int:
    print(f"$ {' '.join(cmd)}")
    print("-" * 72)
    rc = subprocess.run(cmd, cwd=HERE, text=True).returncode
    print("-" * 72)
    print(f"exit code: {rc}")
    RESULTS.append((label, rc == 0))
    return rc


section("1. Импорт модуля serpent")
try:
    sys.path.insert(0, str(HERE))
    from serpent import Serpent, SBOX, SBOX_INV
    print("OK: Serpent, SBOX, SBOX_INV импортированы")
    print(f"  S-box'ов:          {len(SBOX)}")
    print(f"  inverse S-box'ов:  {len(SBOX_INV)}")
    RESULTS.append(("импорт", True))
except Exception as e:
    print(f"FAIL: {e}")
    RESULTS.append(("импорт", False))
    sys.exit(1)

section("2. Ручной тест: NESSIE 128-бит")
key      = bytes.fromhex("80000000000000000000000000000000")
pt       = bytes(16)
expected = bytes.fromhex("264e5481eff42a4606abda06c0bfda3d")
c    = Serpent(key).encrypt(pt)
back = Serpent(key).decrypt(c)
print(f"  key      = {key.hex()}")
print(f"  plain    = {pt.hex()}")
print(f"  cipher   = {c.hex()}")
print(f"  expected = {expected.hex()}")
ok_enc = c == expected
ok_dec = back == pt
print(f"  encrypt: {'OK' if ok_enc else 'FAIL'}")
print(f"  decrypt: {'OK' if ok_dec else 'FAIL'}")
RESULTS.append(("ручной вектор encrypt", ok_enc))
RESULTS.append(("ручной вектор decrypt", ok_dec))

section("3. serpent_demo.py")
run([PY, "serpent_demo.py"], "demo")

section("4. tests/ через unittest")
run([PY, "-m", "unittest", "discover", "-s", "tests", "-v"], "unittest")

section("5. Бенчмарк (1 MiB, медиана 5 прогонов)")
run([PY, "bench/serpent_speed.py", "1"], "bench")

section("ИТОГ")
for name, ok in RESULTS:
    print(f"  {'DONE' if ok else 'ERROR'}  {name}")
fails = [n for n, ok in RESULTS if not ok]
print()
if fails:
    print(f"ПРОВАЛЕНО: {len(fails)} ({', '.join(fails)})")
    sys.exit(1)
print("ВСЁ ЗЕЛЁНОЕ — реализация соответствует спецификации.")