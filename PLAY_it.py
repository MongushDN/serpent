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

section("2. NESSIE 128-бит (encrypt + decrypt)")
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
RESULTS.append(("NESSIE encrypt", ok_enc))
RESULTS.append(("NESSIE decrypt", ok_dec))

section("3. Круговой тест: encrypt -> decrypt == original")
key   = bytes(range(32))
plain = b"Serpent: 128-bit"
cipher = Serpent(key)
enc  = cipher.encrypt(plain)
back = cipher.decrypt(enc)
print(f"  key        = {key.hex()}")
print(f"  plaintext  = {plain.hex()}")
print(f"  ciphertext = {enc.hex()}")
ok = back == plain
print(f"  roundtrip: {'OK' if ok else 'FAIL'}")
RESULTS.append(("roundtrip", ok))

section("4. AES submission vector (256-бит ключ = 0)")
out = Serpent(bytes(32)).encrypt(bytes(16))[::-1]
expected = bytes.fromhex("8910494504181950f98dd998a82b6749")
ok = out == expected
print(f"  ciphertext = {out.hex()}")
print(f"  expected   = {expected.hex()}")
print(f"  match:     {'OK' if ok else 'FAIL'}")
RESULTS.append(("AES submission vector", ok))

section("5. tests/ через unittest")
run([PY, "-m", "unittest", "discover", "-s", "tests", "-v"], "unittest")

section("ИТОГ")
for name, ok in RESULTS:
    print(f"  {'DONE' if ok else 'ERROR'}  {name}")
fails = [n for n, ok in RESULTS if not ok]
print()
if fails:
    print(f"ПРОВАЛЕНО: {len(fails)} ({', '.join(fails)})")
    sys.exit(1)
print("ВСЁ ЗЕЛЁНОЕ — реализация соответствует спецификации.")