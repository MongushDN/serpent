import pathlib
import unittest
from collections import Counter

from serpent import SBOX, SBOX_INV, Serpent

HERE = pathlib.Path(__file__).resolve().parent
VECTORS = HERE / "vectors" / "serpent_nessie.txt"


def load_vectors() -> list[tuple[bytes, bytes, bytes]]:
    vectors = []
    for line in VECTORS.read_text().splitlines():
        fields = line.split()
        if line.startswith("#") or len(fields) != 3:
            continue
        key, plain, cipher = (bytes.fromhex(f) for f in fields)
        vectors.append((key, plain, cipher))
    return vectors


class TestSerpent(unittest.TestCase):
    def test_all_published_vectors(self) -> None:
        vectors = load_vectors()
        passed: Counter[int] = Counter()
        for key, plain, expected in vectors:
            s = Serpent(key)
            with self.subTest(key=key.hex(), plain=plain.hex()):
                self.assertEqual(s.encrypt(plain), expected)
                self.assertEqual(s.decrypt(expected), plain)
                passed[len(key) * 8] += 1
        self.assertEqual(len(vectors), 1043)
        self.assertEqual(passed, Counter({128: 258, 192: 327, 256: 458}))

    def test_inverse_sboxes_invert(self) -> None:
        for box, inv in zip(SBOX, SBOX_INV):
            self.assertEqual([inv[box[i]] for i in range(16)], list(range(16)))

    def test_key_and_block_lengths(self) -> None:
        for bad in (b"", bytes(33)):
            with self.assertRaises(ValueError):
                Serpent(bad)
        Serpent(b"\x00")  # a 1-byte key is legal: it is padded like any short key
        with self.assertRaises(ValueError):
            Serpent(bytes(16)).encrypt(bytes(15))


if __name__ == "__main__":
    unittest.main()