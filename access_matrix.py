"""
Access Matrix Generator Module
Independent Work 1: Implementation of a Discretionary
Information Security Policy Model
Variant 1: 5 subjects (users), 5 objects.

The access matrix has one row per subject and one column per object.
Each cell is a 3-bit number (0..7):
    bit 1 (weight 1) - Delegate Rights
    bit 2 (weight 2) - Write Access
    bit 3 (weight 4) - Read Access
0 = Full Denial, 7 = Full Access.

Run this file to create a new random matrix and save it to access_matrix.json:
    python access_matrix.py
Show the saved matrix (for example, after rights were delegated):
    python access_matrix.py show
"""

import json
import random
import sys
from pathlib import Path

# Subjects (login identifiers). The first one is the system administrator.
SUBJECTS = ["Administrator", "Seitkali", "Nurlanova", "Bekov", "Omarova"]
ADMIN = "Administrator"

# Objects of the computer system.
OBJECTS = ["Report.docx", "Database.db", "CD-RW", "Flash_Drive", "Printer"]

# Bit numbers n (as in the guideline) for each type of access.
DELEGATE = 1
WRITE = 2
READ = 3

FULL_DENIAL = 0
FULL_ACCESS = 7

MATRIX_FILE = Path(__file__).with_name("access_matrix.json")


def has_right(value, n):
    """Return True if bit n (1, 2 or 3) of a cell value equals 1.

    Method from the guideline: integer-divide the value by 2^(n-1);
    an odd quotient means the bit is 1 (permitted), an even one means 0 (denied).
    """
    return (value // 2 ** (n - 1)) % 2 == 1


def add_right(value, n):
    """Return the cell value with bit n set to 1 (used when rights are delegated)."""
    if has_right(value, n):
        return value
    return value + 2 ** (n - 1)


def describe(value, short=True):
    """Turn a cell value into text, e.g. 6 -> 'Read, Write'."""
    if value == FULL_ACCESS:
        return "Full Access"
    if value == FULL_DENIAL:
        return "Deny" if short else "Full Denial"
    rights = []
    if has_right(value, READ):
        rights.append("Read")
    if has_right(value, WRITE):
        rights.append("Write")
    if has_right(value, DELEGATE):
        rights.append("Delegate Rights")
    return ", ".join(rights)


def generate_matrix(seed=None):
    """Create the M x N matrix.

    The administrator gets Full Access to every object;
    other users get random values from 0 to 7.
    """
    rng = random.Random(seed)
    matrix = []
    for subject in SUBJECTS:
        if subject == ADMIN:
            row = [FULL_ACCESS] * len(OBJECTS)
        else:
            row = [rng.randint(0, 7) for _ in OBJECTS]
        matrix.append(row)
    return matrix


def save_matrix(matrix, path=MATRIX_FILE):
    data = {"subjects": SUBJECTS, "objects": OBJECTS, "matrix": matrix}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def load_matrix(path=MATRIX_FILE):
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if data["subjects"] != SUBJECTS or data["objects"] != OBJECTS:
        raise ValueError("Matrix file does not match the subjects and objects.")
    return data["matrix"]


def print_matrix(matrix):
    """Print the matrix with decimal codes and access names."""
    rows = [[f"{v} ({describe(v, short=False)})" for v in row] for row in matrix]
    first = max(len("Subject / Object"), *(len(s) for s in SUBJECTS)) + 2
    widths = []
    for j, obj in enumerate(OBJECTS):
        widths.append(max(len(obj), *(len(r[j]) for r in rows)) + 2)
    header = "".join(obj.ljust(w) for obj, w in zip(OBJECTS, widths))
    print("Subject / Object".ljust(first) + header)
    for subject, cells in zip(SUBJECTS, rows):
        line = "".join(c.ljust(w) for c, w in zip(cells, widths))
        print(subject.ljust(first) + line)


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "show":
        print("Current access matrix from", MATRIX_FILE.name)
        print_matrix(load_matrix())
    else:
        access_matrix = generate_matrix()
        save_matrix(access_matrix)
        print("New access matrix generated and saved to", MATRIX_FILE.name)
        print_matrix(access_matrix)
