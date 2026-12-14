# Independent Work 1 — Discretionary Access Control (DAC) Model

Variant 1: 5 subjects (users), 5 objects. Python 3, no extra packages.

## Files

- `access_matrix.py` — access matrix generator module: creates a random 5 x 5 matrix
  (the administrator gets Full Access to every object) and saves it to `access_matrix.json`.
- `dac_session.py` — interactive DAC session module: user identification, permission
  summary, commands `read`, `write`, `grant`, `quit`.
- `access_matrix.json` — the matrix used in the report (it changes when rights are granted).

## Run

```
python access_matrix.py         # generate a new random matrix
python access_matrix.py show    # print the saved matrix
python dac_session.py           # start user sessions
```

Users: `Administrator`, `Seitkali`, `Nurlanova`, `Bekov`, `Omarova`.
Objects can be chosen by number (1–5). Type `exit` at the `User:` prompt to stop the program.

Cell encoding (3 bits): 4 = Read, 2 = Write, 1 = Delegate Rights; 0 = Full Denial, 7 = Full Access.
