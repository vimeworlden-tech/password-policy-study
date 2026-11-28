# How Well Do Simple Password Policies Block Common Passwords?

Code and data for a student research paper by Denys Khomiak (student ID 75670),
Architecture of Computers, Vistula University, Winter Semester 2026/2027.

## Contents

All files are in the repository root.

- `10k-most-common.txt` - SecLists list of the 10,000 most common passwords
- `100k-most-used-passwords-NCSC.txt` - UK NCSC list of 100,000 most used passwords
- `analyze.py` - the whole analysis (Python standard library only)
- `summary.json` - all numbers used in the paper
- `policy_pass_rates.csv` - Table 1 of the paper
- `per_password_10k.csv` - per-password measurements for the 10k list
- `fig1_policy_pass.svg`, `fig2_composition.svg`, `fig3_patterns.svg` - Figures 1-3

Both data files were downloaded on 28 November 2026 from
https://github.com/danielmiessler/SecLists (folder `Passwords/Common-Credentials`).
SHA-256 hashes:

```
10k-most-common.txt                 68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce
100k-most-used-passwords-NCSC.txt   c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0
```

The files contain passwords only, without user names or e-mail addresses.

## How to reproduce

Requires Python 3.8 or newer, no extra packages. Download the repository and run,
from the repository folder:

```
python analyze.py
```

The script prints the summary and rewrites the result files (`.json`, `.csv`, `.svg`)
in the same folder. There is no random sampling, so the numbers are the same on
every run.
