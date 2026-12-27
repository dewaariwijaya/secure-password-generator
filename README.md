# secure-password-generator

Generate secure passwords and passphrases **locally**, with an honest
entropy readout in bits — Python 3 standard library only, no installs, no
network requests, nothing stored.

Randomness comes from Python's `secrets` module, which draws from the
operating system's cryptographically secure random source (CSPRNG). There is
deliberately **no seed option**: every run is fresh and unpredictable, and
the shuffle that positions the guaranteed characters is also CSPRNG-driven
(the ordinary `random` module is never used for credentials).

## Usage

```bash
# One 20-character password (default), all character classes
python3 secure_password_generator.py

# 16 characters, no look-alike characters (I, l, 1, O, 0, ...)
python3 secure_password_generator.py --length 16 --exclude-ambiguous

# Five passwords at once
python3 secure_password_generator.py --count 5

# A passphrase (default 9 words, see the entropy note below)
python3 secure_password_generator.py --passphrase

# Passphrase with capitals and a trailing digit
python3 secure_password_generator.py --passphrase --capitalize --add-digit

# Deterministic entropy comparison table (generates no secrets)
python3 secure_password_generator.py --sample

# Machine-readable output
python3 secure_password_generator.py --json
```

Passwords guarantee at least one character from each enabled class
(lowercase, uppercase, digits, symbols — each can be switched off with
`--no-lower`, `--no-upper`, `--no-digits`, `--no-symbols`). Lengths under 8
are refused on purpose.

## Example

`--sample` output (deterministic — your generated passwords will differ
every run, and you must never use a password printed in documentation):

```
Entropy comparison (deterministic sample, no secrets generated):

  Password, 8 chars, lowercase only              ~  37.6 bits  Weak
  Password, 12 chars, all classes (pool 89)      ~  77.7 bits  Strong
  Password, 16 chars, all classes (pool 89)      ~ 103.6 bits  Very strong
  Password, 20 chars, all classes (pool 89)      ~ 129.5 bits  Excellent
  Passphrase, 5 words (334-word list)            ~  41.9 bits  Weak
  Passphrase, 6 words (334-word list)            ~  50.3 bits  Fair
  Passphrase, 9 words (334-word list, default)   ~  75.5 bits  Strong
  Passphrase, 10 words (334-word list)           ~  83.8 bits  Strong

Rules of thumb:
  - Under 50 bits: crackable offline. Do not use.
  - 70+ bits: solid for ordinary accounts with a slow hash.
  - 90+ bits: strong even against fast-hash GPU attacks.
  - Length beats complexity: each extra character or word
    multiplies the search space.
  - This tool's word list is small (~8.4 bits/word), so the
    passphrase default is 9 words; 5-6 words is not enough
    on its own for an important account.

Generate your own (never use a password from documentation):
  python3 secure_password_generator.py
  python3 secure_password_generator.py --passphrase
```

A generated result also shows rough average crack times under three
attacker models (online rate-limited, offline slow hash, offline fast hash
on GPUs). Those rates are illustrative orders of magnitude, not benchmarks.

## How the entropy number is computed

- **Password:** `length × log2(pool size)`. The at-least-one-per-class
  guarantee trims the space very slightly, so the printed figure is a small
  overestimate — that is why it is shown with a `~`.
- **Passphrase:** `words × log2(334)` ≈ 8.4 bits per word, plus
  `log2(10)` ≈ 3.3 bits if `--add-digit` is used. Capitalizing words adds
  **no** entropy (it is deterministic), so it adds nothing to the figure.
- The built-in word list is intentionally small and readable, which is why
  the default is 9 words. Larger lists (for example the EFF's 7,776-word
  list, ~12.9 bits/word) need fewer words for the same strength.

## Authorised use only

Generate credentials only for accounts you own. Store them in a password
manager, never reuse a password across sites, turn on two-factor
authentication where available, and never use any password or passphrase
shown in this README or in example output.

## License

MIT — see [LICENSE](LICENSE).
