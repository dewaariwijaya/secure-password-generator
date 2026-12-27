#!/usr/bin/env python3
"""Secure password and passphrase generator (local only, stdlib only).

Generates passwords and passphrases with Python's `secrets` module, which
draws from the operating system's cryptographically secure random source
(CSPRNG). Nothing is sent over the network, nothing is stored, and there is
no seed option: every run produces fresh, unpredictable output.

Each result comes with an entropy estimate in bits, so you can see what a
given length / character set / word count actually buys you, plus rough
crack-time estimates under three attacker models.

Authorised use only: generate credentials for accounts you own. Store them
in a password manager, never reuse a password across sites, and do not use
any password printed in documentation or examples.
"""

import argparse
import json
import math
import secrets
import string
import sys

# ---------------------------------------------------------------------------
# Character classes
# ---------------------------------------------------------------------------

LOWER = string.ascii_lowercase
UPPER = string.ascii_uppercase
DIGITS = string.digits
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.<>?/~"
AMBIGUOUS = set("Il1O0|`'\"")

# ---------------------------------------------------------------------------
# Passphrase word list (334 short, common, easy-to-type words,
# about 8.4 bits of entropy per word)
# ---------------------------------------------------------------------------

WORDS = """apple river stone cloud tiger ocean mountain forest silver golden
copper iron velvet harbor meadow desert island valley canyon glacier volcano
thunder lightning rainbow sunset sunrise winter summer autumn spring breeze
storm wave tide shore cliff cave lake pond stream waterfall bridge castle
tower garden market temple museum library school office kitchen bedroom window
door mirror candle lantern basket bottle hammer needle thread button pocket
wallet jacket helmet glove boot scarf umbrella bicycle train airplane boat
ship truck tractor rocket planet comet star moon sun earth mars venus
jupiter saturn galaxy nebula orbit eclipse meteor asteroid cosmos horizon
falcon eagle owl wolf bear fox deer rabbit turtle dolphin whale shark
octopus penguin panda koala zebra giraffe elephant lion leopard cheetah horse
donkey camel monkey gorilla kangaroo platypus hedgehog otter beaver raccoon
squirrel mouse hamster parrot peacock flamingo ostrich kiwi salmon trout
bass pike perch carp eel crab lobster shrimp oyster pearl coral shell
anchor sail compass map treasure key lock chain wheel gear lever pulley
crane drill saw wrench pliers screw nail bolt hinge spring magnet battery
circuit motor engine piston turbine propeller rudder keel mast deck cabin
cargo marina beacon lighthouse pier dock ferry barge canal latch dam
mill barn silo fence gate path road trail tunnel viaduct plaza avenue
boulevard alley courtyard fountain statue arch dome pillar marble granite
basalt quartz crystal diamond ruby emerald sapphire topaz opal jasper onyx
amber jade ivory ebony cedar oak pine maple birch willow bamboo reed
fern moss lichen mushroom acorn chestnut walnut almond hazel pecan cashew
peanut sesame barley wheat oat rye corn rice millet sorghum quinoa lentil
chickpea soybean kidney pinto navy black bean pea carrot potato onion
garlic ginger pepper tomato cucumber lettuce spinach kale cabbage broccoli
cauliflower zucchini eggplant pumpkin squash melon grape peach pear plum
cherry berry lemon lime orange mango papaya banana tamarind fig date olive
avocado coconut pineapple strawberry blueberry raspberry blackberry cranberry
apricot nectarine tangerine grapefruit pomegranate persimmon quince guava
lychee rambutan durian jackfruit breadfruit plantain cassava yam taro
""".split()

# Deduplicate defensively while preserving order (entropy uses the real size).
WORDS = list(dict.fromkeys(WORDS))


# ---------------------------------------------------------------------------
# Entropy helpers
# ---------------------------------------------------------------------------

def rating(bits):
    if bits < 50:
        return "Weak"
    if bits < 70:
        return "Fair"
    if bits < 90:
        return "Strong"
    if bits < 110:
        return "Very strong"
    return "Excellent"


def humanize_seconds(seconds):
    if seconds < 1:
        return "under a second"
    if seconds > 1e11 * 365.25 * 24 * 3600:
        return "far longer than the age of the universe"
    units = [
        ("century", "centuries", 100 * 365.25 * 24 * 3600),
        ("year", "years", 365.25 * 24 * 3600),
        ("day", "days", 24 * 3600),
        ("hour", "hours", 3600),
        ("minute", "minutes", 60),
        ("second", "seconds", 1),
    ]
    for singular, plural, size in units:
        if seconds >= size:
            value = seconds / size
            if value >= 1e6:
                return f"{value:.2e} {plural}"
            rounded = round(value)
            if rounded == 1:
                return f"about 1 {singular}"
            return f"about {rounded:,} {plural}"
    return "under a second"


def crack_times(bits):
    """Average-case time to guess, under three attacker models.

    Average guesses needed is half the search space: 2^(bits-1).
    Rates are illustrative orders of magnitude, not benchmarks.
    """
    avg_guesses = 2.0 ** (bits - 1) if bits >= 1 else 1.0
    models = [
        ("Online, rate-limited (100 guesses/sec)", 100),
        ("Offline, slow password hash (10,000 guesses/sec)", 10_000),
        ("Offline, fast hash on GPUs (10 billion guesses/sec)", 10_000_000_000),
    ]
    return [
        {"model": name, "guesses_per_second": rate,
         "average_time": humanize_seconds(avg_guesses / rate)}
        for name, rate in models
    ]


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------

def build_classes(args):
    classes = []
    if not args.no_lower:
        classes.append(("lowercase", LOWER))
    if not args.no_upper:
        classes.append(("uppercase", UPPER))
    if not args.no_digits:
        classes.append(("digits", DIGITS))
    if not args.no_symbols:
        classes.append(("symbols", SYMBOLS))
    if args.exclude_ambiguous:
        classes = [
            (name, "".join(c for c in chars if c not in AMBIGUOUS))
            for name, chars in classes
        ]
    return [(name, chars) for name, chars in classes if chars]


def generate_password(length, classes):
    pool = "".join(chars for _, chars in classes)
    # Guarantee at least one character from each enabled class, fill the
    # rest from the full pool, then shuffle with the CSPRNG so the
    # guaranteed characters are not in predictable positions.
    chars = [secrets.choice(chars) for _, chars in classes]
    chars += [secrets.choice(pool) for _ in range(length - len(chars))]
    # Fisher-Yates shuffle driven by secrets (random.shuffle uses the
    # Mersenne Twister and must never be used for credentials).
    for i in range(len(chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        chars[i], chars[j] = chars[j], chars[i]
    return "".join(chars)


def generate_passphrase(word_count, separator, capitalize, add_digit):
    words = [secrets.choice(WORDS) for _ in range(word_count)]
    if capitalize:
        words = [w.capitalize() for w in words]
    phrase = separator.join(words)
    extra_bits = 0.0
    if add_digit:
        phrase += separator + str(secrets.randbelow(10))
        extra_bits += math.log2(10)
    bits = word_count * math.log2(len(WORDS)) + extra_bits
    return phrase, bits


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------

def describe(kind, value, bits, extra):
    result = {
        "type": kind,
        "value": value,
        "entropy_bits": round(bits, 1),
        "rating": rating(bits),
        "crack_times": crack_times(bits),
    }
    result.update(extra)
    return result


def print_result(result, show_crack_times=True):
    print(f"  {result['value']}")
    print(f"    entropy: ~{result['entropy_bits']:.1f} bits ({result['rating']})")
    if show_crack_times:
        for entry in result["crack_times"]:
            print(f"    {entry['model']}: {entry['average_time']}")


def sample_table():
    """Deterministic entropy comparison (no generated secrets)."""
    pool = len(LOWER + UPPER + DIGITS + SYMBOLS)
    rows = [
        ("Password, 8 chars, lowercase only", 8 * math.log2(26)),
        (f"Password, 12 chars, all classes (pool {pool})",
         12 * math.log2(pool)),
        (f"Password, 16 chars, all classes (pool {pool})",
         16 * math.log2(pool)),
        (f"Password, 20 chars, all classes (pool {pool})",
         20 * math.log2(pool)),
        (f"Passphrase, 5 words ({len(WORDS)}-word list)",
         5 * math.log2(len(WORDS))),
        (f"Passphrase, 6 words ({len(WORDS)}-word list)",
         6 * math.log2(len(WORDS))),
        (f"Passphrase, 9 words ({len(WORDS)}-word list, default)",
         9 * math.log2(len(WORDS))),
        (f"Passphrase, 10 words ({len(WORDS)}-word list)",
         10 * math.log2(len(WORDS))),
    ]
    print("Entropy comparison (deterministic sample, no secrets generated):")
    print()
    for label, bits in rows:
        print(f"  {label:<46} ~{bits:6.1f} bits  {rating(bits)}")
    print()
    print("Rules of thumb:")
    print("  - Under 50 bits: crackable offline. Do not use.")
    print("  - 70+ bits: solid for ordinary accounts with a slow hash.")
    print("  - 90+ bits: strong even against fast-hash GPU attacks.")
    print("  - Length beats complexity: each extra character or word")
    print("    multiplies the search space.")
    print("  - This tool's word list is small (~8.4 bits/word), so the")
    print("    passphrase default is 9 words; 5-6 words is not enough")
    print("    on its own for an important account.")
    print()
    print("Generate your own (never use a password from documentation):")
    print("  python3 secure_password_generator.py")
    print("  python3 secure_password_generator.py --passphrase")
    return rows


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Generate secure passwords/passphrases locally with a "
                    "CSPRNG (secrets module). Nothing leaves your machine.")
    parser.add_argument("--length", type=int, default=20,
                        help="password length (default 20, min 8, max 256)")
    parser.add_argument("--count", type=int, default=1,
                        help="how many to generate (default 1, max 100)")
    parser.add_argument("--no-lower", action="store_true",
                        help="exclude lowercase letters")
    parser.add_argument("--no-upper", action="store_true",
                        help="exclude uppercase letters")
    parser.add_argument("--no-digits", action="store_true",
                        help="exclude digits")
    parser.add_argument("--no-symbols", action="store_true",
                        help="exclude symbols")
    parser.add_argument("--exclude-ambiguous", action="store_true",
                        help="exclude look-alike characters (I, l, 1, O, 0, ...)")
    parser.add_argument("--passphrase", action="store_true",
                        help="generate a passphrase from the built-in word list")
    parser.add_argument("--words", type=int, default=9,
                        help="words per passphrase (default 9, min 3, max 20; "
                             "the built-in list gives ~8.4 bits/word, so "
                             "8 words is about 67 bits)")
    parser.add_argument("--separator", default="-",
                        help="word separator for passphrases (default '-')")
    parser.add_argument("--capitalize", action="store_true",
                        help="capitalize each passphrase word")
    parser.add_argument("--add-digit", action="store_true",
                        help="append a random digit to the passphrase")
    parser.add_argument("--sample", action="store_true",
                        help="print a deterministic entropy comparison table")
    parser.add_argument("--json", action="store_true",
                        help="output JSON instead of text")
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(argv)

    if args.sample:
        if args.json:
            rows = [
                {"configuration": label, "entropy_bits": round(bits, 1),
                 "rating": rating(bits)}
                for label, bits in [
                    ("password-8-lowercase", 8 * math.log2(26)),
                    ("password-12-all-classes", 12 * math.log2(len(LOWER + UPPER + DIGITS + SYMBOLS))),
                    ("password-16-all-classes", 16 * math.log2(len(LOWER + UPPER + DIGITS + SYMBOLS))),
                    ("password-20-all-classes", 20 * math.log2(len(LOWER + UPPER + DIGITS + SYMBOLS))),
                    ("passphrase-5-words", 5 * math.log2(len(WORDS))),
                    ("passphrase-6-words", 6 * math.log2(len(WORDS))),
                    ("passphrase-9-words", 9 * math.log2(len(WORDS))),
                    ("passphrase-10-words", 10 * math.log2(len(WORDS))),
                ]
            ]
            print(json.dumps({"sample": rows,
                              "word_list_size": len(WORDS)}, indent=2))
        else:
            sample_table()
        return 0

    if not 1 <= args.count <= 100:
        print("error: --count must be between 1 and 100", file=sys.stderr)
        return 2

    results = []

    if args.passphrase:
        if not 3 <= args.words <= 20:
            print("error: --words must be between 3 and 20", file=sys.stderr)
            return 2
        if len(args.separator) > 3:
            print("error: --separator must be at most 3 characters",
                  file=sys.stderr)
            return 2
        for _ in range(args.count):
            phrase, bits = generate_passphrase(
                args.words, args.separator, args.capitalize, args.add_digit)
            results.append(describe("passphrase", phrase, bits, {
                "words": args.words,
                "word_list_size": len(WORDS),
            }))
    else:
        if not 8 <= args.length <= 256:
            print("error: --length must be between 8 and 256 "
                  "(shorter passwords are not offered on purpose)",
                  file=sys.stderr)
            return 2
        classes = build_classes(args)
        if not classes:
            print("error: at least one character class must be enabled",
                  file=sys.stderr)
            return 2
        if args.length < len(classes):
            print("error: --length is shorter than the number of enabled "
                  "character classes", file=sys.stderr)
            return 2
        pool_size = sum(len(chars) for _, chars in classes)
        # Approximate: the at-least-one-per-class guarantee trims the space
        # very slightly, so this is a small overestimate, noted as "~".
        bits = args.length * math.log2(pool_size)
        for _ in range(args.count):
            password = generate_password(args.length, classes)
            results.append(describe("password", password, bits, {
                "length": args.length,
                "pool_size": pool_size,
                "classes": [name for name, _ in classes],
            }))

    if args.json:
        print(json.dumps({"results": results}, indent=2))
    else:
        kind = "passphrase" if args.passphrase else "password"
        noun = kind if args.count == 1 else kind + "s"
        print(f"Generated {args.count} {noun} locally with a CSPRNG "
              f"(secrets module). Store in a password manager; "
              f"never reuse across sites.")
        print()
        for result in results:
            print_result(result, show_crack_times=(args.count == 1))
            print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
