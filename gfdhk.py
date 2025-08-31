#!/usr/bin/env python3
"""
Password Strength Checker
- Scores 0–100
- Labels: Very Weak / Weak / Moderate / Strong / Very Strong
- Entropy estimate (bits) based on character set size
- Actionable feedback

Usage:
  python pwcheck.py
  # or import and call check_password_strength("P@ssw0rd!")
"""

import math
import re
from dataclasses import dataclass
from typing import List, Dict

# A small built-in list; expand with your own list if needed.
COMMON_PASSWORDS = {
    "password", "123456", "123456789", "qwerty", "abc123", "111111", "12345678",
    "password1", "iloveyou", "admin", "welcome", "monkey", "dragon", "sunshine",
    "princess", "football", "letmein", "login", "qwertyuiop", "1q2w3e4r", "000000",
}

# Common dictionary words to flag even inside longer passwords
COMMON_WORDS = {
    "password", "admin", "user", "login", "welcome", "dragon", "monkey", "qwerty",
    "iloveyou", "letmein", "football", "baseball", "summer", "winter", "spring",
    "autumn", "india", "bharat", "love", "school", "college", "mobile", "phone",
}

KEYBOARD_ROWS = ["qwertyuiop", "asdfghjkl", "zxcvbnm"]

@dataclass
class StrengthResult:
    score: int                 # 0–100
    rating: str                # Very Weak, Weak, Moderate, Strong, Very Strong
    entropy_bits: float
    details: Dict[str, int]    # component scores
    feedback: List[str]        # suggestions

def _class_pool_size(pw: str) -> int:
    pool = 0
    if any(c.islower() for c in pw): pool += 26
    if any(c.isupper() for c in pw): pool += 26
    if any(c.isdigit() for c in pw): pool += 10
    if any(not c.isalnum() for c in pw):  # symbols
        # Rough typical ASCII printable symbols count (excluding space)
        pool += 32
    return pool

def _entropy_bits(pw: str) -> float:
    if not pw:
        return 0.0
    pool = _class_pool_size(pw)
    if pool <= 1:
        return 0.0
    return len(pw) * math.log2(pool)

def _has_sequence(pw: str, length: int = 3) -> bool:
    """Detects simple ascending/descending sequences like abc, 123, cba, 987."""
    s = pw.lower()
    # alpha & digit sequences
    for i in range(len(s) - length + 1):
        chunk = s[i:i+length]
        if len(chunk) < length: continue
        # ascending
        if all(ord(chunk[j+1]) - ord(chunk[j]) == 1 for j in range(len(chunk)-1)):
            return True
        # descending
        if all(ord(chunk[j]) - ord(chunk[j+1]) == 1 for j in range(len(chunk)-1)):
            return True
    # keyboard row sequences
    for row in KEYBOARD_ROWS:
        for i in range(len(row) - length + 1):
            seg = row[i:i+length]
            if seg in s or seg[::-1] in s:
                return True
    return False

def _has_repeated_groups(pw: str, min_group_len: int = 2, repeats: int = 2) -> bool:
    """e.g., 'abab', 'xxxx', '1212'"""
    # repeated same char
    if re.search(r"(.)\1{" + str(repeats) + r",}", pw):
        return True
    # repeated groups like 'ab' * 2 or more
    for L in range(min_group_len, max(min_group_len+1, len(pw)//2 + 1)):
        pattern = r"(.{%d})\1{%d,}" % (L, repeats - 1)
        if re.search(pattern, pw):
            return True
    return False

def _normalize_leetspeak(s: str) -> str:
    table = str.maketrans({
        "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "@": "a", "$": "s"
    })
    return s.lower().translate(table)

def _contains_common_word(pw: str) -> bool:
    s = _normalize_leetspeak(pw)
    for w in COMMON_WORDS:
        if w in s or w in s[::-1]:
            return True
    return False

def _base_components(pw: str) -> Dict[str, int]:
    comps = {
        "length": 0,        # up to 40
        "variety": 0,       # up to 30
        "avoid_common": 0,  # up to 15
        "pattern_penalty": 0, # negative up to -25
        "bonus": 0,         # up to 15
    }

    # Length scoring
    L = len(pw)
    if L >= 20: comps["length"] = 40
    elif L >= 16: comps["length"] = 34
    elif L >= 12: comps["length"] = 28
    elif L >= 10: comps["length"] = 22
    elif L >= 8:  comps["length"] = 16
    elif L >= 6:  comps["length"] = 8
    else:         comps["length"] = 0

    # Variety: lower/upper/digit/symbol
    classes = sum([
        any(c.islower() for c in pw),
        any(c.isupper() for c in pw),
        any(c.isdigit() for c in pw),
        any(not c.isalnum() for c in pw)
    ])
    comps["variety"] = [0, 10, 18, 24, 30][classes]

    # Avoid common/dictionary-ish
    s = pw.lower()
    if s in COMMON_PASSWORDS or _contains_common_word(pw):
        comps["avoid_common"] = 0
    else:
        comps["avoid_common"] = 15

    # Pattern penalties
    penalty = 0
    if _has_sequence(pw, 3): penalty += 10
    if _has_repeated_groups(pw): penalty += 8
    if re.search(r"^\d{4,8}$", pw): penalty += 10  # looks like a year/pin
    if re.search(r"^(19|20)\d{2}$", pw): penalty += 10  # plain year
    comps["pattern_penalty"] = -min(penalty, 25)

    # Bonus for being both long (>=12) and having 3–4 classes
    if L >= 12 and classes >= 3:
        comps["bonus"] = 10
        if L >= 16 and classes == 4:
            comps["bonus"] = 15

    return comps

def _label(score: int) -> str:
    if score < 25:  return "Very Weak"
    if score < 50:  return "Weak"
    if score < 70:  return "Moderate"
    if score < 85:  return "Strong"
    return "Very Strong"

def check_password_strength(password: str) -> StrengthResult:
    comps = _base_components(password)
    raw = comps["length"] + comps["variety"] + comps["avoid_common"] + comps["pattern_penalty"] + comps["bonus"]
    score = max(0, min(100, raw))
    rating = _label(score)

    feedback = []

    # Suggestions (ordered by most impactful)
    if len(password) < 12:
        feedback.append("Use at least 12 characters; 16+ is better.")
    if not any(c.islower() for c in password): feedback.append("Add lowercase letters.")
    if not any(c.isupper() for c in password): feedback.append("Add uppercase letters.")
    if not any(c.isdigit() for c in password): feedback.append("Include digits.")
    if not any(not c.isalnum() for c in password): feedback.append("Include special characters (e.g., !?%#).")
    if password.lower() in COMMON_PASSWORDS:
        feedback.append("Avoid common passwords.")
    if _contains_common_word(password):
        feedback.append("Avoid dictionary words or obvious phrases (even with 1337 substitutions).")
    if _has_sequence(password, 3):
        feedback.append("Avoid sequences like abc/123 or keyboard runs.")
    if _has_repeated_groups(password):
        feedback.append("Avoid repeated patterns like 'aa', 'abab', or '1212'.")
    if re.search(r"^\d{4,8}$", password) or re.search(r"^(19|20)\d{2}$", password):
        feedback.append("Avoid pure numbers or years as passwords.")
    if not feedback:
        feedback.append("Looks good. Still, never reuse this password elsewhere.")

    entropy = round(_entropy_bits(password), 2)

    return StrengthResult(
        score=score,
        rating=rating,
        entropy_bits=entropy,
        details=comps,
        feedback=feedback
    )

# --------- CLI (optional) ----------
def _cli():
    import getpass
    print("Password Strength Checker")
    print("- Input is hidden; press Enter to evaluate.")
    pw = getpass.getpass("Password: ")
    res = check_password_strength(pw)
    print("\nRESULT")
    print(f" Score:   {res.score}/100  ({res.rating})")
    print(f" Entropy: {res.entropy_bits} bits (approx)")
    print(" Breakdown:")
    for k, v in res.details.items():
        print(f"  - {k}: {v:+d}")
    print(" Feedback:")
    for tip in res.feedback:
        print(f"  • {tip}")

if __name__ == "__main__":
    _cli()
