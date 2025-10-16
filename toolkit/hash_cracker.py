#!/usr/bin/env python3
"""
toolkit/hash_cracker.py

Simple, practical password hash cracker (dictionary attack) supporting:
- MD5, SHA1, SHA256 (via hashlib)
- bcrypt (via bcrypt lib)

Features:
- Auto-detect hash type by format/length when possible
- Support for optional salt prepended/appended to candidate passwords
- Multiprocess dictionary cracking (use multiple CPU cores)
- JSON output of results
- Ethical usage warning: only use on hashes you own or are authorized to test
"""

from __future__ import annotations
import argparse
import hashlib
import json
import os
import sys
from typing import Optional, Tuple, List, Dict
from multiprocessing import Pool, cpu_count

# bcrypt is optional (install with pip if you need it)
try:
    import bcrypt  # type: ignore
    HAS_BCRYPT = True
except Exception:
    HAS_BCRYPT = False

# ------------- helpers -------------
def detect_hash_type(hash_str: str) -> str:
    """
    Naive detection by format/length.
    Returns: 'md5', 'sha1', 'sha256', 'bcrypt', or 'unknown'
    """
    s = hash_str.strip()
    if s.startswith("$2a$") or s.startswith("$2b$") or s.startswith("$2y$"):
        return "bcrypt"
    hexchars = all(c in "0123456789abcdefABCDEF" for c in s)
    if hexchars:
        l = len(s)
        if l == 32:
            return "md5"
        if l == 40:
            return "sha1"
        if l == 64:
            return "sha256"
    return "unknown"

def hash_candidate(candidate: str, algo: str, salt: Optional[str] = None, salt_position: str = "prepend") -> str:
    """
    Compute the digest string for candidate using requested algo.
    salt_position: 'prepend' or 'append' or 'none'
    Returns lowercase hex for hashlib algos. For bcrypt, return bcrypt hash (not used for comparison).
    """
    if salt is None or salt == "":
        data = candidate.encode("utf-8")
    else:
        if salt_position == "prepend":
            data = (salt + candidate).encode("utf-8")
        elif salt_position == "append":
            data = (candidate + salt).encode("utf-8")
        else:
            data = candidate.encode("utf-8")

    if algo == "md5":
        return hashlib.md5(data).hexdigest()
    if algo == "sha1":
        return hashlib.sha1(data).hexdigest()
    if algo == "sha256":
        return hashlib.sha256(data).hexdigest()
    raise ValueError("Unsupported algo for hashlib: " + algo)

def check_bcrypt(candidate: str, bcrypt_hash: str) -> bool:
    """Check candidate against bcrypt hash (requires bcrypt installed)."""
    if not HAS_BCRYPT:
        raise RuntimeError("bcrypt library not installed. pip install bcrypt")
    try:
        return bcrypt.checkpw(candidate.encode("utf-8"), bcrypt_hash.encode("utf-8"))
    except Exception:
        return False

# Worker for multiprocessing
def _worker_check(args: Tuple[str, str, str, Optional[str], str]) -> Optional[Tuple[str, str]]:
    """
    args = (candidate, target_hash, algo, salt, salt_position)
    Returns (candidate, hashed) if match else None
    """
    candidate, target_hash, algo, salt, salt_position = args
    try:
        if algo == "bcrypt":
            if not HAS_BCRYPT:
                return None
            if check_bcrypt(candidate, target_hash):
                return (candidate, "<bcrypt-match>")
            return None
        else:
            hashed = hash_candidate(candidate, algo, salt, salt_position)
            if hashed.lower() == target_hash.lower():
                return (candidate, hashed)
            return None
    except Exception:
        return None

# ------------- main cracker function -------------
def crack_hash(target_hash: str,
               wordlist_path: str,
               algo: Optional[str] = None,
               salt: Optional[str] = None,
               salt_position: str = "prepend",
               processes: Optional[int] = None,
               stop_on_first: bool = True,
               show_progress: bool = True) -> Dict:
    """
    Attempt to crack the target_hash using words from the wordlist.
    Returns a dictionary with results.
    """
    if not algo:
        algo = detect_hash_type(target_hash)
    if algo == "unknown":
        raise ValueError("Could not detect hash type and none provided. Provide --algo.")

    if algo == "bcrypt" and not HAS_BCRYPT:
        raise RuntimeError("bcrypt support not available. Install 'bcrypt' package.")

    if not os.path.isfile(wordlist_path):
        raise FileNotFoundError(f"Wordlist not found: {wordlist_path}")

    if processes is None:
        processes = max(1, cpu_count() - 1)

    total = 0
    found = None
    attempted = 0

    # Prepare pool args generator
    def gen_args():
        nonlocal total
        with open(wordlist_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                candidate = line.rstrip("\n\r")
                if candidate == "":
                    continue
                total += 1
                yield (candidate, target_hash, algo, salt, salt_position)

    # Use multiprocessing Pool to distribute hashing
    pool = Pool(processes=processes)
    try:
        # imap_unordered yields results as they complete
        for res in pool.imap_unordered(_worker_check, gen_args(), chunksize=1024):
            attempted += 1
            if show_progress and attempted % 1000 == 0:
                print(f"[+] Attempts: {attempted}/{total if total else '?'}", file=sys.stderr)
            if res:
                found = {"password": res[0], "digest": res[1], "attempts": attempted}
                if stop_on_first:
                    pool.terminate()
                    break
        pool.close()
    finally:
        try:
            pool.join()
        except Exception:
            pass

    return {
        "target_hash": target_hash,
        "algorithm": algo,
        "wordlist": wordlist_path,
        "salt": salt,
        "salt_position": salt_position,
        "processes": processes,
        "attempted": attempted,
        "found": found
    }

# ------------- CLI -------------
def parse_args():
    parser = argparse.ArgumentParser(description="Password Hash Cracker (dictionary attack)")
    parser.add_argument("--hash", required=True, help="Target hash to crack (or path to file with hashes, one per line)")
    parser.add_argument("--wordlist", required=True, help="Path to wordlist (one candidate per line)")
    parser.add_argument("--algo", choices=["md5", "sha1", "sha256", "bcrypt"], help="Hash algorithm (optional, will try to auto-detect)")
    parser.add_argument("--salt", help="Optional salt to prepend/append when hashing candidates")
    parser.add_argument("--salt-pos", choices=["prepend", "append", "none"], default="prepend", help="Salt position relative to candidate (default: prepend)")
    parser.add_argument("--processes", type=int, help="Number of worker processes to use (defaults to cpu_count()-1)")
    parser.add_argument("--no-stop", action="store_true", help="Don't stop after first match (will search whole list)")
    parser.add_argument("--out", help="Optional JSON output file")
    return parser.parse_args()

def main():
    args = parse_args()

    # Support passing a file with multiple hashes or a single hash string
    hashes = []
    if os.path.isfile(args.hash):
        with open(args.hash, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                s = line.strip()
                if s:
                    hashes.append(s)
    else:
        hashes = [args.hash.strip()]

    results: List[Dict] = []
    for h in hashes:
        try:
            res = crack_hash(
                target_hash=h,
                wordlist_path=args.wordlist,
                algo=args.algo,
                salt=args.salt,
                salt_position=args.salt_pos,
                processes=args.processes,
                stop_on_first=(not args.no_stop),
                show_progress=True
            )
            results.append(res)
            # Print a friendly message
            if res["found"]:
                print(f"[+] FOUND for {h}: {res['found']['password']} (after {res['found']['attempts']} attempts)")
            else:
                print(f"[-] NOT FOUND for {h} after {res['attempted']} attempts")
        except Exception as e:
            print(f"[!] Error cracking {h}: {e}")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(results, f, indent=2)
        print(f"[+] Results saved to {args.out}")

if __name__ == "__main__":
    main()
