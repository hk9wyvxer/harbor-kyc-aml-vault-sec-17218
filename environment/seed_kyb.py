"""Seed a KYB database file and print its deterministic seed hash."""
import argparse
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from app.store import Store  # noqa: E402


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--db", default="kyb.db")
    parser.add_argument("--rows", type=int, default=2400)
    parser.add_argument("--seed", type=int, default=417218)
    args = parser.parse_args()
    store = Store(args.db).seed(n=args.rows, seed=args.seed)
    print("rows=%d seed=%d sha256=%s" % (args.rows, args.seed, store.seed_hash()))
    store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
