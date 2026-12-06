"""GUI 'Normal' button target: runs baseline normal traffic via the PEP."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from simulator.normal_traffic import run


def main() -> None:
    codes = run(rounds=8, delay=0.30)
    ok = sum(1 for s in codes if s == 200)
    print(f"normal traffic: {ok}/{len(codes)} requests returned 200")


if __name__ == "__main__":
    main()
