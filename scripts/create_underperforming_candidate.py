"""Demonstration 4 helper: create a deliberately underperforming candidate model
so evaluators can verify that ml.validate_model rejects models failing quality gates.

Never overwrites artifacts/models/production_model.joblib.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.dummy import DummyClassifier

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from ml.feature_extraction import FEATURE_NAMES  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create a deliberately weak candidate model to test ML quality gate rejection."
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=PROJECT_ROOT / "artifacts" / "models" / "demo_underperforming_candidate.joblib",
    )
    args = parser.parse_args()

    x_dummy = np.zeros((10, len(FEATURE_NAMES)), dtype=np.float64)
    y_dummy = np.array([0, 0, 0, 0, 0, 0, 0, 0, 1, 1], dtype=np.int64)
    weak_model = DummyClassifier(strategy="most_frequent")
    weak_model.fit(x_dummy, y_dummy)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(weak_model, args.output)
    print(f"Created deliberately underperforming candidate at {args.output}")
    print(
        "Run validation to see the gate reject it:\n"
        f"  python -m ml.validate_model --model-path {args.output} --skip-hash-check"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
