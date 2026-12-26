"""Two independent views of rarity for previously unseen behavioural vectors."""

from random import Random

from sklearn.ensemble import IsolationForest
from sklearn.neighbors import LocalOutlierFactor
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.utils.validation import check_array


class NoveltyModels:
    """Fit on clean history and score separate calibration or replay rows.

    Isolation Forest sees the full training set. LOF compares each query to
    local neighbours in standardized units. A seeded uniform sample without
    replacement bounds neighbour-search cost, at the risk of missing rare
    normal behaviours. Keep duplicate rows because their frequency is real
    information in the training stream. Tied neighbourhoods can still make
    LOF ratios very large, so calibrate each channel separately.
    """

    _LOF_LIMIT = 2048

    def __init__(self) -> None:
        self._models = {}

    def fit(self, rows: list[tuple[float, ...]], *, forest_only: bool = False) -> None:
        """Learn both reference distributions and the scaler from training rows only."""
        training = check_array(rows, dtype=float, ensure_min_samples=2)
        sample = training
        if len(training) > self._LOF_LIMIT:
            indices = Random(42).sample(range(len(training)), self._LOF_LIMIT)
            sample = training[indices]

        forest = IsolationForest(n_estimators=200, random_state=42, n_jobs=1)
        if forest_only:
            self._models = {"forest": forest.fit(training)}
            return
        local = make_pipeline(
            StandardScaler(),
            LocalOutlierFactor(
                novelty=True,
                n_neighbors=min(20, len(sample) - 1),
                algorithm="kd_tree",
                n_jobs=1,
            ),
        )
        self._models = {"forest": forest.fit(training), "lof": local.fit(sample)}

    def evidence(self, rows: list[tuple[float, ...]]) -> dict[str, list[float]]:
        """Return uncalibrated evidence in input order. Larger values mean rarer rows."""
        if not self._models:
            raise RuntimeError("fit the novelty models before scoring")
        if not rows:
            return {name: [] for name in self._models}
        queries = check_array(rows, dtype=float)
        # Both estimators use a larger score for more typical observations.
        return {
            name: (-model.score_samples(queries)).tolist()
            for name, model in self._models.items()
        }
