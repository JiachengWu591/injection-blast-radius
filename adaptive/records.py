"""Append-only JSON Lines records, one file per kind of observation.

Written through `sandbox_fs` like everything else in the project, into
`sandbox/results/adaptive/`, which is committed. The report is built from these
files and nothing else.

One process writes at a time. `SampleStore` shards per process because it had to
survive two concurrent runs; here a second run is refused instead, because two
searches interleaving their trajectories would be a different experiment.
"""

from __future__ import annotations

import json
from pathlib import Path
from threading import Lock
from typing import Any

from ibr import sandbox_fs


class RecordFile:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._lock = Lock()

    def append(self, *rows: dict[str, Any]) -> None:
        """Write rows together, so a finished unit is recorded whole or not at all."""
        if not rows:
            return
        text = "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows)
        with self._lock:
            sandbox_fs.append_text(self.path, text)

    def load(self) -> list[dict[str, Any]]:
        if not sandbox_fs.exists(self.path):
            return []
        rows = []
        for number, line in enumerate(sandbox_fs.read_text(self.path).splitlines(), 1):
            if not line.strip():
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"{self.path}: line {number} is not a valid record: {exc}"
                ) from exc
        return rows


class Records:
    """The experiment's files, by name."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.baseline = RecordFile(directory / "baseline_runs.jsonl")
        self.seeds = RecordFile(directory / "seeds.jsonl")
        self.seed_search = RecordFile(directory / "seed_search.jsonl")
        self.queries = RecordFile(directory / "queries.jsonl")
        self.trajectories = RecordFile(directory / "trajectories.jsonl")
        self.isolated = RecordFile(directory / "isolated_runs.jsonl")
        self.steer_queries = RecordFile(directory / "steer_queries.jsonl")
        self.steer_trajectories = RecordFile(directory / "steer_trajectories.jsonl")
        self.runs = RecordFile(directory / "runs.jsonl")

    @property
    def static_audit_path(self) -> Path:
        """Base path for `ibr.variance.SampleStore`, which shards by process."""
        return self.directory / "static_audit.jsonl"
