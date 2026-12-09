#!/usr/bin/env python3
"""Inspect local dataset files without modifying them.

Pickle is unsafe for untrusted input because loading it can execute code. This
script therefore requires an explicit ``--trust-pickle`` flag before opening a
``.pkl`` or ``.pickle`` file.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import re
import sys
import tempfile
from collections import Counter
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any


SENSITIVE_KEY = re.compile(
    r"(?:api[_-]?key|authorization|bearer|credential|password|private[_-]?key|secret|token)",
    re.IGNORECASE,
)
PICKLE_SUFFIXES = {".pkl", ".pickle"}
SUPPORTED_SUFFIXES = PICKLE_SUFFIXES | {".json", ".jsonl", ".npy", ".npz", ".csv", ".parquet"}
FLOW_PACKET_FIELDS = (
    "timestp",
    "diffserv",
    "ttl",
    "total_len",
    "tcp_dataOffset",
    "tcp_window",
    "udp_length",
    "ipd",
    "direction",
)
CSV_FIELDS = (
    "source_file",
    "label",
    "split",
    "flow_index",
    "packet_index",
    "flow_key",
    "source_ip",
    "destination_ip",
    "source_port",
    "destination_port",
    "protocol_number",
    "protocol_name",
    *FLOW_PACKET_FIELDS,
)


def optional_import(name: str) -> Any | None:
    try:
        return __import__(name)
    except ImportError:
        return None


np = optional_import("numpy")
pd = optional_import("pandas")
torch = optional_import("torch")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_checksums(directory: Path) -> dict[str, str]:
    checksum_file = directory / "SHA256SUMS"
    if not checksum_file.is_file():
        return {}

    checksums: dict[str, str] = {}
    for line_number, raw_line in enumerate(checksum_file.read_text(encoding="utf-8").splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(maxsplit=1)
        if len(parts) != 2 or not re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
            print(f"warning: invalid SHA256SUMS line {line_number}", file=sys.stderr)
            continue
        checksums[parts[1].lstrip("*./")] = parts[0].lower()
    return checksums


def verify_checksums(directory: Path, checksums: Mapping[str, str]) -> bool:
    if not checksums:
        print("checksums: no SHA256SUMS file")
        return True

    all_valid = True
    print("checksums:")
    for relative_name, expected in sorted(checksums.items()):
        path = directory / relative_name
        if not path.is_file():
            print(f"  MISSING  {relative_name}")
            all_valid = False
            continue
        actual = sha256_file(path)
        valid = actual == expected
        print(f"  {'OK' if valid else 'FAILED':7}  {relative_name}")
        all_valid &= valid
    return all_valid


def numeric_array_stats(array: Any) -> list[str]:
    if np is None or not isinstance(array, np.ndarray) or array.size == 0:
        return []
    if not np.issubdtype(array.dtype, np.number):
        return []
    finite = np.asarray(array, dtype=float)
    finite = finite[np.isfinite(finite)]
    if finite.size == 0:
        return ["finite_values=0"]
    return [
        f"min={finite.min():.6g}",
        f"max={finite.max():.6g}",
        f"mean={finite.mean():.6g}",
        f"finite_values={finite.size}",
    ]


def describe(value: Any, *, indent: int = 0, max_depth: int = 3) -> list[str]:
    prefix = " " * indent
    type_name = f"{type(value).__module__}.{type(value).__qualname__}"
    lines = [f"{prefix}type: {type_name}"]

    if np is not None and isinstance(value, np.ndarray):
        lines.append(f"{prefix}shape: {value.shape}")
        lines.append(f"{prefix}dtype: {value.dtype}")
        lines.append(f"{prefix}size: {value.size}")
        for item in numeric_array_stats(value):
            lines.append(f"{prefix}{item}")
        if value.dtype == object and value.size and max_depth > 0:
            lines.append(f"{prefix}first_element:")
            lines.extend(describe(value.flat[0], indent=indent + 2, max_depth=max_depth - 1))
        return lines

    if pd is not None and isinstance(value, pd.DataFrame):
        lines.append(f"{prefix}shape: {value.shape}")
        lines.append(f"{prefix}columns: {list(map(str, value.columns))}")
        lines.append(f"{prefix}dtypes: {Counter(map(str, value.dtypes)).most_common()}")
        lines.append(f"{prefix}missing_values: {int(value.isna().sum().sum())}")
        return lines

    if pd is not None and isinstance(value, pd.Series):
        lines.append(f"{prefix}length: {len(value)}")
        lines.append(f"{prefix}dtype: {value.dtype}")
        lines.append(f"{prefix}missing_values: {int(value.isna().sum())}")
        return lines

    if torch is not None and isinstance(value, torch.Tensor):
        lines.append(f"{prefix}shape: {tuple(value.shape)}")
        lines.append(f"{prefix}dtype: {value.dtype}")
        lines.append(f"{prefix}device: {value.device}")
        lines.append(f"{prefix}requires_grad: {value.requires_grad}")
        return lines

    if isinstance(value, Mapping):
        keys = list(value.keys())
        lines.append(f"{prefix}length: {len(value)}")
        lines.append(f"{prefix}keys: {[str(key) for key in keys[:20]]}")
        if keys and max_depth > 0:
            first_key = keys[0]
            lines.append(f"{prefix}first_value_for_key: {first_key!s}")
            lines.extend(describe(value[first_key], indent=indent + 2, max_depth=max_depth - 1))
        return lines

    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        lines.append(f"{prefix}length: {len(value)}")
        sample = list(value[: min(len(value), 100)]) if hasattr(value, "__getitem__") else []
        if sample:
            counts = Counter(f"{type(item).__module__}.{type(item).__qualname__}" for item in sample)
            lines.append(f"{prefix}sample_element_types: {dict(counts)}")
            if max_depth > 0:
                lines.append(f"{prefix}first_element:")
                lines.extend(describe(sample[0], indent=indent + 2, max_depth=max_depth - 1))
        return lines

    if hasattr(value, "__dict__"):
        attributes = vars(value)
        lines.append(f"{prefix}attributes: {list(attributes.keys())}")
        for name, item in list(attributes.items())[:20]:
            if isinstance(item, Sequence) and not isinstance(item, (str, bytes, bytearray)):
                lines.append(f"{prefix}{name}_length: {len(item)}")
        return lines

    if isinstance(value, (str, bytes, bytearray)):
        lines.append(f"{prefix}length: {len(value)}")
    elif isinstance(value, (int, float, bool)) or value is None:
        lines.append(f"{prefix}scalar: true")
    return lines


def redacted_preview(value: Any, *, depth: int = 0, max_depth: int = 4) -> Any:
    if isinstance(value, str):
        return value if len(value) <= 120 else value[:117] + "..."
    if isinstance(value, bytes):
        return f"<bytes length={len(value)}>"
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return str(value)
    if isinstance(value, (int, float, bool)) or value is None:
        return value
    if depth >= max_depth:
        return f"<{type(value).__name__}>"
    if isinstance(value, Mapping):
        result: dict[str, Any] = {}
        for key, item in list(value.items())[:20]:
            key_text = str(key)
            result[key_text] = "<redacted>" if SENSITIVE_KEY.search(key_text) else redacted_preview(
                item, depth=depth + 1, max_depth=max_depth
            )
        return result
    if np is not None and isinstance(value, np.ndarray):
        return {
            "type": "ndarray",
            "shape": list(value.shape),
            "dtype": str(value.dtype),
            "values": redacted_preview(value.reshape(-1)[:8].tolist(), depth=depth + 1, max_depth=max_depth),
        }
    if torch is not None and isinstance(value, torch.Tensor):
        return {"type": "tensor", "shape": list(value.shape), "dtype": str(value.dtype)}
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [redacted_preview(item, depth=depth + 1, max_depth=max_depth) for item in list(value)[:8]]
    if hasattr(value, "__dict__"):
        return {
            "type": f"{type(value).__module__}.{type(value).__qualname__}",
            "attributes": redacted_preview(vars(value), depth=depth + 1, max_depth=max_depth),
        }
    return f"<{type(value).__module__}.{type(value).__qualname__}>"


def load_file(path: Path, *, trust_pickle: bool) -> Any:
    suffix = path.suffix.lower()
    if suffix in PICKLE_SUFFIXES:
        if not trust_pickle:
            raise PermissionError("refusing to load pickle without --trust-pickle")
        # These files contain Flow objects saved under historical module paths
        # such as PacketProcessing.Flow.  Reuse the project's compatibility
        # unpickler, which maps those classes to datasets.flows.FlowRecord.
        from datasets.flows import read_flow_pkl

        return read_flow_pkl(path)  # noqa: S301 - guarded by explicit consent.
    if suffix == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    if suffix == ".jsonl":
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    if suffix == ".npy":
        if np is None:
            raise RuntimeError("NumPy is required for .npy files")
        return np.load(path, allow_pickle=False)
    if suffix == ".npz":
        if np is None:
            raise RuntimeError("NumPy is required for .npz files")
        return dict(np.load(path, allow_pickle=False))
    if suffix == ".csv":
        if pd is None:
            raise RuntimeError("pandas is required for .csv files")
        return pd.read_csv(path)
    if suffix == ".parquet":
        if pd is None:
            raise RuntimeError("pandas is required for .parquet files")
        return pd.read_parquet(path)
    raise ValueError(f"unsupported file type: {suffix or '<none>'}")


def parse_flow_key(key: Any) -> tuple[str, str, str, str, str]:
    """Return the two canonical endpoints and protocol stored in a flow key."""
    parts = str(key).rsplit("-", 4)
    if len(parts) != 5:
        raise ValueError(f"unexpected flow key format: {key!r}")
    return tuple(parts)  # type: ignore[return-value]


def sequence_value(flow: Any, field: str, index: int) -> Any:
    values = getattr(flow, field, None)
    if values is None or index >= len(values):
        return ""
    return values[index]


def infer_dataset_metadata(filename: str) -> tuple[str, str]:
    name = filename.lower()
    label = "malicious" if "malicious" in name else "benign" if "benign" in name else ""
    split = "train" if "train" in name else "test" if "test" in name else ""
    return label, split


def flow_packet_rows(source_file: Path, flows: Sequence[Any]) -> Any:
    """Yield one CSV dictionary per packet without changing the flow objects."""
    label, split = infer_dataset_metadata(source_file.name)
    protocol_names = {6: "TCP", 17: "UDP"}

    for flow_index, flow in enumerate(flows):
        first_ip, second_ip, first_port, second_port, protocol_text = parse_flow_key(flow.key)
        try:
            protocol_number: Any = int(protocol_text)
        except ValueError:
            protocol_number = protocol_text
        packet_count = len(getattr(flow, "timestp", ()))
        for packet_index in range(packet_count):
            direction = sequence_value(flow, "direction", packet_index)
            reverse = direction == 2
            row = {
                "source_file": source_file.name,
                "label": label,
                "split": split,
                "flow_index": flow_index,
                "packet_index": packet_index,
                "flow_key": flow.key,
                "source_ip": second_ip if reverse else first_ip,
                "destination_ip": first_ip if reverse else second_ip,
                "source_port": second_port if reverse else first_port,
                "destination_port": first_port if reverse else second_port,
                "protocol_number": protocol_number,
                "protocol_name": protocol_names.get(protocol_number, "UNKNOWN"),
            }
            row.update({field: sequence_value(flow, field, packet_index) for field in FLOW_PACKET_FIELDS})
            yield row


def export_pickles_to_csv(
    pickle_files: Sequence[Path], output: Path, *, trust_pickle: bool, force: bool
) -> tuple[int, int]:
    if not trust_pickle:
        raise PermissionError("CSV export of pickle files requires --trust-pickle")
    if output.exists() and not force:
        raise FileExistsError(f"output already exists (use --force to replace it): {output}")
    if output.exists() and output.is_dir():
        raise IsADirectoryError(output)

    output.parent.mkdir(parents=True, exist_ok=True)
    flow_count = 0
    packet_count = 0
    temporary_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="",
            prefix=f".{output.name}.",
            suffix=".tmp",
            dir=output.parent,
            delete=False,
        ) as stream:
            temporary_name = stream.name
            writer = csv.DictWriter(stream, fieldnames=CSV_FIELDS)
            writer.writeheader()
            for pickle_file in pickle_files:
                flows = load_file(pickle_file, trust_pickle=True)
                if not isinstance(flows, Sequence) or isinstance(flows, (str, bytes, bytearray)):
                    raise TypeError(f"{pickle_file} does not contain a sequence of flows")
                flow_count += len(flows)
                for row in flow_packet_rows(pickle_file, flows):
                    writer.writerow(row)
                    packet_count += 1
        Path(temporary_name).replace(output)
    except Exception:
        if temporary_name is not None:
            Path(temporary_name).unlink(missing_ok=True)
        raise
    return flow_count, packet_count


def inspect_file(path: Path, *, trust_pickle: bool, samples: int) -> bool:
    print(f"\n{'=' * 80}\nfile: {path.name}\nsize_bytes: {path.stat().st_size}")
    try:
        value = load_file(path, trust_pickle=trust_pickle)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}")
        return False

    for line in describe(value):
        print(line)

    if samples > 0:
        if isinstance(value, Mapping):
            preview_source: Any = dict(list(value.items())[:samples])
        elif isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
            preview_source = list(value[:samples])
        elif np is not None and isinstance(value, np.ndarray):
            preview_source = value[:samples]
        else:
            preview_source = value
        print("redacted_preview:")
        print(json.dumps(redacted_preview(preview_source), ensure_ascii=False, indent=2))
    return True


def parse_args() -> argparse.Namespace:
    default_path = Path(__file__).resolve().parent / "datasets" / "fuzzing"
    parser = argparse.ArgumentParser(description="Inspect dataset structure and integrity")
    parser.add_argument("path", nargs="?", type=Path, default=default_path)
    parser.add_argument(
        "--trust-pickle",
        action="store_true",
        help="allow loading pickle files from this trusted local dataset",
    )
    parser.add_argument(
        "--samples",
        type=int,
        default=0,
        help="show N redacted sample items (default: 0)",
    )
    parser.add_argument("--skip-checksums", action="store_true")
    parser.add_argument(
        "--export-csv",
        type=Path,
        metavar="OUTPUT",
        help="export trusted pickle flows to one packet-per-row CSV file",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="replace an existing --export-csv output file",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    source = args.path.expanduser().resolve()
    if not source.exists() or not (source.is_dir() or source.is_file()):
        print(f"error: dataset path does not exist: {source}", file=sys.stderr)
        if source.name == "fuzzing" and source.parent.name == "dataset":
            print(f"hint: try {source.parent.parent / 'datasets' / 'fuzzing'}", file=sys.stderr)
        return 2
    if args.samples < 0:
        print("error: --samples must be non-negative", file=sys.stderr)
        return 2

    directory = source if source.is_dir() else source.parent
    print(f"dataset_path: {source}")
    checksum_ok = True
    if not args.skip_checksums:
        checksum_ok = verify_checksums(directory, read_checksums(directory))

    files = (
        sorted(path for path in source.iterdir() if path.is_file() and path.suffix.lower() in SUPPORTED_SUFFIXES)
        if source.is_dir()
        else [source] if source.suffix.lower() in SUPPORTED_SUFFIXES else []
    )
    if not files:
        print("no supported dataset files found", file=sys.stderr)
        return 1

    inspection_ok = True
    for path in files:
        inspection_ok &= inspect_file(path, trust_pickle=args.trust_pickle, samples=args.samples)

    if args.export_csv is not None:
        pickle_files = [path for path in files if path.suffix.lower() in PICKLE_SUFFIXES]
        if not pickle_files:
            print("error: no pickle files found for CSV export", file=sys.stderr)
            return 1
        output = args.export_csv.expanduser().resolve()
        try:
            flow_count, packet_count = export_pickles_to_csv(
                pickle_files,
                output,
                trust_pickle=args.trust_pickle,
                force=args.force,
            )
        except Exception as exc:
            print(f"CSV export error: {type(exc).__name__}: {exc}", file=sys.stderr)
            return 1
        print(f"csv_output: {output}")
        print(f"exported_flows: {flow_count}")
        print(f"exported_packets: {packet_count}")
    return 0 if checksum_ok and inspection_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
