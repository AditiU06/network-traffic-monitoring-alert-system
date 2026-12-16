"""Synthetic Zeek conn.log TSV dataset generator for E1 performance benchmarking.

Generates reproducible, valid Zeek TSV datasets directly to disk without
holding the dataset in memory. Importing this module has no side effects.

Usage (from version2/):
    python -m e1_log_processing.tools.generate_benchmark_data
"""
from __future__ import annotations

import argparse
import os
import random
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

DEFAULT_OUTPUT_DIR = (
    Path(__file__).resolve().parent.parent / "benchmark_data" / "generated"
)
DEFAULT_SEED = 42
DEFAULT_DATASETS: List[Tuple[str, int]] = [
    ("zeek_conn_10k.log", 10_000),
    ("zeek_conn_100k.log", 100_000),
    ("zeek_conn_500k.log", 500_000),
]

ZEEK_FIELDS: Tuple[str, ...] = (
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
    "history",
    "orig_pkts",
    "resp_pkts",
)

ZEEK_TYPES: Tuple[str, ...] = (
    "time",
    "string",
    "addr",
    "port",
    "addr",
    "port",
    "enum",
    "string",
    "interval",
    "count",
    "count",
    "string",
    "string",
    "count",
    "count",
)

_TCP_SERVICES: Tuple[Tuple[int, str], ...] = (
    (80, "http"),
    (443, "ssl"),
    (22, "ssh"),
    (25, "smtp"),
    (21, "ftp"),
    (8080, "http"),
    (3306, "-"),
)
_UDP_SERVICES: Tuple[Tuple[int, str], ...] = (
    (53, "dns"),
    (123, "ntp"),
    (443, "quic"),
    (5353, "dns"),
    (161, "-"),
)
_TCP_STATES: Tuple[Tuple[str, str], ...] = (
    ("SF", "ShADadFf"),
    ("S0", "S"),
    ("REJ", "Sr"),
    ("S1", "ShAD"),
    ("RSTO", "ShADadfR"),
    ("RSTR", "ShADadfr"),
    ("SH", "SF"),
    ("OTH", "-"),
)
_ICMP_PAIRS_V4: Tuple[Tuple[int, int, bool], ...] = (
    (8, 0, True),    # Echo Request (often gets Echo Reply)
    (0, 0, False),   # Echo Reply
    (3, 3, False),   # Destination Unreachable (Port Unreachable)
    (11, 0, False),  # Time Exceeded
)
_ICMP_PAIRS_V6: Tuple[Tuple[int, int, bool], ...] = (
    (128, 0, True),   # ICMPv6 Echo Request
    (129, 0, False),  # ICMPv6 Echo Reply
    (1, 4, False),    # ICMPv6 Destination Unreachable (Port Unreachable)
    (3, 0, False),    # ICMPv6 Time Exceeded
)

_IPV4_SRC_PREFIXES: Tuple[str, ...] = ("192.168.1", "192.168.10", "10.0.1", "10.0.2", "172.16.5")
_IPV4_DST_POOL: Tuple[str, ...] = (
    "10.0.0.1",
    "10.0.0.2",
    "10.0.0.9",
    "93.184.216.34",
    "198.51.100.10",
    "203.0.113.66",
)
_IPV6_SRC_POOL: Tuple[str, ...] = (
    "2001:db8:1::10",
    "2001:db8:1::11",
    "2001:db8:2::25",
    "fd00::10:1",
    "fe80::1ff:fe23:4567:890a",
)
_IPV6_DST_POOL: Tuple[str, ...] = (
    "2001:db8:ffff::1",
    "2001:db8:ffff::80",
    "2001:4860:4860::8888",
    "fd00::10:254",
)


def _format_zeek_header(open_ts: str) -> str:
    lines = [
        "#separator \\x09",
        "#set_separator\t,",
        "#empty_field\t(empty)",
        "#unset_field\t-",
        "#path\tconn",
        f"#open\t{open_ts}",
        "#fields\t" + "\t".join(ZEEK_FIELDS),
        "#types\t" + "\t".join(ZEEK_TYPES),
    ]
    return "\n".join(lines) + "\n"


def _pick_ip_pair(rng: random.Random) -> Tuple[str, str]:
    """Returns a (src_ip, dst_ip) pair mixing IPv4 (~85%) and IPv6 (~15%)."""
    if rng.random() < 0.85:
        prefix = rng.choice(_IPV4_SRC_PREFIXES)
        src_ip = f"{prefix}.{rng.randint(2, 250)}"
        dst_ip = rng.choice(_IPV4_DST_POOL)
    else:
        src_ip = rng.choice(_IPV6_SRC_POOL)
        dst_ip = rng.choice(_IPV6_DST_POOL)
    return src_ip, dst_ip


def _generate_record(
    idx: int,
    base_ts: float,
    rng: random.Random,
) -> str:
    """Builds a single valid Zeek conn TSV line for 0-based index `idx`."""
    ts = base_ts + idx * 0.015 + rng.uniform(0.0, 0.01)
    ts_str = f"{ts:.6f}"
    uid = f"C{idx + 1:08d}"
    src_ip, dst_ip = _pick_ip_pair(rng)
    is_ipv6 = ":" in src_ip

    proto_roll = rng.random()
    if proto_roll < 0.70:
        proto = "tcp"
        src_port = str(rng.randint(1024, 65535))
        dport_num, svc = rng.choice(_TCP_SERVICES)
        dst_port = str(dport_num)
        conn_state, history = rng.choice(_TCP_STATES)
        if conn_state in ("S0", "SH"):
            service = "-"
            orig_pkts_n = 1 if conn_state == "S0" else 2
            duration = "-" if orig_pkts_n == 1 else f"{rng.uniform(0.001, 0.05):.6f}"
            orig_bytes = "-" if rng.random() < 0.5 else "0"
            resp_bytes = "-" if rng.random() < 0.5 else "0"
            orig_pkts = str(orig_pkts_n)
            resp_pkts = "0"
        elif conn_state == "REJ":
            service = "-"
            duration = f"{rng.uniform(0.0005, 0.02):.6f}"
            orig_bytes = "0"
            resp_bytes = "0"
            orig_pkts = "1"
            resp_pkts = "1"
        elif conn_state == "OTH":
            service = "-"
            orig_pkts_n = rng.randint(1, 5)
            resp_pkts_n = rng.randint(0, 3)
            duration = "-" if resp_pkts_n == 0 and orig_pkts_n == 1 else f"{rng.uniform(0.001, 1.0):.6f}"
            orig_bytes = str(orig_pkts_n * rng.randint(40, 800))
            resp_bytes = "0" if resp_pkts_n == 0 else str(resp_pkts_n * rng.randint(40, 800))
            orig_pkts = str(orig_pkts_n)
            resp_pkts = str(resp_pkts_n)
        else:
            service = svc
            orig_pkts_n = rng.randint(3, 120)
            resp_pkts_n = rng.randint(2, 160)
            duration = f"{rng.uniform(0.005, 12.5):.6f}"
            orig_bytes = str(orig_pkts_n * rng.randint(60, 1200))
            resp_bytes = str(resp_pkts_n * rng.randint(60, 1400))
            orig_pkts = str(orig_pkts_n)
            resp_pkts = str(resp_pkts_n)
    elif proto_roll < 0.92:
        proto = "udp"
        src_port = str(rng.randint(1024, 65535))
        dport_num, svc = rng.choice(_UDP_SERVICES)
        dst_port = str(dport_num)
        if rng.random() < 0.75:
            conn_state = "SF"
            history = "Dd"
            service = svc
            orig_pkts_n = rng.randint(1, 15)
            resp_pkts_n = rng.randint(1, 20)
            duration = f"{rng.uniform(0.001, 2.5):.6f}"
            orig_bytes = str(orig_pkts_n * rng.randint(32, 512))
            resp_bytes = str(resp_pkts_n * rng.randint(32, 1024))
            orig_pkts = str(orig_pkts_n)
            resp_pkts = str(resp_pkts_n)
        else:
            conn_state = "S0"
            history = "D"
            service = svc if rng.random() < 0.5 else "-"
            orig_pkts_n = rng.randint(1, 4)
            duration = "-" if orig_pkts_n == 1 else f"{rng.uniform(0.001, 0.5):.6f}"
            orig_bytes = str(orig_pkts_n * rng.randint(32, 512))
            resp_bytes = "-" if rng.random() < 0.5 else "0"
            orig_pkts = str(orig_pkts_n)
            resp_pkts = "0"
    else:
        proto = "icmp"
        # Standard Zeek conn.log encodes ICMP type in id.orig_p and ICMP code in id.resp_p
        icmp_type, icmp_code, has_reply = rng.choice(
            _ICMP_PAIRS_V6 if is_ipv6 else _ICMP_PAIRS_V4
        )
        src_port = str(icmp_type)
        dst_port = str(icmp_code)
        service = "-"
        conn_state = "OTH"
        history = "-"
        orig_pkts_n = rng.randint(1, 4)
        orig_bytes = str(orig_pkts_n * rng.randint(28, 84))
        orig_pkts = str(orig_pkts_n)
        if has_reply and rng.random() < 0.7:
            resp_pkts_n = orig_pkts_n
            resp_pkts = str(resp_pkts_n)
            resp_bytes = orig_bytes
            duration = f"{rng.uniform(0.0005, 0.25):.6f}"
        else:
            resp_pkts = "0"
            resp_bytes = "0"
            duration = "-" if orig_pkts_n == 1 else f"{rng.uniform(0.001, 0.25):.6f}"

    return "\t".join((
        ts_str,
        uid,
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        proto,
        service,
        duration,
        orig_bytes,
        resp_bytes,
        conn_state,
        history,
        orig_pkts,
        resp_pkts,
    )) + "\n"


def generate_zeek_conn_log(
    output_path: Path,
    record_count: int,
    seed: int = DEFAULT_SEED,
    base_ts: float = 1_760_000_000.0,
    overwrite: bool = False,
) -> Path:
    """Streams `record_count` synthetic Zeek conn TSV records to `output_path`."""
    if record_count < 1:
        raise ValueError(f"record_count must be >= 1, got {record_count}")
    output_path = Path(output_path)
    if output_path.exists() and not overwrite:
        raise FileExistsError(
            f"Refusing to overwrite existing dataset: {output_path} (pass --overwrite to replace)"
        )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    open_ts = datetime.fromtimestamp(base_ts, tz=timezone.utc).strftime("%Y-%m-%d-%H-%M-%S")

    with open(output_path, "w", encoding="utf-8", buffering=1024 * 1024, newline="\n") as fh:
        fh.write(_format_zeek_header(open_ts))
        for idx in range(record_count):
            fh.write(_generate_record(idx, base_ts, rng))
        close_ts = datetime.fromtimestamp(
            base_ts + record_count * 0.015, tz=timezone.utc
        ).strftime("%Y-%m-%d-%H-%M-%S")
        fh.write(f"#close\t{close_ts}\n")

    return output_path


def generate_all_datasets(
    output_dir: Path = DEFAULT_OUTPUT_DIR,
    datasets: Optional[List[Tuple[str, int]]] = None,
    seed: int = DEFAULT_SEED,
    overwrite: bool = False,
) -> Dict[str, Path]:
    """Generates all configured benchmark datasets into `output_dir`."""
    target_dir = Path(output_dir)
    specs = datasets if datasets is not None else DEFAULT_DATASETS
    written: Dict[str, Path] = {}
    for offset, (filename, count) in enumerate(specs):
        out_path = target_dir / filename
        written[filename] = generate_zeek_conn_log(
            output_path=out_path,
            record_count=count,
            seed=seed + offset,
            overwrite=overwrite,
        )
    return written


def _parse_dataset_spec(spec: str) -> Tuple[str, int]:
    if "=" not in spec:
        raise argparse.ArgumentTypeError(
            f"Expected FILENAME=COUNT (e.g. zeek_conn_10k.log=10000), got {spec!r}"
        )
    name, count_str = spec.split("=", 1)
    name = os.path.basename(name.strip())
    if not name:
        raise argparse.ArgumentTypeError(f"Invalid filename in spec {spec!r}")
    try:
        count = int(count_str)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"Invalid record count in spec {spec!r}") from exc
    if count < 1:
        raise argparse.ArgumentTypeError(f"Record count must be >= 1 in spec {spec!r}")
    return name, count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Generate synthetic Zeek conn.log TSV datasets for E1 benchmarking."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"Target directory (default: {DEFAULT_OUTPUT_DIR})",
    )
    parser.add_argument(
        "--seed",
        type=int,
        default=DEFAULT_SEED,
        help=f"Base PRNG seed for reproducible output (default: {DEFAULT_SEED})",
    )
    parser.add_argument(
        "--dataset",
        action="append",
        type=_parse_dataset_spec,
        dest="datasets",
        help="Optional FILENAME=COUNT pair (repeatable). Defaults to 10k, 100k, and 500k datasets.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow overwriting existing generated files in --output-dir.",
    )
    args = parser.parse_args()

    written = generate_all_datasets(
        output_dir=args.output_dir,
        datasets=args.datasets,
        seed=args.seed,
        overwrite=args.overwrite,
    )
    for name, path in written.items():
        print(f"Generated {name} -> {path}")


if __name__ == "__main__":
    main()
