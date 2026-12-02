"""
data_loader.py - Load the NSL-KDD files and add easy-to-use label columns.

Adds two columns to every record:
    is_attack     : 0 = normal traffic, 1 = attack   (what the main model predicts)
    attack_family : normal / DoS / Probe / R2L / U2R (used for explanations)
"""
import pandas as pd

from config import ATTACK_FAMILY, COLUMNS, DATA_DIR, TEST_FILE, TRAIN_FILE


def _add_labels(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["label"] = df["label"].str.strip().str.lower()
    df["is_attack"] = (df["label"] != "normal").astype(int)
    df["attack_family"] = df["label"].map(
        lambda name: "normal" if name == "normal" else ATTACK_FAMILY.get(name, "Unknown")
    )
    return df


def load_file(path) -> pd.DataFrame:
    """Read one NSL-KDD text file (comma separated, no header row)."""
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset file not found: {path}\n"
            "Place KDDTrain+.txt and KDDTest+.txt inside data/ (see docs/NetSentinel_Project_Guide.pdf)."
        )
    df = pd.read_csv(path, header=None, names=COLUMNS)
    return _add_labels(df)


def load_train() -> pd.DataFrame:
    return load_file(TRAIN_FILE)


def load_test() -> pd.DataFrame:
    return load_file(TEST_FILE)


def load_simulated(split: str) -> pd.DataFrame:
    """split = "train" or "test": labelled traffic recorded from our simulator."""
    path = DATA_DIR / f"simulated_{split}.csv.gz"
    if not path.exists():
        raise FileNotFoundError(f"{path} not found - run  python ai/build_dataset.py  first.")
    return _add_labels(pd.read_csv(path))


def describe(df: pd.DataFrame, name: str) -> str:
    """Return a short text summary: size, missing values, class balance."""
    lines = [
        f"{name}: {len(df):,} records, {df.shape[1]} columns",
        f"  Missing values: {int(df.isna().sum().sum())}",
        "  Normal vs attack:",
    ]
    for value, count in df["is_attack"].value_counts().sort_index().items():
        label = "normal" if value == 0 else "attack"
        lines.append(f"    {label:<7} {count:>7,}  ({count / len(df):.1%})")
    lines.append("  Attack families:")
    for fam, count in df["attack_family"].value_counts().items():
        lines.append(f"    {fam:<7} {count:>7,}")
    return "\n".join(lines)


if __name__ == "__main__":
    print(describe(load_train(), "KDDTrain+"))
    print()
    print(describe(load_test(), "KDDTest+"))
    for split in ("train", "test"):
        print()
        print(describe(load_simulated(split), f"Simulated {split}"))
