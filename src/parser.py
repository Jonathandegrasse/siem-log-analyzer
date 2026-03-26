"""
parser.py
---------
Handles log ingestion and feature engineering.
Loads raw CSV log data and enriches it with time-based features
used by the detection rules engine and dashboard charts.
"""

import os
import pandas as pd
from src.generator import generate


DATA_PATH = "data/security_events.csv"


def load(filepath: str = DATA_PATH) -> pd.DataFrame:
    """
    Load log data from CSV. Auto-generates synthetic data if file
    does not exist.

    Args:
        filepath: Path to the security events CSV file.

    Returns:
        Enriched DataFrame ready for detection and visualization.
    """
    if not os.path.exists(filepath):
        generate(n=5000, output_path=filepath)

    df = pd.read_csv(filepath, parse_dates=["timestamp"])
    return _engineer_features(df)


def _engineer_features(df: pd.DataFrame) -> pd.DataFrame:
    """
    Add time-based features used by detection rules and charts.

    Adds:
        hour        — hour of day (0-23)
        date        — date only (no time)
        day_of_week — day name string
        is_off_hours — True if before 06:00 or after 20:00
    """
    df = df.copy()
    df["hour"]         = df["timestamp"].dt.hour
    df["date"]         = df["timestamp"].dt.date
    df["day_of_week"]  = df["timestamp"].dt.day_name()
    df["is_off_hours"] = df["hour"].apply(lambda h: h < 6 or h > 20)
    return df
