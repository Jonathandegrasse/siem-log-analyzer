"""
charts.py
---------
Reusable Matplotlib chart functions for the SIEM dashboard.
Each function returns a Figure object ready to pass to st.pyplot().
All charts use a consistent navy blue palette.
"""

import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.dates as mdates
from typing import Optional


# ── Color palette ──────────────────────────────────────────────────
NAVY_RAMP = [
    "#1B3A6B", "#2C5085", "#3D6699", "#4A7CC7",
    "#6A9BD4", "#8AB5E0", "#A8C8E0", "#C5D8F0",
]
DANGER_RED  = "#ff4444"
WARN_ORANGE = "#ff8800"
OFF_HOURS_ALPHA = 0.07


def event_volume_over_time(df: pd.DataFrame) -> plt.Figure:
    """
    Line chart — daily event volume over the log period.

    Args:
        df: Parsed log DataFrame containing a 'date' column.

    Returns:
        Matplotlib Figure.
    """
    daily = df.groupby("date").size().reset_index(name="count")

    fig, ax = plt.subplots(figsize=(6, 3))
    ax.plot(pd.to_datetime(daily["date"]), daily["count"],
            color=NAVY_RAMP[0], linewidth=1.8)
    ax.fill_between(pd.to_datetime(daily["date"]), daily["count"],
                    alpha=0.15, color=NAVY_RAMP[0])
    ax.set_xlabel("Date", fontsize=9)
    ax.set_ylabel("Events", fontsize=9)
    ax.xaxis.set_major_formatter(mdates.DateFormatter("%m/%d"))
    plt.xticks(rotation=45, fontsize=7)
    plt.tight_layout()
    return fig


def event_type_breakdown(df: pd.DataFrame) -> plt.Figure:
    """
    Horizontal bar chart — event counts by event type.

    Args:
        df: Parsed log DataFrame containing an 'event_type' column.

    Returns:
        Matplotlib Figure.
    """
    counts = df["event_type"].value_counts()

    fig, ax = plt.subplots(figsize=(6, 3))
    ax.barh(counts.index, counts.values,
            color=NAVY_RAMP[:len(counts)])
    ax.set_xlabel("Count", fontsize=9)
    plt.tight_layout()
    return fig


def login_by_hour(df: pd.DataFrame) -> plt.Figure:
    """
    Bar chart — successful login count by hour of day.
    Off-hours bars (before 06:00 and after 20:00) rendered in red.

    Args:
        df: Parsed log DataFrame with 'event_id', 'hour', 'is_off_hours'.

    Returns:
        Matplotlib Figure.
    """
    hourly = (
        df[df["event_id"] == 4624]
        .groupby("hour")
        .size()
        .reindex(range(24), fill_value=0)
    )

    bar_colors = [
        DANGER_RED if (h < 6 or h > 20) else NAVY_RAMP[0]
        for h in range(24)
    ]

    fig, ax = plt.subplots(figsize=(10, 2.5))
    ax.bar(range(24), hourly.values, color=bar_colors, width=0.8)
    ax.axvspan(-0.5, 5.5,  alpha=OFF_HOURS_ALPHA, color="red")
    ax.axvspan(20.5, 23.5, alpha=OFF_HOURS_ALPHA, color="red")
    ax.set_xticks(range(24))
    ax.set_xticklabels([f"{h:02d}:00" for h in range(24)],
                       rotation=45, fontsize=7)
    ax.set_xlabel("Hour of Day", fontsize=9)
    ax.set_ylabel("Logins", fontsize=9)
    ax.set_title("Red = off-hours (before 06:00 or after 20:00)", fontsize=8)
    plt.tight_layout()
    return fig


def failed_logins_by_user(df: pd.DataFrame, top_n: int = 10) -> plt.Figure:
    """
    Horizontal bar chart — top N users by failed login count.

    Args:
        df: Parsed log DataFrame.
        top_n: Number of top users to display.

    Returns:
        Matplotlib Figure.
    """
    failed = (
        df[df["event_id"] == 4625]
        .groupby("username")
        .size()
        .sort_values(ascending=False)
        .head(top_n)
    )

    fig, ax = plt.subplots(figsize=(5, 4))
    ax.barh(failed.index[::-1], failed.values[::-1], color=DANGER_RED)
    ax.set_xlabel("Failed Login Count", fontsize=9)
    ax.set_title(f"Top {top_n} Users — Failed Logins", fontsize=10)
    plt.tight_layout()
    return fig
