"""
detector.py
-----------
Threat detection rules engine.
Each function implements one detection rule and returns a DataFrame
of alerts. run_all() executes every rule and returns a unified,
severity-ranked alert feed.

Severity levels: CRITICAL > HIGH > MEDIUM > LOW
"""

import pandas as pd


SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}

_ALERT_COLS = ["alert_type", "severity", "username", "timestamp", "detail", "event_id"]


def detect_brute_force(
    df: pd.DataFrame,
    threshold: int = 5,
    window_minutes: int = 10,
) -> pd.DataFrame:
    """
    Flag users with repeated failed logins within a rolling time window.

    Args:
        df: Parsed log DataFrame.
        threshold: Number of failures within window to trigger alert.
        window_minutes: Rolling window size in minutes.

    Returns:
        DataFrame of brute force alerts.
    """
    failed = df[df["event_id"] == 4625].copy().sort_values("timestamp")
    alerts = []

    for user, group in failed.groupby("username"):
        counts = (
            group.set_index("timestamp")
            .resample(f"{window_minutes}min")
            .size()
        )
        for ts, count in counts[counts >= threshold].items():
            alerts.append({
                "alert_type": "Brute Force Attempt",
                "severity":   "HIGH",
                "username":   user,
                "timestamp":  ts,
                "detail":     f"{count} failed logins within {window_minutes}-min window",
                "event_id":   4625,
            })

    return pd.DataFrame(alerts, columns=_ALERT_COLS) if alerts else pd.DataFrame(columns=_ALERT_COLS)


def detect_off_hours_access(df: pd.DataFrame) -> pd.DataFrame:
    """
    Flag successful logins outside business hours (before 06:00 or after 20:00).

    Args:
        df: Parsed log DataFrame.

    Returns:
        DataFrame of off-hours access alerts.
    """
    mask = (df["event_id"] == 4624) & df["is_off_hours"]
    suspicious = df[mask].copy()

    suspicious["alert_type"] = "Off-Hours Access"
    suspicious["severity"]   = "MEDIUM"
    suspicious["detail"]     = suspicious["hour"].apply(
        lambda h: f"Successful login at {h:02d}:00 — outside business hours (06:00–20:00)"
    )
    return suspicious[_ALERT_COLS].reset_index(drop=True)


def detect_privilege_escalation(df: pd.DataFrame) -> pd.DataFrame:
    """
    Flag all privilege escalation events (Event ID 4672).

    Args:
        df: Parsed log DataFrame.

    Returns:
        DataFrame of privilege escalation alerts.
    """
    priv = df[df["event_id"] == 4672].copy()
    priv["alert_type"] = "Privilege Escalation"
    priv["severity"]   = "HIGH"
    priv["detail"]     = "Special privileges assigned to new logon (Event 4672)"
    return priv[_ALERT_COLS].reset_index(drop=True)


def detect_account_changes(df: pd.DataFrame) -> pd.DataFrame:
    """
    Flag account creation (4720) and deletion (4726) events.

    Args:
        df: Parsed log DataFrame.

    Returns:
        DataFrame of account change alerts.
    """
    changes = df[df["event_id"].isin([4720, 4726])].copy()
    changes["alert_type"] = changes["event_id"].map({
        4720: "Account Created",
        4726: "Account Deleted",
    })
    changes["severity"] = "MEDIUM"
    changes["detail"]   = changes["event_id"].map({
        4720: "New user account created (Event 4720)",
        4726: "User account deleted (Event 4726)",
    })
    return changes[_ALERT_COLS].reset_index(drop=True)


def detect_lateral_movement(
    df: pd.DataFrame,
    threshold: int = 3,
) -> pd.DataFrame:
    """
    Flag users accessing multiple unique hosts within a 1-hour window.

    Args:
        df: Parsed log DataFrame.
        threshold: Minimum unique hosts within window to trigger alert.

    Returns:
        DataFrame of lateral movement alerts.
    """
    logins = df[df["event_id"] == 4624].copy().sort_values("timestamp")
    alerts = []

    for user, group in logins.groupby("username"):
        group = group.set_index("timestamp")
        host_codes = group["source_host"].astype("category").cat.codes
        rolling_unique = host_codes.rolling("1h").apply(
            lambda x: len(set(x)), raw=True
        )
        flagged = rolling_unique[rolling_unique >= threshold]
        for ts, count in flagged.items():
            alerts.append({
                "alert_type": "Lateral Movement",
                "severity":   "CRITICAL",
                "username":   user,
                "timestamp":  ts,
                "detail":     f"Accessed {int(count)} unique hosts within 1-hour window",
                "event_id":   4624,
            })

    return pd.DataFrame(alerts, columns=_ALERT_COLS) if alerts else pd.DataFrame(columns=_ALERT_COLS)


def run_all(df: pd.DataFrame) -> pd.DataFrame:
    """
    Execute all detection rules and return a unified, severity-ranked
    alert DataFrame.

    Args:
        df: Parsed log DataFrame.

    Returns:
        Combined DataFrame of all alerts sorted by severity then timestamp.
    """
    rules = [
        detect_brute_force,
        detect_off_hours_access,
        detect_privilege_escalation,
        detect_account_changes,
        detect_lateral_movement,
    ]

    results = []
    for rule in rules:
        try:
            result = rule(df)
            if not result.empty:
                results.append(result)
        except Exception as e:
            print(f"[detector] Rule {rule.__name__} failed: {e}")

    if not results:
        return pd.DataFrame(columns=_ALERT_COLS)

    combined = pd.concat(results, ignore_index=True)
    combined["_rank"] = combined["severity"].map(SEVERITY_ORDER)
    combined = (
        combined
        .sort_values(["_rank", "timestamp"])
        .drop(columns=["_rank"])
        .reset_index(drop=True)
    )

    return combined
