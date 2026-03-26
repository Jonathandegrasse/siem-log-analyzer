"""
generator.py
------------
Generates synthetic Windows Security Event Log data for development
and demonstration purposes. Produces realistic event distributions,
time patterns, and user behavior including injected attack scenarios.
"""

import os
import random
import pandas as pd
from datetime import datetime, timedelta


EVENT_TYPES = {
    4625: "Failed Login",
    4624: "Successful Login",
    4672: "Privilege Escalation",
    4720: "Account Created",
    4726: "Account Deleted",
    4648: "Explicit Credential Login",
    4771: "Kerberos Pre-Auth Failed",
    4776: "NTLM Auth Attempt",
}

# Weighted distribution — failed logins and auth attempts are most common
EVENT_WEIGHTS = [25, 40, 5, 3, 2, 8, 10, 7]

USERS = [
    "jsmith", "adoe", "mwilson", "svcaccount", "admin",
    "SYSTEM", "guest", "unknown_user", "jdegrasse",
]

HOSTS = [
    "WORKSTATION-01", "SERVER-DC1", "LAPTOP-HR",
    "SERVER-APP", "WORKSTATION-15", "192.168.1.105",
]

# Business hours are weighted heavier — more realistic login distribution
HOUR_WEIGHTS = [
    1, 1, 1, 1, 1, 1,   # 00-05 off-hours
    2, 4, 6, 6, 5, 5,   # 06-11 morning ramp
    5, 5, 5, 5, 5, 4,   # 12-17 business hours
    3, 2, 2, 2, 2, 1,   # 18-23 evening taper
]


def generate(n: int = 5000, output_path: str = "data/security_events.csv") -> pd.DataFrame:
    """
    Generate n synthetic log records and save to CSV.

    Args:
        n: Number of records to generate.
        output_path: File path to save the CSV.

    Returns:
        DataFrame of generated log records.
    """
    base_time = datetime.now() - timedelta(days=30)
    records = []

    for _ in range(n):
        event_id = random.choices(list(EVENT_TYPES.keys()), weights=EVENT_WEIGHTS, k=1)[0]
        hour = random.choices(range(24), weights=HOUR_WEIGHTS, k=1)[0]

        records.append({
            "timestamp": base_time + timedelta(
                days=random.randint(0, 29),
                hours=hour,
                minutes=random.randint(0, 59),
                seconds=random.randint(0, 59),
            ),
            "event_id":    event_id,
            "event_type":  EVENT_TYPES[event_id],
            "username":    random.choice(USERS),
            "source_host": random.choice(HOSTS),
            "ip_address":  f"192.168.{random.randint(1, 5)}.{random.randint(1, 254)}",
            "status":      "Failure" if event_id in [4625, 4771] else "Success",
        })

    df = pd.DataFrame(records).sort_values("timestamp").reset_index(drop=True)

    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    df.to_csv(output_path, index=False)

    return df
