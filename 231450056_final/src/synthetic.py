"""Etiketleri senaryo niyetinden gelen tekrarlanabilir kurmaca günlükler."""
import csv
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address
import json
import random

from .analysis import ROOT

# Her satır senaryo, gerçek etiket ve (başarısız giriş, web uyarısı,
# başarılı giriş, sıradan web isteği) sayılarının aralığıdır.
PROFILES = [
    ("routine", "NORMAL", (0, 1), (0, 0), (2, 9), (5, 18)),
    ("forgotten_password", "NORMAL", (3, 7), (0, 0), (1, 6), (1, 12)),
    ("documentation_search", "NORMAL", (0, 2), (1, 3), (1, 5), (6, 16)),
    ("credential_abuse", "SUSPICIOUS", (5, 12), (0, 1), (0, 2), (0, 6)),
    ("slow_auth_abuse", "SUSPICIOUS", (2, 4), (0, 0), (0, 1), (0, 6)),
    ("web_incident", "SUSPICIOUS", (0, 3), (2, 7), (0, 2), (1, 9)),
]


def generate(directory=ROOT / "data"):
    rng = random.Random(2026)
    first = datetime(2026, 10, 12, tzinfo=timezone.utc)
    kinds = [("AUTH", "FAILED_LOGIN"), ("WEB", "WEB_ATTACK"),
             ("AUTH", "SUCCESS_LOGIN"), ("WEB", "WEB_REQUEST")]
    directory.mkdir(parents=True, exist_ok=True)
    with (directory / "synthetic_events.jsonl").open("w", encoding="utf-8", newline="\n") as logs, (
        directory / "synthetic_labels.csv"
    ).open("w", encoding="utf-8", newline="") as labels:
        writer = csv.DictWriter(labels, fieldnames=["entity", "scenario", "label", "split"])
        writer.writeheader()
        for profile_index, (scenario, label, *intervals) in enumerate(PROFILES):
            test_cases = set(rng.sample(range(40), 10))
            for number in range(40):
                index = profile_index * 40 + number
                ip = str(IPv4Address(int(IPv4Address("192.0.2.1")) + index))
                start = first + timedelta(hours=index)
                writer.writerow({"entity": ip, "scenario": scenario, "label": label,
                                 "split": "test" if number in test_cases else "train"})
                for (source, kind), (low, high) in zip(kinds, intervals):
                    for second in rng.sample(range(600), rng.randint(low, high)):
                        row = {"timestamp": (start + timedelta(seconds=second)).isoformat(),
                               "source": source, "src_ip": ip, "event_type": kind}
                        logs.write(json.dumps(row) + "\n")


if __name__ == "__main__":
    generate()
