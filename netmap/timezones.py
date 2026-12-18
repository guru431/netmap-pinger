"""Time zone shared by the UI, downloads and alerts."""
from datetime import datetime
import os
from zoneinfo import ZoneInfo


def zone_name():
    return os.environ.get("NETMAP_TIMEZONE", "Europe/Moscow")


def local_time(timestamp):
    return datetime.fromtimestamp(timestamp, ZoneInfo(zone_name()))
