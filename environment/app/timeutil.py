"""Time helpers for webhook windows and audit timestamps."""
import time
from datetime import datetime, timezone

REPLAY_WINDOW_SECONDS = 300
EPOCH_2100 = 4102444800


def now_epoch():
    return int(time.time())


def now_iso(epoch=None):
    moment = now_epoch() if epoch is None else int(epoch)
    return datetime.fromtimestamp(moment, timezone.utc).isoformat().replace("+00:00", "Z")


def parse_epoch(value):
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return None
    return number if 0 <= number <= EPOCH_2100 else None


def within_window(timestamp, now, window=REPLAY_WINDOW_SECONDS):
    stamp = parse_epoch(timestamp)
    current = parse_epoch(now)
    if stamp is None or current is None:
        return False
    return abs(current - stamp) <= int(window)


def window_delta(timestamp, now):
    stamp = parse_epoch(timestamp)
    current = parse_epoch(now)
    if stamp is None or current is None:
        return None
    return current - stamp


def window_state(timestamp, now, window=REPLAY_WINDOW_SECONDS):
    delta = window_delta(timestamp, now)
    if delta is None:
        return {"state": "invalid", "delta_seconds": None, "window_seconds": int(window)}
    if delta > int(window):
        state = "stale"
    elif delta < -int(window):
        state = "future"
    else:
        state = "current"
    return {"state": state, "delta_seconds": delta, "window_seconds": int(window)}


def monotonic_seconds():
    return time.monotonic()


def elapsed_ms(started):
    return round(max(0.0, (time.monotonic() - started) * 1000.0), 3)


def sleep_brief(seconds):
    time.sleep(max(0.0, min(float(seconds), 2.0)))
    return True


def retry_deadline(seconds):
    return time.monotonic() + max(0.0, float(seconds))


def deadline_passed(deadline):
    return time.monotonic() >= float(deadline)


def format_duration(seconds):
    total = max(0, int(seconds))
    hours, remainder = divmod(total, 3600)
    minutes, secs = divmod(remainder, 60)
    if hours:
        return "%dh %dm %ds" % (hours, minutes, secs)
    if minutes:
        return "%dm %ds" % (minutes, secs)
    return "%ds" % secs

def window_catalog():
    return {
        "webhook_replay_seconds": REPLAY_WINDOW_SECONDS,
        "health_check_interval_seconds": 3,
        "cache_ttl_default_seconds": 3600,
        "bootstrap_retry_seconds": 60,
        "rate_window_seconds": 60,
    }


def is_business_epoch(epoch):
    stamp = parse_epoch(epoch)
    if stamp is None:
        return False
    weekday = datetime.fromtimestamp(stamp, timezone.utc).weekday()
    return weekday < 5


def epoch_parts(epoch):
    stamp = parse_epoch(epoch)
    if stamp is None:
        return {"valid": False}
    moment = datetime.fromtimestamp(stamp, timezone.utc)
    return {
        "valid": True,
        "year": moment.year,
        "month": moment.month,
        "day": moment.day,
        "hour": moment.hour,
        "minute": moment.minute,
        "second": moment.second,
        "weekday": moment.weekday(),
    }
