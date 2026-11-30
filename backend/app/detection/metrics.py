"""Sliding-window traffic metrics (Member 2).

All functions are pure and O(n) or O(n log n) over at most 5000 events, so analysis of a
full batch takes a few milliseconds.
"""
from collections import defaultdict
from statistics import median


def peak_window_rps(offsets: list[int], window_s: int) -> tuple[float, int]:
    """Highest request rate seen in any sliding window of `window_s` seconds.

    `offsets` must be sorted. Returns (peak_rps, offset_ms where that window ends).
    """
    if not offsets:
        return 0.0, 0
    w = window_s * 1000
    best, best_at, lo = 0, offsets[0], 0
    for hi, t in enumerate(offsets):
        while t - offsets[lo] >= w:
            lo += 1
        if hi - lo + 1 > best:
            best, best_at = hi - lo + 1, t
    return best / window_s, best_at


def first_breach_ms(offsets: list[int], window_s: int, rps: float):
    """Offset (ms) at which the sliding-window rate first reaches `rps`, or None."""
    need, w, lo = rps * window_s, window_s * 1000, 0
    for hi, t in enumerate(offsets):
        while t - offsets[lo] >= w:
            lo += 1
        if hi - lo + 1 >= need:
            return t
    return None


def per_second_counts(offsets: list[int]) -> list[int]:
    """Requests in each 1-second bucket from t=0 to the last event (empty seconds included)."""
    if not offsets:
        return []
    buckets = [0] * (offsets[-1] // 1000 + 1)
    for t in offsets:
        buckets[t // 1000] += 1
    return buckets


def burst_zscore(counts: list[int]) -> tuple[float, int, float]:
    """Robust z-score of the busiest second against the batch's own baseline.

    Uses median and MAD (median absolute deviation) instead of mean/std so that the burst
    itself does not inflate the baseline. Returns (z, max_count, baseline_median).
    """
    if not counts:
        return 0.0, 0, 0.0
    med = median(counts)
    mad = median(abs(c - med) for c in counts)
    scale = max(1.4826 * mad, 1.0)  # floor avoids divide-by-zero on perfectly flat traffic
    peak = max(counts)
    return (peak - med) / scale, peak, float(med)


def compute(events: list[dict], window_s: int) -> dict:
    """Everything the detector needs, computed in one pass over the batch."""
    offsets = sorted(e["offset_ms"] for e in events)
    by_src, by_path = defaultdict(list), defaultdict(list)
    for e in events:
        by_src[e["source_ip"]].append(e["offset_ms"])
        by_path[e["path"]].append(e["offset_ms"])

    peak, peak_at = peak_window_rps(offsets, window_s)
    top_src, src_offsets = max(by_src.items(), key=lambda kv: len(kv[1]))
    top_src_peak, _ = peak_window_rps(sorted(src_offsets), window_s)
    top_path, path_offsets = max(by_path.items(), key=lambda kv: len(kv[1]))
    top_path_peak, _ = peak_window_rps(sorted(path_offsets), window_s)
    counts = per_second_counts(offsets)
    z, max_1s, base_1s = burst_zscore(counts)
    errors = sum(1 for e in events if e.get("status", 200) >= 500)
    duration_s = max(offsets[-1] / 1000, 1.0) if offsets else 1.0

    # Sources whose own sliding-window rate is highest (used by mitigation + explanations).
    src_peaks = {ip: peak_window_rps(sorted(o), window_s)[0] for ip, o in by_src.items()}

    return {
        "offsets": offsets,
        "src_peaks": src_peaks,
        "event_count": len(events),
        "distinct_sources": len(by_src),
        "distinct_paths": len(by_path),
        "duration_s": round(duration_s, 2),
        "mean_rps": round(len(events) / duration_s, 2),
        "peak_rps": round(peak, 2),
        "peak_at_ms": peak_at,
        "top_source": top_src,
        "top_source_share": round(len(src_offsets) / len(events), 3),
        "top_source_peak_rps": round(top_src_peak, 2),
        "top_path": top_path,
        "top_path_share": round(len(path_offsets) / len(events), 3),
        "top_path_peak_rps": round(top_path_peak, 2),
        "max_1s_requests": max_1s,
        "baseline_1s_median": round(base_1s, 2),
        "burst_zscore": round(z, 2),
        "error_rate": round(errors / len(events), 3),
        "post_share": round(sum(1 for e in events if e["method"] == "POST") / len(events), 3),
    }
