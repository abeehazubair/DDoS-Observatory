"""Feature vector for the ML models (Member 2).

Rate features are divided by the *configured* thresholds, so the model reasons in
"how many times the threshold" rather than raw req/s. That keeps the model consistent with
the admin's configuration: raising the thresholds makes the same traffic look calmer to
both the rules and the model, without retraining.
"""
import math

FEATURES = [
    "peak_over_suspicious",       # peak sliding-window rps / rps_suspicious
    "peak_over_attack",           # peak sliding-window rps / rps_attack
    "mean_over_suspicious",       # average rps over the batch / rps_suspicious
    "top_source_over_limit",      # busiest source's peak rps / per_source_rps_limit
    "top_source_share",           # fraction of requests from the busiest source
    "top_path_share",             # fraction of requests to the busiest path
    "top_path_over_suspicious",   # busiest path's peak rps / rps_suspicious
    "max_1s_over_suspicious",     # busiest single second / rps_suspicious
    "burst_z_log",                # log(1 + robust z-score of the busiest second)
    "peak_to_mean",               # how spiky the batch is
    "error_rate",                 # share of 5xx responses (server under stress)
    "post_share",                 # share of POST requests
    "sources_log",                # log(1 + distinct sources)
]


def vector(m: dict, params: dict) -> list[float]:
    s, a, p = params["rps_suspicious"], params["rps_attack"], params["per_source_rps_limit"]
    return [
        m["peak_rps"] / s,
        m["peak_rps"] / a,
        m["mean_rps"] / s,
        m["top_source_peak_rps"] / p,
        m["top_source_share"],
        m["top_path_share"],
        m["top_path_peak_rps"] / s,
        m["max_1s_requests"] / s,
        math.log1p(max(m["burst_zscore"], 0.0)),
        m["peak_rps"] / max(m["mean_rps"], 0.01),
        m["error_rate"],
        m["post_share"],
        math.log1p(m["distinct_sources"]),
    ]
