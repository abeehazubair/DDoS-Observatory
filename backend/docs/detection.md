# Detection Engine — Methodology, Evaluation and Limitations (Member 2)

## 1. Overview

The engine receives one batch of synthetic HTTP request events (at most 5000, private
addresses only) plus the current threshold configuration, and returns a verdict
(`normal` / `suspicious` / `attack`), a severity, a confidence, a recommended action
(`allow` / `throttle` / `block`), the evidence behind the verdict, and a simulation of what the
action would have done.

It is a **hybrid** engine:

| Layer | Technique | Why |
|---|---|---|
| Threshold rules | Sliding-window rates compared to configured limits | Transparent, auditable, admin-tunable |
| Supervised ML | Random Forest classifier (scikit-learn) | Learns combinations of signals that single thresholds miss |
| Unsupervised ML | Isolation Forest trained on normal traffic only | Flags traffic that does not look like any normal traffic |
| Mitigation | Token-bucket simulation | Shows the effect of the chosen action before anything is enforced |

```
events + params ──► metrics.py ──► rules ─────────────┐
                        │                             ├─► decision ─► mitigation.py ─► result
                        └──► features.py ─► model.py ─┘   (max of rule and ML level)
```

Code lives in `backend/app/detection/`:

| File | Purpose |
|---|---|
| `generator.py` | Synthetic scenarios with ground-truth labels (training, tests, evaluation) |
| `metrics.py` | Sliding-window RPS, per-source / per-path rates, 1-second buckets, robust z-score |
| `features.py` | 13-feature vector, normalised by the configured thresholds |
| `model.py` | Training, saving, loading and prediction for both models |
| `train.py` | `python -m app.detection.train` — retrain and print held-out metrics |
| `detector.py` | Rules + ML fusion, severity, confidence, explanations |
| `mitigation.py` | Allow / throttle / block simulation with token buckets |

`app/engine_adapter.py` (Member 1's integration point) simply calls `detector.analyze()`;
the API, database and dashboard needed no changes.

## 2. Traffic scenarios (`generator.py`)

| Scenario | Label | Pattern |
|---|---|---|
| normal | normal | 0.5–42 req/s from 10–300 clients, varied pages, mostly GET, 0–15 % server errors |
| volumetric | attack | 155–600 req/s from 60–400 sources, varied pages |
| http_flood | attack | 155–450 req/s from 1–8 sources, POST to one expensive endpoint |
| ramp | attack | Rate rises linearly to about twice its average (shows detection delay) |
| mixed | attack | Normal baseline, then a flood begins part-way through |
| elevated | suspicious | Sustained 55–140 req/s (between the two thresholds) |
| single_source | suspicious | One client at 35–45 req/s hidden in normal traffic |
| burst | suspicious | A 1-second spike of 90–220 requests on a quiet baseline |
| low_rate_app | suspicious | 3–10 clients steadily POST to `/login` at 20–40 req/s total; every client and the total stay under the thresholds |
| flash_crowd | normal | Legitimate popularity spike, 60–120 req/s from 500–2000 users. **Not used in training**; included to probe limits |

Every batch is reproducible from its seed. Error rates are randomised for both normal and
attack traffic so that "many 5xx responses" cannot be used as a shortcut for "attack".

## 3. Metrics and rules

All rates use a sliding window of `window_seconds` (default 5 s), computed with a
two-pointer scan in O(n).

| Rule | Fires when | Default threshold |
|---|---|---|
| `global_rps_attack` | Peak window rate ≥ `rps_attack` | 150 req/s |
| `global_rps_suspicious` | Peak window rate ≥ `rps_suspicious` (and not attack) | 50 req/s |
| `per_source_rps_limit` | Busiest source's peak rate ≥ `per_source_rps_limit` | 30 req/s |
| `app_layer_concentration` | ≥ 60 % of requests hit one path AND that path's peak rate ≥ `rps_suspicious` | 50 req/s |
| `burst_spike` | Busiest single second ≥ `rps_suspicious` AND its robust z-score ≥ 6 | 50 req, z ≥ 6 |

The robust z-score uses median and MAD (median absolute deviation), not mean and standard
deviation, so the burst itself does not inflate the baseline it is compared against. No rule is
evaluated when a batch has fewer than `min_events` events.

## 4. Machine-learning models

**Features (13)**: peak / suspicious, peak / attack, mean / suspicious, top source / per-source
limit, top source share, top path share, top path rate / suspicious, busiest second /
suspicious, log(1 + burst z), peak-to-mean ratio, error rate, POST share,
log(1 + distinct sources).

Rate features are divided by the **configured** thresholds. When an admin raises the thresholds,
the same traffic looks calmer to the model as well as to the rules, with no retraining. (The
backend test `test_config_change_requires_confirm_and_is_traceable` depends on this.)

**Random Forest**: 150 trees, max depth 10, balanced class weights, trained on 1650 synthetic
batches (450 normal, 150 of each other training scenario). **Isolation Forest**: 150 trees,
2 % contamination, trained on the normal batches only.

**Training cost**: about 7–8 s on a laptop CPU; no GPU is needed. The trained bundle is saved as
`app/detection/model.joblib`. If the file is missing or was produced by a different
scikit-learn version, the engine retrains automatically on first use. If scikit-learn is not
installed, the engine runs on rules only and says so in its explanation.

**Held-out test** (660 batches, seeds disjoint from training): 100 % accuracy on all three
classes. This reflects how cleanly the synthetic classes are defined, not real-world accuracy
(see Limitations). The most important features are top-path rate, peak/threshold ratios,
busiest second and POST share.

## 5. Decision policy

1. Rule level: `attack` if `global_rps_attack` fires; `suspicious` if any other rule fires.
2. ML level: the classifier's label, if p ≥ 0.60. The model alone may escalate to `attack`
   only with p ≥ 0.80.
3. Anomaly: if the Isolation Forest marks the batch as an outlier and the peak rate is at least
   half the suspicious threshold, the verdict is at least `suspicious` (severity `low`,
   action `allow`, i.e. monitor).
4. **Final verdict = the highest of the three.** ML can add detections but can never hide a
   threshold breach (tested in `test_ml_cannot_hide_threshold_breach`).

| Verdict | Severity | Action |
|---|---|---|
| attack | `critical` if peak ≥ 2 × `rps_attack`, else `high` | block |
| suspicious (rule or classifier) | medium | throttle |
| suspicious (anomaly only) | low | allow (monitor) |
| normal | none | allow |

Confidence is the mean of a rule-based confidence (how far past the threshold) and the
classifier's probability for the final class.

**Explanations**: each triggered rule adds a sentence with the observed value and the threshold.
The model adds its label, probability and three main contributing features. `reasons[0]` is the
most important reason and becomes the alert text. `metrics.attack_type` names the pattern
(`distributed_volumetric`, `application_layer_flood`, `single_source_abuse`, `short_burst`,
`rate_anomaly`).

## 6. Mitigation simulation

| Action | Behaviour |
|---|---|
| allow | Everything passes |
| throttle | Per-source token bucket (`per_source_rps_limit`/s) AND global token bucket (`rps_suspicious`/s); bucket size = 1 s of traffic, so short legitimate bursts are tolerated |
| block | As throttle, plus sources whose own peak reached the per-source limit are blocked completely |

**Trusted sources**: clients already active more than one window before the first threshold
breach skip the global cap (they keep their per-source limit). This protects known users during
a flood. In the `mixed` scenario it cut legitimate traffic dropped from 30 % to 1.9 %.

The result reports requests allowed and dropped, drop %, blocked sources, trusted sources and
post-mitigation peak rate.

## 7. Evaluation summary

Full tables: `evaluation/results.md` (regenerate with `python scripts/evaluate.py`); charts:
`evaluation/t1_accuracy.png`, `evaluation/t4_mitigation.png`. Load test:
`evaluation/load_test.md` (run `python scripts/load_test.py` against the running backend).

| Test | Result |
|---|---|
| T1 normal vs attack | 100 % correct on all 9 training scenarios (40 unseen batches each). Rules alone: 2.5 % on `low_rate_app`; the trained model raises it to 100 % |
| T2 detection delay | Flood onset → first window over threshold: median 626 ms, p95 1093 ms, max 1475 ms. Bursts: within the same 1 s bucket. Single abusive client: median 3.6 s (needs a full window of its traffic). Engine time per batch: ~25–30 ms |
| T3 false alarms | 0/100 at 0.5–10 req/s, 0/100 at 10–30 req/s, 1/100 at 30–42 req/s (a rule-triggered peak just over 50). Flash crowds: 40/40 flagged (see limitations) |
| T4 mitigation | Block cuts peak rate from 290–440 req/s to ≈ 60 req/s and drops 80–96 % of attack traffic while dropping 1.9 % of legitimate traffic. Throttle reduces elevated traffic from 99 to 60 req/s |
| T5 load | Engine analyses a 4200-event batch in ~29 ms (~144 k events/s). API load numbers are in `load_test.md` |

Automated tests: `tests/test_detection.py` (56 tests) covers the contract with the backend and
dashboard, every scenario, delay, false alarms, mitigation, generator safety, determinism, model
retraining and the rules-only fallback.

## 8. Limitations

1. **Synthetic data only.** Both training and testing use our own generator, so the 100 %
   scores show that the engine detects the patterns we defined, not that it would work on real
   traffic. Real traffic would need real (e.g. CIC-DDoS2019) data and recalibration.
2. **Flash crowds look like attacks.** A legitimate surge above the thresholds is flagged
   every time (40/40). Telling them apart needs signals we do not have: session history,
   CAPTCHA/JS challenges, client reputation.
3. **Throttling does not stop low-rate application attacks.** `low_rate_app` is detected but
   the simulated throttle drops 0 % of it, because every client is under the per-source limit.
   Real defence would need per-endpoint limits (e.g. login attempts per account), CAPTCHA or
   credential-stuffing protection.
4. **Batch analysis, not streaming.** A verdict is produced when a batch is analysed. The
   "detection delay" is measured in traffic time inside the batch; in a live system it would
   also include the batching interval.
5. **Source IPs are trusted.** The simulation assumes source addresses are real. Spoofed or
   rotating addresses (botnets) weaken per-source limits; the global cap is the fallback.
6. **Trusted-source assumption.** Clients active before a flood are given priority. An attacker
   who warms up slowly before attacking would gain that trust.
7. **Threshold tuning.** Defaults (50 / 150 / 30 req/s) suit the demo. Normal traffic very close
   to the suspicious threshold can produce a false alarm (1/100 at 30–42 req/s).
8. **Model is static.** It does not learn online. Retraining is one command, but concept drift
   is not handled automatically.
