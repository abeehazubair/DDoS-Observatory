# Threat Model (Member 2)

**Scope.** DDoS Observatory is a local, defensive simulator. We consider (a) the flooding
attacks it must detect in the synthetic traffic, and (b) attacks against the Observatory itself
(its API, configuration, model and evidence). Assets: availability of the monitored service
(simulated), correctness of verdicts, integrity of evidence and audit trail, admin
configuration, and user credentials.

**Actors.** External attacker (botnet or single host), malicious or careless operator, curious
viewer, attacker with access to the local machine.

## Threat → mitigation mapping

| # | Threat | Category (STRIDE) | Mitigation in the system | Where / evidence |
|---|---|---|---|---|
| 1 | **Distributed volumetric flood**: many sources each send moderate traffic, so the total overwhelms the service | Denial of service | Global sliding-window rule (`global_rps_attack`); block action applies a global token-bucket cap at `rps_suspicious`; clients active before the flood stay trusted | `detector.py`, `mitigation.py`; T1 100 %, T4: peak 358 → 60 req/s, 82 % of attack traffic dropped |
| 2 | **Application-layer (HTTP) flood**: a few clients hammer one expensive endpoint such as `/login` or `/search` | Denial of service | `app_layer_concentration` and `per_source_rps_limit` rules; abusive sources blocked outright | T4: 96 % of attack traffic dropped, peak 292 → 7 req/s |
| 3 | **Low-rate application attack / credential stuffing**: every client stays under each threshold | Denial of service / spoofing | Trained Random Forest recognises the pattern (POST-heavy, concentrated on one path) even when no threshold fires | T1: rules 2.5 % vs hybrid 100 %; `test_model_catches_low_rate_attack_that_rules_miss` |
| 4 | **Short bursts** averaged away by the 5 s window | Denial of service | 1-second buckets with a robust (median/MAD) z-score: `burst_spike` rule | T1 100 %, detected in the same second |
| 5 | **Single abusive client** hiding in normal traffic | Denial of service | Per-source sliding window plus per-source token bucket; the source is named in the explanation | T1 100 %; reason names the IP |
| 6 | **Slow ramp-up** to stay under thresholds as long as possible | Denial of service | Sliding windows are checked continuously; detection delay is measured and reported | T2 / `ramp` scenario |
| 7 | **Evasion of the ML model** (attacker shapes traffic to look "normal" to the classifier) | Tampering | The model can only *raise* a verdict; threshold rules still apply, so ML can never hide a threshold breach. The Isolation Forest flags traffic unlike normal | `test_ml_cannot_hide_threshold_breach` |
| 8 | **Model poisoning or tampered model file** (`model.joblib` replaced) | Tampering / elevation | The model is trained only from the local, seeded generator, never from user-submitted traffic. On load, the bundle's version, scikit-learn version and feature list are checked, and a mismatch triggers retraining. Rules remain a backstop. Residual risk: joblib files are pickles, so the file must stay write-protected | `model.py::_valid` |
| 9 | **Threshold tampering** (raising limits to hide an attack) | Tampering / repudiation | Only admins can change config; changes need `confirm: true` and a reason, are versioned, and are written to the hash-chained audit log. Every result stores the config version it used | Member 1: `PUT /api/config`, `/api/admin/audit/verify` |
| 10 | **Flooding the Observatory's own API** (submitting huge or endless batches) | Denial of service | API rate limits per user, 1 MB body cap, 5000-event cap, strict schemas; the engine is O(n) at ~30 ms per batch | Member 1 `rate_limit.py`; `load_test.py` shows 429s; T5 |
| 11 | **Malicious input** (injection via paths/labels, real public IPs, malformed CSV) | Tampering | Strict pydantic schemas (path regex, private IPs only, extra fields rejected), parameterised SQL, CSV formula escaping | Member 1 schemas; `test_generator_output_is_safe_and_valid` |
| 12 | **False positives blocking real users** (flash crowd, busy period) | Denial of service (self-inflicted) | Graduated response (low → allow/monitor, medium → throttle, only attack → block); bucket size tolerates short bursts; trusted sources spared | T3: 1/300 normal batches; mixed: 1.9 % of legitimate traffic dropped. Flash crowd remains a known limitation |
| 13 | **Information disclosure** of detection internals to low-privilege users | Information disclosure | Viewers see only the verdict, not rules, metrics or config (server-side RBAC) | Member 1 results route; Member 3 `ResultCard` |
| 14 | **Repudiation of decisions** ("the system never flagged it") | Repudiation | Each result stores the engine name and version, config snapshot, rules, reasons and metrics; analysis runs are audited | `analysis_results` table, audit `analysis.run` |

## Residual risks

- Spoofed or rotating source IPs weaken per-source controls (global cap is the fallback).
- Legitimate flash crowds above the thresholds are flagged.
- Low-rate application attacks are detected but not stopped by rate-based throttling.
- No TLS in the local demo (documented by Member 1).
