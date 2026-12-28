# Phases 2 and 3 · Broker evidence and simulation design

## Decision before implementation

Keep the three investigations in the original charter. Model an account
holder and another actor using a trading account, a client using an API
beyond its authority and a strategy operating outside its mandate.
Include phone replacements, recovery traffic and permitted strategies.
Separate the scenario author's answer, the observations available when a
decision is made and later information from an independent system.
Use the existing review-5.1 engine as a fixed measurement instrument.

The earlier simulator assigned MFA to every replacement, reserved service
errors inside the API burst for recovery and excluded existing algorithmic
customers from the automation incident population. In the archived May
device group, 42 of 90 pairs were identical and the other 48 differed
only in authentication method. Swapping methods reversed active incident
and control counts from 42/38 to 38/42. This diagnoses a fixture assumption.
The new generator must permit both outcomes under each of those conditions.

## What brokers can observe

| Workflow | Public evidence | Design decision |
|---|---|---|
| Account access | Zerodha describes a new-device notice before completing two-factor authentication. FINRA discusses monitoring account changes and later activity. [Kite notice](https://support.zerodha.com/category/your-zerodha-account/your-profile/mail-queries/articles/new-device-alert) · [Notice 21-18](https://www.finra.org/rules-guidance/notices/21-18) | Distinguish a notice, successful sign-in, subsequent order and a later customer response. A device confirmation has only device scope. |
| API | Kite distinguishes per-endpoint request limits, HTTP 429 and server errors. Cloudflare documents ordered request sequences. [Kite errors](https://kite.trade/docs/connect/v3/exceptions/) · [Sequence analytics](https://developers.cloudflare.com/api-shield/security/sequence-analytics/) | Simulate client and endpoint history, throttling, retries and service errors across both outcomes. Keep the cause of a burst separate from its observed responses. |
| Automation | Upstox documents the configured algorithm name on eligible app orders. Kite separates placement, fills and cancellation. [Upstox](https://upstox.com/developer/api-documentation/announcements/algo-trading-circular/) · [Kite orders](https://kite.trade/docs/connect/v3/orders/) | Track declared algorithm, app and order links. Check mandate evidence separately. Rapid cancellations alone cannot establish permission. |

These sources describe selected workflows. The proposed fields are normalized
observations that would require authorized broker integration. The rates,
timing distributions and evidence quality in our simulator are experimental
choices. No broker publishes its internal detector through these pages.

## Search beyond the initial reading list

Searches covered trading-account behaviour, risk-based authentication, API
sequence analysis, cancellation distributions, financial simulators and
public account-takeover repositories. This is a targeted review of primary
sources and project documentation. No external code or model weights were imported.

| Study or public implementation | What transfers and what needs different evidence |
|---|---|
| Shaeeri, Kazemitabar and Haghverdi (2025), [journal abstract](https://jsdp.rcisp.ac.ir/browse.php?a_id=1203&sid=1&slc_lang=en) · [SciSpace index](https://scispace.com/papers/stock-market-anomaly-detection-using-behavioral-analysis-ya31slo0jbgf) | Both links share DOI 10.61882/jsdp.22.2.31. Personal profiles, timing, volume and frequency motivate account histories. The paper studies front-running. Counterparty evidence and calibrated likelihoods would require data outside our current account stream. |
| Dong and Trinh (2025), [publisher](https://www.suaspress.org/ojs/index.php/JETBM/article/view/v2n2a03) · [full-text listing](https://www.researchgate.net/publication/390936886_Real-time_Early_Warning_of_Trading_Behavior_Anomalies_in_Financial_Markets_An_AI-driven_Approach) | Table 5 describes a chronological 18/3/3 month split. Keep history before target activity. Their reported surveillance metrics concern other anomalies, datasets and infrastructure. We have no replication of those numbers. |
| [Wiefling et al.](https://arxiv.org/abs/2206.15139) · [authors' data page](https://riskbasedauthentication.org/analysis/largescale/) | Login context and history depth matter. The published download is synthesized. A large online service cannot establish brokerage-specific rates. |
| [GitHub topic](https://github.com/topics/stock-market-analysis) · [account takeover example](https://github.com/sravyaksn/Account_Take_Over_Fraud_Detection) | The topic includes forecasting and price analysis. The banking example is closer to our use case and links login to subsequent activity on simulated accounts. Use event sequences while keeping labels outside scored payloads. |
| [ABIDES paper](https://arxiv.org/abs/1904.12066) · [JPMorgan implementation](https://github.com/jpmorganchase/abides-jpmc-public) · [IBM AMLSim](https://github.com/IBM-Labs/AMLSim) | Separate clocks, actors and scenarios from the ledger. Exchange matching and money-laundering transaction graphs answer different questions from broker session monitoring. Reuse the existing cash and holdings ledger. |
| [LOB-Bench](https://github.com/peernagy/lob_bench) | Inspect order interarrival and cancellation times separately. Our serial order simulator lacks a full order book. No claims about market impact or manipulation detection. |

## Predeclared checks

Use fresh population seeds 27001, 27002 and 27003, each with 500 accounts,
60 incidents and 60 controls evenly split by family. Keep the default
model, thresholds, operator configuration and older comparison presets
fixed. Record each seed. Check that ordinary profile types, login method,
service errors, strategy declarations and timing can overlap across labels.
Check chronology, balances, cancellations, identity links, missing telemetry,
late evidence and deterministic replay. Reconcile reviews against stored
cases. Keep the evaluator's labels and independent evidence outside the
scoring API. Count hits, lookalikes and incorrect pattern attribution
separately. Report failures. A more difficult simulation may lower recall.
These are development checks on an authored population. An independent
broker assessment remains open.
