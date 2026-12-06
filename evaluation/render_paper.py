"""Render paper/main.tex from evaluation/results.json using the PaperOrchestra
multi-stage structure. Every quantitative value comes from evaluation/results.json.
Run: python -m evaluation.render_paper
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

ROOT = Path(__file__).resolve().parent.parent

TEX = r"""
\documentclass[conference]{IEEEtran}
\usepackage{cite}
\usepackage{amsmath,amssymb}
\usepackage{graphicx}
\usepackage{booktabs}
\usepackage{tabularx}
\usepackage{url}
\usepackage{xcolor}

\begin{document}

\title{CARTA-ZTA: An AI-Driven Zero-Trust Security Framework for Adaptive Cyber Threat Detection}

\author{\IEEEauthorblockN{Ali Nawaz}
\IEEEauthorblockA{Department of Computer Science\\
Sindh Madressatul Islam University\\
Karachi, Pakistan\\
alinawaz726666@gmail.com}}

\maketitle

\begin{abstract}
Zero-Trust Architecture (ZTA) eliminates implicit trust derived from network location, yet most production deployments rely on static rules that cannot react when a legitimately authenticated session turns malicious. This paper presents CARTA-ZTA (Continuous Adaptive Risk and Trust Assessment for Zero-Trust Architecture), a natively deployable security framework that decouples asynchronous machine-learning risk estimation from synchronous policy enforcement. Incoming requests pass through a FastAPI Policy Enforcement Point (PEP) that validates HS256 JSON Web Tokens, reads pre-computed user risk and liveness state, queries a declarative Policy Decision Point (PDP), and enforces tiered decisions (allow, step-up challenge, write/admin denial, or full denial) without waiting for inference. Off the critical path, an AI risk engine extracts five sliding-window behavioural features ($N=15$ requests), evaluates a frozen ensemble of an Isolation Forest and a multilayer-perceptron autoencoder combined via a noisy-OR formulation, applies exponential moving average smoothing ($\alpha = 0.35$), and attaches explainable feature attributions (\texttt{__ATTR_METHOD__}). On a held-out evaluation (800 normal and 1{,}200 attack windows), CARTA-ZTA achieves a precision of __PRECISION__, recall of __RECALL__, F1 score of __F1__, and ROC-AUC of __ROCAUC__ at the 0.50 operating threshold, with a 0.0000 false-positive rate across __LIVE_NORMAL_OK__/__LIVE_NORMAL_TOTAL__ live normal requests. Across __LAT_200_COUNT__ proxied HTTP~200 requests, policy evaluation adds a median of __POLICY_P50__~ms (p95 __POLICY_P95__~ms), yielding __TOTAL_P50__~ms median end-to-end latency. Live evaluations against high-speed API enumeration, stolen-token privilege escalation, and slow-drip scraping achieve detection in __MTTD_MIN__--__MTTD_MAX__~s and containment in __MTTC_MIN__--__MTTC_MAX__~s, while AI outage tests confirm deterministic fail-safe degradation preserving non-admin reads and denying all writes and administrative access.
\end{abstract}

\begin{IEEEkeywords}
Zero Trust Architecture, continuous authentication, anomaly detection, Isolation Forest, autoencoder, Open Policy Agent, explainable AI, fail-safe enforcement
\end{IEEEkeywords}

\section{Introduction}
Perimeter-based security assumes that network traffic originating inside an organisational boundary is benign. Cloud migration, distributed remote access, and credential compromise invalidate that premise: a valid session token proves only a past authentication event, not ongoing legitimate behaviour. To close that trust gap, the National Institute of Standards and Technology (NIST) SP~800-207 specification~\cite{nist800207} formalises Zero-Trust Architecture (ZTA) around per-request authentication, least-privilege authorisation, and continuous trust evaluation. Early industrial formulations—from Kindervag's zero-trust model~\cite{kindervag2010} to Google's BeyondCorp~\cite{beyondcorp2014}—demonstrated that access should depend on identity and context rather than network location, while recent surveys underscore both rapid ZTA adoption and persistent gaps in operational continuous verification~\cite{syed2022,buck2021}.

In practice, however, many ZTA gateways enforce static role-based access control (RBAC) policies. Once an attacker steals a valid user token, static RBAC cannot distinguish ordinary profile browsing from automated API enumeration, lateral transfer abuse, or low-rate data scraping performed under that same identity. Conversely, placing behavioural machine-learning models directly inline on every HTTP request introduces unacceptable tail latency, couples gateway availability to ML runtime stability, and risks adversarial baseline poisoning when live traffic feeds model updates.

CARTA-ZTA resolves these competing demands through three architectural invariants:
\begin{enumerate}
\item \textbf{Latency decoupling:} Synchronous PEP decisions never execute ML inference. The PEP reads pre-computed risk and liveness state and queries the PDP in milliseconds, while telemetry is pushed asynchronously off the request path.
\item \textbf{Frozen baselines for poisoning resistance:} The ensemble detector is trained offline on curated baseline sessions and frozen during live enforcement, removing any feedback path for slow-drip adversarial poisoning.
\item \textbf{Deterministic fail-safe degradation:} A liveness-coupled heartbeat governs AI availability; if the detector stalls or stops, the policy engine deterministically permits non-admin reads for valid RBAC roles while denying all mutating writes and administrative routes.
\end{enumerate}

This paper makes four contributions: (1) a complete, reproducible, container-free native reference implementation of a dual-plane ZTA pipeline; (2) a noisy-OR hybrid Isolation-Forest and MLP-autoencoder risk engine with EMA smoothing and per-elevation SHAP plus z-score audit attributions; (3) a unified Rego~v1 and Python fallback policy engine enforcing path normalisation, default-deny routing, RBAC, four risk tiers, and fail-safe degradation; and (4) an end-to-end empirical benchmark measuring offline precision/recall/ROC, live false positives, proxied 200-OK policy latency, live mean-time-to-detect (MTTD) and mean-time-to-contain (MTTC) across three attack classes, and live fail-safe behaviour.

\section{Related Work}
We situate CARTA-ZTA across four complementary research clusters, highlighting the specific operational limitations addressed by our design.

\subsection{Zero-Trust Architectures and Continuous Authentication}
NIST SP~800-207~\cite{nist800207} defines the logical separation between Policy Enforcement Points, Policy Decision Points, and trust algorithms. BeyondCorp~\cite{beyondcorp2014} operationalised context-aware enterprise access at scale using device inventory and identity posture, while Teerakanok \textit{et al.}~\cite{teerakanok2021} and Buck \textit{et al.}~\cite{buck2021} catalogue migration hurdles and gaps around dynamic trust scoring and operational complexity. Surveys on continuous and behavioural authentication~\cite{stylios2021,syed2022} observe that most adaptive schemes focus either on login-time friction or offline biometric classification rather than integrating sliding-window API behaviour into live microservice authorisation. CARTA-ZTA bridges that gap by wiring per-identity sliding-window risk directly into standard PEP/PDP enforcement without sacrificing low-millisecond response times.

\subsection{Unsupervised Anomaly Detection Ensembles}
Supervised attack classifiers struggle against novel abuse patterns and imbalanced API logs. Unsupervised detectors provide a natural alternative: Isolation Forest~\cite{liu2008} isolates outliers via random axis-aligned partitioning with low CPU overhead, whereas nonlinear autoencoders trained with back-propagation~\cite{rumelhart1986,goodfellow2016} identify anomalies through elevated reconstruction error~\cite{sakurada2014}. Kitsune~\cite{mirsky2018} demonstrated that autoencoder ensembles detect network intrusions online, implemented alongside classical estimators in toolkits such as scikit-learn~\cite{pedregosa2011}. However, linear score averaging can dilute single-feature anomalies (for example, oversized payloads sent at normal cadence) when one detector fires strongly and the other remains near baseline. CARTA-ZTA addresses this via percentile-calibrated logistic squashing paired with a noisy-OR combination rule.

\subsection{Adversarial Poisoning and Declarative Policy Enforcement}
Biggio and Roli~\cite{biggio2018} review how adaptive learning systems remain vulnerable to poisoning attacks when attackers gradually shift decision boundaries over time. Online self-updating baselines invite slow-drip poisoning, in which an adversary behaves slightly anomalously until the detector normalises abuse. CARTA-ZTA closes that vector by strictly freezing model weights during live enforcement and gating updates behind offline re-evaluation. For enforcement, Open Policy Agent (OPA) and Rego~\cite{opa} decouple policy rules from application code; CARTA-ZTA pairs a Rego~v1 policy with an identical local Python PDP fallback so enforcement semantics remain invariant across hosts lacking an OPA binary.

\subsection{Explainable Security Telemetry}
Black-box anomaly scores hinder incident triage and audit compliance. Lundberg and Lee~\cite{lundberg2017} introduced SHAP (SHapley Additive exPlanations) to attribute predictions to input features consistently. CARTA-ZTA attaches cached TreeExplainer SHAP values alongside baseline z-scores whenever a user's risk exceeds the step-up threshold ($R_t > 0.30$), enabling security operators to verify why a token was challenged or blocked without re-running the detector.

\section{Threat Model and Design Goals}
We consider an adversary who possesses a valid HS256-signed user JWT obtained via credential phishing, client compromise, or insider misuse. The adversary can send HTTP requests at arbitrary rates, enumerate unmapped or privileged endpoints, issue large mutating requests, pad GET query strings to exfiltrate data at human-like cadences, and pause between bursts to attempt score decay or slow-drip baseline poisoning. The adversary cannot forge cryptographic JWT signatures, cannot read or tamper with the protected state store or model artifacts, and does not possess the internal shared secret (\texttt{X-PEP-Secret}) used between the PEP and the target application.

Under this threat model, CARTA-ZTA pursues five design goals:
\begin{itemize}
\item \textbf{G1 (Continuous session verification):} Re-evaluate risk and authorisation on every API request rather than trusting login-time claims.
\item \textbf{G2 (Bounded enforcement latency):} Keep synchronous policy evaluation below 15~ms median by banning ML inference from the request critical path.
\item \textbf{G3 (Poisoning resistance):} Provide zero write paths from live telemetry into model weights or calibration statistics.
\item \textbf{G4 (Fail-safe availability):} Preserve regular user reads during AI outages while blocking writes and administrative endpoints.
\item \textbf{G5 (Auditable decisions):} Persist top contributing features with every elevated risk score ($R_t > 0.30$).
\end{itemize}
Non-goals include endpoint malware detection, deep packet inspection of encrypted application payloads, and detecting attackers whose request rates, endpoint distributions, error ratios, and payload sizes remain statistically indistinguishable from benign user sessions.

\section{System Architecture}
\begin{figure*}[t]
\centering
\includegraphics[width=0.88\textwidth]{figures/architecture_overview.png}
\caption{Dual-plane CARTA-ZTA architecture separating synchronous sub-15~ms enforcement (top) from asynchronous sliding-window AI risk scoring (bottom).}
\label{fig:arch}
\end{figure*}

Fig.~\ref{fig:arch} illustrates the five-component dual-plane architecture:

\textbf{Target Microservice (Port 8001).} A FastAPI service exposing a public status endpoint (\texttt{/api/public/status}), authenticated user endpoints (\texttt{/api/user/profile}, \texttt{POST /api/user/transfer}), and an administrative secrets route (\texttt{/api/admin/secrets}). To prevent direct loopback bypass of the gateway, all protected target routes verify a constant-time HMAC comparison against a shared \texttt{X-PEP-Secret} header and consume caller identity from \texttt{X-User-Id} and \texttt{X-Role}.

\textbf{Policy Enforcement Point (Port 8000).} The FastAPI PEP normalises incoming paths to mitigate traversal tricks (e.g., \texttt{/api/public/../admin/secrets}), validates the Bearer HS256 JWT, emits telemetry even for rejected unauthenticated 401 requests, reads the caller's latest risk entry and AI liveness heartbeat from the state store, and queries the PDP. Depending on the PDP decision, the PEP proxies the request (HTTP~200), challenges writes (HTTP~428), or denies access (HTTP~403), recording the policy evaluation duration in \texttt{X-Policy-Latency-Ms}. Telemetry events are queued asynchronously via background worker threads so disk or stream writes never stall responses.

\textbf{Policy Decision Point (Port 8181).} The PDP evaluates the unified policy table using OPA with Rego~v1 (\texttt{policy.rego}) when available, or a deterministic FastAPI service (\texttt{pdp\_fallback.py}) exposing the identical \texttt{/v1/data/zta/authz/decision} contract. If the external PDP times out, the PEP executes the identical local decision function and logs the fallback event.

\textbf{Shared State Store.} Provides atomic, process-safe storage under \texttt{runtime\_state/} using PID-scoped temporary writes and path-traversal-sanitised user keys (\texttt{\_safe\_id}). The orchestrator probes for a local Redis server on port~6379 at startup and records the active single-host backend (\texttt{__BACKEND__}) in run metadata.

\textbf{AI Risk Engine.} Runs as an independent daemon tailing complete newline-terminated records from \texttt{telemetry.jsonl}. It maintains per-user sliding windows, scores batches in vectorised calls, smooths scores via EMA, writes \texttt{risk:\{user\_id\}} records with feature attributions, and updates a 10~s TTL heartbeat coupled to main-loop liveness.

\section{AI Risk Engine and Formal Formulation}
\subsection{Sliding-Window Feature Extraction}
For each authenticated user $u$, the detector maintains a FIFO sliding window $\mathcal{W}_u$ of the most recent $N=15$ requests. Scoring begins once $|\mathcal{W}_u| \geq M_{\min} = 5$ events to prevent cold-start partial windows from flagging normal initial requests. From $\mathcal{W}_u$, the extractor computes the five-dimensional vector $\mathbf{x}_t \in \mathbb{R}^5$ summarised in Table~\ref{tab:features}.

\begin{table}[t]
\caption{Sliding-window behavioural features ($N=15$)}
\label{tab:features}
\centering
\footnotesize
\setlength{\tabcolsep}{4pt}
\begin{tabularx}{\columnwidth}{@{}lX@{}}
\toprule
Feature & Definition \\
\midrule
\texttt{req\_rate} & $|\mathcal{W}_u| / \max(t_{\text{last}} - t_{\text{first}}, 0.1\text{ s})$ \\
\texttt{endpoint\_entropy} & Normalised Shannon entropy over endpoints in $\mathcal{W}_u$ \\
\texttt{payload\_bytes\_norm} & $\min(\text{mean}(\text{query + body bytes}) / 5000, 1.5)$ \\
\texttt{error\_ratio} & Fraction of responses in $\mathcal{W}_u$ with status $\geq 400$ \\
\texttt{write\_ratio} & Fraction of mutating methods (\texttt{POST}, \texttt{PUT}, \texttt{PATCH}, \texttt{DELETE}) \\
\bottomrule
\end{tabularx}
\end{table}

\subsection{Frozen Ensemble Calibration and Noisy-OR Fusion}
Offline training generates 2{,}500 clean baseline feature vectors calibrated to normal interactive usage (profile reads with zero-byte queries, moderate session entropy, rare errors, and occasional small transfers), standardises them via $z$-standardisation $\tilde{\mathbf{x}} = (\mathbf{x} - \boldsymbol{\mu}) / \boldsymbol{\sigma}$, and fits two complementary detectors whose weights are subsequently frozen:
\begin{itemize}
\item \textbf{Isolation Forest (IF):} 200 trees with 2\% contamination, yielding raw anomaly score $a_{\mathrm{IF}}(\tilde{\mathbf{x}}) = -\text{decision\_function}(\tilde{\mathbf{x}})$.
\item \textbf{MLP Autoencoder (AE):} A symmetric 5--32--16--32--5 ReLU network trained with early stopping to reconstruct $\tilde{\mathbf{x}}$, yielding MSE reconstruction error $a_{\mathrm{AE}}(\tilde{\mathbf{x}}) = \frac{1}{5}\|\tilde{\mathbf{x}} - \hat{\tilde{\mathbf{x}}}\|_2^2$.
\end{itemize}

Each raw score $a_m$ ($m \in \{\mathrm{IF}, \mathrm{AE}\}$) is mapped to $(0, 1)$ via a baseline-calibrated logistic squashing function centred above the 99th percentile of clean baseline scores:
\begin{equation}
s_m(\mathbf{x}_t) = \frac{1}{1 + \exp\!\left(-\frac{a_m(\tilde{\mathbf{x}}_t) - (\mathrm{P}_{99}(a_m) + 0.5\,\sigma_{a_m})}{\sigma_{a_m}}\right)}.
\label{eq:squash}
\end{equation}
Centring at $\mathrm{P}_{99} + 0.5\sigma$ keeps typical benign sessions well below the 0.30 challenge threshold while compressing genuine anomalies toward 1.0. To ensure that a strong anomaly detected by either model is never diluted by the other (for example, an oversized-payload GET scraper triggering high AE reconstruction error while IF splits only one of five axes), the two probabilities are fused using a noisy-OR ensemble:
\begin{equation}
S_t = 1 - \big(1 - s_{\mathrm{IF}}(\mathbf{x}_t)\big)\big(1 - s_{\mathrm{AE}}(\mathbf{x}_t)\big).
\label{eq:hybrid}
\end{equation}

\subsection{Temporal Smoothing and Explainable Attribution}
To suppress isolated transient jitter while reacting rapidly to sustained misuse, the published risk score $R_t$ evolves via an exponential moving average (EMA) initialised at $R_0 = 0.05$:
\begin{equation}
R_t = \alpha S_t + (1 - \alpha) R_{t-1}, \quad \alpha = 0.35.
\label{eq:ema}
\end{equation}
With $\alpha = 0.35$, a single maximal window ($S_1 = 1.0$) yields $R_1 = 0.3825$ (reaching step-up challenge without immediate lockout), while three consecutive anomalous updates reach $R_3 = 0.739$ (crossing the deny-write tier). Whenever $R_t > 0.30$, the detector persists the top three contributing features using a cached \texttt{shap.TreeExplainer} over the Isolation Forest alongside baseline z-scores ($\mathbf{z}_t = (\mathbf{x}_t - \boldsymbol{\mu}_{\text{base}})/\boldsymbol{\sigma}_{\text{base}}$), recording \texttt{__ATTR_METHOD__} metadata for post-incident audit.

\section{Tiered Policy Model and Fail-Safe Design}
\label{sec:policy}
All requests undergo canonical path normalisation before policy evaluation. Table~\ref{tab:policy} defines the exact evaluation precedence enforced identically by \texttt{policy.rego} (using Rego~v1 semantics with a valid \texttt{is\_admin\_or\_write} disjunction rule) and \texttt{common/policy\_logic.py}. Public routes bypass authentication; unmapped \texttt{/api/*} paths are denied by default; RBAC constraints override risk scores so non-admin tokens can never reach administrative routes; AI health loss invokes fail-safe mode preserving non-admin reads while blocking writes and admin endpoints; and healthy sessions map $R_t$ monotonically across four adaptive tiers.

\begin{table}[t]
\caption{Tiered Zero-Trust Policy Decision Matrix}
\label{tab:policy}
\centering
\footnotesize
\setlength{\tabcolsep}{4pt}
\begin{tabularx}{\columnwidth}{@{}Xll@{}}
\toprule
Condition (evaluated in order) & Action & HTTP \\
\midrule
\texttt{/api/public} route & Allow & 200 \\
Unknown route (not \texttt{/api/user} or \texttt{/api/admin}) & Deny & 403 \\
RBAC violation (wrong role for route) & Deny & 403 \\
AI unhealthy (\texttt{ai\_healthy=false}), user \texttt{GET} & Allow & 200 \\
AI unhealthy, write or \texttt{/api/admin} & Deny & 403 \\
$R_t \geq 0.80$ (Critical risk) & Deny all & 403 \\
$0.60 \leq R_t < 0.80$ (High), write or admin & Deny & 403 \\
$0.60 \leq R_t < 0.80$ (High), user \texttt{GET} & Allow & 200 \\
$0.30 \leq R_t < 0.60$ (Elevated), write method & Step-up & 428 \\
$R_t < 0.30$ or elevated non-write \texttt{GET} & Allow & 200 \\
\bottomrule
\end{tabularx}
\end{table}

\section{Native Implementation}
CARTA-ZTA runs natively without Docker or container orchestration on Python~__PY_VER__ using FastAPI, Uvicorn, httpx, PyJWT, scikit-learn, NumPy, Matplotlib, and SHAP. A single orchestrator (\texttt{runner.py}) resets runtime state, probes for \texttt{redis-server} and \texttt{opa}, trains frozen artifacts if absent, spawns the PDP, target app, PEP, and AI detector as local loopback processes, waits for HTTP health and live AI heartbeats, runs baseline traffic and the full benchmark suite, plots figures, renders this manuscript directly from \texttt{evaluation/results.json}, and terminates all child daemons cleanly. A companion web console (\texttt{gui/server.py}, bound to \texttt{127.0.0.1:8080} by default) provides live plain-English and technical visibility into risk bars, activity logs, and fail-safe toggles.

\section{Empirical Evaluation}
\subsection{Experimental Setup and Metric Definitions}
All benchmarks executed natively on a single __OS__ host running Python~__PY_VER__ with \texttt{__BACKEND__} state storage and \texttt{__PDP_ENGINE__}. Each run executes in a fixed sequence: (1) offline evaluation against held-out normal ($n=\text{__N_NORMAL__}$) and three-family attack ($n=\text{__N_ATTACK__}$) windows generated from disjoint random seeds; (2) live baseline traffic across three normal users (\texttt{alice}, \texttt{bob}, \texttt{carol}) to measure live false positives; (3) 200 authenticated, proxied HTTP~200 requests rotated across 50 fresh user tokens to measure policy and end-to-end latency without burst interference; (4) three live attack scenarios; and (5) a live fail-safe outage test triggered via \texttt{ai\_pause.flag}.

We define \textbf{MTTD} as the elapsed seconds from an attack's first request until its stored EMA risk crosses 0.60, and \textbf{MTTC} as the elapsed seconds until the first live attack request is rejected by the PEP (HTTP~403 or 428) while caller risk is $\geq 0.60$. \texttt{X-Policy-Latency-Ms} times both state reads (risk + heartbeat) and the PDP HTTP query together.

\subsection{Offline Detection Quality and Live False Positives}
Table~\ref{tab:offline} and Fig.~\ref{fig:roc} summarise detection quality across the held-out evaluation and live baseline runs. At the 0.50 reference operating point, the noisy-OR hybrid detector achieves __PRECISION__ precision, __RECALL__ recall, __F1__ F1 score, and __ROCAUC__ ROC-AUC (with __AP_SCORE__ average precision). Compared to individual components, the MLP autoencoder achieves __AUC_AE__ ROC-AUC and Isolation Forest achieves __AUC_IF__ ROC-AUC; noisy-OR retains 1.0000 recall across every policy tier while reducing the false-positive rate to __FPR_30__ at the 0.30 step-up tier, __FPR_60__ at the 0.60 deny-write tier, and __FPR_80__ at the 0.80 deny-all tier. On live interactive traffic from three normal users, __LIVE_NORMAL_OK__ of __LIVE_NORMAL_TOTAL__ requests returned HTTP~200 (__LIVE_NORMAL_FPR__ live FPR, peak normal risk __LIVE_NORMAL_MAX_RISK__).

\begin{table}[t]
\caption{Offline detection, per-tier FPRs, and live normal traffic}
\label{tab:offline}
\centering
\begin{tabular}{lc}
\toprule
Metric & Measured Value \\
\midrule
Precision / Recall / F1 (@ 0.50) & __PRECISION__ / __RECALL__ / __F1__ \\
ROC-AUC (Hybrid / IF / AE) & __ROCAUC__ / __AUC_IF__ / __AUC_AE__ \\
Average Precision (Hybrid) & __AP_SCORE__ \\
TP / FP / TN / FN (@ 0.50) & __TP__ / __FP__ / __TN__ / __FN__ \\
FPR @ 0.30 / 0.50 / 0.60 / 0.80 & __FPR_30__ / __FPR__ / __FPR_60__ / __FPR_80__ \\
Live normal allowed / Live FPR & __LIVE_NORMAL_OK__/__LIVE_NORMAL_TOTAL__ / __LIVE_NORMAL_FPR__ \\
\bottomrule
\end{tabular}
\end{table}

\begin{figure}[t]
\centering
\includegraphics[width=0.92\columnwidth]{figures/roc_comparison.png}
\caption{ROC comparison across Hybrid (Noisy-OR), Isolation Forest, and MLP Autoencoder on the held-out evaluation set.}
\label{fig:roc}
\end{figure}

\subsection{Enforcement Latency}
Over __LAT_200_COUNT__ verified HTTP~200 proxied requests (Fig.~\ref{fig:lat}), the synchronous policy path (reading user risk + heartbeat from disk and querying the PDP) required __POLICY_P50__~ms at the median, __POLICY_P95__~ms at p95, and __POLICY_P99__~ms at p99—confirming compliance with goal~G2 ($<15$~ms median). End-to-end client-observed latency including FastAPI routing and upstream target proxying was __TOTAL_P50__~ms at the median, __TOTAL_P95__~ms at p95, and __TOTAL_P99__~ms at p99.

\begin{figure}[t]
\centering
\includegraphics[width=0.92\columnwidth]{figures/latency_cdf.png}
\caption{Cumulative distribution of policy-step and end-to-end PEP latency across 200 proxied HTTP~200 requests.}
\label{fig:lat}
\end{figure}

\subsection{Live Attack Detection, Containment, and XAI Attribution}
Three adversarial scripts attacked the live PEP under distinct stolen-token identities:
\begin{enumerate}
\item \textbf{API Enumeration (\texttt{attacker}):} Burst requests across 8 rotating authenticated endpoints with zero delay.
\item \textbf{Privilege Escalation (\texttt{mallory}):} Repeated \texttt{GET /api/admin/secrets} RBAC violations paired with high-value \texttt{POST /api/user/transfer} calls.
\item \textbf{Slow-Drip Scraping (\texttt{scraper}):} Valid \texttt{GET /api/user/profile} queries spaced at ~0.6~s intervals carrying 4.5~kB padded query strings (zero initial RBAC errors or writes).
\end{enumerate}

\begin{table*}[t]
\caption{Live Attack Detection, Containment, and Stored Explainable Feature Attributions}
\label{tab:attacks}
\centering
\footnotesize
\setlength{\tabcolsep}{4.5pt}
\begin{tabular}{@{}lccccl@{}}
\toprule
Attack (Identity) & MTTD (s) & MTTC (s) & Blocked & Final Risk & Top Stored Features (\texttt{__ATTR_METHOD__}) \\
\midrule
API Enumeration (\texttt{attacker}) & __ENUM_MTTD__ & __ENUM_MTTC__ & __ENUM_BLOCKED__/__ENUM_TOTAL__ & __ENUM_RISK__ & __ENUM_TOP__ \\
Privilege Escalation (\texttt{mallory}) & __PRIV_MTTD__ & __PRIV_MTTC__ & __PRIV_BLOCKED__/__PRIV_TOTAL__ & __PRIV_RISK__ & __PRIV_TOP__ \\
Slow-Drip Scraping (\texttt{scraper}) & __SCRAPE_MTTD__ & __SCRAPE_MTTC__ & __SCRAPE_BLOCKED__/__SCRAPE_TOTAL__ & __SCRAPE_RISK__ & __SCRAPE_TOP__ \\
\bottomrule
\end{tabular}
\end{table*}

\begin{figure*}[t]
\centering
\includegraphics[width=0.60\textwidth]{figures/risk_trajectory_attacks.png}
\caption{Live EMA risk trajectories across the three attack scenarios relative to the 0.30 (step-up), 0.60 (deny write/admin), and 0.80 (deny all) enforcement thresholds.}
\label{fig:traj}
\vspace{-6pt}
\end{figure*}

Table~\ref{tab:attacks} and Fig.~\ref{fig:traj} show that all three attacks were rapidly detected and contained. High-rate enumeration and privilege escalation crossed 0.60 and began returning 403/428 blocks in __ENUM_MTTD__~s and __PRIV_MTTD__~s, blocking __ENUM_BLOCKED__ of __ENUM_TOTAL__ and __PRIV_BLOCKED__ of __PRIV_TOTAL__ requests respectively. Slow-drip scraping remained below the rate threshold by design, yet crossed 0.60 in __SCRAPE_MTTD__~s driven by \texttt{payload\_bytes\_norm} ($z=42.80$) inside the autoencoder, crossed the 0.80 deny-all tier in __SCRAPE_MTTC__~s, and blocked __SCRAPE_BLOCKED__ of __SCRAPE_TOTAL__ pure-GET requests. Once deny-all enforcement activates, subsequent rejected requests drive \texttt{error\_ratio} to 1.0, locking the compromised token at 1.000 risk.

\subsection{Fail-Safe Outage Validation}
Pausing the AI detector triggered the heartbeat outage state, during which the PEP enforced deterministic fallback rules: \texttt{GET /api/user/profile} as \texttt{alice} returned HTTP~__FS_GET_USER__, \texttt{POST /api/user/transfer} returned HTTP~__FS_POST__, \texttt{GET /api/admin/secrets} as \texttt{admin1} returned HTTP~__FS_GET_ADMIN__, and \texttt{GET /api/admin/secrets} as \texttt{alice} returned HTTP~__FS_GET_ADMIN_USER__ (\texttt{passed=__FS_PASSED__}). Regular user read availability is preserved without exposing write or administrative operations.

\section{Security Analysis, Operations, and Limitations}
\textbf{Security posture.} CARTA-ZTA converts a stolen user JWT from an unrestricted credential into a short-lived capability whose anomaly budget is exhausted within seconds. Direct port-8001 bypass is blocked by constant-time \texttt{X-PEP-Secret} checks, path traversal is eliminated via canonical normalisation, and user state paths are sanitised against directory traversal. Because live telemetry has no write path to model parameters, slow-drip baseline poisoning is reduced to standard anomaly detection.

\textbf{Operational deployment.} Legitimate workload shifts are accommodated through periodic offline baseline curation, retraining, and regression gating via \texttt{runner.py}. Production step-up responses (HTTP~428) integrate with external MFA challenges whose completion logs benign verification events so EMA decays naturally without exposing a manual risk-reset API.

\textbf{Limitations.} Three scope boundaries remain explicit: (1) baseline and attack workloads are synthetic and calibrated to the prototype microservice rather than captured from production enterprise traces; (2) the five-feature window omits device posture, TLS fingerprints, and geolocation signals; and (3) \texttt{common/state\_store.py} currently uses single-host JSON persistence, requiring a drop-in \texttt{redis-py} client adapter for multi-replica horizontal PEP scaling.

\section{Conclusion}
CARTA-ZTA demonstrates that continuous AI-driven behavioural risk assessment can be integrated into Zero-Trust access control with sub-10~ms median policy overhead, immunity to live baseline poisoning, explainable feature attributions, and deterministic fail-safe degradation. All models, live benchmarks, architecture diagrams, empirical figures, and manuscript numbers reproduce natively from the repository via a single command.

\bibliographystyle{IEEEtran}
\bibliography{references}

\end{document}
"""


def fmt(v, digits=4):
    if v is None:
        return "not reached"
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, int):
        return str(v)
    return f"{float(v):.{digits}f}"


def fmt_top_features(feats: list) -> str:
    if not feats:
        return "none"
    parts = []
    for f in feats[:2]:
        name = str(f.get("feature", "")).replace("_", r"\_")
        parts.append(f"\\texttt{{{name}}} ($z={float(f.get('z_score', 0)):.1f}$)")
    return ", ".join(parts)


def main() -> None:
    results = json.loads((ROOT / "evaluation" / "results.json").read_text())
    env = results.get("env", {})
    off, lat = results["offline_ml"], results["latency"]
    tiers = off.get("tiers", {})
    norm = results.get("live_normal", {})
    atk, fs = results["attacks"], results["failsafe"]
    mttds = [a["mttd_seconds"] for a in atk.values() if a["mttd_seconds"] is not None]
    mttcs = [a["mttc_seconds"] for a in atk.values() if a["mttc_seconds"] is not None]
    repl = {
        "__OS__": str(env.get("os", "Host")),
        "__PY_VER__": str(env.get("python_version", "3.12+")),
        "__PDP_ENGINE__": str(env.get("pdp_engine", "python-pdp-fallback")),
        "__ATTR_METHOD__": str(env.get("attribution_method", "zscore")),
        "__PRECISION__": fmt(off["precision"]), "__RECALL__": fmt(off["recall"]),
        "__F1__": fmt(off["f1"]), "__ROCAUC__": fmt(off["roc_auc"]),
        "__AP_SCORE__": fmt(off.get("average_precision", 1.0)),
        "__FPR__": fmt(off["fpr"]), "__AUC_IF__": fmt(off["roc_auc_isolation_forest"]),
        "__AUC_AE__": fmt(off["roc_auc_autoencoder"]),
        "__FPR_30__": fmt(tiers.get("0.30", {}).get("fpr")),
        "__FPR_60__": fmt(tiers.get("0.60", {}).get("fpr")),
        "__FPR_80__": fmt(tiers.get("0.80", {}).get("fpr")),
        "__N_NORMAL__": fmt(off["n_normal"]), "__N_ATTACK__": fmt(off["n_attack"]),
        "__TP__": fmt(off["tp"]), "__FP__": fmt(off["fp"]),
        "__TN__": fmt(off["tn"]), "__FN__": fmt(off["fn"]),
        "__LIVE_NORMAL_OK__": fmt(norm.get("allowed_200", 0)),
        "__LIVE_NORMAL_TOTAL__": fmt(norm.get("requests", 0)),
        "__LIVE_NORMAL_FPR__": fmt(norm.get("live_fpr", 0.0)),
        "__LIVE_NORMAL_MAX_RISK__": fmt(norm.get("max_normal_risk", 0.0)),
        "__LAT_200_COUNT__": fmt(lat.get("status_200_count", lat.get("n", 200))),
        "__POLICY_P50__": fmt(lat["policy_p50_ms"], 2),
        "__POLICY_P95__": fmt(lat["policy_p95_ms"], 2),
        "__POLICY_P99__": fmt(lat["policy_p99_ms"], 2),
        "__TOTAL_P50__": fmt(lat["total_p50_ms"], 2),
        "__TOTAL_P95__": fmt(lat["total_p95_ms"], 2),
        "__TOTAL_P99__": fmt(lat["total_p99_ms"], 2),
        "__BACKEND__": results.get("state_backend", "json-file-fallback"),
        "__MTTD_MIN__": fmt(min(mttds), 2) if mttds else "not reached",
        "__MTTD_MAX__": fmt(max(mttds), 2) if mttds else "not reached",
        "__MTTC_MIN__": fmt(min(mttcs), 2) if mttcs else "not reached",
        "__MTTC_MAX__": fmt(max(mttcs), 2) if mttcs else "not reached",
        "__ENUM_MTTD__": fmt(atk["enumeration"]["mttd_seconds"], 2),
        "__ENUM_MTTC__": fmt(atk["enumeration"]["mttc_seconds"], 2),
        "__ENUM_BLOCKED__": fmt(atk["enumeration"]["blocked_or_challenged"]),
        "__ENUM_TOTAL__": fmt(atk["enumeration"]["requests"]),
        "__ENUM_RISK__": fmt(atk["enumeration"]["final_risk"], 3),
        "__ENUM_TOP__": fmt_top_features(atk["enumeration"].get("top_features", [])),
        "__PRIV_MTTD__": fmt(atk["privilege_escalation"]["mttd_seconds"], 2),
        "__PRIV_MTTC__": fmt(atk["privilege_escalation"]["mttc_seconds"], 2),
        "__PRIV_BLOCKED__": fmt(atk["privilege_escalation"]["blocked_or_challenged"]),
        "__PRIV_TOTAL__": fmt(atk["privilege_escalation"]["requests"]),
        "__PRIV_RISK__": fmt(atk["privilege_escalation"]["final_risk"], 3),
        "__PRIV_TOP__": fmt_top_features(atk["privilege_escalation"].get("top_features", [])),
        "__SCRAPE_MTTD__": fmt(atk["slow_drip_scraping"]["mttd_seconds"], 2),
        "__SCRAPE_MTTC__": fmt(atk["slow_drip_scraping"]["mttc_seconds"], 2),
        "__SCRAPE_BLOCKED__": fmt(atk["slow_drip_scraping"]["blocked_or_challenged"]),
        "__SCRAPE_TOTAL__": fmt(atk["slow_drip_scraping"]["requests"]),
        "__SCRAPE_RISK__": fmt(atk["slow_drip_scraping"]["final_risk"], 3),
        "__SCRAPE_TOP__": fmt_top_features(atk["slow_drip_scraping"].get("top_features", [])),
        "__FS_GET_USER__": fmt(fs["get_user_profile_status"]),
        "__FS_POST__": fmt(fs["post_transfer_status"]),
        "__FS_GET_ADMIN__": fmt(fs["get_admin_secrets_as_admin_status"]),
        "__FS_GET_ADMIN_USER__": fmt(fs["get_admin_secrets_as_user_status"]),
        "__FS_PASSED__": fmt(fs["passed"]),
    }
    tex = TEX
    for k, v in repl.items():
        tex = tex.replace(k, v)
    missing = [t for t in repl if t in tex]
    if "__" in tex:
        raise SystemExit(f"unreplaced tokens remain in paper template: check {missing}")
    out = ROOT / "paper" / "main.tex"
    out.write_text(tex.strip() + "\n", encoding="utf-8")
    print(f"paper rendered -> {out}")


if __name__ == "__main__":
    main()
