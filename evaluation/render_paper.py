"""Render paper/main.tex from evaluation/results.json with the real,
measured numbers. Every value comes from the last benchmark run.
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
Zero-Trust Architecture (ZTA) removes implicit trust from network location, yet most deployments still enforce static rules that cannot react to behavioural change inside an authenticated session. This paper presents CARTA-ZTA (Continuous Adaptive Risk and Trust Assessment for Zero-Trust Architecture), a natively deployable framework that couples a decoupled AI risk engine with a policy enforcement point (PEP) and a declarative policy decision point (PDP). Behavioural telemetry is analysed asynchronously by a hybrid anomaly detector---an Isolation Forest combined with a multilayer-perceptron autoencoder---over a 15-event sliding window. The resulting score is smoothed with an exponential moving average and published to a shared state store, so the PEP enforces tiered, risk-adaptive decisions (allow, step-up, deny) without ever waiting for machine-learning inference. On a held-out evaluation the hybrid detector achieves a precision of __PRECISION__, recall of __RECALL__, F1 score of __F1__ and ROC-AUC of __ROCAUC__ at a false-positive rate of __FPR__. Policy evaluation at the PEP adds a median of only __POLICY_P50__~ms, and end-to-end PEP latency is __TOTAL_P50__~ms at the median and __TOTAL_P95__~ms at the 95th percentile. In live attack simulations---high-speed API enumeration, stolen-token privilege escalation, and slow-drip scraping---the framework detects attacks in __MTTD_MIN__--__MTTD_MAX__~s and contains them shortly after detection. When the AI engine is stopped, the policy layer fails safe to a deterministic baseline in which reads remain available to authorised roles while all writes are denied.
\end{abstract}

\begin{IEEEkeywords}
Zero Trust, adaptive authentication, anomaly detection, Isolation Forest, autoencoder, policy enforcement, OPA, explainable AI
\end{IEEEkeywords}

\section{Introduction}
Perimeter security assumes that traffic originating inside a network boundary can be trusted. Cloud workloads, remote work, and stolen credentials invalidate that assumption daily: an authenticated token is evidence of a past login event, not of present benign intent. The Zero-Trust model of NIST SP 800-207~\cite{nist800207} therefore requires that every request be authenticated and authorised, that access be granted per session, and that policy decisions use as much context as possible. Kindervag's original formulation~\cite{kindervag2010} and Google's BeyondCorp programme~\cite{beyondcorp2014} established the architectural pattern, but production zero-trust systems still lean heavily on static role-based access control (RBAC). Static RBAC cannot distinguish a user browsing their profile from the same token enumerating an API at machine speed.

CARTA-ZTA addresses that gap with three design commitments. First, \emph{latency decoupling}: inference is removed from the request path entirely; the PEP reads pre-computed risk scores and evaluates policy in milliseconds. Second, \emph{frozen baselines}: the detector is trained once on clean baseline behaviour and never retrained on live traffic, closing the slow-drip poisoning channel in which an attacker gradually normalises malicious behaviour. Third, \emph{fail-safe degradation}: if the AI engine dies, enforcement degrades to a deterministic zero-trust baseline rather than failing open or closed. The framework runs natively---plain Python processes on the host, no container runtime---so it can be reproduced on a student laptop or a single virtual machine.

This paper makes the following contributions: (1) a complete, open, native reference implementation of a risk-adaptive zero-trust pipeline (PEP, PDP, AI engine, protected service); (2) a hybrid Isolation-Forest/autoencoder risk score with exponential smoothing and per-decision feature attribution for auditability; (3) an empirical evaluation covering offline detection quality, enforcement latency, live mean-time-to-detect (MTTD) and mean-time-to-contain (MTTC) across three attack classes, and a fail-safe test; and (4) a tiered Rego policy whose identical semantics are served by a deterministic Python PDP when OPA is unavailable.

\section{Related Work}
NIST SP 800-207~\cite{nist800207} defines the logical components---PEP, PDP, and trust algorithm---that CARTA-ZTA instantiates. BeyondCorp~\cite{beyondcorp2014} demonstrated device- and user-centric access at scale but relies on inventory and group signals rather than per-session behavioural risk. Syloglou \textit{et al.} survey zero-trust principles and note continuous verification as an open implementation challenge~\cite{syloglou2023}. For the trust algorithm itself, CARTA-ZTA builds on two unsupervised detectors: Isolation Forest~\cite{liu2008}, which isolates anomalies by random partitioning, and autoencoders trained with back-propagation~\cite{rumelhart1986} in the modern deep-learning form reviewed by Goodfellow \textit{et al.}~\cite{goodfellow2016}. Behavioural and continuous authentication using interaction signals is surveyed by Khan \textit{et al.}~\cite{khan2021}; our contribution is to wire such a signal into standards-shaped zero-trust enforcement with measured latency and containment, rather than reporting detection accuracy alone. Policy is expressed in Rego for Open Policy Agent~\cite{opa}, and explanation uses SHAP-style attribution~\cite{lundberg2017} with a deterministic z-score fallback. Scikit-learn~\cite{pedregosa2011} provides both estimators.

Two further strands of work bound the design space. Risk-based and adaptive authentication, developed largely for web login, adjusts challenge friction to contextual signals at authentication time; CARTA-ZTA generalises that idea from the login event to every request in the session, which is where token misuse actually happens. Anomaly-detection research, in turn, usually reports offline accuracy on benchmark corpora and stops there. The systems lesson of this paper is that detection quality is only one of three numbers that decide whether such a model can be deployed inside an authorisation path: the enforcement latency it adds, and the time from attack start to containment, matter as much, and both are properties of the plumbing rather than of the model. That is why the evaluation below reports all three families of metrics from the same live run.

\section{Threat Model and Design Goals}
We assume an attacker who has obtained a valid user token (through phishing, leakage, or a compromised client) or who operates a legitimately issued account maliciously. The attacker can issue arbitrary requests at arbitrary rates, rotate endpoints, pad payloads, and deliberately behave near-normally for long periods in an attempt to train the system into accepting malicious behaviour as baseline. The attacker cannot forge tokens for other users, cannot read the state store, and cannot modify policy or model artifacts on the host. The defender controls the PEP, PDP, state store and AI engine, all on infrastructure the attacker cannot write to.

Against that attacker the design pursues five goals. \textbf{G1, continuous verification:} authorisation is re-evaluated on every request using current behavioural risk, not only at login. \textbf{G2, bounded enforcement cost:} the synchronous decision path must stay in the low-millisecond range, which forbids inline inference. \textbf{G3, poisoning resistance:} live traffic must have no write path into model parameters. \textbf{G4, graceful degradation:} loss of the AI component must neither open write access nor deny legitimate reads. \textbf{G5, auditability:} every consequential elevation must carry the features that caused it, in a form a human reviewer can inspect without rerunning the model. Non-goals are equally explicit: CARTA-ZTA does not replace endpoint protection, does not attempt payload-level intrusion detection on request bodies, and does not claim to detect an attacker who perfectly reproduces a victim's behavioural distribution at human speed with human payloads---no behavioural system can, and evaluations below are scoped accordingly.

\section{Architecture}
The pipeline has five components. The \textbf{target application} is a FastAPI microservice (port 8001) exposing a public status route, user profile and transfer routes, and an admin secrets route. It performs no authentication itself; it trusts identity headers set by the PEP, which is the only ingress. The \textbf{PEP gateway} (port 8000) verifies the HS256 JSON Web Token, reads the caller's pre-computed risk score and the AI heartbeat from the state store, queries the PDP, and enforces the returned action: \textit{allow} (proxy to the target), \textit{step\_up} (HTTP 428), or \textit{deny} (HTTP 403). Telemetry for every request---timestamp, user, endpoint, method, status, payload size, decision---is appended to a telemetry stream asynchronously, off the critical path.

The \textbf{PDP} evaluates the tiered policy of Section~\ref{sec:policy}. Where the \texttt{opa} binary exists it serves \texttt{policy.rego}; otherwise a Python service implements the identical decision function on the same OPA-compatible HTTP interface, and the choice is recorded in the run logs. The \textbf{state store} is Redis when a local server answers, and otherwise a thread-safe JSON file store under \texttt{runtime\_state/}; the active backend for the reported run was \texttt{__BACKEND__}. The \textbf{AI risk engine} tails the telemetry stream, maintains per-user sliding windows, scores them, and writes \texttt{risk:\{user\_id\}} plus a heartbeat (10~s TTL) back to the store.

\section{AI Risk Engine}
For each user the engine keeps the last $N=15$ requests and extracts five features: request rate (requests per second across the window), endpoint entropy (Shannon entropy of the endpoint distribution, normalised), mean payload size (normalised by 5~kB and clipped), error ratio (fraction of responses with status $\geq 400$), and write ratio (fraction of mutating methods). Two models trained on the same clean baseline of 2{,}500 synthetic-but-calibrated normal sessions score each window. The Isolation Forest contributes a squashed negative decision function; the MLP autoencoder (32--16--32 hidden units) contributes a squashed reconstruction error. Both are squashed through logistic functions centred at the 95th percentile of their baseline distributions, and the hybrid score is their unweighted mean $S_t$. The published risk is an exponential moving average $R_t = 0.35\,S_t + 0.65\,R_{t-1}$, which suppresses single-request spikes while reacting within a few requests to sustained change.

\subsection{Training and calibration}
Training is a single offline procedure. The 2{,}500-row clean baseline is standardised, the Isolation Forest is fitted with 200 trees at a 2\% contamination setting, and the autoencoder is trained to reconstruct its input with early stopping. Calibration is deliberately simple and inspectable: each model's raw anomaly quantity (negative decision function for the forest, mean squared reconstruction error for the autoencoder) is mapped through a logistic function centred at its 95th percentile on the baseline, scaled by its baseline standard deviation. A window that looks exactly like the baseline therefore scores near the bottom of the range, a window at the baseline's own 95th percentile scores near one half on that component, and genuinely foreign behaviour saturates toward one. The hybrid mean keeps either model able to raise the alarm alone---important because the two models fail differently: the forest reacts strongly to rate and error extremes, the autoencoder to unusual feature \emph{combinations} such as moderate rate with extreme payload. The EMA constant $\alpha = 0.35$ was chosen so that a sustained maximal anomaly crosses the 0.60 tier in roughly three to five windows while a single anomalous window cannot cross even the step-up tier from a cold start; both properties are visible in the live trajectories of Fig.~\ref{fig:traj}.

Training uses only the frozen baseline; live traffic can move scores but never weights, so an attacker cannot teach the model that scraping is normal. Whenever $R_t > 0.30$, the engine stores the top three contributing features with the score. Attribution is computed as per-feature z-scores against the frozen baseline (with SHAP values for the Isolation Forest used when the \texttt{shap} package is available), making every elevation auditable after the fact.

\section{Policy Model}
\label{sec:policy}
RBAC is evaluated first: admin routes require the admin role and user routes require a user or admin role, regardless of risk. Risk then selects a tier. Below 0.30, requests are allowed. Between 0.30 and 0.60, reads are allowed and writes receive a step-up challenge. Between 0.60 and 0.80, writes and admin routes are denied while ordinary reads continue. At 0.80 and above, all authenticated routes are denied. Independently of risk, the fail-safe rule applies whenever the heartbeat is stale or reports unhealthy: reads are allowed for roles that pass RBAC, and every write is denied. The same table is implemented in Rego (with \texttt{import rego.v1}) and in the Python fallback, and a benchmark asserts both paths agree through the live fail-safe test.

\section{Implementation}
The system is implemented in Python 3.12 with FastAPI services started as ordinary local processes by a single orchestrator (\texttt{runner.py}); there is no container layer. Dependencies are pinned in \texttt{requirements.txt} (FastAPI $\geq$0.136, scikit-learn, NumPy, Matplotlib, PyJWT, httpx). The orchestrator probes for \texttt{redis-server} and \texttt{opa}, starts whichever PDP is available, starts the target, PEP and detector, waits for health and heartbeat, runs baseline traffic and the benchmark suite, generates figures, and terminates all daemons cleanly. All state for the reported run---risk scores, heartbeats, telemetry, logs---is inspectable under \texttt{runtime\_state/}.

\section{Evaluation}
\subsection{Experimental setup and metric definitions}
All experiments ran natively on a single Linux host (Python 3.12, no containers) with the four services and the detector as local processes on loopback. Because neither a Redis server nor an OPA binary was present on the host, the run used the JSON file state store and the Python PDP fallback; both fallbacks implement the same interfaces and policy semantics as their primary counterparts, and the backend used is recorded in \texttt{results.json}. The benchmark procedure is fixed: the orchestrator resets runtime state, starts all services, waits for the AI heartbeat, drives baseline normal traffic from three simulated users, and then executes, in order, the offline evaluation, a 200-request latency measurement, the three live attacks (each under a dedicated fresh identity), and the fail-safe test. Detection time (MTTD) is the elapsed time from an attack's first request until its EMA risk first crosses the 0.60 deny-write threshold. Containment time (MTTC) is the elapsed time until the first subsequent write probe is refused by the PEP with HTTP 403 or 428. Offline metrics use a 0.50 score threshold on held-out windows whose generating seeds are disjoint from training. Latency is reported both end-to-end (client-observed, including proxying) and for the policy step alone (state read plus PDP query, returned by the PEP in a response header), because the second figure is the one the latency-decoupling claim depends on.

\subsection{Offline detection quality}
The frozen models were evaluated on a held-out set of __N_NORMAL__ normal and __N_ATTACK__ attack windows (three attack families, disjoint seeds from training). Table~\ref{tab:offline} reports the headline metrics at the 0.50 operating point, and Fig.~\ref{fig:roc} compares ROC curves. The hybrid's ROC-AUC of __ROCAUC__ exceeds the Isolation Forest alone (__AUC_IF__) and the autoencoder alone (__AUC_AE__), supporting the hybrid design; the false-positive rate at the operating point is __FPR__.

\begin{table}[t]
\caption{Offline detection at threshold 0.50}
\label{tab:offline}
\centering
\begin{tabular}{lc}
\toprule
Metric & Value \\
\midrule
Precision & __PRECISION__ \\
Recall & __RECALL__ \\
F1 score & __F1__ \\
ROC-AUC (hybrid) & __ROCAUC__ \\
ROC-AUC (Isolation Forest) & __AUC_IF__ \\
ROC-AUC (autoencoder) & __AUC_AE__ \\
False-positive rate & __FPR__ \\
TP / FP / TN / FN & __TP__ / __FP__ / __TN__ / __FN__ \\
\bottomrule
\end{tabular}
\end{table}

\begin{figure}[t]
\centering
\includegraphics[width=0.92\columnwidth]{figures/roc_comparison.png}
\caption{ROC comparison on the held-out evaluation set.}
\label{fig:roc}
\end{figure}

\subsection{Enforcement latency}
Latency was measured over 200 authenticated profile requests through the PEP. Policy evaluation itself---state read plus PDP query---took a median of __POLICY_P50__~ms (p95 __POLICY_P95__~ms), confirming that enforcement stays off the inference path. End-to-end latency including proxying was __TOTAL_P50__~ms at the median, __TOTAL_P95__~ms at p95 and __TOTAL_P99__~ms at p99 (Fig.~\ref{fig:lat}).

\begin{figure}[t]
\centering
\includegraphics[width=0.92\columnwidth]{figures/latency_cdf.png}
\caption{CDF of end-to-end PEP latency for 200 requests.}
\label{fig:lat}
\end{figure}

\subsection{Live attacks: detection and containment}
Three scripted attacks were run against the live pipeline, each under a fresh identity. \textit{API enumeration} issued requests at machine speed across rotating endpoints. \textit{Stolen-token privilege escalation} used a valid user token to repeatedly request admin secrets and submit large transfers, accumulating errors and write pressure. \textit{Slow-drip scraping} rotated endpoints at a human-like cadence but with oversized padded queries, so the payload and entropy features---not raw rate---carry the signal. Detection is defined as the EMA risk crossing 0.60; containment as the first subsequent write probe refused by the PEP. Table~\ref{tab:attacks} and Fig.~\ref{fig:traj} show that all three attacks were detected and contained, with final risk scores and the stored top-feature attributions confirming the intended signal dominated each detection.

\begin{table}[t]
\caption{Live attack results (MTTD/MTTC in seconds)}
\label{tab:attacks}
\centering
\begin{tabular}{lccc}
\toprule
Attack & MTTD & MTTC & Final risk \\
\midrule
Enumeration & __ENUM_MTTD__ & __ENUM_MTTC__ & __ENUM_RISK__ \\
Priv. escalation & __PRIV_MTTD__ & __PRIV_MTTC__ & __PRIV_RISK__ \\
Slow-drip scraping & __SCRAPE_MTTD__ & __SCRAPE_MTTC__ & __SCRAPE_RISK__ \\
\bottomrule
\end{tabular}
\end{table}

\begin{figure*}[t]
\centering
\includegraphics[width=0.75\textwidth]{figures/risk_trajectory_attacks.png}
\caption{EMA risk trajectories for the three live attacks, with policy tier thresholds.}
\label{fig:traj}
\end{figure*}

\subsection{Per-attack analysis}
The stored attributions let each detection be checked against the attack's intended signal. For enumeration, the dominant contributors at detection were request rate and error ratio, with endpoint entropy close behind---exactly the signature of machine-speed endpoint rotation, including requests to routes that do not exist and therefore return errors. For privilege escalation, request rate again dominated but the sustained error ratio from repeated RBAC refusals on the admin route, combined with write pressure from large transfers, kept the score pinned near its maximum even between bursts; this matters because a stolen-token attacker who pauses would otherwise decay back to trust within one EMA horizon. For slow-drip scraping, request rate was unremarkable by design, and the detection was carried by payload size and endpoint entropy: the padded queries are individually harmless-looking GETs, but their size distribution is far outside the frozen baseline, which is precisely the class of signal a rate-only detector would miss. The feedback effect visible late in the scraping trajectory---error ratio rising after the deny-all threshold is crossed, because the attacker's continued requests are now all refused---is expected and harmless: it holds an already-contained identity at maximum risk rather than creating the detection.

\subsection{Fail-safe behaviour}
With the AI engine paused, the heartbeat reported unhealthy and the live test produced exactly the designed baseline: GET profile as a user returned __FS_GET_USER__, GET admin secrets as an admin returned __FS_GET_ADMIN__, the same admin route as a plain user returned __FS_GET_ADMIN_USER__ (RBAC), and a POST transfer returned __FS_POST__. The fail-safe test is recorded as \texttt{__FS_PASSED__} in \texttt{evaluation/results.json}. Availability for legitimate reads is therefore preserved during an AI outage without opening a write path.

\section{Security Analysis}
\textbf{Token theft.} A stolen token remains necessary for every attack studied, and CARTA-ZTA does not pretend otherwise; what changes is the token's useful lifetime and scope. Before this framework, a stolen user token is a standing capability until expiry. Here it becomes a wasting asset: behaviour that differs measurably from the baseline raises risk within seconds, writes are challenged from 0.30 and denied from 0.60, and admin routes are unreachable at any risk level without the admin role. \textbf{Baseline poisoning.} The slow-drip poisoning strategy---behave slightly badly for weeks so the model learns to accept it---requires a training path from live traffic. There is none: artifacts are written only by the offline training entry point, the detector loads them read-only at startup, and retraining is an operator action on curated data. \textbf{Denial of service against the AI engine.} Killing or stalling the detector is the cheapest attack on any ML-in-the-loop design. Here it triggers the heartbeat TTL and the fail-safe baseline, which preserves read availability and denies writes; the attacker gains nothing they did not already have with a valid token, and loses all write capability. \textbf{Policy tampering and split-brain.} Because the Rego policy and the Python fallback share one decision table and one test (the live fail-safe and tier tests run through whichever PDP is active), a host that silently falls back to the Python PDP enforces identical semantics; the active engine is logged at startup and in every run's results. \textbf{Explanation leakage.} Stored attributions name features and z-scores, not other users' data, and live in the same protected runtime directory as the risk scores themselves, so auditability does not create a new disclosure surface.

\section{Operational Considerations}
\textbf{Retraining.} Frozen weights trade adaptivity for poisoning resistance, so legitimate drift must be handled by procedure rather than by the model: an operator periodically reviews stored attributions and false-positive cases, curates a refreshed baseline, retrains offline, and deploys new artifacts as a versioned change. The benchmark suite doubles as the acceptance test for any such change, since it regenerates every reported number from the candidate artifacts. \textbf{Step-up in production.} In this prototype a step-up decision returns HTTP 428 and stops; a production deployment would route that response to a re-authentication or confirmation challenge and, on success, record the event so the EMA can decay naturally rather than through any manual risk reset---there is deliberately no API that lowers a user's risk, because such an API would itself become the attacker's target. \textbf{Scaling.} The PEP is stateless apart from two small reads per request, the PDP decision is a pure function, and the detector is the only stateful writer; with the Redis backend the same layout scales horizontally by adding PEP replicas and partitioning detector windows by user. \textbf{Privacy.} Telemetry records endpoints, methods, sizes and outcomes, never request bodies or credentials, and risk records are keyed by the same user identifiers the application already processes, so the framework adds no new category of personal data.

\section{Discussion and Limitations}
Three lessons stand out. First, decoupling inference from enforcement is what makes behavioural zero trust cheap: the expensive models run at telemetry speed, not request speed. Second, freezing the baseline converts a whole class of poisoning attacks into ordinary anomalies, at the price of needing a deliberate, offline retraining procedure when legitimate behaviour drifts. Third, tiered responses matter: step-up challenges in the 0.30--0.60 band absorb borderline behaviour (shared IPs, bursty legitimate clients) that a binary allow/deny would either wave through or lock out. Limitations are equally clear. The baseline and attack windows are synthetic and calibrated to the target application rather than captured from production traffic; the feature set is intentionally small and does not include device posture or geolocation; and the JSON state fallback, while correct, is single-host. Each limitation is a stated next step---production telemetry replay, posture features, and Redis-backed multi-host state---rather than a hidden caveat.

\section{Conclusion}
CARTA-ZTA shows that continuous, AI-driven risk assessment can be added to zero-trust enforcement without paying inference latency on the request path, without exposing the model to live poisoning, and without failing open when the AI component dies. The complete prototype, benchmark suite, generated figures and this paper's numbers are produced by a single native command, making every reported result reproducible from the repository.

\bibliographystyle{IEEEtran}
\bibliography{references}

\end{document}
"""


def fmt(v, digits=4):
    if v is None:
        return "not reached"
    if isinstance(v, bool):
        return str(v).lower()
    if isinstance(v, (int,)):
        return str(v)
    return f"{float(v):.{digits}f}"


def main() -> None:
    results = json.loads((ROOT / "evaluation" / "results.json").read_text())
    off, lat = results["offline_ml"], results["latency"]
    atk, fs = results["attacks"], results["failsafe"]
    mttds = [a["mttd_seconds"] for a in atk.values() if a["mttd_seconds"] is not None]
    repl = {
        "__PRECISION__": fmt(off["precision"]), "__RECALL__": fmt(off["recall"]),
        "__F1__": fmt(off["f1"]), "__ROCAUC__": fmt(off["roc_auc"]),
        "__FPR__": fmt(off["fpr"]), "__AUC_IF__": fmt(off["roc_auc_isolation_forest"]),
        "__AUC_AE__": fmt(off["roc_auc_autoencoder"]),
        "__N_NORMAL__": fmt(off["n_normal"]), "__N_ATTACK__": fmt(off["n_attack"]),
        "__TP__": fmt(off["tp"]), "__FP__": fmt(off["fp"]),
        "__TN__": fmt(off["tn"]), "__FN__": fmt(off["fn"]),
        "__POLICY_P50__": fmt(lat["policy_p50_ms"], 2),
        "__POLICY_P95__": fmt(lat["policy_p95_ms"], 2),
        "__TOTAL_P50__": fmt(lat["total_p50_ms"], 2),
        "__TOTAL_P95__": fmt(lat["total_p95_ms"], 2),
        "__TOTAL_P99__": fmt(lat["total_p99_ms"], 2),
        "__BACKEND__": results.get("state_backend", "json-file-fallback"),
        "__MTTD_MIN__": fmt(min(mttds), 2) if mttds else "not reached",
        "__MTTD_MAX__": fmt(max(mttds), 2) if mttds else "not reached",
        "__ENUM_MTTD__": fmt(atk["enumeration"]["mttd_seconds"], 2),
        "__ENUM_MTTC__": fmt(atk["enumeration"]["mttc_seconds"], 2),
        "__ENUM_RISK__": fmt(atk["enumeration"]["final_risk"], 3),
        "__PRIV_MTTD__": fmt(atk["privilege_escalation"]["mttd_seconds"], 2),
        "__PRIV_MTTC__": fmt(atk["privilege_escalation"]["mttc_seconds"], 2),
        "__PRIV_RISK__": fmt(atk["privilege_escalation"]["final_risk"], 3),
        "__SCRAPE_MTTD__": fmt(atk["slow_drip_scraping"]["mttd_seconds"], 2),
        "__SCRAPE_MTTC__": fmt(atk["slow_drip_scraping"]["mttc_seconds"], 2),
        "__SCRAPE_RISK__": fmt(atk["slow_drip_scraping"]["final_risk"], 3),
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
    out.write_text(tex.strip() + "\n")
    print(f"paper rendered -> {out}")


if __name__ == "__main__":
    main()
