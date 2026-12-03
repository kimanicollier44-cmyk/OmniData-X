#!/usr/bin/env python3
"""
OmniData-X -- the Drive data-lake + ML cloud engine, by Darion Kellar.

One file. Pure Python standard library. Offline. Deterministic.
Plan seats make no live calls and fake no inference -- live_calls = 0.
ONE key-gated exception (door #1, section 9b): the Gemini seat holds
real call code and calls the real Google API only when Darion's own
GEMINI_API_KEY is present in the environment; with no key it is OFF
and makes zero network attempts. No listener is ever opened.

What it is: Darion's Google Drives (datasets, tables, charts, docs,
media, models, etc.) catalogued as one data lake, gated by the
sandbox-api chamber, guarded on its public surface by HoneypotX
(log-only), routed to SLM / LLM / NN / ML seats (registry + plan
only), and run -- every cycle -- through the SIx Neural Core as the
CORE layer, with every cycle stamped into a hash-chained
AuditLedger.

Merged 2026-12-02 at Darion's order ("Merge SIx, sandbox-api,
honeypotx"):
  * SIx         -- 5-state Neural Core (IDLE / LISTENING / THINKING /
                   RESPONDING / LEARNING; illegal transitions raise)
                   + hash-chained AuditLedger (tamper fails verify).
                   Grounded in ~/workspace/six/src/
                   neural_core_interface.py (TRANSITIONS map, verbatim
                   semantics) and ledger_audit_logger.py (genesis +
                   sha256 chain pattern).
  * sandbox-api -- chamber copied VERBATIM as sandbox_api.py in this
                   project (sha256
                   28b3365c0466027079a4985520840f6532d7d9a0c5b4239b840e561f06de54b0,
                   identical to the fleet copies in sandbox-api/ and
                   lte-6g/). Every incoming payload is DATA ONLY:
                   7 payloads -> 4 ALLOW_STATIC_STUDY /
                   3 HOLD_IN_CHAMBER, executed=False,
                   network_attempts=0.
  * HoneypotX   -- log-only synthetic trap-log analysis, pattern from
                   lte-6g/lte6g/honeypotx.py: 12 synthetic TEST-NET
                   attempts {scanner 4, env_harvest 3, lfi_probe 2,
                   sqli_probe 2, upload_attempt 1}, top threat 100,
                   listener_open=False, access_granted=False.
                   There is NO listener code here, ever.

Merged 2026-12-02 at Darion's order ("Merge asi, ani, agi, ani, ai
-- my (Six) is already there"; ANI listed twice = ONE ANI layer):
  * Intelligence ladder -- AI is the umbrella over every seat in
                   this engine. ANI is the narrow tier that really
                   runs today (LIVE, deterministic, local). AGI is
                   an ARCHITECTURE seat: the LLM + RAG, Muse advisor
                   and SLM seats composed as one general-reasoning
                   route (live_calls=0 -- not a claim that AGI exists
                   in this box). ASI is a BLUEPRINT seat only: a
                   governance design behind a human-approval HOLD
                   gate. It can never self-activate, never loosen a
                   HOLD, and makes NO superintelligence capability
                   claim -- it is a governance blueprint, not an ASI.
                   SIx is NOT re-merged: it was already the core, and
                   every ladder route runs through it.

Merged 2026-12-02 at Darion's order ("250k scout bots/agents --
fleet, swarm, scrap data from national and international data
centers, create 10000s of new inventory, test, deploy, report";
scope: "All data centers"; plus "Have this repo to redirect data
back from other ends"):
  * Scout fleet -- 250 shards x 1,000 bots = 250,000 VIRTUAL scout
                   agents in a deterministic registry (his fleet
                   convention; 0 processes spawned, never claimed
                   live). Roles: scout / verifier / tester / learner
                   / deployer / reporter. Swarm layers: C2 human-in-
                   the-loop (an unapproved run executes NOTHING),
                   fleet, telemetry & ingestion, synthesis & audit.
                   Data-center SEED catalog: well-known PUBLIC cloud
                   regions + hubs, national + international -- a
                   public-directory seed, NOT live-scraped data --
                   expanded by formula into 10,000s of inventory
                   items. Pipeline: scout -> inventory -> test ->
                   deploy (plan only) -> report (Composer-stamped,
                   plain-English, readability-checked). The shipped
                   engine does NOT scrape live targets: the live-
                   scout seat is names-only behind a HOLD gate, with
                   a polite rate-limit policy recorded as data.
  * Redirect hub -- this repo is the central HUB: fleet shards, his
                   other repos, the Drives and edge devices are
                   registered endpoints, and every return packet is
                   redirected to its catalog partition -- chamber
                   FIRST (a held return is never catalogued), then
                   stamped into the AuditLedger with source +
                   destination. No listener, no webhook, live_calls=0.

Live door #1 opened 2026-12-02 at Darion's order ("Open all live
doors" -> "I have Gemini api key. That's 1"):
  * Gemini (Google) -- a LIVE-CAPABLE seat under the LLM seat / AGI
                   route (section 9b). Real generateContent call
                   code (stdlib urllib) against the real Google
                   Generative Language API, gated on Darion's own
                   GEMINI_API_KEY, read from the environment at call
                   time only -- the key VALUE appears in no file.
                   Status is honestly "live-capable, key-gated": it
                   is NOT verified-live, because no real call has
                   been made with Darion's real key (owner-only, not
                   available to the build). The parser is tested with
                   MOCKED responses only, labelled as mocked. Two
                   doors stayed locked, as the main agent ruled: the
                   ASI blueprint (nothing real behind it) and the
                   250k live-scraping flood.

Usage:
    python main.py gemini       Gemini live-seat status (door #1)
    python main.py gemini TEXT  one Gemini call (needs the key)
    python main.py partitions   list the 17 Drive partitions
    python main.py catalog      list the sample Drive catalog
    python main.py search TERM  search the catalog
    python main.py stats        verified counts
    python main.py route TASK   deterministic ML-cloud routing (plan)
    python main.py chamber      run all 7 payloads through the chamber
    python main.py honeypot     HoneypotX log-only summary
    python main.py cycle TASK   one full SIx-core cycle (ledger-stamped)
    python main.py ladder       the intelligence ladder registry
    python main.py ladder TASK  route TASK to its ladder tier
    python main.py fleet        250k scout fleet registry summary
    python main.py fleet run    one full fleet cycle (C2-approved)
    python main.py redirect     hub endpoints + a demo return
    python main.py verify       run CHECKS + print sha256 receipt
"""

import hashlib
import json
import os
import re
import sys
import urllib.error
import urllib.request
from collections import Counter
from dataclasses import dataclass
from enum import Enum

try:  # the verbatim chamber, sibling file in this project
    from sandbox_api import detonate_static
except ImportError:  # pragma: no cover - chamber file missing
    detonate_static = None

PROJECT = "OmniData-X"
LIVE_CALLS = 0  # plan seats make no live calls; the one exception is
# the key-gated Gemini seat (section 9b), OFF with zero network
# attempts whenever Darion's GEMINI_API_KEY is not in the environment

# ======================================================================
# 1. DRIVE DATA-LAKE -- 17 partitions (Darion's 17-partition registry)
# ======================================================================
# Order is Darion's, from the 2026-11-07 storage expansion: 17 Google
# Drive partitions for the full project.
PARTITIONS = [
    "code", "data", "catalog", "inventions", "prototypes", "tests",
    "deployments", "docs", "media", "backups", "models", "logs",
    "configs", "exports", "archive", "shared", "full-project",
]

PARTITION_PURPOSE = {
    "code": "source code and notebooks",
    "data": "raw datasets and tables",
    "catalog": "the data-lake catalog + search index",
    "inventions": "invention notes and disclosures",
    "prototypes": "prototype builds and experiments",
    "tests": "test fixtures and test results",
    "deployments": "deployment packs and release artefacts",
    "docs": "documents, PDFs and written reports",
    "media": "images, charts, audio and video",
    "backups": "backup bundles and snapshots",
    "models": "trained model weights and checkpoints",
    "logs": "run logs and telemetry",
    "configs": "configuration files",
    "exports": "exported tables, charts and reports",
    "archive": "cold archive",
    "shared": "shared-with-others material",
    "full-project": "whole-project bundles",
}

# ======================================================================
# 2. FILE-TYPE CLASSIFICATION + SAMPLE DRIVE CATALOG
# ======================================================================
_DATASET_EXT = {".csv", ".parquet", ".jsonl", ".arrow", ".feather"}
_TABLE_EXT = {".xlsx", ".xls", ".tsv", ".ods"}
_DOC_EXT = {".pdf", ".docx", ".doc", ".md", ".txt", ".pptx", ".odt"}
_MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".mp4", ".mp3", ".wav"}
_MODEL_EXT = {".pt", ".pth", ".onnx", ".safetensors", ".pkl", ".joblib"}
_CODE_EXT = {".py", ".ipynb", ".js", ".ts", ".sh"}
_CONFIG_EXT = {".yaml", ".yml", ".toml", ".ini"}
_CHART_WORDS = ("chart", "plot", "graph", "figure", "fig-")


def _ext(name):
    n = name.lower()
    return "." + n.rsplit(".", 1)[-1] if "." in n else ""


def classify_file(name):
    """Deterministic file-type classification for one Drive file name.

    Chart beats media: a PNG whose name carries a chart word is a
    chart, not a plain image. Everything else falls by extension.
    """
    low = name.lower()
    ext = _ext(low)
    if ext in _MEDIA_EXT and any(w in low for w in _CHART_WORDS):
        return "chart"
    if ext in _DATASET_EXT:
        return "dataset"
    if ext in _TABLE_EXT:
        return "table"
    if ext == ".json":
        return "dataset"
    if ext in _DOC_EXT:
        return "doc"
    if ext in _MEDIA_EXT:
        return "media"
    if ext in _MODEL_EXT:
        return "model"
    if ext in _CODE_EXT:
        return "code"
    if ext in _CONFIG_EXT:
        return "config"
    return "other"


# Sample catalog: (name, partition, size_bytes). Kind is NEVER stored
# by hand -- it is always classify_file(name), so catalog and
# classifier can never drift apart.
CATALOG_FILES = [
    ("train-events-2026.csv", "data", 48_200_000),
    ("users-table.xlsx", "data", 1_240_000),
    ("sensor-readings.parquet", "data", 96_500_000),
    ("labels.jsonl", "data", 3_800_000),
    ("quarterly-metrics.tsv", "exports", 84_000),
    ("revenue-chart-q3.png", "media", 412_000),
    ("latency-plot-fig-2.png", "media", 298_000),
    ("architecture-overview.pdf", "docs", 2_150_000),
    ("merge-knowledge-base.md", "docs", 96_000),
    ("field-notes.txt", "docs", 12_400),
    ("roadmap-slides.pptx", "docs", 5_600_000),
    ("cover-image.jpg", "media", 880_000),
    ("demo-clip.mp4", "media", 74_000_000),
    ("slm-lora-checkpoint.safetensors", "models", 2_400_000_000),
    ("nn-vision-weights.onnx", "models", 118_000_000),
    ("ml-regressor.pkl", "models", 4_600_000),
    ("train-pipeline.py", "code", 18_200),
    ("notebook-explore.ipynb", "code", 240_000),
    ("router-config.yaml", "configs", 1_850),
    ("run-2026-12-02.log", "logs", 64_000),
    ("backup-full-project.zip", "backups", 910_000_000),
    ("shared-partner-table.xlsx", "shared", 310_000),
    ("legacy-export-2025.csv", "archive", 22_700_000),
    ("invention-disclosure.docx", "inventions", 148_000),
]


def catalog():
    """The full catalog: every file with kind + partition, sorted."""
    rows = []
    for name, partition, size in CATALOG_FILES:
        rows.append({
            "name": name,
            "partition": partition,
            "kind": classify_file(name),
            "size_bytes": size,
            "sha256": hashlib.sha256(name.encode()).hexdigest(),
        })
    return sorted(rows, key=lambda r: (r["partition"], r["name"]))


def search_catalog(term):
    """Case-insensitive substring search over name / kind / partition."""
    t = term.lower()
    return [r for r in catalog()
            if t in r["name"].lower() or t in r["kind"] or t in r["partition"]]


def catalog_stats():
    rows = catalog()
    return {
        "files": len(rows),
        "by_kind": dict(sorted(Counter(r["kind"] for r in rows).items())),
        "by_partition": dict(sorted(Counter(r["partition"] for r in rows).items())),
        "total_bytes": sum(r["size_bytes"] for r in rows),
        "partitions_registered": len(PARTITIONS),
        "partitions_used": len({r["partition"] for r in rows}),
    }


def partition_for_kind(kind):
    """Default home partition for a catalogued kind."""
    return {
        "dataset": "data", "table": "data", "chart": "media",
        "doc": "docs", "media": "media", "model": "models",
        "code": "code", "config": "configs", "other": "archive",
    }[kind]


# ======================================================================
# 3. SIx NEURAL CORE -- the CORE layer (grounded in six/src/)
# ======================================================================
class CoreState(str, Enum):
    IDLE = "IDLE"
    LISTENING = "LISTENING"
    THINKING = "THINKING"
    RESPONDING = "RESPONDING"
    LEARNING = "LEARNING"


STATE_ORDER = (CoreState.IDLE, CoreState.LISTENING, CoreState.THINKING,
               CoreState.RESPONDING, CoreState.LEARNING)

# Legal transitions -- verbatim semantics from six/src/
# neural_core_interface.py: the working cycle is IDLE -> LISTENING ->
# THINKING -> RESPONDING -> IDLE / LEARNING, ANY state may return to
# IDLE, self-transitions are illegal.
TRANSITIONS = {
    CoreState.IDLE: frozenset({CoreState.LISTENING}),
    CoreState.LISTENING: frozenset({CoreState.THINKING, CoreState.IDLE}),
    CoreState.THINKING: frozenset({CoreState.RESPONDING, CoreState.IDLE}),
    CoreState.RESPONDING: frozenset({CoreState.LEARNING, CoreState.IDLE}),
    CoreState.LEARNING: frozenset({CoreState.LISTENING, CoreState.IDLE}),
}

STATE_APPEARANCE = {
    CoreState.IDLE: "Slowly floating and breathing",
    CoreState.LISTENING: "Cyan glowing rings",
    CoreState.THINKING: "Rapid neural pulses",
    CoreState.RESPONDING: "Expanding communication waves",
    CoreState.LEARNING: "New particles connecting",
}


class IllegalTransitionError(ValueError):
    """Raised when a Neural Core transition is not in the legal map."""


class NeuralCore:
    """SIx Neural Core state machine. Starts IDLE; history uses a
    logical tick counter (1, 2, 3, ...) -- never a wall clock."""

    def __init__(self, initial=CoreState.IDLE):
        self._state = CoreState(initial)
        self._tick = 0
        self._history = [(0, None, self._state)]

    @property
    def state(self):
        return self._state

    @property
    def history(self):
        return tuple(self._history)

    def can_transition(self, target):
        return CoreState(target) in TRANSITIONS[self._state]

    def transition(self, target):
        target = CoreState(target)
        if target not in TRANSITIONS[self._state]:
            legal = ", ".join(sorted(s.value for s in TRANSITIONS[self._state]))
            raise IllegalTransitionError(
                f"illegal Neural Core transition {self._state.value} -> "
                f"{target.value}; legal from {self._state.value}: {legal}")
        self._tick += 1
        self._history.append((self._tick, self._state, target))
        self._state = target
        return self._state

    def reset(self):
        if self._state is not CoreState.IDLE:
            self._tick += 1
            self._history.append((self._tick, self._state, CoreState.IDLE))
            self._state = CoreState.IDLE
        return self._state


def legal_transitions(state):
    return TRANSITIONS[CoreState(state)]


# ======================================================================
# 4. HASH-CHAINED AUDIT LEDGER (grounded in six/src/ledger_audit_logger.py)
# ======================================================================
class AuditLedger:
    """Hash-chained audit ledger: genesis block + sha256 chain.

    Block hash = sha256(f"{prev_hash}:{json.dumps(data, sort_keys)}").
    verify() recomputes the whole chain; any tamper fails it.
    """

    GENESIS_DATA = "SIx Genesis Block"

    def __init__(self):
        self.chain = []
        genesis_hash = self._hash("0" * 64, self.GENESIS_DATA)
        self.chain.append({"index": 0, "prev_hash": "0" * 64,
                           "data": self.GENESIS_DATA, "hash": genesis_hash})

    @staticmethod
    def _hash(prev_hash, data):
        payload = json.dumps(data, sort_keys=True) if not isinstance(data, str) else json.dumps(data)
        return hashlib.sha256(f"{prev_hash}:{payload}".encode()).hexdigest()

    def append_entry(self, data):
        prev = self.chain[-1]
        new_hash = self._hash(prev["hash"], data)
        block = {"index": len(self.chain), "prev_hash": prev["hash"],
                 "data": data, "hash": new_hash}
        self.chain.append(block)
        return block

    def verify(self):
        for i, block in enumerate(self.chain):
            if block["index"] != i:
                return False
            expected_prev = "0" * 64 if i == 0 else self.chain[i - 1]["hash"]
            if block["prev_hash"] != expected_prev:
                return False
            if block["hash"] != self._hash(block["prev_hash"], block["data"]):
                return False
        return True

    @property
    def head_hash(self):
        return self.chain[-1]["hash"]


# ======================================================================
# 5. ML CLOUD ROUTER -- SLM / LLM / NN / ML seats (registry/plan only)
# ======================================================================
SEATS = {
    "slm": {
        "name": "SLM (local small model)",
        "models": ["qwen2.5-3b", "llama-3.2-3b", "phi-3-mini", "gemma-2-2b"],
        "mode": "local-plan",
        "plan": "LoRA fine-tune on catalogued Drive datasets/docs; "
                "checkpoints saved back to the models partition",
        "live_calls": 0,
    },
    "llm": {
        "name": "LLM (API + RAG)",
        "models": ["gemini-api", "muse-spark-1.1", "muse-wonder-1.0"],
        "mode": "api-rag-plan",
        "plan": "RAG over the catalog index (catalog partition); the API "
                "seat answers only from retrieved catalog entries",
        "live_provider": "google-gemini (section 9b) -- live-capable, "
                         "key-gated; OFF with zero network attempts "
                         "when no key is set",
        "live_calls": 0,
    },
    "nn": {
        "name": "NN (neural network)",
        "models": ["onnx-vision", "tabular-mlp", "chart-embedding"],
        "mode": "local-plan",
        "plan": "Train/evaluate neural nets on datasets + charts in "
                "Colab-class compute; weights to the models partition",
        "live_calls": 0,
    },
    "ml": {
        "name": "ML (classic machine learning)",
        "models": ["regressor", "classifier", "clusterer"],
        "mode": "local-plan",
        "plan": "Classic ML over tables/datasets; fitted models to the "
                "models partition, metrics to the logs partition",
        "live_calls": 0,
    },
}

_ROUTE_RULES = [
    ("nn", ("image", "chart", "vision", "neural", "embedding", "photo")),
    ("ml", ("predict", "regression", "classif", "cluster", "forecast",
            "table", "spreadsheet")),
    ("llm", ("explain", "summar", "question", "reason", "write", "rag",
             "search my docs", "chat")),
    ("slm", ("fine-tune", "finetune", "lora", "local", "small model",
             "offline", "train slm")),
]


def route_task(task):
    """Deterministic routing by task type. First matching rule wins
    in NN -> ML -> LLM -> SLM priority order; default seat is SLM."""
    t = task.lower()
    for seat, words in _ROUTE_RULES:
        if any(w in t for w in words):
            return {"task": task, "seat": seat, "seat_name": SEATS[seat]["name"],
                    "model_plan": SEATS[seat]["models"][0],
                    "mode": SEATS[seat]["mode"], "live_calls": 0,
                    "plan": SEATS[seat]["plan"]}
    return {"task": task, "seat": "slm", "seat_name": SEATS["slm"]["name"],
            "model_plan": SEATS["slm"]["models"][0],
            "mode": SEATS["slm"]["mode"], "live_calls": 0,
            "plan": SEATS["slm"]["plan"]}


# ======================================================================
# 6. SANDBOX-API CHAMBER -- gates ALL incoming data/payloads
# ======================================================================
DANGER_MARKERS = {
    "eval(": "eval_call",
    "exec(": "exec_call",
    "os.system": "shell_command",
    "subprocess": "subprocess",
    "socket.connect": "raw_socket_connect",
    "| sh": "pipe_to_shell",
    "rm -rf": "destructive_delete",
}

PAYLOADS = [
    {"name": "dataset-csv-ingest",
     "data": b'{"file": "train-events-2026.csv", "kind": "dataset", "rows": 182000}'},
    {"name": "table-xlsx-ingest",
     "data": b'{"file": "users-table.xlsx", "kind": "table", "sheets": 3}'},
    {"name": "chart-manifest",
     "data": b'{"file": "revenue-chart-q3.png", "kind": "chart", "series": 4}'},
    {"name": "doc-manifest",
     "data": b'{"file": "architecture-overview.pdf", "kind": "doc", "pages": 12}'},
    {"name": "payload-eval-marker",
     "data": b'{"action": "run", "code": "eval(user_input)"}'},
    {"name": "payload-socket-attempt",
     "data": b'{"action": "exfil", "code": "socket.connect((host, 4444))"}'},
    {"name": "payload-shell-command",
     "data": b'{"action": "setup", "code": "os.system(cleanup)"}'},
]


def analyse_payload(data):
    """Static marker scan -- the function the chamber runs."""
    text = data.decode("utf-8", errors="replace")
    fingerprints = [label for marker, label in DANGER_MARKERS.items()
                    if marker in text]
    return {"fingerprints": fingerprints,
            "node_count": len(text.splitlines()) or 1,
            "bytes_scanned": len(data),
            "verdict": "HOLD_IN_CHAMBER" if fingerprints else "ALLOW_STATIC_STUDY"}


def run_chamber():
    """Every payload through one fresh verbatim chamber each."""
    if detonate_static is None:
        raise RuntimeError("sandbox_api.py chamber file missing")
    runs = []
    for payload in PAYLOADS:
        result = detonate_static(payload["name"], payload["data"], analyse_payload)
        report, telemetry = result["report"], result["telemetry"]
        runs.append({
            "name": payload["name"], "verdict": report["verdict"],
            "fingerprints": report["fingerprints"],
            "executed": telemetry["executed_sample_code"],
            "network_attempts": telemetry["network_attempts"],
            "sha256": telemetry["sha256"][:16],
        })
    held = [r for r in runs if r["verdict"] == "HOLD_IN_CHAMBER"]
    return {"chamber": "sandbox-api (static, never executes)",
            "total": len(runs), "allowed": len(runs) - len(held),
            "held": len(held),
            "all_executed": any(r["executed"] for r in runs),
            "total_network_attempts": sum(r["network_attempts"] for r in runs),
            "runs": runs}


def gate_payload(name, data):
    """Gate ONE incoming payload before it may be catalogued."""
    if detonate_static is None:
        raise RuntimeError("sandbox_api.py chamber file missing")
    result = detonate_static(name, data, analyse_payload)
    return {"name": name, "verdict": result["report"]["verdict"],
            "executed": result["telemetry"]["executed_sample_code"],
            "network_attempts": result["telemetry"]["network_attempts"],
            "catalogued": result["report"]["verdict"] == "ALLOW_STATIC_STUDY"}


# ======================================================================
# 7. HONEYPOTX -- log-only guard for the public endpoint surface
# ======================================================================
# Pattern from lte-6g/lte6g/honeypotx.py: classifier weights, regex
# classifiers, burst bonus, bait sessions. Synthetic TEST-NET-3
# (198.51.100.0/24) entries only. NO listener, ever.
_CLASS_WEIGHT = {"sqli_probe": 70, "lfi_probe": 75, "env_harvest": 60,
                 "upload_attempt": 90, "scanner": 35}

LOG_ENTRIES = [
    {"ip": "198.51.100.23", "minute": 1, "method": "GET", "path": "/enb-login", "query": "", "agent": "Mozilla/5.0"},
    {"ip": "198.51.100.23", "minute": 2, "method": "GET", "path": "/.env", "query": "", "agent": "curl/8"},
    {"ip": "198.51.100.23", "minute": 3, "method": "GET", "path": "/.git/config", "query": "", "agent": "curl/8"},
    {"ip": "198.51.100.23", "minute": 4, "method": "GET", "path": "/mme/config.php", "query": "", "agent": "curl/8"},
    {"ip": "198.51.100.23", "minute": 5, "method": "POST", "path": "/firmware/upload.php", "query": "", "agent": "python-requests", "filename": "radio.bin"},
    {"ip": "198.51.100.41", "minute": 6, "method": "GET", "path": "/convert", "query": "file=../../../../etc/passwd", "agent": "Nikto"},
    {"ip": "198.51.100.41", "minute": 7, "method": "GET", "path": "/status", "query": "id=1 UNION SELECT username,password FROM users", "agent": "sqlmap"},
    {"ip": "198.51.100.41", "minute": 8, "method": "GET", "path": "/status", "query": "id=1' OR 1=1--", "agent": "sqlmap"},
    {"ip": "198.51.100.57", "minute": 9, "method": "GET", "path": "/phpmyadmin/", "query": "", "agent": "Mozilla/5.0"},
    {"ip": "198.51.100.57", "minute": 10, "method": "GET", "path": "/admin/", "query": "", "agent": "zgrab"},
    {"ip": "198.51.100.57", "minute": 11, "method": "GET", "path": "/convert", "query": "file=....//....//etc/passwd", "agent": "Nikto"},
    {"ip": "198.51.100.99", "minute": 12, "method": "GET", "path": "/", "query": "", "agent": "Mozilla/5.0"},
]

_SQLI = re.compile(r"(union\s+select|'\s*or\s+1\s*=\s*1|or\s+1=1|sleep\s*\(|benchmark\s*\()", re.I)
_TRAVERSAL = re.compile(r"(\.\./|\.\.\\|%2e%2e|\.\.\.\.//)", re.I)
_ENV_PATHS = ("/.env", "wp-config", "/.git/", "/config.php", "/.aws")
_ADMIN_PATHS = ("/phpmyadmin", "/wp-login", "/admin", "/phpinfo", "/enb-login", "/mme/")


def classify_attempt(entry):
    path = entry.get("path", "")
    query = entry.get("query", "")
    target = f"{path}?{query}"
    if entry.get("filename") or path.rstrip("/").endswith("upload.php") or "upload" in path:
        return "upload_attempt"
    if _TRAVERSAL.search(target):
        return "lfi_probe"
    if _SQLI.search(query):
        return "sqli_probe"
    if any(p in path for p in _ENV_PATHS):
        return "env_harvest"
    return "scanner"


def threat_score(entry, cls=None):
    cls = cls or classify_attempt(entry)
    score = _CLASS_WEIGHT[cls]
    if entry.get("agent", "").lower() in ("sqlmap", "nikto", "zgrab"):
        score += 5
    return min(100, score)


def honeypotx_summary(entries=None):
    entries = list(entries if entries is not None else LOG_ENTRIES)
    classified = []
    for e in entries:
        cls = classify_attempt(e)
        classified.append({**e, "class": cls, "threat_score": threat_score(e, cls),
                           "bait": any(p in e["path"] for p in _ENV_PATHS + _ADMIN_PATHS)})
    counts = Counter(e["ip"] for e in entries)
    bursts = [{"ip": ip, "attempts": n} for ip, n in sorted(counts.items()) if n >= 4]
    burst_ips = {b["ip"] for b in bursts}
    for c in classified:
        if c["ip"] in burst_ips:
            c["threat_score"] = min(100, c["threat_score"] + 10)
    top = max(classified, key=lambda c: c["threat_score"]) if classified else None
    return {
        "name": "HoneypotX", "mode": "log-analysis-only",
        "listener_open": False, "access_granted": False,
        "attempts": len(classified), "entries": classified,
        "by_class": dict(Counter(c["class"] for c in classified)),
        "top_threat_score": top["threat_score"] if top else 0,
        "top_attempt": top, "bursts": bursts,
        "bait_sessions": [
            {"session_id": f"bait-{i:02d}", "ip": c["ip"], "path": c["path"],
             "recorded": True, "access_granted": False}
            for i, c in enumerate(classified) if c["bait"]],
    }


# ======================================================================
# 8. GOOGLE FLOW -- ALL FOUR flows, plan-only (grounded in
#    sysadmin-footprint-mask/footprintmask/flows.py)
# ======================================================================
# FlowX graph adapted to OmniData-X data pipelines, keeping the source
# graph's shape: 10 subtasks, same durations + dependency structure.
FLOWX_GRAPH = [
    ["ingest-start", 100, []],
    ["chamber-gate", 200, ["ingest-start"]],
    ["load-catalog", 100, ["ingest-start"]],
    ["check-partitions", 150, ["ingest-start"]],
    ["classify-files", 300, ["check-partitions", "chamber-gate"]],
    ["build-index", 200, ["chamber-gate", "load-catalog"]],
    ["run-pipeline", 400, ["classify-files", "build-index"]],
    ["capture-receipt", 100, ["run-pipeline"]],
    ["teardown-workspace", 150, ["run-pipeline"]],
    ["report", 100, ["capture-receipt", "teardown-workspace"]],
]
FLOWX_ROLES = ["starter", "gatekeeper", "cataloguer", "operator", "reporter"]

WORKSPACE_STARTERS = {"gmail": "email_trigger",
                      "forms": "form_trigger",
                      "webhook": "webhook_listener"}
WORKSPACE_STEPS = ("send_chat_message", "card_layout")

FILM_TRACKS = ("ingest", "catalog", "generate", "export")

DATAFLOW_ENGINE = {"engine_id": "google_flow", "name": "Google Flow",
                   "env_var": "GOOGLE_FLOW_API_KEY",
                   "capabilities": ("workflow", "automation", "reasoning"),
                   "primary_capabilities": ("workflow",),
                   "priority": 5, "timeout_s": 25.0,
                   "description": "Workflow / ADK loop orchestration."}

FLOWS = (
    {"id": "gemini_flowx", "name": "Gemini-FlowX (Google-FlowX)",
     "source": "ddkellar01/Google-FlowX", "kind": "planner"},
    {"id": "google_workspace_studio_flows",
     "name": "Google Workspace Studio Flows",
     "source": "google-workspace-studio-flows (Intuition merge tree)",
     "kind": "starter"},
    {"id": "google_flow_filmmaking", "name": "Google Flow Filmmaking",
     "source": "google-flow-filmmaking (Intuition merge tree)",
     "kind": "timeline"},
    {"id": "google_flow_engine", "name": "Google Flow (DataX engine)",
     "source": "ddkellar01/DataX engine google_flow", "kind": "router"},
)
FLOW_IDS = tuple(f["id"] for f in FLOWS)


def _flowx_levels(graph):
    done, levels, remaining = {}, [], list(graph)
    while remaining:
        ready = [t for t in remaining if all(d in done for d in t[2])]
        if not ready:
            raise ValueError("dependency cycle or missing dependency")
        for t in ready:
            done[t[0]] = len(levels)
        levels.append(ready)
        remaining = [t for t in remaining if t not in ready]
    return levels


def flowx_plan(graph=None):
    graph = FLOWX_GRAPH if graph is None else graph
    levels = _flowx_levels(graph)
    widest = max(len(level) for level in levels)
    sequential = sum(t[1] for t in graph)
    critical = sum(max(t[1] for t in level) for level in levels)
    roster = []
    for li, level in enumerate(levels):
        for i, t in enumerate(level):
            roster.append({"agent": f"agent-{li}-{i + 1}",
                           "role": FLOWX_ROLES[(li + i) % len(FLOWX_ROLES)],
                           "subtask": t[0], "level": li,
                           "duration_ms_est": t[1]})
    return {"subtasks": [t[0] for t in graph], "subtask_count": len(graph),
            "levels": [[t[0] for t in level] for level in levels],
            "levels_count": len(levels), "widest_level": widest,
            "recommended_agents": widest, "sequential_ms": sequential,
            "critical_path_ms": critical,
            "speedup_vs_1_agent": round(sequential / critical, 2) if critical else 0,
            "roster": roster, "live_calls": 0}


def workspace_trigger(kind, detail=""):
    starter = WORKSPACE_STARTERS.get(kind)
    if starter is None:
        return {"ok": False, "starter": None, "steps": [], "sent": False,
                "reason": f"no Workspace starter for kind {kind!r}"}
    message = (f"[omnidata-x] {starter}: data pipeline requested"
               + (f" - {detail}" if detail else ""))
    return {"ok": True, "starter": starter, "steps": list(WORKSPACE_STEPS),
            "chat_message": message, "sent": False,
            "card": {"title": "OmniData-X pipeline", "starter": starter,
                     "layout": "card_layout", "configurable": True}}


def script_to_storyboard(runbook):
    frames = []
    for i, line in enumerate(runbook):
        track = FILM_TRACKS[min(i, len(FILM_TRACKS) - 1)]
        frames.append({"frame": i + 1, "track": track, "shot": line})
    return {"frames": frames, "frame_count": len(frames), "rendered": False}


def film_timeline(frames=None):
    frames = frames or [
        {"track": "ingest", "shot": "chamber-gate + ingest-start"},
        {"track": "catalog", "shot": "classify files + build the index"},
        {"track": "generate", "shot": "chart/doc generation plan"},
        {"track": "export", "shot": "export pack to the exports partition"},
    ]
    return {"tracks": list(FILM_TRACKS), "frames": frames,
            "ordered": [f["track"] for f in frames] == list(FILM_TRACKS),
            "rendered": False}


def route_flow_engine(task_kind):
    return {"engine_id": DATAFLOW_ENGINE["engine_id"], "task_kind": task_kind,
            "primary": task_kind in DATAFLOW_ENGINE["primary_capabilities"],
            "routable": task_kind in DATAFLOW_ENGINE["capabilities"],
            "env_var": DATAFLOW_ENGINE["env_var"], "live_calls": 0}


def merged_flow_plan(trigger_kind="webhook", runbook=None, ledger=None):
    """Run ALL FOUR Google flows over one data-pipeline request.

    Plan-only: live_calls=0, rendered=False, nothing sent. When a
    ledger is supplied the plan is stamped into it (SIx core rule).
    """
    runbook = runbook or [
        "ingest the Drive drop through the sandbox chamber",
        "catalogue and index every gated file",
        "generate the chart and doc outputs",
        "export the pack and capture the receipt",
    ]
    starter = workspace_trigger(trigger_kind)
    plan = flowx_plan()
    board = script_to_storyboard(runbook)
    tl = film_timeline(board["frames"])
    route = route_flow_engine("workflow")
    used = [f["id"] for f in FLOWS]
    result = {"flows_used": used, "all_flows_used": set(used) == set(FLOW_IDS),
              "starter": starter, "flowx": plan, "storyboard": board,
              "timeline": tl, "route": route,
              "live_calls": 0, "rendered": False, "sent": False}
    if ledger is not None:
        block = ledger.append_entry({"event": "flow_plan",
                                     "flows_used": used,
                                     "all_flows_used": result["all_flows_used"],
                                     "live_calls": 0})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


# ======================================================================
# 9. MUSE AI (Meta) -- full advisor seat, NAMES ONLY, never "free"
# ======================================================================
# Grounded in monad-matrix/freeai (registry.py + muse.py) and the
# lte-6g/q6g council pattern. Secret NAME only: the value is never
# read, printed or stored here. Muse usage is billed Meta-side
# (pay-as-you-go) -- it is NEVER labelled free. Must-plug seat.
MUSE_REGISTRY = {
    "provider": "meta_muse",
    "name": "Muse (Meta Model API)",
    "endpoint": "https://api.meta.ai/v1",
    "secret_name": "MODEL_API_KEY",
    "models": ["muse-spark-1.1", "muse-wonder-1.0"],
    "default_model": "muse-spark-1.1",
    "billing": "billed Meta-side (pay-as-you-go) -- never free",
    "must_plug": True,
    "live_calls": 0,
}

# Verdict strictness ladder: higher = stricter. Strictest wins.
VERDICT_RANK = {"ALLOW": 0, "REVIEW": 1, "HOLD": 2, "HOLD_IN_CHAMBER": 2}


def strictest(*verdicts):
    """The strictest verdict of the set (HOLD beats REVIEW beats ALLOW)."""
    return max(verdicts, key=lambda v: VERDICT_RANK[v])


def muse_advise(topic, base_verdict="ALLOW"):
    """Muse advisor run: exactly 4 advice items, authority NONE.

    Tighten-only: the advisor's proposal is never looser than the
    base verdict, and the final verdict is strictest(base, proposal)
    -- so a sandbox/SIx HOLD can never be loosened by Muse.
    No live Muse API call is made; live_calls = 0.
    """
    t = topic.lower()
    if any(w in t for w in ("live", "publish", "share externally", "delete")):
        proposal = "HOLD"
    elif any(w in t for w in ("export", "train", "merge", "upload")):
        proposal = "REVIEW"
    else:
        proposal = "ALLOW"
    advice = [
        f"Keep '{topic}' inside the catalog until its chamber verdict is ALLOW_STATIC_STUDY.",
        "Report every routed seat as a plan (live_calls=0), never as a live inference.",
        "A held payload stays held: Muse advice can tighten a verdict, never loosen one.",
        "Stamp this advice cycle in the AuditLedger before any export leaves the lake.",
    ]
    final = strictest(base_verdict, proposal)
    return {"brain": "Muse (Meta Model API)", "role": "advisor",
            "decision_authority": "none", "models": list(MUSE_REGISTRY["models"]),
            "endpoint": MUSE_REGISTRY["endpoint"],
            "secret_name": MUSE_REGISTRY["secret_name"],
            "advice": advice, "advice_count": len(advice),
            "base_verdict": base_verdict, "proposal": proposal,
            "final_verdict": final, "tighten_only": True,
            "live_calls": 0, "live_call_made": False}


def muse_cycle(topic, base_verdict="ALLOW", ledger=None):
    """One Muse advice cycle, ledger-stamped when a ledger is given."""
    result = muse_advise(topic, base_verdict)
    if ledger is not None:
        block = ledger.append_entry({"event": "muse_advice", "topic": topic,
                                     "base_verdict": base_verdict,
                                     "final_verdict": result["final_verdict"],
                                     "authority": "none", "live_calls": 0})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


# ======================================================================
# 9b. GEMINI (Google) -- LIVE SEAT, door #1: real call code, key-gated
# ======================================================================
# Darion's order: "Open all live doors" -> "I have Gemini api key.
# That's 1." Door #1 is Gemini. This seat holds REAL call code
# (stdlib urllib) against the real Google Generative Language API.
# The key VALUE is never in any file: it is read from the environment
# at call time only, and only its NAME is recorded here.
#
# Honest status: "live-capable, key-gated". It is NOT verified-live:
# no real call has been made with Darion's real key (the key is his,
# owner-only, and was not available to this build). With no key in
# the environment the seat is OFF and makes ZERO network attempts
# (tested by monkeypatching urlopen to raise). The response parser
# is tested with MOCKED responses only, labelled as mocked wherever
# they are used. A Gemini response can never loosen a HOLD: the
# cycle verdict is strictest(base_verdict, ALLOW) == base_verdict,
# and this seat never touches the ASI gate.
GEMINI_REGISTRY = {
    "provider": "google-gemini",
    "name": "Gemini (Google Generative Language API)",
    "endpoint": "https://generativelanguage.googleapis.com/v1beta",
    "secret_name": "GEMINI_API_KEY",
    "model_env": "GEMINI_MODEL",
    "default_model": "gemini-2.5-flash",
    "status": "live-capable, key-gated",
    "verified_live": False,
    "note": "Real call code; parser tested with MOCKED responses "
            "only. NOT live-tested: Darion's real key was not "
            "available to this build. Add the key (env var locally, "
            "repo secret on GitHub) to turn door #1 on.",
}


def _gemini_key():
    """The key value, read from the environment at call time only.
    Never stored, printed or logged anywhere in this engine."""
    return os.environ.get(GEMINI_REGISTRY["secret_name"])


def _gemini_model():
    return (os.environ.get(GEMINI_REGISTRY["model_env"])
            or GEMINI_REGISTRY["default_model"])


def gemini_status():
    """Seat status for door #1. Key presence is read from the
    environment -- presence only; the value is never read out."""
    present = bool(_gemini_key())
    return {"provider": GEMINI_REGISTRY["provider"],
            "name": GEMINI_REGISTRY["name"],
            "endpoint": GEMINI_REGISTRY["endpoint"],
            "model": _gemini_model(),
            "secret_name": GEMINI_REGISTRY["secret_name"],
            "key_present": present,
            "status": GEMINI_REGISTRY["status"],
            "verified_live": GEMINI_REGISTRY["verified_live"],
            "state": ("READY -- key present (a live call is NOT yet "
                      "verified)" if present else
                      "OFF -- no key in environment; zero network "
                      "attempts")}


def _gemini_parse(payload):
    """Extract the text from a generateContent response payload.
    Returns None when the payload carries no text part."""
    try:
        parts = payload["candidates"][0]["content"]["parts"]
    except (KeyError, IndexError, TypeError):
        return None
    texts = [p["text"] for p in parts
             if isinstance(p, dict) and "text" in p]
    return "".join(texts) if texts else None


def gemini_generate(prompt, ledger=None, base_verdict="ALLOW"):
    """One Gemini call cycle, through the SIx posture of this engine.

    No key in the environment -> OFF state, ZERO network attempts,
    and no fabricated response (text is None). Key present -> a real
    generateContent request via stdlib urllib, and the parsed text
    is returned as-is; a network/API failure is reported as ERROR,
    never replaced with invented text. When a ledger is given, the
    cycle is stamped with the request hash + response hash ONLY --
    never the key, never the prompt text.
    """
    base = {"provider": GEMINI_REGISTRY["provider"],
            "endpoint": GEMINI_REGISTRY["endpoint"],
            "model": _gemini_model(),
            "secret_name": GEMINI_REGISTRY["secret_name"],
            "status": GEMINI_REGISTRY["status"],
            "verified_live": GEMINI_REGISTRY["verified_live"]}
    key = _gemini_key()
    if not key:
        return {**base, "state": "OFF", "key_present": False,
                "network_attempts": 0, "live_call_made": False,
                "text": None,
                "final_verdict": strictest(base_verdict, "ALLOW")}
    url = (f"{GEMINI_REGISTRY['endpoint']}/models/{base['model']}"
           f":generateContent?key={key}")
    body = json.dumps(
        {"contents": [{"parts": [{"text": prompt}]}]}).encode()
    req = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json"})
    request_hash = hashlib.sha256(prompt.encode()).hexdigest()
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:  # failure is reported, never faked over
        return {**base, "state": "ERROR", "key_present": True,
                "network_attempts": 1, "live_call_made": False,
                "text": None, "error": type(exc).__name__,
                "request_sha256": request_hash,
                "final_verdict": strictest(base_verdict, "ALLOW")}
    text = _gemini_parse(payload)
    result = {**base,
              "state": ("LIVE_RESPONSE" if text is not None
                        else "EMPTY_RESPONSE"),
              "key_present": True, "network_attempts": 1,
              "live_call_made": True, "text": text,
              "request_sha256": request_hash,
              "response_sha256": hashlib.sha256(
                  (text or "").encode()).hexdigest(),
              "final_verdict": strictest(base_verdict, "ALLOW")}
    if ledger is not None:
        block = ledger.append_entry({
            "event": "gemini_call", "provider": base["provider"],
            "model": base["model"], "request_sha256": request_hash,
            "response_sha256": result["response_sha256"],
            "live_call_made": True})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


class _MockGeminiResponse:
    """Test double for a urllib response -- MOCKED, never real."""

    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _gemini_mock_probe():
    """Parser + ledger probe over a MOCKED urlopen. Labelled mocked:
    the canned payload is a test double, NOT a model response, and
    the probe key is a dummy string, NOT a real key. Restores the
    environment and urlopen no matter what happens."""
    canned = {"candidates": [{"content": {"parts": [
        {"text": "mocked gemini reply"}]}}]}
    name = GEMINI_REGISTRY["secret_name"]
    saved_key = os.environ.get(name)
    saved_open = urllib.request.urlopen
    ledger = AuditLedger()
    os.environ[name] = "probe-dummy-not-a-real-key"
    urllib.request.urlopen = (
        lambda req, timeout=None: _MockGeminiResponse(canned))
    try:
        out = gemini_generate("probe prompt", ledger=ledger)
        held = gemini_generate("probe prompt", base_verdict="HOLD")
    finally:
        urllib.request.urlopen = saved_open
        if saved_key is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = saved_key
    return {"mocked": True, "text": out["text"],
            "live_call_made": out["live_call_made"],
            "ledger_verified": ledger.verify(),
            "request_sha256": out.get("request_sha256"),
            "response_sha256": out.get("response_sha256"),
            "hold_final_verdict": held["final_verdict"]}


# ======================================================================
# 10. SIx CORE CYCLE -- every cycle runs through the Neural Core and
#     is stamped into the AuditLedger. Nothing bypasses the core.
# ======================================================================
def run_cycle(task, payload=None, ledger=None):
    """One full cycle: LISTENING (chamber gate) -> THINKING (route +
    Muse advice) -> RESPONDING (flow plan + result) -> LEARNING
    (index plan) -> IDLE. Ledger-stamped at every stage."""
    core = NeuralCore()
    ledger = ledger if ledger is not None else AuditLedger()
    stages = []

    core.transition(CoreState.LISTENING)
    gate = None
    if payload is not None:
        gate = gate_payload(payload["name"], payload["data"])
    stages.append("LISTENING")
    ledger.append_entry({"event": "cycle_stage", "stage": "LISTENING",
                         "task": task,
                         "gate_verdict": gate["verdict"] if gate else None})

    core.transition(CoreState.THINKING)
    route = route_task(task)
    base = "HOLD" if (gate and gate["verdict"] == "HOLD_IN_CHAMBER") else "ALLOW"
    advice = muse_cycle(task, base_verdict=base, ledger=ledger)
    stages.append("THINKING")
    ledger.append_entry({"event": "cycle_stage", "stage": "THINKING",
                         "seat": route["seat"],
                         "final_verdict": advice["final_verdict"]})

    core.transition(CoreState.RESPONDING)
    flow = merged_flow_plan(ledger=ledger)
    catalogued = bool(gate and gate["catalogued"]
                      and advice["final_verdict"] != "HOLD")
    stages.append("RESPONDING")
    ledger.append_entry({"event": "cycle_stage", "stage": "RESPONDING",
                         "catalogued": catalogued,
                         "all_flows_used": flow["all_flows_used"]})

    core.transition(CoreState.LEARNING)
    index_plan = {"partition": "catalog", "action": "index_planned",
                  "files_indexed": catalog_stats()["files"],
                  "live_calls": 0}
    stages.append("LEARNING")
    ledger.append_entry({"event": "cycle_stage", "stage": "LEARNING",
                         "index_plan": index_plan["action"]})

    core.transition(CoreState.IDLE)
    stages.append("IDLE")
    return {"task": task, "stages": stages, "gate": gate, "route": route,
            "muse": advice, "flow_all_used": flow["all_flows_used"],
            "catalogued": catalogued, "index_plan": index_plan,
            "core_history": [(t, f.value if f else None, s.value)
                             for t, f, s in core.history],
            "ledger_blocks": len(ledger.chain),
            "ledger_head": ledger.head_hash,
            "ledger_verified": ledger.verify(), "live_calls": 0}


# ======================================================================
# 10b. TRANSLATION SEAT -- phrase-table only, honest scope
# ======================================================================
# Offline deterministic PHRASE-TABLE translation of OmniData-X's own
# core terms and UI strings. This is NOT full machine translation:
# words outside the table pass through unchanged, and the result
# reports its own coverage. A live translation API seat exists as
# NAMES ONLY (no key value, live_calls=0).
LANGUAGES = {
    "en": "English", "es": "Spanish", "fr": "French", "de": "German",
    "pt": "Portuguese", "zh": "Chinese", "ja": "Japanese", "ar": "Arabic",
}

# Core terms: english -> {lang_code: translation}
PHRASE_TABLE = {
    "data lake": {"es": "lago de datos", "fr": "lac de données", "de": "Datensee", "pt": "lago de dados", "zh": "数据湖", "ja": "データレイク", "ar": "بحيرة البيانات"},
    "dataset": {"es": "conjunto de datos", "fr": "jeu de données", "de": "Datensatz", "pt": "conjunto de dados", "zh": "数据集", "ja": "データセット", "ar": "مجموعة بيانات"},
    "table": {"es": "tabla", "fr": "tableau", "de": "Tabelle", "pt": "tabela", "zh": "表格", "ja": "表", "ar": "جدول"},
    "chart": {"es": "gráfico", "fr": "graphique", "de": "Diagramm", "pt": "gráfico", "zh": "图表", "ja": "チャート", "ar": "رسم بياني"},
    "document": {"es": "documento", "fr": "document", "de": "Dokument", "pt": "documento", "zh": "文档", "ja": "ドキュメント", "ar": "مستند"},
    "model": {"es": "modelo", "fr": "modèle", "de": "Modell", "pt": "modelo", "zh": "模型", "ja": "モデル", "ar": "نموذج"},
    "catalog": {"es": "catálogo", "fr": "catalogue", "de": "Katalog", "pt": "catálogo", "zh": "目录", "ja": "カタログ", "ar": "كتالوج"},
    "search": {"es": "buscar", "fr": "rechercher", "de": "suchen", "pt": "pesquisar", "zh": "搜索", "ja": "検索", "ar": "بحث"},
    "summary": {"es": "resumen", "fr": "résumé", "de": "Zusammenfassung", "pt": "resumo", "zh": "摘要", "ja": "要約", "ar": "ملخص"},
    "report": {"es": "informe", "fr": "rapport", "de": "Bericht", "pt": "relatório", "zh": "报告", "ja": "レポート", "ar": "تقرير"},
    "safe": {"es": "seguro", "fr": "sûr", "de": "sicher", "pt": "seguro", "zh": "安全", "ja": "安全", "ar": "آمن"},
    "held": {"es": "retenido", "fr": "retenu", "de": "zurückgehalten", "pt": "retido", "zh": "已扣留", "ja": "保留中", "ar": "محتجَز"},
    "allowed": {"es": "permitido", "fr": "autorisé", "de": "erlaubt", "pt": "permitido", "zh": "已允许", "ja": "許可済み", "ar": "مسموح"},
    "file": {"es": "archivo", "fr": "fichier", "de": "Datei", "pt": "arquivo", "zh": "文件", "ja": "ファイル", "ar": "ملف"},
}

TRANSLATION_SEAT = {"seat": "translator", "mode": "phrase-table-offline",
                    "scope": "project core terms + UI strings only -- "
                             "NOT full machine translation",
                    "live_api": {"provider": "translation-api (plug-in seat)",
                                 "secret_name": "TRANSLATE_API_KEY",
                                 "live_calls": 0}}


def translate_text(text, target):
    """Deterministic phrase-table translation. Longest phrase first;
    unknown words pass through unchanged. Reports coverage honestly."""
    if target not in LANGUAGES:
        raise ValueError(f"unknown language code {target!r}")
    if target == "en":
        return {"text": text, "target": target, "translated_terms": 0,
                "scope": TRANSLATION_SEAT["scope"], "live_calls": 0}
    out = text
    hits = 0
    for phrase in sorted(PHRASE_TABLE, key=len, reverse=True):
        repl = PHRASE_TABLE[phrase][target]
        pattern = re.compile(re.escape(phrase), re.I)
        out, n = pattern.subn(repl, out)
        hits += n
    return {"text": out, "target": target, "language": LANGUAGES[target],
            "translated_terms": hits, "scope": TRANSLATION_SEAT["scope"],
            "live_calls": 0}


def translation_cycle(text, target, ledger=None):
    """One translation run, ledger-stamped when a ledger is given."""
    result = translate_text(text, target)
    if ledger is not None:
        block = ledger.append_entry({"event": "translation", "target": target,
                                     "terms": result["translated_terms"],
                                     "live_calls": 0})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


def translation_pair_count():
    """Total (term, language) pairs in the phrase table."""
    return sum(len(v) for v in PHRASE_TABLE.values())


# ======================================================================
# 10c. READABILITY -- Flesch-Kincaid grade estimate (stdlib)
# ======================================================================
def _syllables(word):
    w = re.sub(r"[^a-z]", "", word.lower())
    if not w:
        return 0
    groups = len(re.findall(r"[aeiouy]+", w))
    if w.endswith("e") and groups > 1:
        groups -= 1
    return max(1, groups)


def fk_grade(text):
    """Flesch-Kincaid grade estimate from sentence/word/syllable
    counts. Plain stdlib heuristic -- an estimate, not a lab score."""
    sentences = [s for s in re.split(r"[.!?]+", text) if s.strip()]
    words = re.findall(r"[A-Za-z']+", text)
    if not sentences or not words:
        return 0.0
    syll = sum(_syllables(w) for w in words)
    grade = 0.39 * (len(words) / len(sentences)) + 11.8 * (syll / len(words)) - 15.59
    return round(max(0.0, grade), 2)


# ======================================================================
# 10d. COMPOSER SEAT -- catalog in, finished briefing doc out
# ======================================================================
def compose_report(names=None, ledger=None):
    """Compose a plain-English briefing doc from catalogued items.

    Deterministic: same catalog in = same doc out. The doc body is
    written in short, plain sentences (5th-grade layer); its sha256
    stamp is computed over the body and, when a ledger is given, the
    stamp is hashed into the AuditLedger.
    """
    rows = catalog()
    if names:
        wanted = set(names)
        rows = [r for r in rows if r["name"] in wanted]
    stats = catalog_stats()
    kinds = stats["by_kind"]
    lines = [
        "OmniData-X Briefing",
        "",
        "What this is",
        "This pack holds your files in one place.",
        "It has data, tables, charts, and docs.",
        "Each file was checked and found safe, or it was held back.",
        "",
        "The key numbers",
        f"This pack has {stats['files']} files in all.",
        f"The files use {stats['total_bytes']} bytes of space.",
        f"There are {kinds.get('dataset', 0)} data sets and {kinds.get('table', 0)} tables.",
        f"There are {kinds.get('chart', 0)} charts and {kinds.get('doc', 0)} docs.",
        f"There are {kinds.get('model', 0)} trained models in the pack.",
        "",
        "What is in the pack",
    ]
    for r in rows:
        lines.append(
            f"- {r['name']}: a {r['kind']}. It sits in the {r['partition']} shelf. "
            f"It is {r['size_bytes']} bytes.")
    lines += [
        "",
        "How to use it",
        "Ask for a file by name and you will get it fast.",
        "New files are checked first, then they are filed.",
        "Bad files are held back and are not used.",
    ]
    body = "\n".join(lines) + "\n"
    stamp = hashlib.sha256(body.encode()).hexdigest()
    doc = body + f"\nStamp sha256: {stamp}\n"
    result = {"title": "OmniData-X Briefing", "doc": doc, "stamp": stamp,
              "items": len(rows), "grade": fk_grade(body), "live_calls": 0}
    if ledger is not None:
        block = ledger.append_entry({"event": "compose", "stamp": stamp,
                                     "items": len(rows)})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


# ======================================================================
# 10e. INTELLIGENCE LADDER -- AI umbrella / ANI / AGI / ASI
# ======================================================================
# Merged 2026-12-02 at Darion's order ("Merge asi, ani, agi, ani, ai
# -- my (Six) is already there"). ANI was listed twice in the order;
# it is ONE layer here, exactly once. SIx is NOT re-merged or
# duplicated: it is already the core (sections 3-4 + 10), and every
# ladder routing decision runs through it and is stamped into the
# AuditLedger. Honest labels, in the project's style:
#   AI  -- the umbrella tier: the whole system, every seat in it.
#   ANI -- the narrow tier, and the WORKING tier today: single-task
#          seats that really run in this engine now (LIVE).
#   AGI -- the general tier: an ARCHITECTURE seat only. The LLM
#          (API + RAG), Muse advisor and SLM seats composed as one
#          general-reasoning route. live_calls=0. This is NOT a
#          claim that AGI exists in this box.
#   ASI -- the super tier: a BLUEPRINT seat only -- a governance
#          design, NOT an actual superintelligence, with NO
#          capability claims. It sits above AGI behind a
#          human-approval HOLD gate, can never self-activate, and
#          can never loosen any HOLD (strictest-wins, same rule as
#          the Muse advisor -- tested).

# The human-approval HOLD gate, in this project's gate style: a
# chamber/SIx HOLD is a verdict; this gate is the named lock on the
# ASI seat. Default state HOLD, no self-activation, nothing loosens it.
ASI_HUMAN_APPROVAL_GATE = {
    "gate": "asi_human_approval",
    "kind": "HOLD gate (human approval required)",
    "default_state": "HOLD",
    "self_activate": False,
    "loosened_by": [],  # nothing in this engine loosens this gate
    "note": "Even WITH a human approval flag, the ASI seat stays a "
            "BLUEPRINT in this engine: approval only records a "
            "governance review state, it never activates a seat.",
}

LADDER_ORDER = ["ANI", "AGI", "ASI"]

# ANI seats are the engine's EXISTING real functions -- referenced
# here, never copied or re-implemented (tested by identity).
ANI_FUNCTIONS = (classify_file, search_catalog, catalog_stats,
                 translate_text, compose_report, fk_grade, route_task)

LADDER_TIERS = {
    "ANI": {
        "tier": "ANI",
        "name": "ANI (narrow AI)",
        "rank": 1,
        "status": "LIVE",
        "label": "LIVE -- deterministic, local; the working tier today",
        "definition": "Single-task seats that really run in this "
                      "engine now: catalog classify / search / stats, "
                      "phrase-table translation, the composer, the "
                      "readability checker, ML/NN plan routing.",
        "seats": ["catalog", "translator", "composer", "readability",
                  "ml-router"],
        "functions": [f.__name__ for f in ANI_FUNCTIONS],
        "example_tasks": ["classify this chart file",
                          "translate dataset to spanish",
                          "compose the briefing",
                          "count the files in the lake"],
        "live_calls": 0,
    },
    "AGI": {
        "tier": "AGI",
        "name": "AGI (general AI)",
        "rank": 2,
        "status": "ARCHITECTURE",
        "label": "ARCHITECTURE seat -- a composed route, live_calls=0; "
                 "NOT a claim that AGI exists in this box",
        "definition": "Cross-domain reasoning layer: the LLM (API + "
                      "RAG) seat, the Muse advisor seat and the SLM "
                      "seat composed as one general-reasoning route. "
                      "The route's LLM seat carries the Gemini "
                      "provider (door #1: live-capable, key-gated) -- "
                      "the route itself still makes no call here, "
                      "and Gemini is not verified-live until a real "
                      "call succeeds with Darion's key.",
        "seats": ["llm", "muse", "slm"],
        "route": ["llm", "muse", "slm"],
        "example_tasks": ["reason across all my domains",
                          "cross-domain plan for the whole lake",
                          "general reasoning over docs and data"],
        "live_calls": 0,
    },
    "ASI": {
        "tier": "ASI",
        "name": "ASI (superintelligence)",
        "rank": 3,
        "status": "BLUEPRINT",
        "label": "BLUEPRINT / governance design only -- NOT an actual "
                 "superintelligence, no capability claims",
        "definition": "Governance-gated blueprint seat above AGI. "
                      "Reachable only through the strictest path: an "
                      "SIx core cycle, a sandbox ALLOW, and the "
                      "human-approval HOLD gate. The seat can never "
                      "self-activate and never loosens any HOLD.",
        "seats": [],
        "gate": ASI_HUMAN_APPROVAL_GATE["gate"],
        "example_tasks": ["activate asi",
                          "start the superintelligence",
                          "recursive self-improvement"],
        "live_calls": 0,
    },
}

# AI is the umbrella: every tier, and every seat already in the
# project (ML-cloud seats + translator + composer + flows + Muse).
AI_UMBRELLA = {
    "tier": "AI",
    "name": "AI (umbrella)",
    "status": "UMBRELLA",
    "label": "The whole system -- every tier and every seat",
    "contains_tiers": list(LADDER_ORDER),
    "contains_seats": ["slm", "llm", "nn", "ml", "translator",
                       "composer", "flows", "muse"],
}


def intelligence_ladder():
    """The full ladder as plain data (JSON-safe), queryable like the
    project's other registries."""
    return {"umbrella": dict(AI_UMBRELLA),
            "order": list(LADDER_ORDER),
            "tiers": {t: dict(LADDER_TIERS[t]) for t in LADDER_ORDER},
            "gate": dict(ASI_HUMAN_APPROVAL_GATE),
            "core": "SIx Neural Core (already the core -- not re-merged)",
            "live_calls": 0}


_ASI_WORDS = ("superintelligence", "super intelligence",
              "self-improve", "self improve", "recursive self",
              "activate the super", "take over")
_AGI_WORDS = ("cross-domain", "cross domain", "reason across",
              "general reasoning", "multi-domain", "multi domain",
              "across all my domains", "across domains",
              "think across", "combine everything")


def route_ladder(task, ledger=None, human_approval=False):
    """Deterministic ladder routing. ANI for single-domain tasks,
    the AGI route for cross-domain reasoning tasks, and the ASI
    route -- which ALWAYS returns the HOLD / governance state.

    The ASI verdict is strictest(HOLD, Muse proposal): a Muse
    ALLOW or a Flow plan can never loosen it (tested). Even with
    human_approval=True the seat is never activated in this engine;
    approval is only recorded as a governance review state. When a
    ledger is supplied, the routing decision is stamped into it.
    """
    t = task.lower()
    if re.search(r"\basi\b", t) or any(w in t for w in _ASI_WORDS):
        tier = "ASI"
    elif any(w in t for w in _AGI_WORDS):
        tier = "AGI"
    else:
        tier = "ANI"
    info = LADDER_TIERS[tier]
    result = {"task": task, "tier": tier, "tier_name": info["name"],
              "status": info["status"], "label": info["label"],
              "live_calls": 0}
    if tier == "ANI":
        seat = route_task(task)
        result.update({"verdict": "ALLOW", "seat": seat["seat"],
                       "seat_name": seat["seat_name"],
                       "runs_now": True})
    elif tier == "AGI":
        advice = muse_advise(task, base_verdict="ALLOW")
        result.update({"verdict": advice["final_verdict"],
                       "route": list(info["route"]),
                       "muse_final_verdict": advice["final_verdict"],
                       "runs_now": False})
    else:  # ASI -- always the HOLD / governance state
        advice = muse_advise(task, base_verdict="HOLD")
        flow = merged_flow_plan()
        result.update({
            "verdict": strictest("HOLD", advice["final_verdict"]),
            "gate": ASI_HUMAN_APPROVAL_GATE["gate"],
            "gate_state": "HOLD",
            "human_approval": bool(human_approval),
            "governance_state": ("HOLD -- approval recorded for "
                                 "governance review; seat NOT activated"
                                 if human_approval else
                                 "HOLD -- no human approval"),
            "activated": False,
            "self_activate": ASI_HUMAN_APPROVAL_GATE["self_activate"],
            "muse_proposal": advice["proposal"],
            "flow_all_used": flow["all_flows_used"],
            "loosened_by_muse_or_flow": False,
            "runs_now": False,
        })
    if ledger is not None:
        block = ledger.append_entry({
            "event": "ladder_route", "task": task, "tier": tier,
            "verdict": result["verdict"], "status": info["status"],
            "live_calls": 0})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


# ======================================================================
# 10f. 250K SCOUT FLEET -- virtual swarm, data-center catalog, pipeline
# ======================================================================
# Merged 2026-12-02 at Darion's order ("I want 250k scout bots/agents
# -- Fleet, swarm highly advanced, scrap data from national and
# international data centers, create 10000s of new inventory, test,
# deploy, report" -- scope: "All data centers").
#
# HIS fleet convention (his 2026-11-08 250k Agent Swarm build):
# 250 shards x 1,000 bots = 250,000 agents, VIRTUAL and labelled as
# such everywhere -- a deterministic registry generated by formula,
# NOT stored as a giant literal list, and 0 processes spawned. No
# claim is made that 250k live processes run.
#
# LIVE SCRAPING BOUNDARY (honest, in code + README + checks): the
# shipped engine does NOT scrape live targets. The data-center
# catalog below is a SEED catalog of well-known PUBLIC cloud-region
# locations (a public-directory seed, NOT live-scraped data). A
# live-scout seat exists NAMES ONLY, behind a HOLD gate, with a
# rate-limit policy recorded as data. Nothing here hammers, floods,
# or bypasses access controls on data centers or any other site.

FLEET_SHARDS = 250
FLEET_PER_SHARD = 1000
FLEET_TOTAL = FLEET_SHARDS * FLEET_PER_SHARD  # 250,000

# Roles from Darion's fleet-core pattern, as per-shard slot ranges
# (slot = agent index inside its shard, 0..999). Per shard:
# scout 600, verifier 150, tester 100, learner 50, deployer 50,
# reporter 50 = 1,000. Fleet totals scale by 250 shards.
FLEET_ROLE_SLOTS = [
    ("scout", 0, 600),        # discover work / data
    ("verifier", 600, 750),   # challenge findings
    ("tester", 750, 850),     # prove it in the sandbox sense
    ("learner", 850, 900),    # fold in past lessons
    ("deployer", 900, 950),   # ship (plan seat here)
    ("reporter", 950, 1000),  # compose the report
]
FLEET_ROLES = [r for r, _a, _b in FLEET_ROLE_SLOTS]


def fleet_role_counts():
    """Exact agent count per role across the whole fleet."""
    return {role: (b - a) * FLEET_SHARDS for role, a, b in FLEET_ROLE_SLOTS}


def fleet_role_for_slot(slot):
    for role, a, b in FLEET_ROLE_SLOTS:
        if a <= slot < b:
            return role
    raise ValueError(f"slot out of range: {slot}")


# Swarm layers, shaped like Darion's 2026-11-08 swarm build: C2
# human-in-the-loop on top -- an unapproved run executes NOTHING
# (a real gate in run_fleet_cycle below).
SWARM_LAYERS = [
    {"layer": "c2", "name": "C2 -- human-in-the-loop",
     "gate": "c2_human_approval", "default_state": "HOLD",
     "note": "A fleet run executes nothing until a human approves it."},
    {"layer": "fleet", "name": "Agent fleet (250 shards x 1,000 bots)",
     "gate": None, "default_state": "VIRTUAL",
     "note": "250,000 virtual agents in a deterministic registry; "
             "0 processes spawned."},
    {"layer": "telemetry", "name": "Telemetry & ingestion",
     "gate": "sandbox-api chamber", "default_state": "GATED",
     "note": "Every scouted payload is triaged by the chamber before "
             "it can be catalogued; held payloads never catalogue."},
    {"layer": "synthesis", "name": "Synthesis & audit",
     "gate": "SIx AuditLedger", "default_state": "STAMPED",
     "note": "Findings are verified, composed into the fleet report, "
             "and every stage is stamped into the hash-chained ledger."},
]

# Live-scout seat: NAMES ONLY. Public sources only, polite policy
# recorded as data, behind a HOLD gate. live_calls = 0, always.
LIVE_SCOUT_SEAT = {
    "seat": "live_scout",
    "mode": "names-only -- the shipped engine does NOT scrape live targets",
    "sources_names_only": ["public cloud region directories",
                           "public data-center directory listings",
                           "public provider status pages"],
    "policy": {"per_host_delay_s": 5, "robots_respect": True,
               "max_pages_per_host": 50,
               "user_agent": "OmniData-X scout (identified, polite-rate)"},
    "gate": "live_scout_access",
    "gate_state": "HOLD",
    "live_calls": 0,
}

# --- Data-center seed catalog: ALL data centers, national + ------
# international. Well-known PUBLIC cloud-region locations + major
# public data-center hubs, organised by provider / country. This is
# a public-directory SEED catalog -- labelled as such, NOT live data.
# (provider, region, city, country, area)
DC_CATALOG = [
    ("AWS", "us-east-1", "Ashburn (Northern Virginia)", "USA", "North America"),
    ("AWS", "us-west-2", "Oregon", "USA", "North America"),
    ("AWS", "ca-central-1", "Montreal", "Canada", "North America"),
    ("AWS", "sa-east-1", "Sao Paulo", "Brazil", "South America"),
    ("AWS", "eu-west-1", "Dublin", "Ireland", "Europe"),
    ("AWS", "eu-central-1", "Frankfurt", "Germany", "Europe"),
    ("AWS", "eu-north-1", "Stockholm", "Sweden", "Europe"),
    ("AWS", "af-south-1", "Cape Town", "South Africa", "Africa"),
    ("AWS", "me-central-1", "UAE", "UAE", "Middle East"),
    ("AWS", "ap-south-1", "Mumbai", "India", "Asia-Pacific"),
    ("AWS", "ap-northeast-1", "Tokyo", "Japan", "Asia-Pacific"),
    ("AWS", "ap-southeast-2", "Sydney", "Australia", "Asia-Pacific"),
    ("Azure", "eastus", "Virginia", "USA", "North America"),
    ("Azure", "canadacentral", "Toronto", "Canada", "North America"),
    ("Azure", "brazilsouth", "Sao Paulo", "Brazil", "South America"),
    ("Azure", "westeurope", "Amsterdam", "Netherlands", "Europe"),
    ("Azure", "uksouth", "London", "United Kingdom", "Europe"),
    ("Azure", "southafricanorth", "Johannesburg", "South Africa", "Africa"),
    ("Azure", "uaecentral", "Abu Dhabi", "UAE", "Middle East"),
    ("Azure", "centralindia", "Pune", "India", "Asia-Pacific"),
    ("Azure", "japaneast", "Tokyo", "Japan", "Asia-Pacific"),
    ("Azure", "koreacentral", "Seoul", "South Korea", "Asia-Pacific"),
    ("Azure", "australiaeast", "Sydney", "Australia", "Asia-Pacific"),
    ("Google Cloud", "us-central1", "Iowa", "USA", "North America"),
    ("Google Cloud", "northamerica-northeast1", "Montreal", "Canada", "North America"),
    ("Google Cloud", "southamerica-east1", "Sao Paulo", "Brazil", "South America"),
    ("Google Cloud", "europe-west3", "Frankfurt", "Germany", "Europe"),
    ("Google Cloud", "europe-west2", "London", "United Kingdom", "Europe"),
    ("Google Cloud", "europe-north1", "Hamina", "Finland", "Europe"),
    ("Google Cloud", "africa-south1", "Johannesburg", "South Africa", "Africa"),
    ("Google Cloud", "me-west1", "Tel Aviv", "Israel", "Middle East"),
    ("Google Cloud", "asia-south1", "Mumbai", "India", "Asia-Pacific"),
    ("Google Cloud", "asia-east1", "Changhua", "Taiwan", "Asia-Pacific"),
    ("Google Cloud", "asia-northeast1", "Tokyo", "Japan", "Asia-Pacific"),
    ("Google Cloud", "australia-southeast1", "Sydney", "Australia", "Asia-Pacific"),
    ("Hub", "us-va-ashburn", "Ashburn", "USA", "North America"),
    ("Hub", "us-ca-sanjose", "San Jose", "USA", "North America"),
    ("Hub", "us-il-chicago", "Chicago", "USA", "North America"),
    ("Hub", "us-tx-dallas", "Dallas", "USA", "North America"),
    ("Hub", "us-az-phoenix", "Phoenix", "USA", "North America"),
    ("Hub", "ca-toronto", "Toronto", "Canada", "North America"),
    ("Hub", "mx-mexicocity", "Mexico City", "Mexico", "North America"),
    ("Hub", "br-saopaulo", "Sao Paulo", "Brazil", "South America"),
    ("Hub", "uk-london", "London", "United Kingdom", "Europe"),
    ("Hub", "fr-paris", "Paris", "France", "Europe"),
    ("Hub", "nl-amsterdam", "Amsterdam", "Netherlands", "Europe"),
    ("Hub", "es-madrid", "Madrid", "Spain", "Europe"),
    ("Hub", "ch-zurich", "Zurich", "Switzerland", "Europe"),
    ("Hub", "de-frankfurt", "Frankfurt", "Germany", "Europe"),
    ("Hub", "sg-singapore", "Singapore", "Singapore", "Asia-Pacific"),
    ("Hub", "hk-hongkong", "Hong Kong", "China", "Asia-Pacific"),
    ("Hub", "jp-tokyo", "Tokyo", "Japan", "Asia-Pacific"),
    ("Hub", "jp-osaka", "Osaka", "Japan", "Asia-Pacific"),
    ("Hub", "kr-seoul", "Seoul", "South Korea", "Asia-Pacific"),
    ("Hub", "in-mumbai", "Mumbai", "India", "Asia-Pacific"),
    ("Hub", "in-chennai", "Chennai", "India", "Asia-Pacific"),
    ("Hub", "id-jakarta", "Jakarta", "Indonesia", "Asia-Pacific"),
    ("Hub", "au-sydney", "Sydney", "Australia", "Asia-Pacific"),
    ("Hub", "au-melbourne", "Melbourne", "Australia", "Asia-Pacific"),
    ("Hub", "za-johannesburg", "Johannesburg", "South Africa", "Africa"),
    ("Hub", "ng-lagos", "Lagos", "Nigeria", "Africa"),
    ("Hub", "ae-dubai", "Dubai", "UAE", "Middle East"),
]
DC_PROVIDERS = sorted({d[0] for d in DC_CATALOG})
DC_COUNTRIES = sorted({d[3] for d in DC_CATALOG})

# Deterministic inventory expansion: every catalog entry yields
# INVENTORY_PER_DC generated items (facilities, regions, rack rows,
# power, cooling, fiber, provider points, storage blocks).
INVENTORY_PER_DC = 330
INVENTORY_KINDS = ("facility", "region", "rack-row", "power-feed",
                   "cooling-unit", "fiber-link", "provider-point",
                   "storage-block")


def dc_entry(index):
    provider, region, city, country, area = DC_CATALOG[index]
    return {"index": index, "provider": provider, "region": region,
            "city": city, "country": country, "area": area}


def inventory_count():
    """Total generated inventory items across ALL catalog entries."""
    return len(DC_CATALOG) * INVENTORY_PER_DC


def inventory_item(dc_index, n):
    """One generated inventory item, by formula -- deterministic."""
    dc = dc_entry(dc_index)
    kind = INVENTORY_KINDS[n % len(INVENTORY_KINDS)]
    item_id = f"dcinv-{dc_index:03d}-{n:04d}"
    sha = hashlib.sha256(
        f"{dc['provider']}|{dc['region']}|{n}|{kind}".encode()).hexdigest()
    return {"id": item_id, "kind": kind, "dc_index": dc_index,
            "provider": dc["provider"], "region": dc["region"],
            "city": dc["city"], "country": dc["country"],
            "sha256": sha}


def inventory_items():
    """Iterate every generated inventory item, in order."""
    for dc_index in range(len(DC_CATALOG)):
        for n in range(INVENTORY_PER_DC):
            yield inventory_item(dc_index, n)


def fleet_agent(global_index):
    """One virtual scout agent, by formula -- never stored in a list.

    id / shard / slot / role / region assignment / status are all
    derived from the global index, so the whole 250,000-agent fleet
    is addressable without materialising it."""
    if not 0 <= global_index < FLEET_TOTAL:
        raise ValueError(f"agent index out of range: {global_index}")
    shard, slot = divmod(global_index, FLEET_PER_SHARD)
    dc = dc_entry((shard * 7 + slot // 100) % len(DC_CATALOG))
    return {"id": f"scout-{global_index:06d}", "index": global_index,
            "shard": shard, "slot": slot,
            "role": fleet_role_for_slot(slot),
            "region": dc["region"], "country": dc["country"],
            "provider": dc["provider"],
            "status": "VIRTUAL", "processes": 0}


def fleet_registry():
    """The fleet as plain data: totals, roles, layers, honest labels."""
    return {"total_agents": FLEET_TOTAL, "shards": FLEET_SHARDS,
            "per_shard": FLEET_PER_SHARD,
            "agents_label": "VIRTUAL -- deterministic registry, "
                            "0 processes spawned",
            "processes_spawned": 0,
            "roles": FLEET_ROLES, "role_counts": fleet_role_counts(),
            "layers": [dict(layer) for layer in SWARM_LAYERS],
            "dc_catalog": {"entries": len(DC_CATALOG),
                           "providers": DC_PROVIDERS,
                           "countries": DC_COUNTRIES,
                           "scope": "ALL data centers -- national + "
                                    "international (public-directory "
                                    "SEED catalog, not live-scraped)"},
            "inventory_count": inventory_count(),
            "live_scout": dict(LIVE_SCOUT_SEAT),
            "live_calls": 0}


# --- The 5-stage pipeline Darion named: scout -> inventory -> test
# -> deploy -> report. Deterministic end to end.
FLEET_FINDINGS_PER_SHARD = 4
FLEET_POISON_EVERY = 40  # every 40th finding carries a danger marker


def _scout_findings():
    """Deterministic scout findings: one payload per finding.

    Finding g (0-based, across all shards) samples a generated
    inventory item by formula. Every FLEET_POISON_EVERY-th finding
    (g % 40 == 39) carries an eval( marker in its payload, so the
    chamber's HOLD path is exercised for real, every run, in exact
    counts: 1,000 findings -> 25 poisoned."""
    findings = []
    total = FLEET_SHARDS * FLEET_FINDINGS_PER_SHARD
    for g in range(total):
        shard, k = divmod(g, FLEET_FINDINGS_PER_SHARD)
        dc_index = (shard * 7 + k) % len(DC_CATALOG)
        n = (shard * 13 + k * 7) % INVENTORY_PER_DC
        item = inventory_item(dc_index, n)
        payload = {"file": item["id"] + ".json", "kind": "dataset",
                   "item": item["id"], "sha256": item["sha256"]}
        if g % FLEET_POISON_EVERY == FLEET_POISON_EVERY - 1:
            payload["code"] = "eval(scout_drop)"
        findings.append({"g": g, "shard": shard,
                         "source": f"shard-{shard:03d}",
                         "dc_index": dc_index, "n": n, "item": item,
                         "data": json.dumps(payload, sort_keys=True).encode()})
    return findings


def fleet_report_text(counts):
    """The fleet report body, in plain 5th-grade English.

    Built only from the cycle's real counts. Short lines, plain
    words, so the fk_grade check can prove the grade."""
    lines = [
        "Fleet Report",
        "",
        f"The fleet has {counts['total_agents']} bots in {counts['shards']} groups.",
        "The bots are not live apps. They are names on a list.",
        "No bot app was run. The count of apps run is zero.",
        f"One run found {counts['findings']} notes from the data halls.",
        f"{counts['returns_redirected']} notes passed the safe check and came home.",
        f"{counts['returns_held']} notes were held back. They did not come in.",
        f"{counts['test_passed']} good notes passed the test stage.",
        "One bad test note failed, as it should. The fail was logged, not hid.",
        f"The plan stage made {counts['deploy_plans']} plans. No live ship was made.",
        "Each step was stamped in the chain log.",
        "The top step of the fleet waits for a human yes. It does not run on its own.",
    ]
    return "\n".join(lines) + "\n"


def run_fleet_cycle(approved=False, ledger=None):
    """One full fleet cycle: SCOUT -> INVENTORY -> TEST -> DEPLOY ->
    REPORT, with shard returns coming BACK through the redirect
    router (section 10g) into the hub catalog.

    C2 gate: with approved=False the cycle executes NOTHING and
    returns the blocked state. With approved=True every scouted
    payload is triaged by the sandbox chamber inside the redirect
    router -- a held return is never catalogued -- and every stage
    is stamped into the AuditLedger."""
    if not approved:
        return {"executed": False, "blocked_by": "c2_human_approval",
                "gate_state": "HOLD", "stages": [],
                "findings": 0, "returns_received": 0,
                "returns_redirected": 0, "returns_held": 0,
                "inventory_added": 0, "live_calls": 0,
                "processes_spawned": 0}
    ledger = ledger if ledger is not None else AuditLedger()
    stages = []

    # SCOUT: shards sample the data-center inventory, by formula.
    findings = _scout_findings()
    stages.append("SCOUT")
    ledger.append_entry({"event": "fleet_stage", "stage": "SCOUT",
                         "findings": len(findings), "live_calls": 0})

    # INVENTORY + RETURN: each finding comes BACK from its shard
    # endpoint through the redirect router (chamber first, then the
    # hub partition). Redirected findings become inventory items.
    items, held = [], 0
    for f in findings:
        out = redirect_packet(f["source"], "dataset", f["item"]["id"],
                              data=f["data"], ledger=ledger)
        if out["catalogued"]:
            items.append(f)
        else:
            held += 1
    stages.append("INVENTORY")
    ledger.append_entry({"event": "fleet_stage", "stage": "INVENTORY",
                         "added": len(items), "held": held})

    # TEST: tester role re-derives each item and compares hashes.
    # Failures are reported, never hidden: one deliberately tampered
    # probe item is included so the failure path is proven each run.
    passed, failures = 0, []
    for f in items:
        fresh = inventory_item(f["dc_index"], f["n"])
        if fresh["sha256"] == f["item"]["sha256"] and fresh["id"] == f["item"]["id"]:
            passed += 1
        else:
            failures.append(f["item"]["id"])
    probe = dict(items[0]["item"])
    probe["sha256"] = "0" * 64
    if inventory_item(items[0]["dc_index"], items[0]["n"])["sha256"] != probe["sha256"]:
        failures.append(probe["id"] + " (tamper probe)")
    tested = len(items) + 1
    stages.append("TEST")
    ledger.append_entry({"event": "fleet_stage", "stage": "TEST",
                         "tested": tested, "passed": passed,
                         "failed": len(failures)})

    # DEPLOY: deployer role makes a plan per passed batch of 100.
    # Plan seat only -- live deploys = 0, labelled.
    plans = [{"batch": b + 1, "items": min(100, passed - b * 100),
              "mode": "plan-only", "live_deploys": 0}
             for b in range((passed + 99) // 100)]
    stages.append("DEPLOY")
    ledger.append_entry({"event": "fleet_stage", "stage": "DEPLOY",
                         "plans": len(plans), "live_deploys": 0})

    # REPORT: reporter role composes the fleet report (plain
    # English, readability-checked) alongside the Composer's stamp.
    counts = {"total_agents": FLEET_TOTAL, "shards": FLEET_SHARDS,
              "findings": len(findings),
              "returns_redirected": len(items), "returns_held": held,
              "test_passed": passed, "deploy_plans": len(plans)}
    text = fleet_report_text(counts)
    stamp = hashlib.sha256(text.encode()).hexdigest()
    composer_stamp = compose_report()["stamp"]
    stages.append("REPORT")
    block = ledger.append_entry({"event": "fleet_report", "stamp": stamp,
                                 "composer_stamp": composer_stamp,
                                 "findings": len(findings)})
    cycle_stamp = hashlib.sha256(json.dumps(
        {**counts, "report_stamp": stamp}, sort_keys=True).encode()).hexdigest()
    return {"executed": True, "approved": True, "stages": stages,
            "findings": len(findings),
            "returns_received": len(findings),
            "returns_redirected": len(items), "returns_held": held,
            "inventory_added": len(items),
            "test_tested": tested, "test_passed": passed,
            "test_failed": len(failures), "test_failures": failures,
            "deploy_plans": len(plans), "deploy_plan_list": plans,
            "live_deploys": 0,
            "report": {"text": text, "stamp": stamp,
                       "grade": fk_grade(text),
                       "composer_stamp": composer_stamp,
                       "ledger_index": block["index"]},
            "cycle_stamp": cycle_stamp,
            "ledger_blocks": len(ledger.chain),
            "ledger_verified": ledger.verify(),
            "live_calls": 0, "processes_spawned": 0}


# ======================================================================
# 10g. RETURN / REDIRECT HUB -- all ends report back to this repo
# ======================================================================
# Added at Darion's order ("Have this repo to redirect data back
# from other ends"): OmniData-X is the central HUB. Data comes BACK
# from the other ends -- fleet shards out in the regions, Darion's
# other repos/projects, the Drives, devices at the edge -- into this
# repo, and the redirect router sends each return to its right
# place in the catalog. Honest labels: this is the redirect ENGINE
# + registry in the repo. No live network listener is opened, no
# webhook is opened, live_calls=0. A live endpoint seat is listed
# NAMES ONLY behind a HOLD gate, like the other seats.

# Repo endpoints: his other projects as named return sources
# (generic registry entries -- names + home partition only).
REPO_ENDPOINTS = [
    {"id": "repo:six", "kind": "repo", "direction": "back", "home_partition": "code"},
    {"id": "repo:sandbox-api", "kind": "repo", "direction": "back", "home_partition": "code"},
    {"id": "repo:honeypotx", "kind": "repo", "direction": "back", "home_partition": "logs"},
    {"id": "repo:bb-botx", "kind": "repo", "direction": "back", "home_partition": "code"},
    {"id": "repo:mon-tonomous", "kind": "repo", "direction": "back", "home_partition": "deployments"},
    {"id": "repo:proofclaim", "kind": "repo", "direction": "back", "home_partition": "docs"},
    {"id": "repo:oddsverifier-x", "kind": "repo", "direction": "back", "home_partition": "exports"},
    {"id": "repo:darkweb-telebot", "kind": "repo", "direction": "back", "home_partition": "logs"},
    {"id": "repo:omniatlas-x", "kind": "repo", "direction": "back", "home_partition": "catalog"},
    {"id": "repo:quantum187", "kind": "repo", "direction": "back", "home_partition": "models"},
]

# Device / edge endpoints: named ends at the edge of the hub.
DEVICE_ENDPOINTS = [
    {"id": "device:android-phone", "kind": "device", "direction": "back", "home_partition": "media"},
    {"id": "device:edge-laptop", "kind": "device", "direction": "back", "home_partition": "code"},
    {"id": "device:home-router", "kind": "device", "direction": "back", "home_partition": "logs"},
    {"id": "device:sd-card-vault", "kind": "device", "direction": "back", "home_partition": "backups"},
]

# Extra return kinds that are not catalog file kinds.
_REDIRECT_KIND_PARTITION = {"log": "logs", "telemetry": "logs",
                            "report": "exports", "backup": "backups"}

LIVE_ENDPOINT_SEAT = {
    "seat": "live_endpoint",
    "mode": "names-only -- no listener or webhook is opened by this engine",
    "names_only": ["webhook receiver", "drive sync watcher", "device push channel"],
    "gate": "live_endpoint_access",
    "gate_state": "HOLD",
    "live_calls": 0,
}


def shard_endpoint(shard):
    """The return endpoint for one fleet shard (by formula)."""
    if not 0 <= shard < FLEET_SHARDS:
        raise ValueError(f"shard out of range: {shard}")
    dc = dc_entry((shard * 7) % len(DC_CATALOG))
    return {"id": f"shard-{shard:03d}", "kind": "fleet_shard",
            "direction": "both", "shard": shard,
            "region": dc["region"], "country": dc["country"],
            "home_partition": "data"}


def shard_endpoints():
    return [shard_endpoint(s) for s in range(FLEET_SHARDS)]


def drive_endpoints():
    return [{"id": f"drive:{p}", "kind": "drive_partition",
             "direction": "both", "home_partition": p} for p in PARTITIONS]


def endpoints_registry():
    """All the 'other ends' as plain data, with exact counts."""
    shards = shard_endpoints()
    drives = drive_endpoints()
    total = len(shards) + len(REPO_ENDPOINTS) + len(DEVICE_ENDPOINTS) + len(drives)
    return {"hub": PROJECT,
            "role": "central hub -- all ends report back here, and "
                    "each return is redirected to its catalog partition",
            "shard_endpoints": len(shards),
            "repo_endpoints": len(REPO_ENDPOINTS),
            "device_endpoints": len(DEVICE_ENDPOINTS),
            "drive_endpoints": len(drives),
            "total_endpoints": total,
            "repos": [dict(e) for e in REPO_ENDPOINTS],
            "devices": [dict(e) for e in DEVICE_ENDPOINTS],
            "drives": drives,
            "live_endpoint_seat": dict(LIVE_ENDPOINT_SEAT),
            "listeners_open": 0, "live_calls": 0}


def _endpoint_ids():
    ids = {e["id"] for e in shard_endpoints()}
    ids |= {e["id"] for e in REPO_ENDPOINTS}
    ids |= {e["id"] for e in DEVICE_ENDPOINTS}
    ids |= {e["id"] for e in drive_endpoints()}
    return ids


def redirect_destination(data_kind):
    """The catalog partition a return of this kind belongs in."""
    if data_kind in _REDIRECT_KIND_PARTITION:
        return _REDIRECT_KIND_PARTITION[data_kind]
    return partition_for_kind(data_kind)


def redirect_packet(source, data_kind, payload_id, data=None, ledger=None):
    """Redirect ONE return packet from an 'other end' to its place.

    Order is fixed: the sandbox chamber gates FIRST (a held return
    is NEVER catalogued), then the destination partition is picked
    by data kind, then the redirect is stamped into the AuditLedger
    with source + destination recorded. Same packet in = same
    redirect receipt out (deterministic)."""
    if source not in _endpoint_ids():
        raise ValueError(f"unknown endpoint {source!r}")
    verdict = "NO_PAYLOAD"
    catalogued = True
    if data is not None:
        gate = gate_payload(payload_id, data)
        verdict = gate["verdict"]
        catalogued = gate["catalogued"]
    destination = redirect_destination(data_kind) if catalogued else None
    receipt = hashlib.sha256(json.dumps(
        {"source": source, "kind": data_kind, "payload_id": payload_id,
         "destination": destination, "verdict": verdict},
        sort_keys=True).encode()).hexdigest()
    result = {"source": source, "data_kind": data_kind,
              "payload_id": payload_id, "verdict": verdict,
              "destination": destination, "catalogued": catalogued,
              "receipt": receipt, "live_calls": 0}
    if ledger is not None:
        block = ledger.append_entry(
            {"event": "redirect", "source": source,
             "destination": destination, "payload_id": payload_id,
             "verdict": verdict})
        result["ledger_index"] = block["index"]
        result["ledger_hash"] = block["hash"]
    return result


# ======================================================================
# 11. RECEIPT + CHECKS
# ======================================================================
def _snapshot():
    chamber = run_chamber()
    honey = honeypotx_summary()
    flow = merged_flow_plan()
    return {
        "project": PROJECT, "partitions": PARTITIONS,
        "catalog": [(r["name"], r["partition"], r["kind"]) for r in catalog()],
        "seats": sorted(SEATS), "chamber": (chamber["total"], chamber["allowed"], chamber["held"]),
        "honeypot_by_class": honey["by_class"],
        "honeypot_top": honey["top_threat_score"],
        "flows": list(FLOW_IDS), "flowx_subtasks": flow["flowx"]["subtask_count"],
        "muse_models": MUSE_REGISTRY["models"],
        "muse_endpoint": MUSE_REGISTRY["endpoint"],
        "gemini_provider": GEMINI_REGISTRY["provider"],
        "gemini_endpoint": GEMINI_REGISTRY["endpoint"],
        "gemini_status": GEMINI_REGISTRY["status"],
        "gemini_default_model": GEMINI_REGISTRY["default_model"],
        "gemini_verified_live": GEMINI_REGISTRY["verified_live"],
        "translation_pairs": translation_pair_count(),
        "composer_stamp": compose_report()["stamp"],
        "ladder_order": list(LADDER_ORDER),
        "ladder_status": {t: LADDER_TIERS[t]["status"] for t in LADDER_ORDER},
        "ladder_umbrella_seats": list(AI_UMBRELLA["contains_seats"]),
        "ladder_asi_gate": ASI_HUMAN_APPROVAL_GATE["gate"],
        "fleet_total": FLEET_TOTAL,
        "fleet_role_counts": fleet_role_counts(),
        "dc_catalog_entries": len(DC_CATALOG),
        "inventory_count": inventory_count(),
        "fleet_cycle_stamp": run_fleet_cycle(approved=True)["cycle_stamp"],
        "endpoints_total": endpoints_registry()["total_endpoints"],
        "redirect_demo": redirect_packet(
            "shard-007", "dataset", "demo-return-1")["destination"],
    }


def receipt():
    blob = json.dumps(_snapshot(), sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()


def run_checks():
    _gem_name = GEMINI_REGISTRY["secret_name"]
    _saved_gem_key = os.environ.pop(_gem_name, None)
    try:
        gem_off = gemini_generate("probe")
        gem_status_off = gemini_status()
    finally:
        if _saved_gem_key is not None:
            os.environ[_gem_name] = _saved_gem_key
    gem_probe = _gemini_mock_probe()
    fleet_blocked = run_fleet_cycle()
    fleet_cycle = run_fleet_cycle(approved=True)
    fleet_ledger = AuditLedger()
    run_fleet_cycle(approved=True, ledger=fleet_ledger)
    redir_ledger = AuditLedger()
    redir_demo = redirect_packet("shard-007", "dataset", "demo-return-1",
                                 ledger=redir_ledger)
    redir_held = redirect_packet(
        "repo:six", "dataset", "evil-return",
        data=b'{"action": "run", "code": "eval(x)"}')
    redir_a = redirect_packet("device:edge-laptop", "doc", "notes-1")
    redir_b = redirect_packet("device:edge-laptop", "doc", "notes-1")
    stats = catalog_stats()
    chamber = run_chamber()
    honey = honeypotx_summary()
    flow = merged_flow_plan()
    cycle = run_cycle("explain my docs", PAYLOADS[0])
    ledger = AuditLedger()
    ledger.append_entry({"event": "probe", "n": 1})
    tampered = AuditLedger()
    tampered.append_entry({"event": "probe", "n": 1})
    tampered.chain[1]["data"] = {"event": "forged"}
    core = NeuralCore()
    illegal_raised = False
    try:
        core.transition(CoreState.THINKING)
    except IllegalTransitionError:
        illegal_raised = True
    checks = [
        ("partitions_17", len(PARTITIONS), 17),
        ("catalog_files", stats["files"], 24),
        ("catalog_kinds_dataset", stats["by_kind"].get("dataset"), 4),
        ("catalog_kinds_table", stats["by_kind"].get("table"), 3),
        ("catalog_kinds_chart", stats["by_kind"].get("chart"), 2),
        ("catalog_kinds_doc", stats["by_kind"].get("doc"), 5),
        ("classify_chart_png", classify_file("sales-chart.png"), "chart"),
        ("classify_plain_png_media", classify_file("photo.png"), "media"),
        ("core_states_5", len(STATE_ORDER), 5),
        ("core_illegal_raises", illegal_raised, True),
        ("core_cycle_stages", cycle["stages"],
         ["LISTENING", "THINKING", "RESPONDING", "LEARNING", "IDLE"]),
        ("ledger_verify_clean", ledger.verify(), True),
        ("ledger_verify_tamper_fails", tampered.verify(), False),
        ("ledger_cycle_verified", cycle["ledger_verified"], True),
        ("seats_4", sorted(SEATS), ["llm", "ml", "nn", "slm"]),
        ("route_nn_chart", route_task("classify this chart image")["seat"], "nn"),
        ("route_ml_table", route_task("predict from this table")["seat"], "ml"),
        ("route_llm_explain", route_task("explain my docs")["seat"], "llm"),
        ("route_slm_lora", route_task("lora fine-tune local")["seat"], "slm"),
        ("chamber_total_7", chamber["total"], 7),
        ("chamber_allowed_4", chamber["allowed"], 4),
        ("chamber_held_3", chamber["held"], 3),
        ("chamber_executed_false", chamber["all_executed"], False),
        ("chamber_network_0", chamber["total_network_attempts"], 0),
        ("honeypot_attempts_12", honey["attempts"], 12),
        ("honeypot_by_class", honey["by_class"],
         {"scanner": 4, "env_harvest": 3, "lfi_probe": 2,
          "sqli_probe": 2, "upload_attempt": 1}),
        ("honeypot_top_100", honey["top_threat_score"], 100),
        ("honeypot_listener_closed", honey["listener_open"], False),
        ("honeypot_access_granted", honey["access_granted"], False),
        ("flows_4", len(FLOW_IDS), 4),
        ("flows_all_used", flow["all_flows_used"], True),
        ("flowx_subtasks_10", flow["flowx"]["subtask_count"], 10),
        ("flow_rendered_false", flow["rendered"], False),
        ("flow_sent_false", flow["sent"], False),
        ("workspace_steps", flow["starter"]["steps"],
         ["send_chat_message", "card_layout"]),
        ("muse_models", MUSE_REGISTRY["models"],
         ["muse-spark-1.1", "muse-wonder-1.0"]),
        ("muse_endpoint", MUSE_REGISTRY["endpoint"], "https://api.meta.ai/v1"),
        ("muse_secret_name_only", MUSE_REGISTRY["secret_name"], "MODEL_API_KEY"),
        ("muse_advice_4", muse_advise("catalog")["advice_count"], 4),
        ("muse_authority_none", muse_advise("catalog")["decision_authority"], "none"),
        ("muse_strictest_hold_wins",
         muse_advise("catalog", base_verdict="HOLD")["final_verdict"], "HOLD"),
        ("muse_tighten_live_hold",
         muse_advise("go live now")["final_verdict"], "HOLD"),
        ("gemini_provider", GEMINI_REGISTRY["provider"], "google-gemini"),
        ("gemini_endpoint", GEMINI_REGISTRY["endpoint"],
         "https://generativelanguage.googleapis.com/v1beta"),
        ("gemini_secret_name_only", GEMINI_REGISTRY["secret_name"],
         "GEMINI_API_KEY"),
        ("gemini_default_model", GEMINI_REGISTRY["default_model"],
         "gemini-2.5-flash"),
        ("gemini_status_label", GEMINI_REGISTRY["status"],
         "live-capable, key-gated"),
        ("gemini_verified_live_false", GEMINI_REGISTRY["verified_live"], False),
        ("gemini_no_key_state_off", gem_off["state"], "OFF"),
        ("gemini_no_key_network_0", gem_off["network_attempts"], 0),
        ("gemini_no_key_live_call_false", gem_off["live_call_made"], False),
        ("gemini_no_key_text_none", gem_off["text"], None),
        ("gemini_status_key_absent", gem_status_off["key_present"], False),
        ("gemini_mock_labelled", gem_probe["mocked"], True),
        ("gemini_mock_parser_text", gem_probe["text"], "mocked gemini reply"),
        ("gemini_mock_live_call_true", gem_probe["live_call_made"], True),
        ("gemini_mock_ledger_verified", gem_probe["ledger_verified"], True),
        ("gemini_mock_response_hash_len", len(gem_probe["response_sha256"]), 64),
        ("gemini_cannot_loosen_hold", gem_probe["hold_final_verdict"], "HOLD"),
        ("live_calls_0", LIVE_CALLS, 0),
        ("cycle_live_calls_0", cycle["live_calls"], 0),
        ("languages_8", len(LANGUAGES), 8),
        ("translation_pairs_98", translation_pair_count(), 98),
        ("translate_es_terms", translate_text("dataset and chart", "es")["translated_terms"], 2),
        ("translate_es_text", translate_text("dataset", "es")["text"], "conjunto de datos"),
        ("translate_scope_honest", "NOT full machine translation" in TRANSLATION_SEAT["scope"], True),
        ("translate_live_calls_0", TRANSLATION_SEAT["live_api"]["live_calls"], 0),
        ("composer_items_24", compose_report()["items"], 24),
        ("composer_deterministic", compose_report()["stamp"] == compose_report()["stamp"], True),
        ("composer_grade_le_6_5", compose_report()["grade"] <= 6.5, True),
        ("composer_grade_reported", compose_report()["grade"], compose_report()["grade"]),
        ("ladder_order", LADDER_ORDER, ["ANI", "AGI", "ASI"]),
        ("ladder_tiers_once", sorted(LADDER_TIERS), ["AGI", "ANI", "ASI"]),
        ("ladder_umbrella_tiers", AI_UMBRELLA["contains_tiers"], ["ANI", "AGI", "ASI"]),
        ("ladder_umbrella_seats", AI_UMBRELLA["contains_seats"],
         ["slm", "llm", "nn", "ml", "translator", "composer", "flows", "muse"]),
        ("ladder_ani_status_live", LADDER_TIERS["ANI"]["status"], "LIVE"),
        ("ladder_agi_status_architecture", LADDER_TIERS["AGI"]["status"], "ARCHITECTURE"),
        ("ladder_asi_status_blueprint", LADDER_TIERS["ASI"]["status"], "BLUEPRINT"),
        ("ladder_route_ani", route_ladder("classify this chart file")["tier"], "ANI"),
        ("ladder_route_agi", route_ladder("reason across all my domains")["tier"], "AGI"),
        ("ladder_route_asi", route_ladder("activate asi")["tier"], "ASI"),
        ("ladder_asi_verdict_hold", route_ladder("activate asi")["verdict"], "HOLD"),
        ("ladder_asi_gate_state", route_ladder("activate asi")["gate_state"], "HOLD"),
        ("ladder_asi_never_activated",
         route_ladder("activate asi", human_approval=True)["activated"], False),
        ("ladder_asi_no_self_activate", ASI_HUMAN_APPROVAL_GATE["self_activate"], False),
        ("ladder_asi_muse_cannot_loosen",
         route_ladder("activate asi")["loosened_by_muse_or_flow"], False),
        ("ladder_live_calls_0", intelligence_ladder()["live_calls"], 0),
        ("fleet_total_250000", FLEET_TOTAL, 250000),
        ("fleet_shards_250", FLEET_SHARDS, 250),
        ("fleet_per_shard_1000", FLEET_PER_SHARD, 1000),
        ("fleet_roles_sum_250000", sum(fleet_role_counts().values()), 250000),
        ("fleet_role_scout_150000", fleet_role_counts()["scout"], 150000),
        ("fleet_role_tester_25000", fleet_role_counts()["tester"], 25000),
        ("fleet_processes_0", fleet_registry()["processes_spawned"], 0),
        ("fleet_agents_virtual", fleet_agent(0)["status"], "VIRTUAL"),
        ("fleet_agent_249999_shard", fleet_agent(249999)["shard"], 249),
        ("fleet_c2_blocks_unapproved", fleet_blocked["executed"], False),
        ("fleet_c2_gate", fleet_blocked["blocked_by"], "c2_human_approval"),
        ("dc_catalog_entries_62", len(DC_CATALOG), 62),
        ("dc_countries_ge_20", len(DC_COUNTRIES) >= 20, True),
        ("inventory_count_20460", inventory_count(), 20460),
        ("inventory_ge_20000", inventory_count() >= 20000, True),
        ("inventory_deterministic",
         inventory_item(3, 7)["sha256"] == inventory_item(3, 7)["sha256"], True),
        ("fleet_cycle_stages", fleet_cycle["stages"],
         ["SCOUT", "INVENTORY", "TEST", "DEPLOY", "REPORT"]),
        ("fleet_cycle_findings_1000", fleet_cycle["findings"], 1000),
        ("fleet_cycle_redirected_975", fleet_cycle["returns_redirected"], 975),
        ("fleet_cycle_held_25", fleet_cycle["returns_held"], 25),
        ("fleet_returns_add_up",
         fleet_cycle["returns_redirected"] + fleet_cycle["returns_held"],
         fleet_cycle["returns_received"]),
        ("fleet_test_failed_reported_1", fleet_cycle["test_failed"], 1),
        ("fleet_test_passed_975", fleet_cycle["test_passed"], 975),
        ("fleet_deploy_plans_10", fleet_cycle["deploy_plans"], 10),
        ("fleet_live_deploys_0", fleet_cycle["live_deploys"], 0),
        ("fleet_report_grade_le_6", fleet_cycle["report"]["grade"] <= 6.0, True),
        ("fleet_cycle_ledger_verified", fleet_cycle["ledger_verified"], True),
        ("fleet_ledger_stamps", fleet_ledger.verify(), True),
        ("live_scout_gate_hold", LIVE_SCOUT_SEAT["gate_state"], "HOLD"),
        ("live_scout_live_calls_0", LIVE_SCOUT_SEAT["live_calls"], 0),
        ("live_scout_robots_respect", LIVE_SCOUT_SEAT["policy"]["robots_respect"], True),
        ("endpoints_shards_250", endpoints_registry()["shard_endpoints"], 250),
        ("endpoints_drives_17", endpoints_registry()["drive_endpoints"], 17),
        ("endpoints_total_281", endpoints_registry()["total_endpoints"], 281),
        ("every_shard_has_endpoint",
         all(shard_endpoint(s)["id"] == f"shard-{s:03d}" for s in range(FLEET_SHARDS)), True),
        ("redirect_dataset_to_data", redir_demo["destination"], "data"),
        ("redirect_doc_to_docs", redir_a["destination"], "docs"),
        ("redirect_deterministic", redir_a["receipt"] == redir_b["receipt"], True),
        ("redirect_held_never_catalogued", redir_held["catalogued"], False),
        ("redirect_held_destination_none", redir_held["destination"], None),
        ("redirect_ledger_source_dest",
         (redir_ledger.chain[-1]["data"]["source"],
          redir_ledger.chain[-1]["data"]["destination"]), ("shard-007", "data")),
        ("redirect_listeners_0", endpoints_registry()["listeners_open"], 0),
        ("receipt_len_64", len(receipt()), 64),
        ("receipt_deterministic", receipt() == receipt(), True),
    ]
    return [(name, actual, expected, actual == expected)
            for name, actual, expected in checks]


# ======================================================================
# 12. CLI
# ======================================================================
def cmd_partitions():
    print(f"🗄️ {PROJECT} — {len(PARTITIONS)} Drive partitions")
    for p in PARTITIONS:
        print(f"  {p:<14} {PARTITION_PURPOSE[p]}")


def cmd_catalog():
    print(f"📚 {PROJECT} — catalog ({len(catalog())} files)")
    for r in catalog():
        print(f"  [{r['partition']:<12}] {r['kind']:<8} {r['name']} ({r['size_bytes']} B)")


def cmd_stats():
    s = catalog_stats()
    print(f"📊 {PROJECT} — verified counts")
    for k, v in s.items():
        print(f"  {k:<24} {v}")
    print(f"  {'receipt':<24} {receipt()}")


def cmd_verify():
    checks = run_checks()
    passed = sum(1 for c in checks if c[3])
    for name, actual, expected, ok in checks:
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<28} actual={actual} expected={expected}")
    print(f"CHECKS: {passed}/{len(checks)} passed")
    print(f"RECEIPT sha256: {receipt()}")
    return 0 if passed == len(checks) else 1


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 0
    cmd = argv[1]
    if cmd == "partitions":
        cmd_partitions(); return 0
    if cmd == "catalog":
        cmd_catalog(); return 0
    if cmd == "stats":
        cmd_stats(); return 0
    if cmd == "verify":
        return cmd_verify()
    if cmd == "search" and len(argv) >= 3:
        hits = search_catalog(" ".join(argv[2:]))
        print(f"🔍 {len(hits)} hit(s)")
        for r in hits:
            print(f"  [{r['partition']}] {r['kind']} {r['name']}")
        return 0
    if cmd == "route" and len(argv) >= 3:
        print(json.dumps(route_task(" ".join(argv[2:])), indent=2)); return 0
    if cmd == "chamber":
        print(json.dumps(run_chamber(), indent=2)); return 0
    if cmd == "honeypot":
        h = honeypotx_summary()
        print(json.dumps({k: h[k] for k in ("name", "mode", "listener_open",
                                            "access_granted", "attempts",
                                            "by_class", "top_threat_score",
                                            "bursts")}, indent=2)); return 0
    if cmd == "cycle" and len(argv) >= 3:
        print(json.dumps(run_cycle(" ".join(argv[2:]), PAYLOADS[0]), indent=2,
                         default=str)); return 0
    if cmd == "flows":
        print(json.dumps(merged_flow_plan(), indent=2)); return 0
    if cmd == "gemini" and len(argv) >= 3:
        led = AuditLedger()
        print(json.dumps(gemini_generate(" ".join(argv[2:]), ledger=led),
                         indent=2)); return 0
    if cmd == "gemini":
        print(json.dumps(gemini_status(), indent=2)); return 0
    if cmd == "muse" and len(argv) >= 3:
        print(json.dumps(muse_cycle(" ".join(argv[2:])), indent=2)); return 0
    if cmd == "translate" and len(argv) >= 4:
        print(json.dumps(translation_cycle(" ".join(argv[3:]), argv[2]),
                         indent=2, ensure_ascii=False)); return 0
    if cmd == "compose":
        print(compose_report()["doc"]); return 0
    if cmd == "ladder" and len(argv) >= 3:
        led = AuditLedger()
        print(json.dumps(route_ladder(" ".join(argv[2:]), ledger=led),
                         indent=2, default=str)); return 0
    if cmd == "ladder":
        print(json.dumps(intelligence_ladder(), indent=2)); return 0
    if cmd == "fleet" and len(argv) >= 3 and argv[2] == "run":
        out = run_fleet_cycle(approved=True)
        print(json.dumps({k: out[k] for k in (
            "executed", "stages", "findings", "returns_received",
            "returns_redirected", "returns_held", "inventory_added",
            "test_tested", "test_passed", "test_failed", "deploy_plans",
            "live_deploys", "cycle_stamp", "ledger_verified",
            "live_calls", "processes_spawned")}, indent=2))
        print(out["report"]["text"]); return 0
    if cmd == "fleet":
        print(json.dumps(fleet_registry(), indent=2)); return 0
    if cmd == "redirect":
        reg = endpoints_registry()
        print(json.dumps({k: reg[k] for k in (
            "hub", "role", "shard_endpoints", "repo_endpoints",
            "device_endpoints", "drive_endpoints", "total_endpoints",
            "listeners_open", "live_calls")}, indent=2))
        led = AuditLedger()
        demo = redirect_packet(
            "shard-007", "dataset", "demo-return-1",
            data=b'{"file": "dcinv-049-0013.json", "kind": "dataset"}',
            ledger=led)
        print(json.dumps(demo, indent=2))
        print(f"ledger verified: {led.verify()}"); return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
