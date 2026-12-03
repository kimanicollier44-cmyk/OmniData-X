"""Tests for OmniData-X — pure stdlib engine, offline, deterministic."""
import hashlib
import pathlib

import pytest

import main
from main import (AuditLedger, CoreState, IllegalTransitionError,
                  NeuralCore, catalog, catalog_stats, classify_file,
                  gate_payload, honeypotx_summary, merged_flow_plan,
                  muse_advise, muse_cycle, receipt, route_task,
                  run_chamber, run_checks, run_cycle, search_catalog,
                  strictest, PAYLOADS, PARTITIONS, SEATS, FLOW_IDS,
                  MUSE_REGISTRY)

ROOT = pathlib.Path(__file__).parent


# ---- data lake -------------------------------------------------------
def test_partitions_17():
    assert len(PARTITIONS) == 17
    assert PARTITIONS[0] == "code" and PARTITIONS[-1] == "full-project"


def test_catalog_counts():
    s = catalog_stats()
    assert s["files"] == 24
    assert s["by_kind"] == {"chart": 2, "code": 2, "config": 1, "dataset": 4,
                            "doc": 5, "media": 2, "model": 3, "other": 2,
                            "table": 3}


def test_classify_kinds():
    assert classify_file("a.csv") == "dataset"
    assert classify_file("a.xlsx") == "table"
    assert classify_file("revenue-chart.png") == "chart"
    assert classify_file("photo.png") == "media"
    assert classify_file("notes.pdf") == "doc"
    assert classify_file("weights.onnx") == "model"
    assert classify_file("train.py") == "code"


def test_search_catalog():
    assert search_catalog("chart")
    assert all("chart" in r["name"] or r["kind"] == "chart"
               for r in search_catalog("chart"))
    assert search_catalog("zzz-no-hit") == []


def test_catalog_sha_present():
    assert all(len(r["sha256"]) == 64 for r in catalog())


# ---- SIx Neural Core ---------------------------------------------------
def _core_in(state):
    paths = {CoreState.IDLE: (), CoreState.LISTENING: ("LISTENING",),
             CoreState.THINKING: ("LISTENING", "THINKING"),
             CoreState.RESPONDING: ("LISTENING", "THINKING", "RESPONDING"),
             CoreState.LEARNING: ("LISTENING", "THINKING", "RESPONDING", "LEARNING")}
    c = NeuralCore()
    for step in paths[state]:
        c.transition(step)
    return c


def test_core_full_cycle():
    c = NeuralCore()
    for t in ("LISTENING", "THINKING", "RESPONDING", "LEARNING", "IDLE"):
        assert c.transition(t) == CoreState(t)


def test_core_illegal_raises():
    for start, target in [(CoreState.IDLE, CoreState.THINKING),
                          (CoreState.LISTENING, CoreState.LEARNING),
                          (CoreState.THINKING, CoreState.LISTENING)]:
        with pytest.raises(IllegalTransitionError):
            _core_in(start).transition(target)


def test_core_self_transition_illegal():
    for s in CoreState:
        with pytest.raises(IllegalTransitionError):
            _core_in(s).transition(s)


def test_core_any_state_to_idle():
    for s in CoreState:
        if s is not CoreState.IDLE:
            assert _core_in(s).transition(CoreState.IDLE) == CoreState.IDLE


def test_core_history_ticks():
    c = NeuralCore()
    c.transition("LISTENING"); c.transition("THINKING")
    assert [r[0] for r in c.history] == [0, 1, 2]


# ---- AuditLedger -------------------------------------------------------
def test_ledger_genesis_and_verify():
    led = AuditLedger()
    assert led.chain[0]["data"] == "SIx Genesis Block"
    led.append_entry({"event": "x"})
    assert led.verify()


def test_ledger_tamper_fails():
    led = AuditLedger()
    led.append_entry({"event": "x"})
    led.chain[1]["data"] = {"event": "forged"}
    assert not led.verify()


# ---- router ------------------------------------------------------------
def test_seats_four_all_plan_only():
    assert sorted(SEATS) == ["llm", "ml", "nn", "slm"]
    assert all(s["live_calls"] == 0 for s in SEATS.values())


def test_route_deterministic():
    assert route_task("classify this chart image")["seat"] == "nn"
    assert route_task("predict from this table")["seat"] == "ml"
    assert route_task("explain my docs")["seat"] == "llm"
    assert route_task("lora fine-tune local")["seat"] == "slm"
    assert route_task("anything else")["seat"] == "slm"
    assert route_task("explain my docs") == route_task("explain my docs")


# ---- sandbox chamber ---------------------------------------------------
def test_chamber_verbatim_hash():
    digest = hashlib.sha256((ROOT / "sandbox_api.py").read_bytes()).hexdigest()
    assert digest == "28b3365c0466027079a4985520840f6532d7d9a0c5b4239b840e561f06de54b0"


def test_chamber_triage_4_3():
    r = run_chamber()
    assert (r["total"], r["allowed"], r["held"]) == (7, 4, 3)
    assert r["all_executed"] is False
    assert r["total_network_attempts"] == 0


def test_gate_payload_blocks_evil():
    evil = [p for p in PAYLOADS if p["name"] == "payload-eval-marker"][0]
    out = gate_payload(evil["name"], evil["data"])
    assert out["verdict"] == "HOLD_IN_CHAMBER" and out["catalogued"] is False
    good = gate_payload(PAYLOADS[0]["name"], PAYLOADS[0]["data"])
    assert good["catalogued"] is True


# ---- HoneypotX ---------------------------------------------------------
def test_honeypotx_counts():
    h = honeypotx_summary()
    assert h["attempts"] == 12
    assert h["by_class"] == {"scanner": 4, "env_harvest": 3, "lfi_probe": 2,
                             "sqli_probe": 2, "upload_attempt": 1}
    assert h["top_threat_score"] == 100


def test_honeypotx_no_listener():
    h = honeypotx_summary()
    assert h["listener_open"] is False and h["access_granted"] is False
    assert all(not b["access_granted"] for b in h["bait_sessions"])


# ---- Google Flow (all four) ---------------------------------------------
def test_flows_all_used():
    plan = merged_flow_plan()
    assert plan["all_flows_used"] is True
    assert set(plan["flows_used"]) == set(FLOW_IDS) and len(FLOW_IDS) == 4


def test_flowx_subtasks_10():
    plan = merged_flow_plan()
    assert plan["flowx"]["subtask_count"] == 10
    assert plan["flowx"]["recommended_agents"] == plan["flowx"]["widest_level"]


def test_workspace_starters_and_steps():
    plan = merged_flow_plan("gmail")
    assert plan["starter"]["starter"] == "email_trigger"
    assert plan["starter"]["steps"] == ["send_chat_message", "card_layout"]
    assert plan["starter"]["sent"] is False
    assert merged_flow_plan("forms")["starter"]["starter"] == "form_trigger"
    assert merged_flow_plan("webhook")["starter"]["starter"] == "webhook_listener"


def test_filmmaking_plan_only():
    plan = merged_flow_plan()
    assert plan["rendered"] is False and plan["storyboard"]["rendered"] is False
    assert plan["timeline"]["tracks"] == ["ingest", "catalog", "generate", "export"]


def test_flow_engine_route():
    plan = merged_flow_plan()
    assert plan["route"]["engine_id"] == "google_flow"
    assert plan["route"]["primary"] is True and plan["live_calls"] == 0


def test_flow_plan_ledger_stamped():
    led = AuditLedger()
    plan = merged_flow_plan(ledger=led)
    assert plan["ledger_hash"] == led.head_hash and led.verify()


# ---- Muse AI -------------------------------------------------------------
def test_muse_registry_both_models():
    assert MUSE_REGISTRY["models"] == ["muse-spark-1.1", "muse-wonder-1.0"]
    assert MUSE_REGISTRY["endpoint"] == "https://api.meta.ai/v1"
    assert MUSE_REGISTRY["secret_name"] == "MODEL_API_KEY"
    assert "free" not in MUSE_REGISTRY["billing"].replace("never free", "")


def test_muse_no_key_value_anywhere():
    assigned = "MODEL_API_KEY" + "="  # built dynamically: never a literal
    bearer = "Bear" + "er "
    for name in ("main.py", "README.md"):
        p = ROOT / name
        if p.exists():
            text = p.read_text()
            assert assigned not in text
            assert bearer not in text


def test_muse_advice_four_authority_none():
    out = muse_advise("catalog the drive")
    assert out["advice_count"] == 4 and len(out["advice"]) == 4
    assert out["decision_authority"] == "none"
    assert out["live_calls"] == 0 and out["live_call_made"] is False


def test_muse_tighten_only_and_strictest_wins():
    assert strictest("ALLOW", "HOLD") == "HOLD"
    assert strictest("ALLOW", "REVIEW") == "REVIEW"
    # Muse ALLOW can never loosen a sandbox/SIx HOLD
    out = muse_advise("catalog the drive", base_verdict="HOLD")
    assert out["proposal"] == "ALLOW" and out["final_verdict"] == "HOLD"
    # Muse can tighten
    assert muse_advise("go live now")["final_verdict"] == "HOLD"


def test_muse_strictest_wins_vs_sandbox_hold():
    evil = [p for p in PAYLOADS if p["name"] == "payload-shell-command"][0]
    gate = gate_payload(evil["name"], evil["data"])
    assert gate["verdict"] == "HOLD_IN_CHAMBER"
    out = muse_advise("catalog the drive", base_verdict="HOLD_IN_CHAMBER")
    assert out["final_verdict"] == "HOLD_IN_CHAMBER"


def test_muse_cycle_ledger_stamped():
    led = AuditLedger()
    out = muse_cycle("export the pack", ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()


# ---- full cycle + checks -------------------------------------------------
def test_run_cycle_through_core():
    out = run_cycle("explain my docs", PAYLOADS[0])
    assert out["stages"] == ["LISTENING", "THINKING", "RESPONDING", "LEARNING", "IDLE"]
    assert out["ledger_verified"] and out["live_calls"] == 0
    assert out["flow_all_used"] is True and out["catalogued"] is True


def test_run_cycle_held_payload_not_catalogued():
    evil = [p for p in PAYLOADS if p["name"] == "payload-socket-attempt"][0]
    out = run_cycle("explain my docs", evil)
    assert out["catalogued"] is False
    assert out["muse"]["final_verdict"] == "HOLD"


def test_receipt_deterministic():
    assert receipt() == receipt() and len(receipt()) == 64


def test_checks_all_pass():
    checks = run_checks()
    assert all(ok for *_x, ok in checks), [c for c in checks if not c[3]]


# ---- translation seat ----------------------------------------------------
from main import (LANGUAGES, TRANSLATION_SEAT, compose_report, fk_grade,
                  translate_text, translation_cycle, translation_pair_count)


def test_languages_eight():
    assert LANGUAGES == {"en": "English", "es": "Spanish", "fr": "French",
                         "de": "German", "pt": "Portuguese", "zh": "Chinese",
                         "ja": "Japanese", "ar": "Arabic"}


def test_translation_pairs_98():
    assert translation_pair_count() == 98  # 14 terms x 7 non-English languages


def test_translate_phrase_table():
    out = translate_text("dataset and chart", "es")
    assert out["text"] == "conjunto de datos and gráfico"
    assert out["translated_terms"] == 2 and out["live_calls"] == 0
    assert translate_text("data lake", "de")["text"] == "Datensee"
    assert translate_text("model", "zh")["text"] == "模型"


def test_translate_unknown_words_pass_through():
    out = translate_text("dataset banana", "fr")
    assert "banana" in out["text"]  # honest scope: not in table, unchanged


def test_translate_bad_code_raises():
    import pytest as _pt
    with _pt.raises(ValueError):
        translate_text("dataset", "xx")


def test_translation_seat_names_only():
    assert TRANSLATION_SEAT["live_api"]["secret_name"] == "TRANSLATE_API_KEY"
    assert TRANSLATION_SEAT["live_api"]["live_calls"] == 0
    assert "NOT full machine translation" in TRANSLATION_SEAT["scope"]


def test_translation_cycle_ledger_stamped():
    led = AuditLedger()
    out = translation_cycle("dataset", "es", ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()


# ---- composer + readability ----------------------------------------------
def test_composer_deterministic_and_stamped():
    a, b = compose_report(), compose_report()
    assert a["doc"] == b["doc"] and a["stamp"] == b["stamp"]
    assert a["items"] == 24 and a["stamp"] in a["doc"]


def test_composer_uses_real_catalog_numbers():
    out = compose_report()
    assert "24 files" in out["doc"]
    assert "train-events-2026.csv" in out["doc"]


def test_composer_subset():
    out = compose_report(names=["users-table.xlsx"])
    assert out["items"] == 1 and "users-table.xlsx" in out["doc"]


def test_composer_ledger_stamped():
    led = AuditLedger()
    out = compose_report(ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()
    assert led.chain[-1]["data"]["stamp"] == out["stamp"]


def test_composer_grade_at_or_below_6():
    assert compose_report()["grade"] <= 6.0


def test_fk_grade_simple_vs_hard():
    simple = fk_grade("The cat sat. The dog ran. We had fun.")
    hard = fk_grade("The institutional conceptualization of "
                      "interdisciplinary methodological frameworks "
                      "necessitates comprehensive recontextualization.")
    assert simple < hard and simple <= 6.0
