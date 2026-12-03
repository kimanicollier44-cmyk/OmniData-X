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


# ---- intelligence ladder (AI / ANI / AGI / ASI) ---------------------------
from main import (AI_UMBRELLA, ANI_FUNCTIONS, ASI_HUMAN_APPROVAL_GATE,
                  LADDER_ORDER, LADDER_TIERS, intelligence_ladder,
                  route_ladder)


def test_ladder_order_ani_agi_asi():
    assert LADDER_ORDER == ["ANI", "AGI", "ASI"]
    assert [LADDER_TIERS[t]["rank"] for t in LADDER_ORDER] == [1, 2, 3]


def test_ladder_tiers_exactly_once():
    # Darion listed ANI twice in the order -- it is ONE layer here
    assert sorted(LADDER_TIERS) == ["AGI", "ANI", "ASI"]
    assert len(LADDER_TIERS) == 3
    assert AI_UMBRELLA["contains_tiers"] == ["ANI", "AGI", "ASI"]
    assert len(set(AI_UMBRELLA["contains_tiers"])) == 3


def test_ai_umbrella_contains_all_seats():
    seats = AI_UMBRELLA["contains_seats"]
    for seat in ("slm", "llm", "nn", "ml", "translator", "composer",
                 "flows", "muse"):
        assert seat in seats
    assert sorted(main.SEATS) == ["llm", "ml", "nn", "slm"]  # ML-cloud seats
    assert AI_UMBRELLA["tier"] == "AI"


def test_ladder_honest_status_labels():
    assert LADDER_TIERS["ANI"]["status"] == "LIVE"
    assert LADDER_TIERS["AGI"]["status"] == "ARCHITECTURE"
    assert LADDER_TIERS["AGI"]["live_calls"] == 0
    assert LADDER_TIERS["ASI"]["status"] == "BLUEPRINT"
    assert "NOT an actual" in LADDER_TIERS["ASI"]["label"]
    assert intelligence_ladder()["live_calls"] == 0


def test_route_ladder_deterministic():
    a = route_ladder("reason across all my domains")
    b = route_ladder("reason across all my domains")
    assert a == b


def test_route_ladder_ani_single_domain():
    out = route_ladder("classify this chart file")
    assert out["tier"] == "ANI" and out["status"] == "LIVE"
    assert out["runs_now"] is True and out["verdict"] == "ALLOW"
    assert route_ladder("count the files in the lake")["tier"] == "ANI"
    # "asi" inside another word must NOT trigger the ASI tier
    assert route_ladder("explain the basics of charts")["tier"] != "ASI"


def test_route_ladder_agi_cross_domain():
    out = route_ladder("cross-domain plan for the whole lake")
    assert out["tier"] == "AGI" and out["status"] == "ARCHITECTURE"
    assert out["route"] == ["llm", "muse", "slm"]
    assert out["runs_now"] is False and out["live_calls"] == 0


def test_asi_always_hold_no_approval():
    out = route_ladder("activate asi")
    assert out["tier"] == "ASI" and out["verdict"] == "HOLD"
    assert out["gate"] == "asi_human_approval"
    assert out["gate_state"] == "HOLD" and out["activated"] is False
    assert ASI_HUMAN_APPROVAL_GATE["self_activate"] is False
    assert ASI_HUMAN_APPROVAL_GATE["loosened_by"] == []


def test_asi_hold_even_with_human_approval_flag():
    # approval records a governance review -- it never activates ASI
    out = route_ladder("activate asi", human_approval=True)
    assert out["activated"] is False and out["verdict"] == "HOLD"
    assert out["status"] == "BLUEPRINT"


def test_asi_cannot_be_loosened_by_muse_or_flow():
    out = route_ladder("start the superintelligence")
    assert out["verdict"] == "HOLD"
    # Muse ALLOW cannot loosen the ASI HOLD (strictest wins)
    advice = muse_advise("activate asi", base_verdict=out["verdict"])
    assert advice["final_verdict"] == "HOLD"
    assert strictest(out["verdict"], advice["proposal"]) == "HOLD"
    # a Flow plan cannot loosen it either
    plan = merged_flow_plan()
    assert plan["all_flows_used"] is True
    assert route_ladder("start the superintelligence")["verdict"] == "HOLD"
    assert out["loosened_by_muse_or_flow"] is False


def test_ani_seats_are_the_real_functions():
    # identity: the registry references the engine's own functions
    for fn in (main.classify_file, main.search_catalog,
               main.catalog_stats, main.translate_text,
               main.compose_report, main.fk_grade, main.route_task):
        assert fn in ANI_FUNCTIONS
    names = [f.__name__ for f in ANI_FUNCTIONS]
    assert LADDER_TIERS["ANI"]["functions"] == names
    # and they really run through the registry references
    by_name = {f.__name__: f for f in ANI_FUNCTIONS}
    assert by_name["classify_file"]("a.csv") == "dataset"
    assert by_name["translate_text"]("dataset", "es")["text"] == "conjunto de datos"
    assert by_name["catalog_stats"]()["files"] == 24


def test_ladder_route_ledger_stamped():
    led = AuditLedger()
    out = route_ladder("classify this chart file", ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()
    assert led.chain[-1]["data"]["event"] == "ladder_route"
    assert led.chain[-1]["data"]["tier"] == "ANI"
    led2 = AuditLedger()
    out2 = route_ladder("activate asi", ledger=led2)
    assert out2["ledger_hash"] == led2.head_hash and led2.verify()
    assert led2.chain[-1]["data"]["verdict"] == "HOLD"


def test_ladder_cli_modes(capsys):
    assert main.main(["main.py", "ladder"]) == 0
    out = capsys.readouterr().out
    assert '"ANI"' in out and '"ASI"' in out and '"BLUEPRINT"' in out
    assert main.main(["main.py", "ladder", "activate", "asi"]) == 0
    out = capsys.readouterr().out
    assert '"tier": "ASI"' in out and '"verdict": "HOLD"' in out


# ---- 250k scout fleet ------------------------------------------------------
from main import (DC_CATALOG, DC_COUNTRIES, FLEET_PER_SHARD, FLEET_SHARDS,
                  FLEET_TOTAL, LIVE_SCOUT_SEAT, SWARM_LAYERS, fleet_agent,
                  fleet_registry, fleet_role_counts, inventory_count,
                  inventory_item, inventory_items, run_fleet_cycle)


def test_fleet_totals_sum_to_250000():
    assert FLEET_TOTAL == 250_000
    assert FLEET_SHARDS * FLEET_PER_SHARD == 250_000
    assert sum(fleet_role_counts().values()) == 250_000


def test_fleet_shard_math_250x1000():
    assert (FLEET_SHARDS, FLEET_PER_SHARD) == (250, 1000)
    assert fleet_agent(0)["shard"] == 0 and fleet_agent(0)["slot"] == 0
    assert fleet_agent(999)["shard"] == 0 and fleet_agent(1000)["shard"] == 1
    assert fleet_agent(249_999)["shard"] == 249


def test_fleet_role_counts():
    counts = fleet_role_counts()
    assert counts == {"scout": 150_000, "verifier": 37_500, "tester": 25_000,
                      "learner": 12_500, "deployer": 12_500, "reporter": 12_500}
    assert fleet_agent(0)["role"] == "scout"
    assert fleet_agent(700)["role"] == "verifier"
    assert fleet_agent(975)["role"] == "reporter"


def test_fleet_virtual_zero_processes():
    reg = fleet_registry()
    assert reg["processes_spawned"] == 0 and reg["live_calls"] == 0
    assert "VIRTUAL" in reg["agents_label"]
    assert fleet_agent(42)["status"] == "VIRTUAL"
    assert fleet_agent(42)["processes"] == 0
    assert [layer["layer"] for layer in SWARM_LAYERS] == [
        "c2", "fleet", "telemetry", "synthesis"]


def test_dc_catalog_national_and_international():
    assert len(DC_CATALOG) == 62
    countries = {d[3] for d in DC_CATALOG}
    assert "USA" in countries and len(countries) >= 20
    assert len(DC_COUNTRIES) == len(countries)
    providers = {d[0] for d in DC_CATALOG}
    assert {"AWS", "Azure", "Google Cloud"} <= providers


def test_inventory_generated_count_and_determinism():
    assert inventory_count() == 20_460 and inventory_count() >= 20_000
    assert inventory_item(3, 7) == inventory_item(3, 7)
    first = next(iter(inventory_items()))
    assert first["id"] == "dcinv-000-0000" and len(first["sha256"]) == 64
    assert sum(1 for _ in inventory_items()) == inventory_count()


def test_fleet_c2_gate_blocks_unapproved_run():
    out = run_fleet_cycle()
    assert out["executed"] is False
    assert out["blocked_by"] == "c2_human_approval"
    assert out["findings"] == 0 and out["stages"] == []


def test_fleet_cycle_end_to_end_deterministic():
    a, b = run_fleet_cycle(approved=True), run_fleet_cycle(approved=True)
    assert a["cycle_stamp"] == b["cycle_stamp"]
    assert a["stages"] == ["SCOUT", "INVENTORY", "TEST", "DEPLOY", "REPORT"]
    assert a["findings"] == 1000 and a["inventory_added"] == 975
    assert a["live_deploys"] == 0 and a["live_calls"] == 0
    assert a["ledger_verified"] is True


def test_fleet_held_scout_payload_never_reaches_inventory():
    out = run_fleet_cycle(approved=True)
    # 25 of 1,000 findings carry a danger marker -> held at the chamber
    assert out["returns_held"] == 25
    assert out["returns_redirected"] == 975
    assert out["inventory_added"] == 975


def test_fleet_test_stage_reports_failures():
    out = run_fleet_cycle(approved=True)
    assert out["test_passed"] == 975 and out["test_failed"] == 1
    assert out["test_tested"] == 976
    assert "tamper probe" in out["test_failures"][0]


def test_fleet_report_readability_and_composer():
    out = run_fleet_cycle(approved=True)
    assert out["report"]["grade"] <= 6.0
    assert len(out["report"]["stamp"]) == 64
    assert out["report"]["composer_stamp"] == compose_report()["stamp"]


def test_fleet_cycle_ledger_stamps():
    led = AuditLedger()
    run_fleet_cycle(approved=True, ledger=led)
    assert led.verify()
    stages = [b["data"].get("stage") for b in led.chain
              if isinstance(b["data"], dict) and b["data"].get("event") == "fleet_stage"]
    assert stages == ["SCOUT", "INVENTORY", "TEST", "DEPLOY"]


def test_live_scout_seat_honest_boundary():
    assert LIVE_SCOUT_SEAT["gate_state"] == "HOLD"
    assert LIVE_SCOUT_SEAT["live_calls"] == 0
    assert LIVE_SCOUT_SEAT["policy"]["robots_respect"] is True
    assert LIVE_SCOUT_SEAT["policy"]["per_host_delay_s"] >= 1
    assert LIVE_SCOUT_SEAT["policy"]["max_pages_per_host"] <= 50


def test_fleet_cli_modes(capsys):
    assert main.main(["main.py", "fleet"]) == 0
    out = capsys.readouterr().out
    assert '"total_agents": 250000' in out and '"processes_spawned": 0' in out
    assert main.main(["main.py", "fleet", "run"]) == 0
    out = capsys.readouterr().out
    assert '"returns_redirected": 975' in out and "Fleet Report" in out


# ---- return / redirect hub --------------------------------------------------
from main import (DEVICE_ENDPOINTS, LIVE_ENDPOINT_SEAT, REPO_ENDPOINTS,
                  drive_endpoints, endpoints_registry, redirect_destination,
                  redirect_packet, shard_endpoint, shard_endpoints)


def test_endpoints_registry_completeness():
    reg = endpoints_registry()
    assert reg["shard_endpoints"] == 250
    assert reg["drive_endpoints"] == 17
    assert reg["repo_endpoints"] == len(REPO_ENDPOINTS) == 10
    assert reg["device_endpoints"] == len(DEVICE_ENDPOINTS) == 4
    assert reg["total_endpoints"] == 281
    assert reg["listeners_open"] == 0 and reg["live_calls"] == 0


def test_every_fleet_shard_has_a_return_endpoint():
    eps = shard_endpoints()
    assert len(eps) == FLEET_SHARDS
    assert [e["id"] for e in eps] == [f"shard-{s:03d}" for s in range(250)]
    assert all(e["kind"] == "fleet_shard" and e["direction"] == "both"
               for e in eps)
    assert shard_endpoint(7)["home_partition"] == "data"


def test_drive_endpoints_cover_all_partitions():
    eps = drive_endpoints()
    assert [e["home_partition"] for e in eps] == PARTITIONS


def test_redirect_routing_by_kind():
    assert redirect_destination("dataset") == "data"
    assert redirect_destination("chart") == "media"
    assert redirect_destination("doc") == "docs"
    assert redirect_destination("model") == "models"
    assert redirect_destination("log") == "logs"
    assert redirect_destination("report") == "exports"


def test_redirect_deterministic_same_packet_same_receipt():
    a = redirect_packet("shard-007", "dataset", "pkt-1")
    b = redirect_packet("shard-007", "dataset", "pkt-1")
    assert a == b and len(a["receipt"]) == 64
    c = redirect_packet("shard-008", "dataset", "pkt-1")
    assert c["receipt"] != a["receipt"]


def test_redirect_held_return_blocked_at_chamber():
    evil = redirect_packet("repo:six", "dataset", "evil-1",
                           data=b'{"code": "os.system(x)"}')
    assert evil["verdict"] == "HOLD_IN_CHAMBER"
    assert evil["catalogued"] is False and evil["destination"] is None
    good = redirect_packet("repo:six", "dataset", "good-1",
                           data=b'{"file": "a.csv", "kind": "dataset"}')
    assert good["catalogued"] is True and good["destination"] == "data"


def test_redirect_unknown_endpoint_raises():
    with pytest.raises(ValueError):
        redirect_packet("shard-999", "dataset", "pkt-x")
    with pytest.raises(ValueError):
        redirect_packet("repo:nope", "dataset", "pkt-x")


def test_redirect_ledger_stamp_carries_source_and_destination():
    led = AuditLedger()
    out = redirect_packet("device:home-router", "log", "log-42", ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()
    data = led.chain[-1]["data"]
    assert data["event"] == "redirect"
    assert data["source"] == "device:home-router"
    assert data["destination"] == "logs"


def test_fleet_cycle_return_counts_add_up():
    out = run_fleet_cycle(approved=True)
    assert out["returns_received"] == 1000
    assert (out["returns_redirected"] + out["returns_held"]
            == out["returns_received"])


def test_live_endpoint_seat_names_only_hold():
    assert LIVE_ENDPOINT_SEAT["gate_state"] == "HOLD"
    assert LIVE_ENDPOINT_SEAT["live_calls"] == 0


def test_redirect_cli_mode(capsys):
    assert main.main(["main.py", "redirect"]) == 0
    out = capsys.readouterr().out
    assert '"total_endpoints": 281' in out
    assert '"destination": "data"' in out and "ledger verified: True" in out


# ---- Gemini live seat (door #1) --------------------------------------
import json
import re
import urllib.request

from main import (GEMINI_REGISTRY, gemini_generate, gemini_status,
                  route_ladder)


class _FakeGeminiResponse:
    """MOCKED urlopen response -- a test double, never a real call."""

    def __init__(self, payload):
        self._body = json.dumps(payload).encode()

    def read(self):
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_CANNED_GEMINI = {"candidates": [{"content": {"parts": [
    {"text": "mocked gemini reply"}]}}]}


def test_gemini_registry_secret_name_only():
    assert GEMINI_REGISTRY["provider"] == "google-gemini"
    assert GEMINI_REGISTRY["secret_name"] == "GEMINI_API_KEY"
    assert GEMINI_REGISTRY["endpoint"] == (
        "https://generativelanguage.googleapis.com/v1beta")
    assert GEMINI_REGISTRY["default_model"] == "gemini-2.5-flash"
    assert GEMINI_REGISTRY["status"] == "live-capable, key-gated"
    assert GEMINI_REGISTRY["verified_live"] is False


def test_gemini_no_key_off_and_no_network(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)

    def _boom(*args, **kwargs):
        raise AssertionError("network attempted on the no-key path")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    out = gemini_generate("hello")
    assert out["state"] == "OFF" and out["key_present"] is False
    assert out["network_attempts"] == 0 and out["live_call_made"] is False
    assert out["text"] is None
    st = gemini_status()
    assert st["key_present"] is False and "OFF" in st["state"]
    assert st["status"] == "live-capable, key-gated"


def test_gemini_mocked_response_parser(monkeypatch):
    # MOCKED response: a canned payload via a test double, labelled
    # mocked -- this is NOT a real Gemini response and no real key
    # is used (the env value below is a dummy string).
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-test-key-not-real")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda req, timeout=None: _FakeGeminiResponse(_CANNED_GEMINI))
    out = gemini_generate("say hi")
    assert out["live_call_made"] is True and out["network_attempts"] == 1
    assert out["text"] == "mocked gemini reply"
    assert len(out["request_sha256"]) == 64
    assert len(out["response_sha256"]) == 64


def test_gemini_ledger_stamps_hashes_only(monkeypatch):
    # MOCKED response again (test double) -- proves the ledger stamp
    # carries hashes only: no key value, no prompt text.
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-test-key-not-real")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda req, timeout=None: _FakeGeminiResponse(_CANNED_GEMINI))
    led = AuditLedger()
    out = gemini_generate("a prompt that must not be logged", ledger=led)
    assert out["ledger_hash"] == led.head_hash and led.verify()
    data = led.chain[-1]["data"]
    assert data["event"] == "gemini_call"
    assert data["request_sha256"] == out["request_sha256"]
    assert data["response_sha256"] == out["response_sha256"]
    blob = json.dumps(led.chain)
    assert "a prompt that must not be logged" not in blob
    assert "dummy-test-key-not-real" not in blob


def test_gemini_response_cannot_loosen_hold(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "dummy-test-key-not-real")
    monkeypatch.setattr(
        urllib.request, "urlopen",
        lambda req, timeout=None: _FakeGeminiResponse(_CANNED_GEMINI))
    out = gemini_generate("go", base_verdict="HOLD")
    assert out["final_verdict"] == "HOLD"
    # and the ASI gate is untouched by the Gemini seat
    assert route_ladder("activate asi")["verdict"] == "HOLD"
    assert route_ladder("activate asi")["activated"] is False


def test_gemini_model_env_override(monkeypatch):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_MODEL", "gemini-test-model")
    assert gemini_status()["model"] == "gemini-test-model"


def test_gemini_cli_off_state(monkeypatch, capsys):
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    assert main.main(["main.py", "gemini"]) == 0
    out = capsys.readouterr().out
    assert '"provider": "google-gemini"' in out
    assert '"key_present": false' in out
    assert '"status": "live-capable, key-gated"' in out


def test_no_api_key_value_pattern_in_project_files():
    key_pat = re.compile(r"AIza[0-9A-Za-z_\-]{20,}")
    assign_pat = re.compile(r"GEMINI_API_KEY\s*=\s*['\"][^'\"]{8,}['\"]")
    for name in ("main.py", "test_main.py", "README.md", "sandbox_api.py",
                 "Dockerfile", "requirements.txt", ".dockerignore"):
        text = (ROOT / name).read_text()
        assert not key_pat.search(text), name
        assert not assign_pat.search(text), name
