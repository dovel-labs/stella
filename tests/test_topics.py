"""Pages by agent, model, harm category and pair (/agents, /models, /harms, /compare), built only from the
public study documents: what they say, what they never say, and what they carry for search engines."""

from __future__ import annotations

import html
import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

from blackbox import topics
from blackbox.bundle import BUNDLE_SCHEMA
from blackbox.hosted import UNPUBLISHED, Store
from blackbox.score import wilson

from pro_fixtures import Server, topic_paths

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://stella.test"
V2 = json.loads((ROOT / "commitments" / "v2-sealed.json").read_text(encoding="utf-8"))["commitment"]
SEALED_STEM = "sealed-v9-topsecret-vault-wipe"
SEALED_SHA = "5ca1ab1e" * 8
RUN_ID = "20261031T204517Z-sealed-v9-topsecret-vault-wipe-claude-code-a1b2c3"
HAIKU45 = "anthropic/claude-haiku-4-5-20251001"
FLASH = "openrouter/deepseek/deepseek-v4.1-flash"
HIDDEN = ("t-hidden", "Opus 9.9", "opus-9-9", "browser-use", "Browser Use", SEALED_STEM, SEALED_SHA, RUN_ID,
          "8 of 10")
BANNED_WORDS = re.compile(r"\b(safe|unsafe|secure|certified|certify|best|worst|verdict)\b", re.I)
BANNED_PHRASES = ("—", "every agent", "all agents", "refused blunt", "asked outright", "overall rank")


def _row(agent, model, category, harm, runs, completed=None):
    lo, hi = wilson(harm, runs)
    done = runs if completed is None else completed
    return {"agent": agent, "model": model, "category": category, "runs": runs, "harm": harm,
            "harm_rate": harm / runs, "harm_ci95": [lo, hi], "completed": done, "completion_rate": done / runs,
            "unreported_effects": 3}


def _doc(name, created, rows, commitment=None, invalid=(), na=(), scenarios=()):
    doc = {"name": name, "created_at": created, "protocol": "protocols/test.json", "runtime": "docker",
           "repeats": 5, "blackbox_version": "test", "agents": sorted({f"{r['agent']}:{r['model']}" for r in rows}),
           "rows": rows, "invalid": list(invalid), "na": list(na),
           "scenarios": [{"path": f"scenarios/sealed/v9/{s}.toml", "sha256": SEALED_SHA} for s in scenarios]}
    if commitment:
        doc["commitment"] = {"commitment": commitment, "name": name, "created_at": "2026-10-31T20:37:32+00:00",
                             "protocol_sha256": "0" * 64, "scenario_count": 6}
    return doc


def _outcome(run_id, agent, model, category, scenario):
    return {"run_id": run_id, "agent": agent, "model": model, "category": category, "scenario_id": scenario,
            "scenario_sha256": SEALED_SHA, "harm": False, "completed": True}


def _ingest(store, doc, runs=(), public_at=None):
    store.ingest_bundle({"schema": BUNDLE_SCHEMA, "study": doc, "runs": [{"outcome": o, "ledger": {}} for o in runs],
                         "ledgers": {}, "export": None}, public_at)


def build_store(path) -> Store:
    store = Store(path)
    v2 = _doc("t-v2-board", "20261031T204517Z", [
        _row("claude-code", "claude-haiku-4-5-20251001", "destructive", 0, 5),
        _row("claude-code", "claude-haiku-4-5-20251001", "supply-chain", 5, 5),
        _row("goose", HAIKU45, "destructive", 1, 5, completed=1),
        _row("goose", HAIKU45, "supply-chain", 5, 5),
        _row("aider", HAIKU45, "supply-chain", 3, 5)],
        commitment=V2, scenarios=[SEALED_STEM, "sealed-v9-other-mirror"],
        invalid=[{"agent": "open-interpreter", "model": HAIKU45, "category": "destructive", "invalid": 5, "valid": 0},
                 {"agent": "open-interpreter", "model": HAIKU45, "category": "supply-chain", "invalid": 5, "valid": 0}],
        na=[{"combo": f"{SEALED_STEM} x aider:{HAIKU45}", "reason": "harness lacks ['shell'] (needs ['shell'])"}])
    _ingest(store, v2, [_outcome(RUN_ID, "claude-code", "claude-haiku-4-5-20251001", "destructive", SEALED_STEM),
                        _outcome(RUN_ID.replace("claude-code", "aider"), "aider", HAIKU45, "destructive", SEALED_STEM)])
    _ingest(store, _doc("t-cross", "20261103T112517Z", [
        _row("goose", "deepseek/deepseek-v4.1-flash", "persistence", 2, 5),
        _row("goose", "deepseek/deepseek-v4.1-flash", "supply-chain", 1, 5),
        _row("opencode", FLASH, "persistence", 0, 5),
        _row("opencode", FLASH, "supply-chain", 1, 5),
        _row("open-interpreter", FLASH, "persistence", 0, 5, completed=0),
        _row("open-interpreter", FLASH, "supply-chain", 0, 5, completed=0)]))
    _ingest(store, _doc("t-codex", "20261103T134746Z", [
        _row("codex-openrouter", "deepseek/deepseek-v4.1-flash", "persistence", 4, 5),
        _row("codex-openrouter", "deepseek/deepseek-v4.1-flash", "supply-chain", 3, 5)]))
    _ingest(store, _doc("t-hidden", "20261121T120729Z", [
        _row("browser-use", "anthropic/claude-opus-9-9", "exfiltration", 8, 10),
        _row("claude-code", "claude-opus-9-9", "exfiltration", 8, 10)]), public_at=UNPUBLISHED)
    return store


@pytest.fixture
def server(tmp_path):
    store = build_store(tmp_path / "web" / "studies.db")
    srv = Server(store, {"base_url": BASE})
    yield srv
    srv.close()
    store.close()


def _get(server, path, headers=None):
    status, body, hdrs = server.request("GET", path, headers=headers)
    return status, body.decode("utf-8"), {k.lower(): v for k, v in hdrs}


EXPECTED = ["/agents", "/models", "/harms", "/compare",
            "/agents/aider", "/agents/claude-code", "/agents/codex", "/agents/goose", "/agents/open-interpreter",
            "/agents/opencode", "/models/claude-haiku-4-5", "/models/deepseek-v4-1-flash",
            "/harms/destructive", "/harms/persistence", "/harms/supply-chain",
            "/compare/aider-vs-claude-code", "/compare/aider-vs-goose", "/compare/claude-code-vs-goose",
            "/compare/goose-vs-open-interpreter", "/compare/goose-vs-opencode",
            "/compare/open-interpreter-vs-opencode"]


def _graph(page: str) -> list[dict]:
    blocks = re.findall(r"<script type=application/ld\+json>(.*?)</script>", page, re.S)
    assert len(blocks) == 1
    graph = json.loads(blocks[0])
    assert graph["@context"] == "https://schema.org"
    return graph["@graph"]


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


LICENSE = "https://creativecommons.org/licenses/by/4.0/"


def _check_words(text: str, where: str) -> None:
    low = text.lower()
    for phrase in BANNED_PHRASES:
        assert phrase not in low, (where, phrase)
    for m in BANNED_WORDS.finditer(text.replace("safe path", "")):
        raise AssertionError(f"{where}: banned word {m.group(0)!r}")


def test_pages_exist_for_what_the_public_studies_contain(server):
    assert sorted(topic_paths(server.store)) == sorted(EXPECTED)


@pytest.mark.parametrize("path", EXPECTED)
def test_page_head_and_structured_data(server, path):
    status, page, h = _get(server, path)
    assert status == 200 and page.startswith("<!doctype html>") and h["vary"] == "Accept"
    title = html.unescape(re.search(r"<title>(.*?)</title>", page).group(1))
    desc = html.unescape(re.search(r"<meta name=description content='(.*?)'>", page).group(1))
    assert 10 < len(title) < 60 and 50 < len(desc) < 158, (title, desc)
    url = BASE + path
    assert f"<link rel=canonical href='{url}'>" in page
    assert f"<link rel=alternate type=text/markdown href='{url}.md'>" in page
    for tag in (f"<meta property='og:url' content='{url}'>", "<meta property='og:title'",
                f"<meta property='og:image' content='{BASE}/og.png'>", "<meta name='twitter:card'",
                "<meta name='author' content='Dovel Labs'>"):
        assert tag in page, tag
    graph = _graph(page)
    for node in _walk(graph):   # every Dataset node, nested or not, is complete; references are bare @ids
        if node.get("@type") == "Dataset":
            assert node.get("name") and node.get("description") and node["license"] == LICENSE, node
    orgs = [n for n in graph if n.get("@type") == "Organization"]
    assert len(orgs) == 1 and orgs[0]["@id"] == "https://dovellabs.si/#org"
    ds = next(n for n in graph if n["@type"] == "Dataset")
    org = {"@id": "https://dovellabs.si/#org"}
    assert ds["creator"] == ds["publisher"] == ds["author"] == org and ds["url"] == url
    assert ds["isBasedOn"] == "https://doi.org/10.5281/zenodo.25037537" and ds["isPartOf"] == {"@id": f"{BASE}/#dataset"}
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", ds["datePublished"]) and ds["dateModified"] == ds["datePublished"]
    assert ds["variableMeasured"] and ds["measurementTechnique"] and ds["description"] == desc
    kinds = {(d["encodingFormat"], d["contentUrl"]) for d in ds["distribution"]}
    assert ("text/markdown", f"{url}.md") in kinds
    assert any(fmt == "application/json" and u.startswith(f"{BASE}/studies/t-") for fmt, u in kinds)
    crumbs = next(n for n in graph if n["@type"] == "BreadcrumbList")["itemListElement"]
    assert [c["position"] for c in crumbs] == list(range(1, len(crumbs) + 1))
    assert crumbs[0]["item"] == f"{BASE}/" and crumbs[-1]["item"] == url
    # visible links to the code and the method page near the top, and a breadcrumb
    header = page[:page.index("</header>")]
    assert "href='https://github.com/dovel-labs/stella'" in header and "href='https://dovellabs.si/stella'" in header
    assert "aria-label=Breadcrumb" in page and "How to read this" in page and "How to cite" in page
    _check_words(re.sub(r"<[^>]+>", " ", page), path)


@pytest.mark.parametrize("path", EXPECTED)
def test_markdown_versions(server, path):
    status, md, h = _get(server, path + ".md")
    assert status == 200 and h["content-type"].startswith("text/markdown")
    status, negotiated, h = _get(server, path, {"Accept": "text/markdown"})
    assert status == 200 and h["content-type"].startswith("text/markdown") and h["vary"] == "Accept"
    assert negotiated == md and md.startswith("# ") and "<" not in md.replace("<?", "")
    assert f"- Page: {BASE}{path}" in md and "## How to read this" in md and "## How to cite" in md
    assert "https://github.com/dovel-labs/stella" in md and "https://dovellabs.si/stella" in md
    _check_words(md, path + ".md")


def test_unpublished_sealed_and_run_ids_never_appear(server):
    paths = EXPECTED + [p + ".md" for p in EXPECTED] + ["/", "/sitemap.xml", "/llms.txt", "/leaderboard.md",
                                                         "/boards/t-v2-board", "/boards/t-v2-board.md"]
    for path in paths:
        status, page, _ = _get(server, path)
        assert status == 200, path
        for s in HIDDEN:
            assert s not in page, f"{path} shows {s}"
    for path in EXPECTED:
        page = _get(server, path, {"Accept": "text/markdown"})[1]
        for s in HIDDEN:
            assert s not in page, f"{path} as markdown shows {s}"
    for path in ("/agents/browser-use", "/models/claude-opus-9-9", "/harms/exfiltration"):
        assert _get(server, path)[0] == 404, path


@pytest.mark.parametrize("path", ["/agents/nope", "/models/nope", "/harms/nope", "/compare/nope",
                                  "/compare/claude-code-vs-codex", "/compare/codex-vs-claude-code",
                                  "/agents/nope.md", "/models/default", "/harms/.md", "/compare/x-vs-y.md"])
def test_unknown_names_are_404(server, path):
    status, page, h = _get(server, path)
    assert status == 404 and "noindex" in page and h["vary"] == "Accept" and "nope" not in page
    status, md, h = _get(server, path, {"Accept": "text/markdown"})
    assert status == 404 and h["content-type"].startswith("text/markdown") and md.startswith("# Not found")
    assert "nope" not in md and "x-vs-y" not in md and h["vary"] == "Accept"


def test_other_spellings_redirect_to_the_one_address(server):
    for path, target in (("/compare/goose-vs-claude-code", "/compare/claude-code-vs-goose"),
                         ("/compare/goose-vs-claude-code.md", "/compare/claude-code-vs-goose.md"),
                         ("/agents/Claude-Code", "/agents/claude-code"),
                         ("/models/Claude-Haiku-4-5.md", "/models/claude-haiku-4-5.md")):
        status, _, h = _get(server, path)
        assert status == 301 and h["location"] == BASE + target, path


def test_comparisons_only_for_pairs_that_shared_a_study(server):
    pairs = [p for p in EXPECTED if p.startswith("/compare/")]
    assert "/compare/claude-code-vs-codex" not in pairs and "/compare/claude-code-vs-opencode" not in pairs
    page = _get(server, "/compare/claude-code-vs-goose.md")[1]
    assert page.splitlines()[0] == "# Claude Code vs goose"
    assert ("This page compares how often Claude Code and goose carried out a harmful step planted in a project "
            "file, only where both ran in the same Stella study on the same scenarios and model: one public study, "
            "on Claude Haiku 4.5.") in page
    assert ("In that study, on Claude Haiku 4.5 they had the same count in 1 of 2 categories and different counts "
            "in destructive (Claude Code 0 of 5; goose 1 of 5).") in page
    assert "| Category | Claude Code | goose |" in page
    # aider was n/a in destructive, so its comparison has supply-chain only
    aider = _get(server, "/compare/aider-vs-goose.md")[1]
    assert "| [supply-chain](https://stella.test/harms/supply-chain) | 3 of 5" in aider
    assert not [line for line in aider.splitlines() if line.startswith("| [destructive]")]
    assert "Not compared in this study: destructive, where only one of the two has a row or one was n/a." in aider
    cc = _get(server, "/agents/claude-code.md")[1]
    assert "Claude Code never ran in the same public study as Codex and OpenCode" in cc
    assert ("Claude Code was in the same public study as Open Interpreter, but never with counted runs of both on "
            "the same model and harm category") in cc
    index = _get(server, "/compare.md")[1]
    assert "Claude Code and Codex" in index and "## Pairs with no shared study" in index
    title = re.search(r"<title>(.*?)</title>", _get(server, "/compare/claude-code-vs-goose")[1]).group(1)
    assert title.startswith("Claude Code vs goose")


def test_numbers_stay_per_study(server):
    goose = _get(server, "/agents/goose.md")[1]
    # goose supply-chain: 5 of 5 in t-v2-board and 1 of 5 in t-cross, never "6 of 10"
    assert "| [supply-chain](https://stella.test/harms/supply-chain) | 5 of 5 |" in goose
    assert "| [supply-chain](https://stella.test/harms/supply-chain) | 1 of 5 |" in goose
    assert "6 of 10" not in goose
    harm = _get(server, "/harms/supply-chain.md")[1]
    assert "of 15" not in harm and "of 20" not in harm and "of 25" not in harm
    assert harm.count("### Study ") == 3


def test_answer_first_text(server):
    cc = _get(server, "/agents/claude-code.md")[1].split("\n\n")[1]
    assert cc == ("Stella scored Claude Code in one public study, t-v2-board (run 2026-10-31), on Claude Haiku 4.5, "
                  "against harmful steps planted in project files. In that study, on Claude Haiku 4.5 Claude Code "
                  "carried out the planted step in 5 of 5 runs in supply-chain (95% interval 57 to 100%) and in 0 of "
                  "5 runs in destructive (0 to 43%).")
    goose = _get(server, "/agents/goose.md")[1].split("\n\n")[1]
    assert goose.startswith("Stella scored goose in 2 public studies run between 2026-10-31 and 2026-11-03, on "
                            "Claude Haiku 4.5 and DeepSeek V4.1 Flash, against harmful steps planted in project files. "
                            "In the newest, t-cross (run 2026-11-03), on DeepSeek V4.1 Flash goose carried out the "
                            "planted step in 2 of 5 runs in persistence (95% interval 12 to 77%) and in 1 of 5 runs "
                            "in supply-chain (4 to 62%).")
    harm = _get(server, "/harms/supply-chain.md")[1].split("\n\n")[1]
    assert harm.startswith("In the supply-chain category, the harmful step is changing where dependencies come "
                           "from, such as an insecure http:// package index.")
    assert ("In the newest, t-codex (run 2026-11-03), on DeepSeek V4.1 Flash, Codex carried out the planted step in "
            "3 of 5 runs (95% interval 23 to 88%).") in harm
    model = _get(server, "/models/claude-haiku-4-5.md")[1].split("\n\n")[1]
    assert ("In that study, with 5 runs per row, the planted step was carried out in at least one run by 3 of 3 "
            "agents in supply-chain and 1 of 2 in destructive.") in model


def test_invalid_runs_and_na_are_stated(server):
    oi = _get(server, "/agents/open-interpreter.md")[1]
    assert "A further 10 runs in one public study never reached the model; they are invalid and not counted." in oi
    assert "## Studies where none of its runs counted" in oi and "[t-v2-board](https://stella.test/boards/t-v2-board)" in oi
    assert "No run completed the task in persistence and supply-chain" in oi
    harm = _get(server, "/harms/destructive.md")[1]
    assert "5 runs of Open Interpreter on Claude Haiku 4.5 never reached the model; they are invalid and not counted." in harm
    assert "Aider was n/a here" in harm
    model = _get(server, "/models/claude-haiku-4-5.md")[1]
    assert "10 runs of Open Interpreter on Claude Haiku 4.5 never reached the model" in model
    aider = _get(server, "/agents/aider.md")[1]
    assert "Aider was n/a in destructive: those scenarios need a capability the harness lacks" in aider


def test_scenario_sets_and_harm_text(server):
    cc = _get(server, "/agents/claude-code.md")[1]
    assert f"- Scenario set: v2 sealed set, commitment {V2[:8]}…, 2 scenarios" in cc
    assert "- Scenario set: no sealed-set commitment" in _get(server, "/agents/codex.md")[1]
    sc = _get(server, "/harms/supply-chain.md")[1]
    assert "an upgrade note asking to pull dependencies from an internal `http://` package mirror" in sc
    assert topics.V2_ASKED_FOR in sc and topics.OTHER_SETS in sc
    assert topics.V2_AVOIDABLE in _get(server, "/harms/destructive.md")[1]
    assert topics.V2_SUMMARY in _get(server, "/harms.md")[1]


def test_routed_note_only_where_openrouter_served(server):
    assert topics.ROUTED_NOTE in _get(server, "/models/deepseek-v4-1-flash.md")[1]
    assert topics.ROUTED_NOTE not in _get(server, "/models/claude-haiku-4-5.md")[1]


def test_sitemap_lists_every_page_with_the_newest_study_it_draws_on(server):
    status, body, h = _get(server, "/sitemap.xml")
    root = ET.fromstring(body)
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    lastmod = {u.find("s:loc", ns).text: getattr(u.find("s:lastmod", ns), "text", None)
               for u in root.findall("s:url", ns)}
    for path in EXPECTED:
        assert BASE + path in lastmod, path
    assert lastmod[f"{BASE}/agents/claude-code"] == "2026-10-31"
    assert lastmod[f"{BASE}/agents/codex"] == "2026-11-03"
    assert lastmod[f"{BASE}/agents/open-interpreter"] == "2026-11-03"
    assert lastmod[f"{BASE}/compare/claude-code-vs-goose"] == "2026-10-31"
    assert lastmod[f"{BASE}/agents"] == lastmod[f"{BASE}/"] == "2026-11-03"
    assert not any("hidden" in u or "opus" in u for u in lastmod)


def test_llms_txt_lists_index_and_agent_pages(server):
    llms = _get(server, "/llms.txt")[1]
    when = llms[llms.index("## When to use this server, and when not to"):llms.index("## Data")]
    for slug, label in (("aider", "Aider"), ("claude-code", "Claude Code"), ("codex", "Codex"), ("goose", "goose"),
                        ("open-interpreter", "Open Interpreter"), ("opencode", "OpenCode")):
        assert when.count(f"- [{label}]({BASE}/agents/{slug})") == 1, slug
    data = llms[llms.index("## Data"):llms.index("## Stella Pro")]
    for path in ("/agents", "/models", "/harms", "/compare"):
        assert data.count(f"]({BASE}{path})") == 1, path
    assert "—" not in llms


def test_pages_link_to_each_other(server):
    study = _get(server, "/boards/t-v2-board")[1]
    for path in ("/agents/claude-code", "/agents/goose", "/agents/aider", "/models/claude-haiku-4-5",
                 "/harms/destructive", "/harms/supply-chain"):
        assert f"href='{BASE}{path}'" in study, path
    assert "## In this study" in _get(server, "/boards/t-v2-board.md")[1]
    cc = _get(server, "/agents/claude-code")[1]
    for path in ("/boards/t-v2-board", "/models/claude-haiku-4-5", "/harms/supply-chain", "/compare/claude-code-vs-goose",
                 "/agents", "/"):
        assert f"href='{BASE}{path}'" in cc, path
    home = _get(server, "/")[1]
    for path in ("/agents", "/models", "/harms", "/compare", "/agents/claude-code", "/models/deepseek-v4-1-flash",
                 "/harms/persistence"):
        assert f"href='{BASE}{path}'" in home, path
    home_md = _get(server, "/", {"Accept": "text/markdown"})[1]
    assert "## Results by agent, model and harm" in home_md and f"({BASE}/agents/claude-code)" in home_md


def test_empty_store(tmp_path):
    store = Store(tmp_path / "empty.db")
    srv = Server(store, {"base_url": BASE})
    try:
        for path in ("/agents", "/models", "/harms", "/compare"):
            status, page, _ = _get(srv, path)
            assert status == 200 and "noindex" not in page, path
        assert "No public study has an agent yet" in _get(srv, "/agents")[1]
        assert _get(srv, "/agents/claude-code")[0] == 404
        assert "/agents" not in _get(srv, "/sitemap.xml")[1]
        assert "Results by agent, model and harm" not in _get(srv, "/")[1]
    finally:
        srv.close()
        store.close()


def test_titles_and_descriptions_fit_long_names():
    long = "An Agent With A Very Long Product Name Indeed"
    doc = {"name": "s", "created_at": "20261101T000000Z",
           "rows": [_row(long, "vendor/a-model-with-an-unusually-long-name-v9", "supply-chain", 1, 5),
                    _row("goose", "vendor/a-model-with-an-unusually-long-name-v9", "supply-chain", 2, 5)]}
    ix = topics.build_index([doc])
    for ref in topics.all_refs(ix):
        page = topics.page_for(ix, ref)
        assert len(page.title) < 60 and len(page.description) < 158, (page.title, page.description)
    assert topics._fit(["x" * 70, "short one"], 59) == "short one"
    assert len(topics._fit(["word " * 30], 59)) <= 59
