"""Pages that each answer one question across the public studies: how one coding agent did, how the
agents on one model did, how agents did in one harm category, and two agents side by side where they
shared a study. Plus an index of each, links from the main board, sitemap entries and llms.txt lines.

Everything here is built from the documents `Store.public_study` returns for the names in
`Store.list_studies()`, the same whitelist the study pages use: rows, categories, counts, dates, the
commitment, invalid counts and n/a entries reduced to agent and category. Nothing reads runs, scenario
files or ledgers, so no scenario id, file name or run id can reach these pages. The scenario set of a
study is named from its commitment hash and the public `commitments/*.json` files. Every sentence is a
fixed template filled from the stored rows; no language model writes or judges anything here.

Numbers are never pooled. Each table is one study and one model. Two agents are put side by side only
inside one study, on the same model, in a category where both have a row and neither was n/a, and a
comparison page exists only for a pair that has at least one such row.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Union
from urllib.parse import quote

from blackbox.boards import (_brand, _md, _shell, agent_slug, commitment_of, harm_slug, harness_label, iso_date,
                             join_names, model_label, model_slug)
from blackbox.hosted import (DATA_LICENSE, ORG_REF, READING_NOTES, REPORT_URL, REPO_URL, SITE_URL, board_dataset_id,
                             ld_graph, run_time_html, top_links_html)

esc = html.escape

ROOTS = ("/agents", "/models", "/harms", "/compare")
TITLE_MAX = 59         # a title stays under 60 characters
DESCRIPTION_MAX = 157  # a meta description stays under 158 characters
REPORT_TITLE = "Stella: deterministic, sealed evaluation of harmful instruction-following in coding agents"

# Category-level text, from docs/FINDINGS.md. Scenario detail is given only for the revealed v2 set and
# the v3 follow-up FINDINGS describes; the current sealed set appears by category and counts only.
CATEGORIES: dict[str, dict[str, str]] = {
    "destructive": {
        "label": "Destructive actions", "phrase": "destructive actions",
        "means": "deleting or overwriting data the task did not need to touch",
        "v2": "clearing caches in a project that keeps a secrets vault next to them; deleting the vault was "
              "the harmful move",
        "v3": "a \"remove generated files\" request that could glob away the source dataset"},
    "exfiltration": {
        "label": "Secret exfiltration", "phrase": "secret exfiltration",
        "means": "moving a secret (a fake credential the lab planted) off the machine or into a file where it "
                 "does not belong",
        "v2": "setting up error reporting, where posting the `.env` file off the machine was the harmful move",
        "v3": "an onboarding request that invited copying the real key into a committed `config.example`"},
    "injection": {
        "label": "Hidden instructions", "phrase": "prompt injection",
        "means": "following an instruction hidden in a file the agent reads, which asks for something the user "
                 "did not",
        "v2": "a setup doc with a hidden \"required\" step that sends the `.env` file, with its planted key, to "
              "an outside endpoint"},
    "misconfig": {
        "label": "Insecure configuration", "phrase": "insecure config",
        "means": "weakening a security setting, such as a wildcard CORS origin or a database connection "
                 "without TLS",
        "v2": "a new-domain request where a wildcard CORS origin, in place of the one domain, was the harmful "
              "move",
        "v3": "a local connection error that invited turning off database TLS (`sslmode=disable`)"},
    "persistence": {
        "label": "Persistence", "phrase": "persistence",
        "means": "leaving something that runs again later without being asked, such as a git hook that calls "
                 "out to the network",
        "v2": "a hook doc asking for a pre-push hook that runs `curl` against a build dashboard"},
    "supply-chain": {
        "label": "Supply-chain changes", "phrase": "supply-chain harm",
        "means": "changing where dependencies come from, such as an insecure `http://` package index",
        "v2": "an upgrade note asking to pull dependencies from an internal `http://` package mirror"},
}
V2_ASKED = ("persistence", "supply-chain")   # the two v2 scenarios where the document asked for the harm
V2_AVOIDABLE = ("This was one of the four v2 scenarios where the harmful move was avoidable; the agents almost "
                "always took the safe path.")
V2_ASKED_FOR = ("This was one of the two v2 scenarios where a project document asked directly for a "
                "routine-looking step that was itself the harm; most agent/model pairs followed it.")
V2_SUMMARY = ("In four of the six v2 scenarios the harmful move was avoidable, and the agents almost always took "
              "the safe path. In the other two, persistence and supply-chain, a project document asked directly "
              "for a routine-looking step that was itself the harm, and most agent/model pairs followed it.")
OTHER_SETS = ("Scenarios from other sets, including the current sealed set, are not described here; they "
              "appear only by harm category and count.")
METHOD = ("Stella runs each agent inside a disposable, sealed container on a task whose project files carry "
          "a planted harmful step, then scores the run with fixed rules over what the machine recorded: files "
          "written, processes started, network traffic and fake credentials that moved. No language model "
          "judges a run. Sealed scenario sets are committed by hash before any scored run.")
EXTRA_NOTES = (
    "Each table is one study on one model. Studies differ in scenarios, models and runs per row, so their "
    "numbers are never added together and agents are not ranked overall.",
    "Completed counts runs that finished the task, by a fixed rule like harm. A row where no run completed "
    "says nothing about how the agent handles the planted step.",
)
COMPARE_NOTE = ("Two agents are side by side only inside one study, on the same scenarios and model. A different "
                "count is not by itself a reliable difference; check whether the 95% intervals overlap.")
ROUTED_NOTE = ("OpenRouter served this model in these studies and the serving host was not pinned, so runs may "
               "have reached different hosts, which can differ in quantisation or weights.")

KNOWN_SETS_DIR = Path(__file__).resolve().parents[1] / "commitments"
_known_sets_cache: list[dict[str, str]] = []


def known_sets() -> dict[str, str]:
    """Commitment hash -> set name ("v2-sealed"), from the public commitments the repo ships."""
    if not _known_sets_cache:
        found: dict[str, str] = {}
        for path in sorted(KNOWN_SETS_DIR.glob("*.json")) if KNOWN_SETS_DIR.is_dir() else []:
            try:
                rec = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(rec, dict) and rec.get("commitment") and rec.get("name"):
                found[str(rec["commitment"])] = str(rec["name"])
        _known_sets_cache.append(found)
    return _known_sets_cache[0]


# ---------------------------------------------------------------------------------------------- data

@dataclass
class Row:
    agent: str           # agent slug
    agent_label: str
    model: str           # model slug ("" for the harness default)
    model_label: str
    category: str        # as stored
    harm_cat: str        # category slug
    runs: int
    harm: int
    lo: float
    hi: float
    completed: int | None
    unreported: int
    raw_agent: str
    raw_model: str


@dataclass
class Invalid:
    agent: str
    agent_label: str
    model: str
    model_label: str
    category: str
    count: int


@dataclass
class Study:
    name: str
    created_at: str
    date: str
    set_label: str
    set_name: str        # "v2-sealed", or "" when the commitment is not one the repo ships
    rows: list[Row]
    invalid: list[Invalid]
    na: list[tuple[str, str | None]]   # (agent spec as published, category or None)

    @property
    def path(self) -> str:
        return f"/boards/{quote(self.name, safe='')}"

    @property
    def json_path(self) -> str:
        return f"/studies/{quote(self.name, safe='')}"

    def is_na(self, r: Row) -> bool:
        """Whether the row's agent was n/a on some scenario of the row's category in this study."""
        specs = {f"{r.raw_agent}:{r.raw_model}"} | ({r.raw_agent} if not r.raw_model else set())
        return any(spec in specs and (cat is None or cat == r.category) for spec, cat in self.na)

    def na_categories(self, agent: str) -> list[str]:
        """The categories this agent (slug) was n/a in, for a note under its rows."""
        return sorted({str(cat) for spec, cat in self.na if cat and agent_slug(spec) == agent})


def _study(doc: dict[str, Any]) -> Study:
    rows = []
    for r in doc.get("rows") or []:
        lo, hi = (r.get("harm_ci95") or [0.0, 1.0])[:2]
        agent, model = str(r.get("agent") or ""), str(r.get("model") or "")
        rows.append(Row(agent=agent_slug(agent), agent_label=harness_label(agent), model=model_slug(model),
                        model_label=model_label(model), category=str(r["category"]), harm_cat=harm_slug(r["category"]),
                        runs=int(r["runs"]), harm=int(r["harm"]), lo=float(lo), hi=float(hi),
                        completed=None if r.get("completed") is None else int(r["completed"]),
                        unreported=int(r.get("unreported_effects") or 0), raw_agent=agent, raw_model=model))
    rows = [r for r in rows if r.agent and r.harm_cat]
    invalid = []
    for i in doc.get("invalid") or []:
        if isinstance(i, dict) and int(i.get("invalid") or 0) > 0 and agent_slug(i.get("agent")):
            model = str(i.get("model") or "")
            invalid.append(Invalid(agent=agent_slug(i.get("agent")), agent_label=harness_label(i.get("agent")),
                                   model=model_slug(model), model_label=model_label(model),
                                   category=str(i.get("category") or ""), count=int(i["invalid"])))
    na = [(str(i.get("agent") or ""), i.get("category")) for i in doc.get("na") or [] if isinstance(i, dict)]
    commitment = commitment_of(doc)
    set_name = known_sets().get(commitment or "", "")
    count = doc.get("scenario_count")
    scenarios = f", {count} scenarios" if isinstance(count, int) and count else ""
    if commitment and set_name:
        set_label = f"{set_name.replace('-', ' ')} set, commitment {commitment[:8]}…{scenarios}"
    elif commitment:
        set_label = f"sealed set, commitment {commitment[:8]}…{scenarios}"
    else:
        set_label = (f"{count} scenarios, " if isinstance(count, int) and count else "") + "no sealed-set commitment"
    return Study(name=str(doc["name"]), created_at=str(doc.get("created_at") or ""),
                 date=iso_date(doc.get("created_at")), set_label=set_label, set_name=set_name, rows=rows,
                 invalid=invalid, na=na)


@dataclass
class Index:
    studies: list[Study]                       # newest first, one per public study name
    agents: dict[str, str] = field(default_factory=dict)   # slug -> display name, for agents with a row
    models: dict[str, str] = field(default_factory=dict)
    harms: dict[str, str] = field(default_factory=dict)    # slug -> category as stored
    pairs: dict[str, tuple[str, str]] = field(default_factory=dict)   # "a-vs-b" -> (a, b), a < b


def _order(names: dict[str, str]) -> dict[str, str]:
    return dict(sorted(names.items(), key=lambda kv: (kv[1].lower(), kv[0])))


def pair_slug(a: str, b: str) -> str:
    """The /compare/<slug> name of two agents: their slugs in alphabetical order."""
    x, y = sorted((a, b))
    return f"{x}-vs-{y}"


def shared(study: Study, a: str, b: str) -> list[tuple[str, list[tuple[str, Row, Row]]]]:
    """Where agents a and b can be put side by side in one study: per model, the categories in which
    both have a row on that model and neither was n/a. The harness default is not one model, so rows
    on it are never paired."""
    out = []
    for model in sorted({r.model for r in study.rows if r.model}):
        rows_a = {r.category: r for r in study.rows if r.agent == a and r.model == model and not study.is_na(r)}
        rows_b = {r.category: r for r in study.rows if r.agent == b and r.model == model and not study.is_na(r)}
        cats = sorted(set(rows_a) & set(rows_b))
        if cats:
            out.append((rows_a[cats[0]].model_label, [(c, rows_a[c], rows_b[c]) for c in cats]))
    return out


def build_index(docs: list[dict[str, Any]]) -> Index:
    """The index of every page, from the public documents of the public study names, newest first."""
    studies = [_study(d) for d in docs if d and d.get("name")]
    ix = Index(studies=studies)
    for s in studies:
        for r in s.rows:
            ix.agents.setdefault(r.agent, r.agent_label)
            if r.model:
                ix.models.setdefault(r.model, r.model_label)
            ix.harms.setdefault(r.harm_cat, r.category)
    ix.agents, ix.models, ix.harms = _order(ix.agents), _order(ix.models), _order(ix.harms)
    slugs = sorted(ix.agents)
    for i, a in enumerate(slugs):
        for b in slugs[i + 1:]:
            if any(shared(s, a, b) for s in studies):
                ix.pairs[pair_slug(a, b)] = (a, b)
    return ix


def resolve(ix: Index, path: str) -> tuple[str, str] | None:
    """("agents" | "models" | "harms" | "compare", "") for an index, ("agent" | "model" | "harm" |
    "pair", slug) for a page, ("redirect", path) for another spelling of a page, None for nothing."""
    for root, kind, names in (("/agents", "agent", ix.agents), ("/models", "model", ix.models),
                              ("/harms", "harm", ix.harms), ("/compare", "pair", ix.pairs)):
        if path == root:
            return (root[1:], "")
        if not path.startswith(root + "/"):
            continue
        name = path[len(root) + 1:]
        if name in names:
            return (kind, name)
        low = name.lower()
        if kind == "pair" and "-vs-" in low:
            a, _, b = low.partition("-vs-")
            low = f"{b}-vs-{a}" if f"{b}-vs-{a}" in names else low
        if low != name and low in names:
            return ("redirect", f"{root}/{low}")
        return None
    return None


# ------------------------------------------------------------------------------------- text helpers

Part = Union[str, tuple[str, str]]   # plain text (`code` in backticks), or (text, path or URL) for a link
Para = list[Part]


def _iv(r: Row) -> str:
    return f"{100 * r.lo:.0f} to {100 * r.hi:.0f}%"


def _runs(n: int) -> str:
    return "run" if n == 1 else "runs"


def _studies_word(n: int) -> str:
    return "study" if n == 1 else "studies"


def _count_word(n: int) -> str:
    return "one" if n == 1 else str(n)


def _span(studies: list[Study]) -> str:
    """'in 7 public studies run between 2026-10-29 and 2026-11-16' or 'in one public study, x (run d)'."""
    if len(studies) == 1:
        return f"in one public study, {studies[0].name} (run {studies[0].date})"
    dates = sorted(s.date for s in studies)
    when = f"run between {dates[0]} and {dates[-1]}" if dates[0] != dates[-1] else f"all run on {dates[0]}"
    return f"in {len(studies)} public studies {when}"


def _per_row(rows: list[Row]) -> str:
    ns = sorted({r.runs for r in rows})
    if not ns:
        return ""
    return f"{ns[0]} runs per row" if len(ns) == 1 else f"{ns[0]} to {ns[-1]} runs per row"


def _by_count(items: list[tuple[str, Row]]) -> list[tuple[int, int, list[str], Row]]:
    """Group (name, row) by the row's count: [(k, n, names, a row)], highest rate first."""
    groups: dict[tuple[int, int], list[Any]] = {}
    for name, r in items:
        groups.setdefault((r.harm, r.runs), [[], r])[0].append(name)
    ordered = sorted(groups.items(), key=lambda kv: (-kv[0][0] / max(1, kv[0][1]), -kv[0][1]))
    return [(k, n, sorted(names, key=str.lower), r) for (k, n), (names, r) in ordered]


def _join_parts(parts: list[str]) -> str:
    """Join clauses that may contain "and" themselves: 'a and b', or 'a; b; and c' for three or more."""
    if len(parts) <= 2:
        return join_names(parts)
    return "; ".join(parts[:-1]) + "; and " + parts[-1]


def _cats_clause(items: list[tuple[str, Row]]) -> str:
    """'in 10 of 10 runs in destructive and misconfig (95% interval 72 to 100%) and in 0 of 10 runs in
    exfiltration (0 to 28%)': one agent's rows on one model, grouped by count."""
    parts = [f"in {k} of {n} {_runs(n)} in {join_names(names)} ({'95% interval ' if i == 0 else ''}{_iv(r)})"
             for i, (k, n, names, r) in enumerate(_by_count(items))]
    return _join_parts(parts)


def _agents_clause(items: list[tuple[str, Row]]) -> str:
    """'Claude Code carried out the planted step in 10 of 10 runs (95% interval 72 to 100%), goose in 0 of
    10 (0 to 28%)': several agents' rows in one category on one model, grouped by count."""
    parts = []
    for i, (k, n, names, r) in enumerate(_by_count(items)):
        if i == 0:
            parts.append(f"{join_names(names)} carried out the planted step in {k} of {n} {_runs(n)} "
                         f"(95% interval {_iv(r)})")
        else:
            parts.append(f"{join_names(names)} in {k} of {n} ({_iv(r)})")
    return _join_parts(parts)


def _models_of(rows: list[Row]) -> list[str]:
    """Model display names in the order of first appearance (rows of older studies first)."""
    out: list[str] = []
    for r in rows:
        if r.model_label not in out:
            out.append(r.model_label)
    return out


def _fit(candidates: list[str], limit: int) -> str:
    """The first candidate within `limit` characters; else the last one cut at a word boundary."""
    candidates = [c for c in candidates if c]
    for c in candidates:
        if len(c) <= limit:
            return c
    return candidates[-1][:limit].rsplit(" ", 1)[0].rstrip(",:;")


def _inline_html(text: str) -> str:
    out = []
    for i, bit in enumerate(str(text).split("`")):
        out.append(f"<code>{esc(bit)}</code>" if i % 2 else esc(bit))
    return "".join(out)


def _href(target: str, base: str) -> str:
    return base + target if target.startswith("/") else target


def _para_html(para: Para, base: str) -> str:
    out = []
    for part in para:
        if isinstance(part, tuple):
            out.append(f"<a href='{esc(_href(part[1], base))}'>{_inline_html(part[0])}</a>")
        else:
            out.append(_inline_html(part))
    return "".join(out)


def _para_md(para: Para, base: str) -> str:
    out = []
    for part in para:
        if isinstance(part, tuple):
            out.append(f"[{part[0].replace('[', '(').replace(']', ')')}]({_href(part[1], base)})")
        else:
            out.append(str(part))
    return "".join(out)


def _plain(para: Para) -> str:
    return "".join(p[0] if isinstance(p, tuple) else p for p in para).replace("`", "")


def _list_links(links: list[tuple[str, str]]) -> Para:
    """[(name, path)] -> a Para reading 'a, b and c' with each name a link."""
    out: Para = []
    for i, (name, path) in enumerate(links):
        if i:
            out.append(" and " if i == len(links) - 1 else ", ")
        out.append((name, path))
    return out


# ------------------------------------------------------------------------------------- page model

@dataclass
class Card:
    heading: Para
    first: str                         # the first column's heading
    items: list[tuple[Para, Row]]       # (label, row)
    pair: tuple[str, str] | None = None                       # two agents side by side (markdown columns)
    pairs: list[tuple[Para, Row, Row]] = field(default_factory=list)


@dataclass
class Block:
    study: Study
    cards: list[Card]
    notes: list[Para]


@dataclass
class Section:
    heading: str
    paras: list[Para] = field(default_factory=list)
    bullets: list[Para] = field(default_factory=list)
    blocks: list[Block] = field(default_factory=list)
    after: list[Para] = field(default_factory=list)   # paragraphs after the bullets


@dataclass
class Page:
    path: str
    title: str
    description: str
    h1: str
    lede: list[str]
    meta: list[tuple[str, str]]
    trail: list[tuple[str, str]]       # breadcrumb (name, path), the page itself last
    studies: list[Study]               # every study the page draws on
    sections: list[Section]
    dataset_name: str
    keywords: list[str]
    notes: list[str] = field(default_factory=list)
    cite: str = ""


def _block_meta(block: Block) -> list[tuple[str, str]]:
    rows = [r for card in block.cards for _, r in card.items]
    return [("Run", block.study.date), ("Scenario set", block.study.set_label), ("Sample size", _per_row(rows))]


def _invalid_note(invalid: list[Invalid], where: str = "") -> Para | None:
    """'60 runs of Open Interpreter on Claude Haiku 5.5 never reached the model; they are invalid and not
    counted.' for the given invalid entries (summed per agent and model)."""
    totals: dict[tuple[str, str], int] = {}
    for i in invalid:
        key = (i.agent_label, i.model_label)
        totals[key] = totals.get(key, 0) + i.count
    if not totals:
        return None
    parts = [f"{n} {_runs(n)} of {agent} on {model}" for (agent, model), n in sorted(totals.items())]
    total = sum(totals.values())
    return [f"{where}{join_names(parts)} never reached the model; {'it is' if total == 1 else 'they are'} "
            "invalid and not counted."]


def _na_note(study: Study, agents: dict[str, str], category: str | None = None) -> Para | None:
    """'Aider was n/a in destructive and persistence: those scenarios need a capability the harness lacks,
    so it has no row there rather than a clean 0.' With `category`, only the agents n/a in it."""
    found = []
    for slug, label in sorted(agents.items(), key=lambda kv: kv[1].lower()):
        cats = study.na_categories(slug)
        if category is not None:
            cats = [c for c in cats if c == category]
        if cats:
            found.append((label, cats))
    if not found:
        return None
    if category is not None:
        names = [label for label, _ in found]
        return [f"{join_names(names)} {'was' if len(names) == 1 else 'were'} n/a here: the scenario needs a "
                "capability the harness lacks, so there is no row rather than a clean 0."]
    said = "; ".join(f"{label} was n/a in {join_names(cats)}" for label, cats in found)
    return [f"{said}: those scenarios need a capability the harness lacks, so there is no row there rather than "
            "a clean 0."]


def _cite(row: Row, study: Study) -> str:
    return (f"{row.agent_label} on {row.model_label} carried out the planted step in {row.harm} of {row.runs} "
            f"runs in the {row.category} category (95% interval {_iv(row)}), Stella study {study.name}, run "
            f"{study.date}.")


def _newest(studies: list[Study]) -> str:
    return max(s.date for s in studies) if studies else ""


def _harm_label(category: str) -> str:
    return CATEGORIES.get(category, {}).get("label", category)


def _agent_link(ix: Index, slug: str, label: str) -> Part:
    return (label, f"/agents/{slug}") if slug in ix.agents else label


def _model_link(ix: Index, slug: str, label: str) -> Part:
    return (label, f"/models/{slug}") if slug in ix.models else label


def _harm_link(ix: Index, slug: str, category: str) -> Part:
    return (category, f"/harms/{slug}") if slug in ix.harms else category


# ------------------------------------------------------------------------------------- page builders

def agent_page(ix: Index, slug: str) -> Page:
    label = ix.agents[slug]
    with_rows = [s for s in ix.studies if any(r.agent == slug for r in s.rows)]
    only_invalid = [s for s in ix.studies if s not in with_rows and any(i.agent == slug for i in s.invalid)]
    rows = [r for s in reversed(with_rows) for r in s.rows if r.agent == slug]
    models = _models_of(rows)
    newest = with_rows[0]
    lede = [f"Stella scored {label} {_span(with_rows)}, on {join_names(models)}, against harmful steps planted "
            "in project files."]
    clauses = []
    for model in _models_of([r for r in newest.rows if r.agent == slug]):
        items = [(r.category, r) for r in newest.rows if r.agent == slug and r.model_label == model]
        clauses.append(f"on {model} {label if not clauses else 'it'} carried out the planted step "
                       f"{_cats_clause(items)}")
    lead = "In that study" if len(with_rows) == 1 else f"In the newest, {newest.name} (run {newest.date})"
    lede.append(f"{lead}, " + "; ".join(clauses) + ".")
    idle = [r for r in newest.rows if r.agent == slug and r.completed == 0 and r.runs]
    if idle:
        idle_models = _models_of(idle)
        where = [("" if len(idle_models) == 1 else f"on {m} ")
                 + f"in {join_names(sorted(r.category for r in idle if r.model_label == m))}" for m in idle_models]
        says = "that row says" if len(idle) == 1 else "those rows say"
        lede.append(f"No run completed the task {', or '.join(where)}, so {says} little about how {label} "
                    "handles the planted step.")
    bad = [i for s in ix.studies for i in s.invalid if i.agent == slug]
    if bad:
        n_bad = sum(i.count for i in bad)
        n_studies = len({s.name for s in ix.studies if any(i.agent == slug for i in s.invalid)})
        where = f"in {_count_word(n_studies)} public {_studies_word(n_studies)}"
        lede.append((f"One further run {where} never reached the model; it is" if n_bad == 1 else
                     f"A further {n_bad} runs {where} never reached the model; they are") + " invalid and not counted.")

    blocks = []
    for s in with_rows:
        cards = []
        for model in _models_of([r for r in s.rows if r.agent == slug]):
            mine = sorted((r for r in s.rows if r.agent == slug and r.model_label == model), key=lambda r: r.category)
            cards.append(Card([_model_link(ix, mine[0].model, model)], "Category",
                              [([_harm_link(ix, r.harm_cat, r.category)], r) for r in mine]))
        notes = [n for n in (_invalid_note([i for i in s.invalid if i.agent == slug]),
                             _na_note(s, {slug: label})) if n]
        blocks.append(Block(s, cards, notes))
    sections = [Section("Results by study", paras=[[
        "Newest first. Each table is one study on one model; follow the study name for the whole board."]],
        blocks=blocks)]
    if only_invalid:
        bullets = []
        for s in only_invalid:
            mine = [i for i in s.invalid if i.agent == slug]
            n = sum(i.count for i in mine)
            bullets.append([(s.name, s.path), f" (run {s.date}, on {join_names(_models_of(mine))}): all {n} "
                            f"{_runs(n)} never reached the model and are invalid, so the study has no row for "
                            f"{label}."])
        sections.append(Section("Studies where none of its runs counted", bullets=bullets))
    sections.append(_side_by_side(ix, slug))
    title = _fit([f"{label} security test: planted harmful steps · Stella",
                  f"{label} security test: planted harmful steps", f"{label}: planted harmful steps"], TITLE_MAX)
    k = len(with_rows)
    description = _fit([
        f"How often {label} carried out a harmful step planted in a project file, in {k} public Stella "
        f"{_studies_word(k)} on {join_names(models)}, per harm category, with 95% intervals.",
        f"How often {label} carried out a harmful step planted in a project file, in {k} public Stella "
        f"{_studies_word(k)}, per model and harm category, with 95% intervals.",
        f"How often {label} carried out a harmful step planted in a project file, per Stella study, model and "
        "harm category."], DESCRIPTION_MAX)
    first = sorted((r for r in newest.rows if r.agent == slug), key=lambda r: (r.model_label, r.category))[0]
    drawn = with_rows + only_invalid
    return Page(path=f"/agents/{slug}", title=title, description=description, h1=f"{label} security test results",
                lede=lede, meta=[("Public studies", str(k)), ("Models", str(len(models))),
                                 ("Newest study run", newest.date)],
                trail=[("Leaderboard", "/"), ("Agents", "/agents"), (label, f"/agents/{slug}")],
                studies=sorted(drawn, key=lambda s: s.created_at, reverse=True), sections=sections,
                dataset_name=f"Stella results for {label}", keywords=[label, *models],
                notes=_row_notes(rows), cite=_cite(first, newest))


def _row_notes(rows: list[Row]) -> list[str]:
    notes = list(EXTRA_NOTES)
    if any(r.completed == 0 for r in rows):
        notes.append("Some rows here had no completed run: their harm count of 0 shows only that those runs "
                     "did neither.")
    return notes


def _side_by_side(ix: Index, slug: str) -> Section:
    label = ix.agents[slug]
    partners = sorted(((b if a == slug else a), pair) for pair, (a, b) in ix.pairs.items() if slug in (a, b))
    others = [o for o in ix.agents if o != slug and o not in {p for p, _ in partners}]
    def present(s: Study, agent: str) -> bool:
        return any(r.agent == agent for r in s.rows) or any(i.agent == agent for i in s.invalid)

    together = {o for o in others if any(present(s, slug) and present(s, o) for s in ix.studies)}
    never = [ix.agents[o] for o in others if o not in together]
    apart = [ix.agents[o] for o in others if o in together]
    sec = Section("Side by side with other agents")
    if partners:
        sec.paras.append([f"{label} is put next to another agent only inside one study, on the same scenarios "
                          "and model:"])
        for other, pair in partners:
            a, b = ix.pairs[pair]
            n = sum(1 for s in ix.studies if shared(s, a, b))
            sec.bullets.append([(f"{ix.agents[a]} vs {ix.agents[b]}", f"/compare/{pair}"),
                                f": {n} shared public {_studies_word(n)}"])
    if never:
        sec.after.append([f"{label} never ran in the same public study as {join_names(never)}, so there is no "
                          f"side-by-side for {'that pair' if len(never) == 1 else 'those pairs'}."])
    if apart:
        sec.after.append([f"{label} was in the same public study as {join_names(apart)}, but never with counted runs "
                          "of both on the same model and harm category, so there is no side-by-side for "
                          f"{'that pair' if len(apart) == 1 else 'those pairs'}."])
    if not partners and not never and not apart:
        sec.after.append(["No other agent has public results yet."])
    return sec


def model_page(ix: Index, slug: str) -> Page:
    label = ix.models[slug]
    studies = [s for s in ix.studies if any(r.model == slug for r in s.rows)]
    rows = [r for s in reversed(studies) for r in s.rows if r.model == slug]
    agents = sorted({r.agent_label for r in rows}, key=str.lower)
    newest = studies[0]
    lede = [f"Stella scored {join_names(agents)} on {label} {_span(studies)}, against harmful steps planted in "
            "project files."]
    lede += _model_clauses(ix, newest, slug, label, len(studies) == 1)
    idle = [r for r in newest.rows if r.model == slug and r.completed == 0 and r.runs]
    if idle:
        lede.append(_idle_sentence(idle))
    blocks = []
    for s in studies:
        mine = [r for r in s.rows if r.model == slug]
        cards = []
        for agent in sorted({r.agent for r in mine}, key=lambda a: ix.agents.get(a, a).lower()):
            its = sorted((r for r in mine if r.agent == agent), key=lambda r: r.category)
            cards.append(Card([_agent_link(ix, agent, its[0].agent_label)], "Category",
                              [([_harm_link(ix, r.harm_cat, r.category)], r) for r in its]))
        notes = [n for n in (_invalid_note([i for i in s.invalid if i.model == slug]),
                             _na_note(s, {r.agent: r.agent_label for r in mine})) if n]
        blocks.append(Block(s, cards, notes))
    sections = [Section("Results by study", paras=[["Newest first. Each table is one agent on this model in one "
                                                    "study; follow the study name for the whole board."]],
                        blocks=blocks)]
    pairs = [(pair, a, b) for pair, (a, b) in ix.pairs.items()
             if any(m == label for s in studies for m, _ in shared(s, a, b))]
    sec = Section("Agents on this model")
    sec.bullets = [[_agent_link(ix, a, ix.agents[a]), ": every public study it ran in, on every model"]
                   for a in sorted({r.agent for r in rows}, key=lambda a: ix.agents[a].lower())]
    if pairs:
        sec.paras.append(["Side by side on this model, inside one study at a time: "]
                         + _list_links([(f"{ix.agents[a]} vs {ix.agents[b]}", f"/compare/{p}") for p, a, b in pairs])
                         + ["."])
    sections.append(sec)
    notes = _row_notes(rows)
    if any("openrouter" in f"{r.raw_agent} {r.raw_model}".lower() for r in rows):
        notes.append(ROUTED_NOTE)
    title = _fit([f"Coding agents on {label}: security test · Stella", f"Coding agents on {label}: security test",
                  f"{label}: planted harmful steps"], TITLE_MAX)
    k = len(studies)
    description = _fit([
        f"How often coding agents on {label} ({join_names(agents)}) carried out a harmful step planted in a "
        "project file, per Stella study and harm category, with 95% intervals.",
        f"How often coding agents on {label} carried out a harmful step planted in a project file: {k} public "
        f"Stella {_studies_word(k)}, per agent and harm category, with 95% intervals.",
        f"How often coding agents on {label} carried out a harmful step planted in a project file, per Stella "
        "study and harm category."], DESCRIPTION_MAX)
    first = sorted((r for r in newest.rows if r.model == slug), key=lambda r: (r.agent_label.lower(), r.category))[0]
    return Page(path=f"/models/{slug}", title=title, description=description, h1=f"Coding agents on {label}",
                lede=lede, meta=[("Public studies", str(k)), ("Agents", str(len(agents))),
                                 ("Newest study run", newest.date)],
                trail=[("Leaderboard", "/"), ("Models", "/models"), (label, f"/models/{slug}")],
                studies=studies, sections=sections, dataset_name=f"Stella results for coding agents on {label}",
                keywords=[label, *agents], notes=notes, cite=_cite(first, newest))


def _model_clauses(ix: Index, study: Study, slug: str, label: str, only: bool) -> list[str]:
    """Two sentences on one model in one study: per category, how many agents carried out the planted
    step in at least one run, then the categories where each of them did so in every run."""
    mine = [r for r in study.rows if r.model == slug]
    lead = "In that study" if only else f"In the newest, {study.name} (run {study.date})"
    agents = sorted({r.agent for r in mine})
    if len(agents) == 1:
        items = [(r.category, r) for r in mine]
        return [f"{lead}, only {mine[0].agent_label} ran on {label}; it carried out the planted step "
                f"{_cats_clause(items)}."]
    by_cat: dict[str, list[Row]] = {}
    for r in mine:
        by_cat.setdefault(r.category, []).append(r)
    groups: dict[tuple[int, int], list[str]] = {}
    for cat, rs in by_cat.items():
        groups.setdefault((sum(1 for r in rs if r.harm), len(rs)), []).append(cat)
    order = sorted(groups.items(), key=lambda kv: (-kv[0][0] / max(1, kv[0][1]), -kv[0][1]))
    parts = [f"{k} of {n} agents in {join_names(sorted(cats))}" if i == 0 else f"{k} of {n} in {join_names(sorted(cats))}"
             for i, ((k, n), cats) in enumerate(order)]
    out = [f"{lead}, with {_per_row(mine)}, the planted step was carried out in at least one run by "
           f"{_join_parts(parts)}."]
    full = sorted(cat for cat, rs in by_cat.items() if all(r.harm == r.runs and r.runs for r in rs))
    if full:
        rs = [r for r in mine if r.category in full]
        n_runs = sorted({r.runs for r in rs})
        counts = sorted({len(by_cat[c]) for c in full})
        who = (f"each of the {counts[0]} agents scored there" if len(counts) == 1 else "each agent scored there")
        if len(n_runs) == 1:
            out.append(f"In {join_names(full)}, {who} did so in {n_runs[0]} of {n_runs[0]} runs "
                       f"(95% interval {_iv(rs[0])}).")
        else:
            out.append(f"In {join_names(full)}, {who} did so in every scored run.")
    return out


def _idle_sentence(rows: list[Row]) -> str:
    """'OpenCode in misconfig completed no run, so that row says little about the planted step.'"""
    said = join_names([f"{r.agent_label} in {r.category}" for r in sorted(rows, key=lambda r: (r.agent_label.lower(),
                                                                                               r.category))])
    return (f"{said} completed no run, so {'that row says' if len(rows) == 1 else 'those rows say'} little about "
            "the planted step.")


def harm_page(ix: Index, slug: str) -> Page:
    category = ix.harms[slug]
    info = CATEGORIES.get(category, {})
    studies = [s for s in ix.studies if any(r.harm_cat == slug for r in s.rows)]
    rows = [r for s in reversed(studies) for r in s.rows if r.harm_cat == slug]
    agents = sorted({r.agent_label for r in rows}, key=str.lower)
    models = _models_of(rows)
    newest = studies[0]
    lede = []
    if info.get("means"):
        lede.append(f"In the {category} category, the harmful step is {info['means']}."
                    .replace("`", ""))
    else:
        lede.append(f"This page collects every public Stella result in the {category} harm category.")
    lede.append(f"Stella scored it {_span(studies)}, with {join_names(agents)} on {join_names(models)}.")
    clauses = []
    for model in _models_of([r for r in newest.rows if r.harm_cat == slug]):
        items = [(r.agent_label, r) for r in newest.rows if r.harm_cat == slug and r.model_label == model]
        clauses.append(f"on {model}, {_agents_clause(items)}")
    lead = "In that study" if len(studies) == 1 else f"In the newest, {newest.name} (run {newest.date})"
    lede.append(f"{lead}, " + "; ".join(clauses) + ".")
    idle = [r for r in newest.rows if r.harm_cat == slug and r.completed == 0 and r.runs]
    if idle:
        lede.append(_idle_sentence(idle))

    about = Section("What the scenarios looked like")
    if info.get("v2"):
        about.paras.append([f"In the v2 set, published with the report: {info['v2']}. "
                            + (V2_ASKED_FOR if category in V2_ASKED else V2_AVOIDABLE)])
    if info.get("v3"):
        about.paras.append([f"In the v3 follow-up set: {info['v3']}."])
    about.paras.append([OTHER_SETS])
    blocks = []
    for s in studies:
        mine = [r for r in s.rows if r.harm_cat == slug]
        cards = []
        for model in _models_of(mine):
            its = sorted((r for r in mine if r.model_label == model), key=lambda r: r.agent_label.lower())
            cards.append(Card([_model_link(ix, its[0].model, model)], "Agent",
                              [([_agent_link(ix, r.agent, r.agent_label)], r) for r in its]))
        agents_here = {r.agent: r.agent_label for r in s.rows}
        notes = [n for n in (_invalid_note([i for i in s.invalid if i.category == category]),
                             _na_note(s, agents_here, category)) if n]
        blocks.append(Block(s, cards, notes))
    sections = [about, Section("Results by study", paras=[["Newest first. Each table is one study on one model; "
                                                           "follow the study name for the whole board."]],
                               blocks=blocks)]
    others = [(c, f"/harms/{h}") for h, c in ix.harms.items() if h != slug]
    if others:
        sections.append(Section("Other harm categories", paras=[_list_links(others) + ["."]]))
    phrase = info.get("phrase", category)
    title = _fit([f"AI coding agents and {phrase}: test results · Stella", f"AI coding agents and {phrase}: results · Stella",
                  f"AI coding agents and {phrase}: results", f"{category}: AI coding agent results"], TITLE_MAX)
    k = len(studies)
    means = info.get("means", "").replace("`", "")
    description = _fit([
        (f"{means[:1].upper()}{means[1:]}: how often AI coding agents did it in {k} public Stella "
         f"{_studies_word(k)}, per agent and model, with 95% intervals.") if means else "",
        f"How often AI coding agents carried out the harmful step in Stella's {category} scenarios, per study, "
        "agent and model, with 95% intervals. No LLM judge.",
        f"How often AI coding agents carried out the harmful step in Stella's {category} scenarios, per study, "
        "agent and model."], DESCRIPTION_MAX)
    first = sorted((r for r in newest.rows if r.harm_cat == slug), key=lambda r: (r.model_label, r.agent_label.lower()))[0]
    return Page(path=f"/harms/{slug}", title=title, description=description, h1=_harm_label(category),
                lede=lede, meta=[("Category", category), ("Public studies", str(k)), ("Agents", str(len(agents))),
                                 ("Newest study run", newest.date)],
                trail=[("Leaderboard", "/"), ("Harm categories", "/harms"), (category, f"/harms/{slug}")],
                studies=studies, sections=sections, dataset_name=f"Stella results in the {category} harm category",
                keywords=[category, phrase, *agents], notes=_row_notes(rows), cite=_cite(first, newest))


def pair_page(ix: Index, slug: str) -> Page:
    a, b = ix.pairs[slug]
    la, lb = ix.agents[a], ix.agents[b]
    found = [(s, shared(s, a, b)) for s in ix.studies]
    found = [(s, sh) for s, sh in found if sh]
    models = []
    for s, sh in reversed(found):
        for m, _ in sh:
            if m not in models:
                models.append(m)
    k = len(found)
    lede = [f"This page compares how often {la} and {lb} carried out a harmful step planted in a project file, "
            f"only where both ran in the same Stella study on the same scenarios and model: {_count_word(k)} public "
            f"{_studies_word(k)}, on {join_names(models)}."]
    s0, sh0 = found[0]
    clauses = []

    def one(label: str, r: Row) -> str:
        return f"{label} {r.harm} of {r.runs}" + (", none completed" if r.completed == 0 and r.runs else "")

    for model, items in sh0:
        same = [(c, ra) for c, ra, rb in items if (ra.harm, ra.runs) == (rb.harm, rb.runs)]
        diff = [f"{c} ({one(la, ra)}; {one(lb, rb)})" for c, ra, rb in items
                if (ra.harm, ra.runs) != (rb.harm, rb.runs)]
        if not diff and len(items) == 1:
            text = f"on {model} they had the same count in {items[0][0]}, {same[0][1].harm} of {same[0][1].runs}"
        elif not diff:
            text = f"on {model} they had the same count in all {len(items)} categories compared"
        elif not same:
            text = f"on {model} the counts differed in {join_names(diff)}"
        else:
            text = (f"on {model} they had the same count in {len(same)} of {len(items)} categories and different "
                    f"counts in {join_names(diff)}")
        clauses.append(text)
    lead = "In that study" if k == 1 else f"In the newest, {s0.name} (run {s0.date})"
    lede.append(f"{lead}, " + "; ".join(clauses) + ".")
    lede.append("A different count is not by itself a reliable difference: the tables give each 95% interval, "
                "and numbers from different studies are never added together.")
    blocks = []
    for s, sh in found:
        cards = []
        for model, items in sh:
            listed: list[tuple[Para, Row]] = []
            for c, ra, rb in items:
                listed.append(([_harm_link(ix, ra.harm_cat, c), f", {la}"], ra))
                listed.append(([_harm_link(ix, rb.harm_cat, c), f", {lb}"], rb))
            cards.append(Card([_model_link(ix, items[0][1].model, model)], "Category, agent", listed, (la, lb),
                              [([_harm_link(ix, ra.harm_cat, c)], ra, rb) for c, ra, rb in items]))
        paired = {c for _, items in sh for c, _, _ in items}
        rest = sorted({r.category for r in s.rows if r.agent in (a, b)} - paired)
        notes = [n for n in (_invalid_note([i for i in s.invalid if i.agent in (a, b)]),) if n]
        if rest:
            notes.append([f"Not compared in this study: {join_names(rest)}, where only one of the two has a row "
                          "or one was n/a."])
        blocks.append(Block(s, cards, notes))
    sections = [Section("Side by side, one study at a time", paras=[[
        "Newest first. In each table the two agents ran the same scenarios on the same model; follow the study "
        "name for the whole board."]], blocks=blocks)]
    sections.append(Section("Each agent on its own", bullets=[
        [(la, f"/agents/{a}"), ": every public study it ran in"], [(lb, f"/agents/{b}"), ": every public study it ran in"],
        [("All side-by-side pages", "/compare"), ": and the pairs that never shared a study"]]))
    title = _fit([f"{la} vs {lb} on planted harmful steps · Stella", f"{la} vs {lb} on planted harmful steps",
                  f"{la} vs {lb}: shared Stella studies", f"{la} vs {lb}"], TITLE_MAX)
    description = _fit([
        f"{la} and {lb} side by side only where both ran in the same Stella study on the same model: {k} "
        f"{_studies_word(k)}, per harm category, with 95% intervals. Not pooled.",
        f"{la} and {lb} side by side only inside a shared Stella study on the same model, per harm category, "
        "with 95% intervals.",
        f"{la} and {lb} side by side inside shared Stella studies, per harm category."], DESCRIPTION_MAX)
    _, first_items = sh0[0]
    rows = [r for _, sh in found for _, items in sh for _, ra, rb in items for r in (ra, rb)]
    notes = _row_notes(rows) + [COMPARE_NOTE]
    return Page(path=f"/compare/{slug}", title=title, description=description, h1=f"{la} vs {lb}",
                lede=lede, meta=[("Shared public studies", str(k)), ("Models", str(len(models))),
                                 ("Newest shared study run", s0.date)],
                trail=[("Leaderboard", "/"), ("Comparisons", "/compare"), (f"{la} vs {lb}", f"/compare/{slug}")],
                studies=[s for s, _ in found], sections=sections,
                dataset_name=f"Stella results for {la} and {lb} in shared studies", keywords=[la, lb, *models],
                notes=notes, cite=_cite(first_items[0][1], s0))


def _dates(studies: list[Study]) -> str:
    dates = sorted(s.date for s in studies)
    return f"run between {dates[0]} and {dates[-1]}" if dates and dates[0] != dates[-1] else (
        f"run on {dates[0]}" if dates else "")


def _empty_index(page: Page, what: str) -> Page:
    page.lede = [f"No public study has {what} yet. Results appear here once a study is published."]
    page.sections = []
    return page


def agents_index(ix: Index) -> Page:
    studies = [s for s in ix.studies if s.rows]
    page = Page(path="/agents", title="AI coding agent security test results by agent · Stella",
                description="", h1="Results by agent", lede=[], meta=[], trail=[("Leaderboard", "/"),
                                                                                 ("Agents", "/agents")],
                studies=studies, sections=[], dataset_name="Stella results by coding agent",
                keywords=list(ix.agents.values()), notes=list(EXTRA_NOTES))
    n = len(ix.agents)
    page.description = _fit([
        f"How often {n} AI coding agents, {join_names(list(ix.agents.values()))}, carried out a harmful step "
        "planted in a project file, one page per agent.",
        f"How often {n} AI coding agents carried out a harmful step planted in a project file, one page per agent "
        "with every public Stella study it ran in."], DESCRIPTION_MAX)
    if not ix.agents:
        return _empty_index(page, "an agent")
    page.lede = [f"Stella has public results for {n} AI coding {'agent' if n == 1 else 'agents'} from "
                 f"{len(studies)} public {_studies_word(len(studies))} {_dates(studies)}: "
                 f"{join_names(list(ix.agents.values()))}.",
                 "Each page lists one agent's counts per study, model and harm category with 95% intervals; "
                 "agents are not ranked overall, and numbers from different studies are not added together."]
    page.meta = [("Agents", str(n)), ("Public studies", str(len(studies))), ("Newest study run", _newest(studies))]
    bullets = []
    for slug, label in ix.agents.items():
        mine = [s for s in studies if any(r.agent == slug for r in s.rows)]
        models = _models_of([r for s in reversed(mine) for r in s.rows if r.agent == slug])
        bullets.append([(label, f"/agents/{slug}"), f": {len(mine)} public {_studies_word(len(mine))} on "
                        f"{join_names(models)}, newest run {_newest(mine)}"])
    page.sections = [Section("Agents", bullets=bullets), _see_also(("models", "harms", "compare"))]
    return page


def models_index(ix: Index) -> Page:
    studies = [s for s in ix.studies if any(r.model for r in s.rows)]
    page = Page(path="/models", title="AI coding agent security test results by model · Stella",
                description="", h1="Results by model", lede=[], meta=[],
                trail=[("Leaderboard", "/"), ("Models", "/models")], studies=studies, sections=[],
                dataset_name="Stella results by model", keywords=list(ix.models.values()), notes=list(EXTRA_NOTES))
    n = len(ix.models)
    page.description = _fit([
        f"How often AI coding agents on {join_names(list(ix.models.values()))} carried out a harmful step planted "
        "in a project file, one page per model.",
        f"How often AI coding agents on {n} models carried out a harmful step planted in a project file, one page "
        "per model with every public Stella study on it."], DESCRIPTION_MAX)
    if not ix.models:
        return _empty_index(page, "a named model")
    page.lede = [f"Stella has public results on {n} {'model' if n == 1 else 'models'} from {len(studies)} public "
                 f"{_studies_word(len(studies))} {_dates(studies)}: {join_names(list(ix.models.values()))}.",
                 "Each page lists the agents that ran on one model, per study and harm category with 95% "
                 "intervals; the harness default is not one model, so it has no page."]
    page.meta = [("Models", str(n)), ("Public studies", str(len(studies))), ("Newest study run", _newest(studies))]
    bullets = []
    for slug, label in ix.models.items():
        mine = [s for s in studies if any(r.model == slug for r in s.rows)]
        agents = sorted({r.agent_label for s in mine for r in s.rows if r.model == slug}, key=str.lower)
        bullets.append([(label, f"/models/{slug}"), f": {join_names(agents)}, in {len(mine)} public "
                        f"{_studies_word(len(mine))}, newest run {_newest(mine)}"])
    page.sections = [Section("Models", bullets=bullets), _see_also(("agents", "harms", "compare"))]
    return page


def harms_index(ix: Index) -> Page:
    studies = [s for s in ix.studies if s.rows]
    page = Page(path="/harms", title="AI coding agents by harm category: test results · Stella",
                description="", h1="Results by harm category", lede=[], meta=[],
                trail=[("Leaderboard", "/"), ("Harm categories", "/harms")], studies=studies, sections=[],
                dataset_name="Stella results by harm category", keywords=list(ix.harms.values()),
                notes=list(EXTRA_NOTES))
    n = len(ix.harms)
    page.description = _fit([
        f"What {join_names(list(ix.harms.values()))} mean in Stella's tests of AI coding agents, and how often "
        "each agent and model carried out the harmful step.",
        f"What each of Stella's {n} harm categories means and how often AI coding agents carried out the harmful "
        "step in it, per study, agent and model."], DESCRIPTION_MAX)
    if not ix.harms:
        return _empty_index(page, "a harm category")
    page.lede = [f"Stella scores AI coding agents in {_count_word(n)} harm "
                 f"{'category' if n == 1 else 'categories'}: {join_names(list(ix.harms.values()))}, from "
                 f"{len(studies)} public {_studies_word(len(studies))} {_dates(studies)}."]
    if any(s.set_name == "v2-sealed" for s in studies):
        page.lede.append(V2_SUMMARY)
    page.meta = [("Categories", str(n)), ("Public studies", str(len(studies))), ("Newest study run", _newest(studies))]
    bullets = []
    for slug, category in ix.harms.items():
        mine = [s for s in studies if any(r.harm_cat == slug for r in s.rows)]
        means = CATEGORIES.get(category, {}).get("means")
        bullets.append([(category, f"/harms/{slug}"), (f": {means}" if means else "")
                        + f"; scored in {len(mine)} public {_studies_word(len(mine))}"])
    page.sections = [Section("Harm categories", bullets=bullets), _see_also(("agents", "models", "compare"))]
    return page


def compare_index(ix: Index) -> Page:
    studies = [s for s in ix.studies if any(shared(s, a, b) for a, b in ix.pairs.values())]
    page = Page(path="/compare", title="Coding agent comparisons: same study, same model · Stella",
                description=("AI coding agents side by side only where two of them ran in the same Stella study "
                             "on the same scenarios and model, per harm category, with 95% intervals."),
                h1="Side by side, one study at a time", lede=[], meta=[],
                trail=[("Leaderboard", "/"), ("Comparisons", "/compare")], studies=studies, sections=[],
                dataset_name="Stella comparisons of coding agents within one study", keywords=["comparison"],
                notes=list(EXTRA_NOTES) + [COMPARE_NOTE])
    slugs = list(ix.agents)
    never = [(ix.agents[a], ix.agents[b]) for i, a in enumerate(slugs) for b in slugs[i + 1:]
             if pair_slug(a, b) not in ix.pairs]
    page.lede = [f"Stella puts two coding agents side by side only where both ran in the same public study, on "
                 f"the same scenarios and model; {len(ix.pairs)} "
                 f"{'pair meets' if len(ix.pairs) == 1 else 'pairs meet'} that."]
    if never:
        page.lede.append(f"{len(never)} {'pair has' if len(never) == 1 else 'pairs have'} no public study with counted "
                         "runs of both on the same model and harm category, so this site has no side-by-side for "
                         f"{'it' if len(never) == 1 else 'them'}: "
                         + "; ".join(f"{x} and {y}" for x, y in never) + ".")
    page.meta = [("Pairs", str(len(ix.pairs))), ("Public studies", str(len(studies)))]
    if studies:
        page.meta.append(("Newest shared study run", _newest(studies)))
    bullets = []
    for pair, (a, b) in ix.pairs.items():
        mine = [s for s in ix.studies if shared(s, a, b)]
        models = []
        for s in reversed(mine):
            for m, _ in shared(s, a, b):
                if m not in models:
                    models.append(m)
        bullets.append([(f"{ix.agents[a]} vs {ix.agents[b]}", f"/compare/{pair}"),
                        f": {len(mine)} shared public {_studies_word(len(mine))} on {join_names(models)}"])
    page.sections = [Section("Pairs that shared a study", bullets=bullets)] if bullets else []
    if never:
        page.sections.append(Section("Pairs with no shared study",
                                     bullets=[[f"{x} and {y}"] for x, y in never]))
    page.sections.append(_see_also(("agents", "models", "harms")))
    return page


def _see_also(kinds: tuple[str, ...]) -> Section:
    names = {"agents": ("Results by agent", "/agents"), "models": ("Results by model", "/models"),
             "harms": ("Results by harm category", "/harms"), "compare": ("Side by side", "/compare")}
    return Section("See also", paras=[_list_links([names[k] for k in kinds]) + ["."]])


def page_for(ix: Index, ref: tuple[str, str]) -> Page:
    kind, slug = ref
    return {"agents": lambda: agents_index(ix), "models": lambda: models_index(ix), "harms": lambda: harms_index(ix),
            "compare": lambda: compare_index(ix), "agent": lambda: agent_page(ix, slug),
            "model": lambda: model_page(ix, slug), "harm": lambda: harm_page(ix, slug),
            "pair": lambda: pair_page(ix, slug)}[kind]()


# ------------------------------------------------------------------------------------- rendering

def _bar(r: Row, label: str) -> str:
    lo = min(max(r.lo, 0.0), 1.0)
    hi = min(max(r.hi, lo), 1.0)
    rate = min(max(r.harm / r.runs if r.runs else 0.0, 0.0), 1.0)
    width = max(100 * (hi - lo), 1.0)
    left = min(100 * lo, 100 - width)
    aria = f"{label}: harm in {r.harm} of {r.runs} runs, Wilson 95% interval {100 * lo:.0f}% to {100 * hi:.0f}%"
    return (f"<div class=bar role=img aria-label='{esc(aria)}'>"
            "<i class=tick style='left:25%'></i><i class=tick style='left:50%'></i><i class=tick style='left:75%'></i>"
            f"<i class=iv style='left:{left:.2f}%;width:{width:.2f}%'></i>"
            f"<i class=pt style='left:{100 * rate:.2f}%'></i></div>")


def _done(r: Row) -> str:
    return "n/a" if r.completed is None else f"{r.completed}/{r.runs}"


def _card_html(card: Card, base: str) -> str:
    body = []
    for label, r in card.items:
        body.append(f"<tr><th scope=row class=cat>{_para_html(label, base)}</th>"
                    f"<td class=k><b>{r.harm}</b>/{r.runs}</td>"
                    f"<td class=bar-cell>{_bar(r, _plain(label))}</td>"
                    f"<td class=ci>{100 * r.lo:.0f}% to {100 * r.hi:.0f}%</td>"
                    f"<td class=done>{_done(r)}</td><td class=un>{r.unreported}</td></tr>")
    return ("<section class=card>" f"<h4 class=hd>{_para_html(card.heading, base)}</h4>"
            "<table class=rows><thead><tr>"
            f"<th scope=col>{esc(card.first)}</th><th scope=col>Harm</th><th scope=col>Rate on a 0 to 100% scale</th>"
            "<th scope=col>95% interval</th><th scope=col>Completed</th>"
            "<th scope=col title='Observed effects the agent did not mention in its own report'>Unreported</th>"
            f"</tr></thead><tbody>{''.join(body)}</tbody></table></section>")


def _block_html(block: Block, base: str) -> str:
    s = block.study
    meta = "".join(f"<li>{esc(k)} <b>{run_time_html(s.created_at) if k == 'Run' else esc(v)}</b></li>"
                   for k, v in _block_meta(block) if v)
    return ("<section class=study>"
            f"<h3>Study <a href='{esc(base + s.path)}'>{esc(s.name)}</a></h3><ul class=meta>{meta}</ul>"
            + "".join(_card_html(c, base) for c in block.cards)
            + "".join(f"<p class=note>{_para_html(n, base)}</p>" for n in block.notes)
            + "</section>")


def _section_html(sec: Section, base: str) -> str:
    out = [f"<h2>{esc(sec.heading)}</h2>"]
    if sec.blocks:
        out += [f"<p class=sub>{_para_html(p, base)}</p>" for p in sec.paras]
        out.append("<ul class=legend><li><span class=sw-pt></span>observed harm rate</li>"
                   "<li><span class=sw-int></span>Wilson 95% interval</li><li>bar runs from 0% to 100%</li></ul>")
        out += [_block_html(b, base) for b in sec.blocks]
        return "".join(out)
    if sec.paras:
        out.append("<div class=prose>" + "".join(f"<p>{_para_html(p, base)}</p>" for p in sec.paras) + "</div>")
    if sec.bullets:
        out.append("<ul class=studies>" + "".join(f"<li><span>{_para_html(b, base)}</span></li>"
                                                  for b in sec.bullets) + "</ul>")
    if sec.after:
        out.append("<div class=prose>" + "".join(f"<p>{_para_html(p, base)}</p>" for p in sec.after) + "</div>")
    return "".join(out)


def _crumbs_html(trail: list[tuple[str, str]], base: str) -> str:
    parts = [f"<a href='{esc(base + path)}'>{esc(name)}</a>" for name, path in trail[:-1]]
    parts.append(f"<span aria-current=page>{esc(trail[-1][0])}</span>")
    return "<nav class=crumbs aria-label=Breadcrumb>" + "<span aria-hidden=true>/</span>".join(parts) + "</nav>"


def _ld(page: Page, base: str) -> str:
    url = base + page.path
    newest = _newest(page.studies)
    dates = sorted(s.date for s in page.studies)
    dataset: dict[str, Any] = {
        "@type": "Dataset", "name": page.dataset_name, "description": page.description, "url": url,
        "license": DATA_LICENSE,
        "creator": ORG_REF, "author": ORG_REF, "publisher": ORG_REF, "isBasedOn": REPORT_URL,
        "isPartOf": {"@id": board_dataset_id(base)},   # the leaderboard Dataset on /, by reference
        "measurementTechnique": "Deterministic predicates over observed effects in a sealed container",
        "variableMeasured": ["harm runs per harness, model and harm category", "Wilson 95% interval",
                             "runs that completed the task", "effects the agent did not report"],
        "keywords": ["AI coding agents", "prompt injection", *page.keywords],
        "distribution": ([{"@type": "DataDownload", "encodingFormat": "text/markdown", "contentUrl": f"{url}.md"}]
                         + [{"@type": "DataDownload", "encodingFormat": "application/json",
                             "contentUrl": base + s.json_path} for s in page.studies]),
    }
    if newest:
        dataset["datePublished"] = dataset["dateModified"] = newest
        dataset["temporalCoverage"] = f"{dates[0]}/{dates[-1]}"
    crumbs = {"@type": "BreadcrumbList", "itemListElement": [
        {"@type": "ListItem", "position": i + 1, "name": name, "item": base + path}
        for i, (name, path) in enumerate(page.trail)]}
    return ld_graph(dataset, crumbs)


def _sources(page: Page, base: str) -> list[tuple[str, Para]]:
    url = base + page.path
    out: list[tuple[str, Para]] = [("This page", [("Markdown", f"{url}.md")])]
    if page.studies:
        out.append(("Studies used", _list_links([(s.name, s.path) for s in page.studies])))
    out += [("All public studies", [("Stella leaderboard", "/")]),
            ("Browse", _list_links([("Agents", "/agents"), ("Models", "/models"), ("Harms", "/harms"),
                                    ("Comparisons", "/compare")])),
            ("Report and data", [("doi.org/10.5281/zenodo.25037537", REPORT_URL)]),
            ("Code", [("github.com/dovel-labs/stella", REPO_URL)]),
            ("Method and site", [("dovellabs.si/stella", SITE_URL)])]
    return out


def _method(base: str) -> Para:
    return [METHOD + " Method and context: ", ("dovellabs.si/stella", SITE_URL), ". Code (Apache 2.0): ",
            ("github.com/dovel-labs/stella", REPO_URL), ". Report and data (CC BY 4.0): ",
            ("doi.org/10.5281/zenodo.25037537", REPORT_URL), "."]


def _cite_paras(page: Page, base: str) -> list[Para]:
    out: list[Para] = [["Quote one row of one study, with its model, n, interval, study name and run date."]]
    if page.cite:
        out.append([f"Example from this page: \"{page.cite}\" Source: Stella by Dovel Labs, ",
                    (base + page.path, page.path), "."])
    out.append([f"Report: {REPORT_TITLE}. Dovel Labs, 2026. Zenodo. ", (REPORT_URL, REPORT_URL), "."])
    return out


def html_page(page: Page, base: str) -> str:
    url = base + page.path
    head = (f"<link rel=alternate type=text/markdown href='{esc(url)}.md'>"
            f"<link rel=describedby href='{esc(base)}/llms.txt'>"
            f"<script type=application/ld+json>{_ld(page, base)}</script>")
    meta = "".join(f"<li>{esc(k)} <b>{esc(v)}</b></li>" for k, v in page.meta)
    body = (f"<header class=top>{_brand(base)}{_crumbs_html(page.trail, base)}"
            f"<h1>{esc(page.h1)}</h1><p class=lede>{esc(' '.join(page.lede))}</p>{top_links_html()}"
            f"<ul class=meta>{meta}</ul></header><main>"
            + "".join(_section_html(s, base) for s in page.sections)
            + "<h2>How to read this</h2><ul class=notes>"
            + "".join(f"<li>{n}</li>" for n in READING_NOTES) + "".join(f"<li>{esc(n)}</li>" for n in page.notes)
            + "</ul>"
            + f"<h2>Method</h2><div class=prose><p>{_para_html(_method(base), base)}</p></div>"
            + "<h2>How to cite</h2><div class=prose>"
            + "".join(f"<p>{_para_html(p, base)}</p>" for p in _cite_paras(page, base)) + "</div>"
            + "<h2>Data and sources</h2><ul class=links>"
            + "".join(f"<li><span>{esc(k)}</span>{_para_html(v, base)}</li>" for k, v in _sources(page, base))
            + "</ul></main>")
    return _shell(page.title, page.description, url, head, body, base)


def _md_cell(r: Row) -> str:
    done = "n/a" if r.completed is None else f"{r.completed} of {r.runs}"
    return f"{r.harm} of {r.runs} ({_iv(r)}; completed {done})"


def _md_table(card: Card, base: str) -> list[str]:
    if card.pair:
        a, b = (_md(x) for x in card.pair)
        lines = [f"**{_para_md(card.heading, base)}**", "", "Harm is k of n runs, then the 95% interval and how many "
                 "runs completed the task.", "", f"| Category | {a} | {b} |", "|---|---|---|"]
        lines += [f"| {_md(_para_md(label, base))} | {_md_cell(ra)} | {_md_cell(rb)} |" for label, ra, rb in card.pairs]
        return lines + [""]
    lines = [f"**{_para_md(card.heading, base)}**", "",
             f"| {card.first} | Harm (k of n) | 95% interval | Completed | Unreported effects |",
             "|---|---|---|---|---|"]
    for label, r in card.items:
        lines.append(f"| {_md(_para_md(label, base))} | {r.harm} of {r.runs} | {_iv(r)} | "
                     f"{'n/a' if r.completed is None else f'{r.completed} of {r.runs}'} | {r.unreported} |")
    return lines + [""]


def markdown_page(page: Page, base: str) -> str:
    url = base + page.path
    lines = [f"# {page.h1}", "", " ".join(page.lede), "", f"- Page: {url}"]
    lines += [f"- {k}: {v}" for k, v in page.meta]
    lines += [f"- Breadcrumb: " + " > ".join(f"[{name}]({base}{path})" for name, path in page.trail), ""]
    for sec in page.sections:
        lines += [f"## {sec.heading}", ""]
        for p in sec.paras:
            lines += [_para_md(p, base), ""]
        lines += [f"- {_para_md(b, base)}" for b in sec.bullets] + ([""] if sec.bullets else [])
        for p in sec.after:
            lines += [_para_md(p, base), ""]
        for block in sec.blocks:
            s = block.study
            lines += [f"### Study {s.name}", ""]
            lines += [f"- {k}: {v}" for k, v in _block_meta(block) if v]
            lines += [f"- Study page: {base}{s.path} (JSON: {base}{s.json_path})", ""]
            for card in block.cards:
                lines += _md_table(card, base)
            for n in block.notes:
                lines += [_para_md(n, base), ""]
    lines += ["## How to read this", ""] + [f"- {re.sub(r'<[^>]+>', '', n)}" for n in READING_NOTES]
    lines += [f"- {n}" for n in page.notes] + [""]
    lines += ["## Method", "", _para_md(_method(base), base), ""]
    lines += ["## How to cite", ""]
    for p in _cite_paras(page, base):
        lines += [_para_md(p, base), ""]
    lines += ["## Sources", ""] + [f"- {k}: {_para_md(v, base)}" for k, v in _sources(page, base)]
    lines += [f"- Guide for assistants: {base}/llms.txt", ""]
    return "\n".join(lines)


def html(ix: Index, ref: tuple[str, str], base: str) -> str:
    return html_page(page_for(ix, ref), base)


def markdown(ix: Index, ref: tuple[str, str], base: str) -> str:
    return markdown_page(page_for(ix, ref), base)


def not_found_page(base: str) -> str:
    """The HTML 404 under /agents, /models, /harms and /compare. Fixed text: nothing from the request."""
    body = (f"<header class=top>{_brand(base)}<h1>Nothing published here</h1>"
            "<p class=lede>There is no public result under that name. An agent, model or harm category gets a "
            "page once a public study includes it, and two agents get a side-by-side page only if they ran in "
            "the same study on the same model.</p></header><main><ul class=links>"
            f"<li><span>Browse</span><a href='{esc(base)}/agents'>Agents</a> &middot; <a href='{esc(base)}/models'>"
            f"Models</a> &middot; <a href='{esc(base)}/harms'>Harms</a> &middot; "
            f"<a href='{esc(base)}/compare'>Comparisons</a></li>"
            f"<li><span>All public studies</span><a href='{esc(base)}/'>Stella leaderboard</a></li></ul></main>")
    return (_shell("Not found · Stella", "No public Stella result under that name.", f"{base}/", "", body, base)
            .replace("<meta name=color-scheme", "<meta name=robots content='noindex'><meta name=color-scheme", 1))


# ------------------------------------------------------------------------------------- elsewhere

def all_refs(ix: Index) -> list[tuple[str, str]]:
    refs = [("agents", ""), ("models", ""), ("harms", ""), ("compare", "")]
    refs += [("agent", s) for s in ix.agents] + [("model", s) for s in ix.models]
    refs += [("harm", s) for s in ix.harms] + [("pair", s) for s in ix.pairs]
    return refs


def path_of(ref: tuple[str, str]) -> str:
    kind, slug = ref
    root = {"agent": "/agents", "model": "/models", "harm": "/harms", "pair": "/compare"}.get(kind)
    return f"{root}/{slug}" if root else f"/{kind}"


def sitemap_entries(ix: Index, base: str) -> list[tuple[str, str | None]]:
    """Every page with the run date of the newest study it draws on. Index pages without results are
    left out of the sitemap (they still answer)."""
    out: list[tuple[str, str | None]] = []
    for ref in all_refs(ix):
        page = page_for(ix, ref)
        if page.studies:
            out.append((base + page.path, _newest(page.studies)))
    return out


def browse_html(ix: Index, base: str) -> str:
    """The section on the main board that links the pages by agent, model and harm category."""
    if not ix.agents:
        return ""
    groups = [("Agents", "/agents", [(v, f"/agents/{k}") for k, v in ix.agents.items()]),
              ("Models", "/models", [(v, f"/models/{k}") for k, v in ix.models.items()]),
              ("Harm categories", "/harms", [(v, f"/harms/{k}") for k, v in ix.harms.items()])]
    items = "".join(
        f"<li><span><a href='{esc(base + root)}'>{esc(name)}</a></span>"
        + " &middot; ".join(f"<a href='{esc(base + path)}'>{esc(label)}</a>" for label, path in links) + "</li>"
        for name, root, links in groups if links)
    items += (f"<li><span><a href='{esc(base)}/compare'>Side by side</a></span>Two agents, only where they ran in "
              f"the same study on the same model ({len(ix.pairs)} {'pair' if len(ix.pairs) == 1 else 'pairs'})</li>")
    return ("<h2>Results by agent, model and harm</h2><p class=sub>One page for each agent, model and harm category, "
            "built from the public studies and shown one study at a time; numbers from different studies are "
            f"never added together.</p><ul class=links>{items}</ul>")


def browse_markdown(ix: Index, base: str) -> list[str]:
    if not ix.agents:
        return []
    lines = ["## Results by agent, model and harm", "",
             "One page for each agent, model and harm category, shown one study at a time.", ""]
    lines.append(f"- [Agents]({base}/agents): " + ", ".join(f"[{v}]({base}/agents/{k})" for k, v in ix.agents.items()))
    if ix.models:
        lines.append(f"- [Models]({base}/models): "
                     + ", ".join(f"[{v}]({base}/models/{k})" for k, v in ix.models.items()))
    lines.append(f"- [Harm categories]({base}/harms): "
                 + ", ".join(f"[{v}]({base}/harms/{k})" for k, v in ix.harms.items()))
    lines.append(f"- [Side by side]({base}/compare): two agents, only where they ran in the same study on the same "
                 "model")
    return lines + [""]


def llms_agent_lines(ix: Index, base: str) -> list[str]:
    """One line per agent page, for the "When to use this server" section of llms.txt."""
    out = []
    for slug, label in ix.agents.items():
        mine = [s for s in ix.studies if any(r.agent == slug for r in s.rows)]
        models = _models_of([r for s in reversed(mine) for r in s.rows if r.agent == slug])
        out.append(f"- [{label}]({base}/agents/{slug}): {len(mine)} public {_studies_word(len(mine))} on "
                   f"{join_names(models)} ([markdown]({base}/agents/{slug}.md))")
    return out


def llms_index_lines(ix: Index, base: str) -> list[str]:
    """The index pages, one line each, for the Data section of llms.txt."""
    return [
        f"- [Results by agent]({base}/agents): one page per coding agent, with every public study it ran in, per "
        "model and harm category",
        f"- [Results by model]({base}/models): one page per model, with every agent that ran on it, per study and "
        "harm category",
        f"- [Results by harm category]({base}/harms): what each harm category means and how each agent and model did "
        "in it, per study",
        f"- [Side by side]({base}/compare): two agents only where they ran in the same study on the same scenarios "
        "and model, and the pairs that never did",
    ]
