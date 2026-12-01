"""Build the mcp-secure-db stakeholder report (PDF).

Usage:  python scripts/build-stakeholder-report.py
Output: docs/stakeholder-report/mcp-secure-db-stakeholder-report.pdf

Every number about this project comes from docs/CLAIMS.md (claim IDs are
shown next to them). Competitor statements come from public sources listed
in the "Sources" appendix, as of December 2026.
"""

from __future__ import annotations

import os
from pathlib import Path

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (
    BaseDocTemplate,
    CondPageBreak,
    Frame,
    KeepTogether,
    NextPageTemplate,
    PageBreak,
    PageTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "docs" / "stakeholder-report"
OUT_FILE = OUT_DIR / "mcp-secure-db-stakeholder-report.pdf"
REPORT_DATE = "December 2026"
VERSION_NOTE = "Status: v1.0.0 released (Phases 1 and 2 complete); Phase 3 next"

# ---------------------------------------------------------------- fonts
FONT, FONT_B, FONT_I = "Helvetica", "Helvetica-Bold", "Helvetica-Oblique"
_win = Path(os.environ.get("WINDIR", "C:/Windows")) / "Fonts"
_cands = [
    ("Body", ["segoeui.ttf", "DejaVuSans.ttf"]),
    ("BodyB", ["segoeuib.ttf", "DejaVuSans-Bold.ttf"]),
    ("BodyI", ["segoeuii.ttf", "DejaVuSans-Oblique.ttf"]),
]
_found = {}
for name, files in _cands:
    for f in files:
        for base in (_win, Path("/usr/share/fonts/truetype/dejavu")):
            p = base / f
            if p.exists():
                pdfmetrics.registerFont(TTFont(name, str(p)))
                _found[name] = True
                break
        if name in _found:
            break
if len(_found) == 3:
    FONT, FONT_B, FONT_I = "Body", "BodyB", "BodyI"
    pdfmetrics.registerFontFamily("Body", normal="Body", bold="BodyB", italic="BodyI", boldItalic="BodyB")

# ---------------------------------------------------------------- palette
INK = colors.HexColor("#1B2333")
MUTED = colors.HexColor("#5B6475")
ACCENT = colors.HexColor("#2457C5")
ACCENT_SOFT = colors.HexColor("#E8EEFB")
TEAL = colors.HexColor("#0F7B6C")
TEAL_SOFT = colors.HexColor("#E3F4F1")
AMBER = colors.HexColor("#A86400")
AMBER_SOFT = colors.HexColor("#FDF1DE")
RED = colors.HexColor("#B42318")
RED_SOFT = colors.HexColor("#FDE8E7")
GRID = colors.HexColor("#D5DAE3")
ROW_ALT = colors.HexColor("#F6F8FB")
NAVY = colors.HexColor("#14213D")

# ---------------------------------------------------------------- styles
def S(name, **kw):
    if "parent" in kw:  # inherit everything from the parent; only override what is passed
        return ParagraphStyle(name, **kw)
    base = dict(fontName=FONT, fontSize=10, leading=14.2, textColor=INK, spaceAfter=5)
    base.update(kw)
    return ParagraphStyle(name, **base)

body = S("body")
body_j = S("bodyj")
small = S("small", fontSize=8.4, leading=11.2, textColor=MUTED)
tiny = S("tiny", fontSize=7.6, leading=9.8, textColor=MUTED)
cell = S("cell", fontSize=8.3, leading=10.6, spaceAfter=0)
cell_b = S("cellb", parent=cell, fontName=FONT_B)
cell_h = S("cellh", fontSize=8.3, leading=10.6, spaceAfter=0, fontName=FONT_B, textColor=colors.white)
cell_c = S("cellc", parent=cell, alignment=TA_CENTER)
h1 = S("h1", fontName=FONT_B, fontSize=19, leading=24, textColor=NAVY, spaceBefore=4, spaceAfter=10)
h2 = S("h2", fontName=FONT_B, fontSize=13, leading=17, textColor=ACCENT, spaceBefore=10, spaceAfter=5)
h3 = S("h3", fontName=FONT_B, fontSize=10.5, leading=14, textColor=INK, spaceBefore=6, spaceAfter=3)
bullet = S("bullet", leftIndent=13, bulletIndent=2, spaceAfter=3)
lead = S("lead", fontSize=11.2, leading=16, textColor=INK, spaceAfter=8)
callout_t = S("callout", fontSize=9.6, leading=13.4, spaceAfter=0)


class Doc(BaseDocTemplate):
    def __init__(self, filename, **kw):
        super().__init__(filename, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm,
                         topMargin=22 * mm, bottomMargin=20 * mm,
                         title="mcp-secure-db: Stakeholder Report",
                         author="Hamza Ali", subject="Product overview, comparison and roadmap", **kw)
        w, h = A4
        frame = Frame(self.leftMargin, self.bottomMargin, w - self.leftMargin - self.rightMargin,
                      h - self.topMargin - self.bottomMargin, id="f")
        cover = Frame(0, 0, w, h, leftPadding=0, rightPadding=0, topPadding=0, bottomPadding=0, id="c")
        self.addPageTemplates([
            PageTemplate(id="cover", frames=[cover], onPage=draw_cover),
            PageTemplate(id="body", frames=[frame], onPage=draw_page),
        ])

    def afterFlowable(self, flowable):
        if isinstance(flowable, Paragraph) and flowable.style.name in ("h1", "h2"):
            level = 0 if flowable.style.name == "h1" else 1
            text = flowable.getPlainText()
            key = f"sec-{id(flowable)}"
            self.canv.bookmarkPage(key)
            self.canv.addOutlineEntry(text, key, level=level, closed=level > 0)
            self.notify("TOCEntry", (level, text, self.page, key))


def draw_cover(canv, doc):
    w, h = A4
    canv.saveState()
    canv.setFillColor(NAVY)
    canv.rect(0, 0, w, h, stroke=0, fill=1)
    canv.setFillColor(ACCENT)
    canv.rect(0, h * 0.36, w, 5, stroke=0, fill=1)
    # layered shield motif
    cx, cy = w - 62 * mm, h - 78 * mm
    for i, col in enumerate(["#22345E", "#2B437A", "#335296", "#3C62B3", "#4A73CC", "#5C86DD"]):
        r = 44 * mm - i * 6.2 * mm
        canv.setFillColor(colors.HexColor(col))
        canv.roundRect(cx - r, cy - r, 2 * r, 2 * r, 9 * mm - i, stroke=0, fill=1)
    canv.setFillColor(colors.white)
    canv.setFont(FONT_B, 11)
    canv.drawCentredString(cx, cy - 4, "6 layers")
    canv.setFont(FONT_B, 34)
    canv.drawString(20 * mm, h * 0.52, "mcp-secure-db")
    canv.setFont(FONT, 15)
    canv.setFillColor(colors.HexColor("#C9D6F2"))
    canv.drawString(20 * mm, h * 0.52 - 26, "A security gateway for AI agents that query company data")
    canv.setFont(FONT_B, 12)
    canv.setFillColor(colors.white)
    canv.drawString(20 * mm, h * 0.36 - 30, "Stakeholder report and guide")
    canv.setFont(FONT, 10.5)
    canv.setFillColor(colors.HexColor("#C9D6F2"))
    lines = [
        "What it does today  |  What problem it solves  |  How it compares",
        "Where it is stronger, where it is not yet  |  Roadmap",
        "",
        f"{REPORT_DATE}   |   {VERSION_NOTE}",
        "Author: Hamza Ali   |   github.com/hamza1713/mcp-secure-db   |   MIT licence",
    ]
    y = h * 0.36 - 50
    for ln in lines:
        canv.drawString(20 * mm, y, ln)
        y -= 15
    canv.setFont(FONT, 8)
    canv.setFillColor(colors.HexColor("#8EA2CC"))
    canv.drawString(20 * mm, 16 * mm, "Numbers in this report are tagged with claim IDs (for example CLAIM-078) from the project's evidence ledger, docs/CLAIMS.md.")
    canv.restoreState()


def draw_page(canv, doc):
    w, h = A4
    canv.saveState()
    canv.setStrokeColor(GRID)
    canv.setLineWidth(0.6)
    canv.line(20 * mm, h - 14 * mm, w - 20 * mm, h - 14 * mm)
    canv.setFont(FONT_B, 8)
    canv.setFillColor(ACCENT)
    canv.drawString(20 * mm, h - 12 * mm, "mcp-secure-db")
    canv.setFont(FONT, 8)
    canv.setFillColor(MUTED)
    canv.drawRightString(w - 20 * mm, h - 12 * mm, f"Stakeholder report  |  {REPORT_DATE}")
    canv.line(20 * mm, 13 * mm, w - 20 * mm, 13 * mm)
    canv.drawString(20 * mm, 9 * mm, "Evidence-backed: numbers carry claim IDs from docs/CLAIMS.md")
    canv.drawRightString(w - 20 * mm, 9 * mm, f"Page {doc.page}")
    canv.restoreState()


# ---------------------------------------------------------------- helpers
def P(text, style=body):
    return Paragraph(text, style)


def bullets(items, style=bullet):
    return [Paragraph(t, style, bulletText="\u2022") for t in items]


def claim(*ids):
    return '<font color="#5B6475" size="7.4">[' + ", ".join(f"CLAIM-{i}" for i in ids) + "]</font>"


def callout(text, fill=ACCENT_SOFT, edge=ACCENT, title=None):
    content = []
    if title:
        content.append(Paragraph(f"<b>{title}</b>", S("ct", parent=callout_t, textColor=edge, spaceAfter=3)))
    content.append(Paragraph(text, callout_t))
    t = Table([[content]], colWidths=[170 * mm])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), fill),
        ("LINEBEFORE", (0, 0), (0, -1), 3, edge),
        ("LEFTPADDING", (0, 0), (-1, -1), 10),
        ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ("TOPPADDING", (0, 0), (-1, -1), 7),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    return KeepTogether([t, Spacer(1, 8)])


def table(rows, widths, header=True, zebra=True, extra=None, font_style=cell, bold_first=False):
    data = []
    for r_i, row in enumerate(rows):
        out = []
        for c in row:
            if isinstance(c, str):
                st = cell_h if (header and r_i == 0) else (cell_b if (bold_first and len(out) == 0) else font_style)
                out.append(Paragraph(c, st))
            else:
                out.append(c)
        data.append(out)
    t = Table(data, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style.append(("BACKGROUND", (0, 0), (-1, 0), NAVY))
    if zebra:
        for i in range(1 if header else 0, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ROW_ALT))
    if extra:
        style.extend(extra)
    t.setStyle(TableStyle(style))
    return t


# ---------------------------------------------------------------- diagrams
def layer_diagram():
    W, H = 170 * mm, 92 * mm
    d = Drawing(W, H)
    layers = [
        ("1  Role check", "Who is calling? Default deny. Tools hidden by role."),
        ("2  SQL validator", "Parses SQL; only listed tables, columns, functions pass."),
        ("3  Engine hardening", "Read-only engine, no extensions, column-level authorizer."),
        ("4  Worker sandbox", "Each query in an isolated worker, killed at a hard deadline."),
        ("5  Result check", "Scans rows for PII and secrets; marks data as untrusted."),
        ("6  Budgets + audit", "Per-caller query/row budgets; tamper-evident audit log."),
    ]
    shades = ["#DCE6FA", "#CFDCF8", "#C1D2F5", "#B3C7F2", "#A5BDEF", "#97B2EC"]
    top = H - 6
    row_h = 12.6 * mm
    x0 = 30 * mm
    for i, (name, desc) in enumerate(layers):
        y = top - (i + 1) * row_h
        d.add(Rect(x0, y + 2, W - x0 - 2, row_h - 4, rx=5, ry=5,
                   fillColor=colors.HexColor(shades[i]), strokeColor=None))
        d.add(String(x0 + 8, y + row_h / 2 + 1, name, fontName=FONT_B, fontSize=9.6, fillColor=NAVY))
        d.add(String(x0 + 44 * mm, y + row_h / 2 + 1, desc, fontName=FONT, fontSize=8.2, fillColor=INK))
        d.add(String(W - 6, y + row_h / 2 + 1, "deny + log", fontName=FONT, fontSize=7,
                     fillColor=RED, textAnchor="end"))
    # agent box and arrow
    d.add(Rect(0, top - row_h * 1 + 2, 24 * mm, row_h - 4, rx=4, ry=4, fillColor=NAVY, strokeColor=None))
    d.add(String(12 * mm, top - row_h / 2 - 1, "AI agent", fontName=FONT_B, fontSize=8.6,
                 fillColor=colors.white, textAnchor="middle"))
    d.add(Rect(0, top - row_h * 6 + 2, 24 * mm, row_h - 4, rx=4, ry=4, fillColor=TEAL, strokeColor=None))
    d.add(String(12 * mm, top - row_h * 5.5 - 1, "Database", fontName=FONT_B, fontSize=8.6,
                 fillColor=colors.white, textAnchor="middle"))
    ax = 27 * mm
    d.add(Line(ax, top - row_h / 2, ax, top - row_h * 5.5, strokeColor=ACCENT, strokeWidth=1.6))
    d.add(Polygon([ax - 3, top - row_h * 5.5 + 6, ax + 3, top - row_h * 5.5 + 6, ax, top - row_h * 5.5],
                  fillColor=ACCENT, strokeColor=None))
    return d


def problem_diagram():
    W, H = 170 * mm, 40 * mm
    d = Drawing(W, H)
    boxes = [
        ("Private data", "the agent can read it", ACCENT_SOFT, ACCENT),
        ("Untrusted text", "users, documents, DB rows", AMBER_SOFT, AMBER),
        ("A way out", "replies, links, other tools", RED_SOFT, RED),
    ]
    bw = 50 * mm
    gap = (W - 3 * bw) / 2
    for i, (t, s, fill, edge) in enumerate(boxes):
        x = i * (bw + gap)
        d.add(Rect(x, 8, bw, H - 16, rx=6, ry=6, fillColor=fill, strokeColor=edge, strokeWidth=1))
        d.add(String(x + bw / 2, H / 2 + 2, t, fontName=FONT_B, fontSize=10.5, fillColor=edge, textAnchor="middle"))
        d.add(String(x + bw / 2, H / 2 - 11, s, fontName=FONT, fontSize=8.2, fillColor=INK, textAnchor="middle"))
        if i < 2:
            d.add(String(x + bw + gap / 2, H / 2 - 3, "+", fontName=FONT_B, fontSize=16, fillColor=MUTED, textAnchor="middle"))
    return d


def roadmap_diagram():
    W, H = 170 * mm, 46 * mm
    d = Drawing(W, H)
    phases = [
        ("Phase 1", "Deploy at scale", "Done", TEAL, "Redis limits, OpenTelemetry,\ncustom roles, SSO test,\nload tests, releases"),
        ("Phase 2", "Buyer features", "Done: v1.0.0", TEAL, "User + agent identity,\napprovals, masking,\ngroup size, injection scan"),
        ("Phase 3", "Market expansion", "Next: 8-12 weeks", ACCENT, "Snowflake, BigQuery,\nDatabricks; semantic layers;\ncost budgets"),
        ("Phase 4", "Product", "After Phase 3", colors.HexColor("#8A3B78"), "Admin console, policy as\ncode, audit evidence,\ncontrol-plane split"),
    ]
    bw = (W - 3 * 4 * mm) / 4
    for i, (p, name, when, col, desc) in enumerate(phases):
        x = i * (bw + 4 * mm)
        d.add(Rect(x, H - 20 * mm, bw, 18 * mm, rx=5, ry=5, fillColor=col, strokeColor=None))
        d.add(String(x + 6, H - 8 * mm, p, fontName=FONT_B, fontSize=11, fillColor=colors.white))
        d.add(String(x + 6, H - 13 * mm, name, fontName=FONT, fontSize=8.6, fillColor=colors.white))
        d.add(String(x + 6, H - 17.5 * mm, when, fontName=FONT_B, fontSize=7.6, fillColor=colors.HexColor("#E6ECFA")))
        d.add(Rect(x, 2, bw, H - 24 * mm, rx=5, ry=5, fillColor=ROW_ALT, strokeColor=GRID, strokeWidth=0.6))
        for j, ln in enumerate(desc.split("\n")):
            d.add(String(x + 6, H - 28 * mm - j * 11, ln, fontName=FONT, fontSize=8, fillColor=INK))
    return d


# ---------------------------------------------------------------- content
def build():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    doc = Doc(str(OUT_FILE))
    st = []

    # cover
    st.append(NextPageTemplate("body"))
    st.append(PageBreak())

    # contents
    st.append(P("Contents", S("toch", parent=h1)))
    toc = TableOfContents()
    toc.levelStyles = [
        S("toc0", fontName=FONT_B, fontSize=10.5, leading=14.2, leftIndent=0, textColor=NAVY),
        S("toc1", fontSize=9.2, leading=11.6, leftIndent=14, textColor=INK),
    ]
    toc.dotsMinLevel = 0
    st.append(callout(
        "Plain-language sections come first in each chapter. Technical detail is marked "
        "<b>For technical readers</b>. Every number about this project is followed by a claim ID "
        "that points to a test, benchmark or file in the public evidence ledger "
        "(<font face='Courier'>docs/CLAIMS.md</font>). Statements about other products come from "
        "their public documentation and security reports, listed in Appendix B.",
        title="How to read this report"))
    st.append(toc)
    st.append(PageBreak())

    # 1 executive summary
    st.append(P("1. Executive summary", h1))
    st.append(P(
        "Companies want AI assistants such as Claude, ChatGPT, Gemini or Cursor to answer questions "
        "from company data. The Model Context Protocol (MCP) makes that easy: the assistant calls a "
        "\"database tool\" and runs SQL. The risk is that the assistant is an <b>untrusted caller "
        "steered by text</b>. A malicious instruction hidden in a document, a chat message, or even a "
        "database row can make it read data it should not, or try to change or destroy data.", lead))
    st.append(P(
        "<b>mcp-secure-db</b> is an open-source gateway that sits between the AI assistant and the "
        "database. Every query must pass six independent safety checks, enforced in code rather than "
        "in prompts. If any check fails, the query is refused and the attempt is recorded in a "
        "tamper-evident audit log."))
    st.append(P("Key facts at a glance", h2))
    kf = [
        ["Area", "Today"],
        ["What it is", "An MCP server and policy gateway for read-only analytical SQL on SQLite and PostgreSQL. MIT licence."],
        ["Main promise", "A confused or prompt-injected agent cannot write, cannot read columns or tables its role forbids, and cannot run away with the database."],
        ["How", "Six layers: role check, SQL syntax-tree validator, hardened engine, sandboxed worker with hard deadline, result scanning, budgets and audit. No AI model in the safety path " + claim("003") + "."],
        ["Evidence", "547 automated tests across 35 files " + claim("048") + "; 32-vector bypass corpus; 300-query fuzzer; differential testing against the real database; 32-case self red-team " + claim("039", "041", "042") + "."],
        ["Scale", "Two replicas sustained 200 requests/second with zero failures and zero wrong security decisions on one laptop " + claim("078") + "."],
        ["Enterprise basics", "Custom roles, single sign-on (Keycloak tested in CI; Okta, Entra ID, Auth0 guides), tenant isolation with PostgreSQL row-level security, OpenTelemetry export, shared Redis limits, Docker, Helm and npm releases " + claim("069", "077", "067", "075", "073") + "."],
        ["AI-agent controls", "Agents are identities separate from the people they act for; sensitive queries can wait for human approval; PII can be masked instead of blocked; aggregates can require a minimum group size; returned data is scanned for planted instructions " + claim("081", "086", "090", "091", "092") + "."],
        ["Status", "Version 1.0.0 is released (GitHub, npm, container image, Helm chart). Phase 1 (\"deployable at scale\") and Phase 2 (\"features buyers ask for\") are complete. Phase 3 (\"market expansion\") is next."],
    ]
    st.append(table(kf, [32 * mm, 138 * mm], bold_first=True))
    st.append(Spacer(1, 8))
    st.append(P("Why it matters", h2))
    st.extend(bullets([
        "<b>Other MCP database servers have already been broken.</b> Anthropic's original reference "
        "PostgreSQL server was archived after a single crafted query bypassed its read-only protection, "
        "and AWS patched a similar bypass in its own server in 2026 (Appendix B).",
        "<b>mcp-secure-db is built around defence in depth.</b> Each layer can refuse a query on its "
        "own, so one bug does not open the database.",
        "<b>Its claims are checked.</b> A claims linter fails the build if any number or claim in the "
        "documentation lacks evidence " + claim("037") + ".",
    ]))
    st.append(P("What we recommend next", h2))
    st.extend(bullets([
        "Start Phase 3: warehouses (Snowflake first), semantic layers, curated context and cost budgets (Section 7).",
        "Pilot one database with the Phase 2 controls on (Section 9), finish the Claude injection evaluation " + claim("094") + ", and get an independent security review before production use with sensitive data.",
    ]))
    st.append(PageBreak())

    # 2 problem
    st.append(P("2. The problem: AI agents that touch company data", h1))
    st.append(P(
        "AI assistants no longer just answer questions. Through MCP they call tools, and one of the "
        "first tools every team asks for is \"let the assistant query our database\". That is where "
        "things break, because the assistant follows text, and text can come from anyone."))
    st.append(P("The lethal trifecta", h2))
    st.append(P(
        "Security researchers describe a dangerous combination: an agent that can read private data, "
        "is exposed to untrusted text, and has a way to send information out. A database tool often "
        "provides all three at once."))
    st.append(problem_diagram())
    st.append(Spacer(1, 6))
    st.append(P("What can go wrong", h2))
    risks = [
        ["Risk", "Example", "Business impact"],
        ["Data destruction", "A hidden instruction makes the agent run <i>DROP TABLE</i> or <i>DELETE</i>.", "Outage, data loss, recovery cost."],
        ["Data leak", "The agent reads salaries, emails, API keys or another customer's rows.", "Privacy incident, regulatory exposure, lost trust."],
        ["Runaway queries", "A huge join or recursive query blocks the database.", "Slow or unavailable service for real users."],
        ["Bulk scraping", "Many small, valid queries copy a whole table.", "Silent data exfiltration."],
        ["No accountability", "Nobody can show which user, which agent and which query touched the data.", "Failed audits, slow incident response."],
    ]
    st.append(table(risks, [32 * mm, 80 * mm, 58 * mm], bold_first=True))
    st.append(P("Why common shortcuts fail", h2))
    sc = [
        ["Common approach", "Why it is not enough"],
        ["A system prompt saying \"only run SELECT\"", "Advisory only. One successful prompt injection ignores it."],
        ["An AI model that reviews every query", "Adds cost and delay to every call, and the reviewing model can be tricked too."],
        ["Blocklists for words like DROP or DELETE", "Miss aliases, comments, nested queries and functions that write. This is how real servers were bypassed."],
        ["Only database permissions", "Strong but coarse: hard to express per-agent, per-column and per-tenant rules, and easy to misconfigure."],
        ["A single validation layer", "Fails open the moment the checker and the database disagree."],
    ]
    st.append(table(sc, [62 * mm, 108 * mm]))
    st.append(Spacer(1, 6))
    st.append(callout(
        "Security must be enforced in code, outside the AI model, by several independent layers, "
        "with a record of every decision. That is the design of mcp-secure-db.",
        fill=TEAL_SOFT, edge=TEAL, title="The principle"))
    st.append(PageBreak())

    # 3 what it does
    st.append(P("3. What mcp-secure-db does today", h1))
    st.append(P(
        "mcp-secure-db runs as a server that AI clients connect to over MCP (HTTP or local stdio). "
        "It exposes a small set of tools: list tables, describe a table, check a query, run a query, "
        "pre-approved query templates, and (for authorised roles) read the audit log. Behind every "
        "tool, a query reaches the database only if <b>every</b> layer accepts it."))
    st.append(P("The six safety layers", h2))
    st.append(layer_diagram())
    st.append(Spacer(1, 4))
    layers_t = [
        ["Layer", "What it stops", "Evidence"],
        ["1. Role check", "Unauthenticated callers; tools above the caller's role. Unknown callers see almost nothing.", claim("015", "017")],
        ["2. SQL validator", "Writes, stacked statements, comment tricks, unknown functions, unbounded joins. Parses the SQL into a syntax tree (PostgreSQL uses the official parser) and allows only known-safe shapes.", claim("004", "005", "018", "057")],
        ["3. Engine hardening", "Parser bypasses and writes through engine features. SQLite runs query-only with extensions off; PostgreSQL runs in read-only transactions under a least-privilege role.", claim("026", "043")],
        ["4. Worker sandbox", "Runaway recursion and blocking. Each SQLite query runs in a worker that is killed at a hard deadline; PostgreSQL uses statement timeouts.", claim("025", "043")],
        ["5. Result check", "PII and secrets leaking through aliases, expressions or wildcards. Results are tagged as untrusted data so the model is told not to follow instructions in them.", claim("020", "046")],
        ["6. Budgets and audit", "Bulk scraping through many small queries; unrecorded actions. Per-caller query and row budgets; hash-chained audit log.", claim("044", "060")],
    ]
    st.append(table(layers_t, [30 * mm, 112 * mm, 28 * mm]))
    st.append(CondPageBreak(60 * mm))
    st.append(P("Capabilities in plain language", h2))
    caps = [
        ["Capability", "What it means for you"],
        ["Read-only, three times over", "The validator, the database authorizer and the engine's read-only mode each block writes on their own " + claim("006", "026") + "."],
        ["Roles, including your own", "Define roles such as <i>billing_analyst</i> in a policy file: which tables, views and PII each can reach, plus rate limits. Up to 32 roles " + claim("069") + "."],
        ["PII protection", "Sensitive columns are declared or auto-detected and blocked in the query, in the engine and in the results. Whether a role sees PII is a policy setting, never a role name " + claim("020", "065") + "."],
        ["Masking instead of blocking", "Opt-in per role or agent: a sensitive column comes back as <i>a***@acme.com</i>, <i>****1234</i> or a stable per-tenant token, and may only be selected, never filtered, joined or sorted on " + claim("090") + "."],
        ["Agents as separate identities", "An AI agent acting for a person is identified from the verified sign-in token and gets only the overlap of that person's rights and its own policy entry. Unknown agents are refused; each agent has its own budget on top of the person's " + claim("081", "082", "083") + "."],
        ["Human approval", "Policy rules can hold a sensitive query until the user, after a fresh sign-in, or a second person approves it. Each approval covers one exact query. A time-limited, audited break-glass exists for emergencies " + claim("086", "087", "088") + "."],
        ["Minimum group size", "Aggregate-only roles see totals only, and groups covering fewer than a set number of people are withheld " + claim("091") + "."],
        ["Planted-instruction scanning", "Every result is scanned for text aimed at the AI (flag, redact or block) and wrapped in random per-response markers " + claim("092") + "."],
        ["Multi-tenant isolation", "Each customer's agent sees only that customer's rows, using the verified tenant from the login token and PostgreSQL row-level security. Applies to admins too unless explicitly allowed " + claim("062", "067") + "."],
        ["Templates-only mode", "Lock agents to pre-approved, parameterised queries; ad-hoc SQL can be turned off entirely " + claim("058") + "."],
        ["Bring your own database", "A declarative policy file introspects your SQLite or PostgreSQL schema; tables are denied by default " + claim("056") + "."],
        ["Tamper-evident audit", "Every decision is written to a hash-chained log (optionally keyed). A command verifies the chain, including rotated files " + claim("060", "068") + "."],
        ["Observability", "Prometheus metrics, OpenTelemetry traces for every tool call, and audit export to tools such as Datadog, Splunk or Grafana " + claim("061", "075", "076") + "."],
        ["Runs as several copies", "Rate limits shared through Redis across replicas; if Redis fails, queries are blocked rather than allowed " + claim("073", "074") + "."],
        ["Single sign-on", "OAuth / OpenID Connect tokens verified against your identity provider. Keycloak is tested live in CI; setup guides for Okta, Entra ID and Auth0 " + claim("077") + "."],
        ["Safe operations", "Health and readiness probes, graceful shutdown that finishes in-flight queries " + claim("059", "072") + "."],
        ["Easy to deploy", "Docker image (non-root), Helm chart for Kubernetes, npm package; automated versioned releases " + claim("011") + "."],
    ]
    st.append(table(caps, [42 * mm, 128 * mm], bold_first=True))
    st.append(CondPageBreak(70 * mm))
    st.append(P("For technical readers: what an agent receives", h3))
    st.append(P(
        "Every result is marked as untrusted data, and its rows sit between random markers that are "
        "new for each response, so stored text cannot fake the end of the data " + claim("046", "092") + ":"))
    code = ('{ "untrustedData": true,\n'
            '  "untrustedDataNotice": "... Rows are enclosed between &lt;&lt;untrusted-data-9f3c...&gt;&gt; and ...",\n'
            '  "dataBoundaryBegin": "&lt;&lt;untrusted-data-9f3c...&gt;&gt;",\n'
            '  "rows": [ { "id": 1, "plan": "pro" } ],\n'
            '  "dataBoundaryEnd": "&lt;&lt;end-untrusted-data-9f3c...&gt;&gt;" }')
    st.append(Table([[Paragraph(code.replace("\n", "<br/>"), S("code", fontName="Courier", fontSize=8, leading=10.5, spaceAfter=0))]],
                    colWidths=[170 * mm], style=[("BACKGROUND", (0, 0), (-1, -1), ROW_ALT),
                                                ("BOX", (0, 0), (-1, -1), 0.5, GRID),
                                                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                                                ("TOPPADDING", (0, 0), (-1, -1), 6),
                                                ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
    st.append(Spacer(1, 6))
    st.append(P("Supported today", h3))
    st.extend(bullets([
        "<b>Databases:</b> SQLite (built in) and PostgreSQL (connection pool, read-only transactions, least-privilege roles, row-level security) " + claim("043", "050") + ".",
        "<b>Clients:</b> any MCP client, including Claude Desktop, Cursor and the MCP Inspector, over HTTP or stdio " + claim("059") + ".",
        "<b>Identity:</b> OAuth/OIDC tokens, hashed API keys, or a fixed local role for desktop use " + claim("013", "053") + ".",
    ]))
    st.append(CondPageBreak(150 * mm))

    # 4 evidence
    st.append(P("4. Evidence: how we know it works", h1))
    st.append(P(
        "A security product is only as good as the proof behind it. mcp-secure-db keeps a public "
        "<b>claims ledger</b>: every statement in the documentation points to a test, benchmark or "
        "file, and an automated linter fails the build when a claim has no evidence, when wording "
        "overstates (for example \"guarantees\" or \"compliant\"), or when numbers are untagged " + claim("037") + "."))
    st.append(P("Test and attack evidence", h2))
    ev = [
        ["Evidence", "Result", "Claim"],
        ["Automated test suite", "547 tests across 35 files (one POSIX-only test skipped on Windows), run on every change.", claim("048")],
        ["Bypass corpus", "32 categorised attack vectors (comment tricks, Unicode, quoting, functions, CTE mutations, unbounded joins), all refused.", claim("039")],
        ["Differential testing", "80+ queries run through both the validator and the real database; zero disagreements on safety, zero data changes.", claim("040")],
        ["Fuzzing", "300 generated and mutated queries; every query the validator allows runs safely under policy.", claim("041")],
        ["Self red-team", "32 adversarial cases against all layers; all fail closed.", claim("042")],
        ["Live integration in CI", "Real PostgreSQL (roles and row-level security), Redis (shared limits and shared single-use approvals across replicas) and Keycloak (real tokens, wrong audience, expired, tampered, and agent token exchange).", claim("067", "073", "077", "085", "089")],
        ["Prompt-injection evaluation", "Scanner: 8 of 12 planted attacks detected, 1 of 3 harmless samples flagged. Live run with one Gemini model: no attack succeeded with or without the scanner, so no effect could be measured yet. Claude run pending.", claim("093", "094")],
        ["Validator speed", "Median 0.334 ms to check a simple query; no AI calls in the safety path.", claim("022", "003")],
    ]
    st.append(table(ev, [34 * mm, 100 * mm, 36 * mm], bold_first=True))
    st.append(CondPageBreak(75 * mm))
    st.append(P("Load test results", h2))
    st.append(P(
        "Two gateway replicas behind a load balancer, sharing PostgreSQL 17 and Redis 7, all on one "
        "laptop (Intel Core i5-5300U, Docker VM with 4 virtual CPUs). These numbers describe that "
        "hardware only " + claim("078") + "."))
    lt = [
        ["Workload", "Target", "Achieved", "Median", "95th pct.", "Failures", "Wrong decisions"],
        ["Templates", "100/s", "99.8/s", "9.9 ms", "132.6 ms", "0", "0"],
        ["Ad-hoc SQL", "100/s", "99.5/s", "9.7 ms", "137.0 ms", "0", "0"],
        ["Must-refuse attacks", "100/s", "99.5/s", "5.5 ms", "41.9 ms", "0", "0"],
        ["Mixed", "100/s", "99.3/s", "9.0 ms", "111.8 ms", "0", "0"],
        ["Mixed", "200/s", "197.0/s", "47.8 ms", "428.8 ms", "0", "0"],
    ]
    st.append(table(lt, [36 * mm, 18 * mm, 21 * mm, 21 * mm, 23 * mm, 20 * mm, 31 * mm], font_style=cell_c,
                    extra=[("ALIGN", (0, 0), (-1, -1), "CENTER")]))
    st.append(Spacer(1, 6))
    st.extend(bullets([
        "Refusing an attack is the fastest path (median 5.5 ms): unsafe SQL is rejected before it reaches the database " + claim("078") + ".",
        "Past about 225 requests/second this laptop saturates; the extra errors were legitimate queries that could not get a database connection, never an unsafe query allowed, and each is audited " + claim("078", "079") + ". Capacity grows by adding replicas.",
    ]))
    st.append(P("Mapping to the OWASP MCP Top 10", h2))
    st.append(P(
        "Against the OWASP MCP Top 10 (2025, beta), the project addresses privilege escalation "
        "(MCP02), command injection (MCP05), authentication and authorisation (MCP07) and audit and "
        "telemetry (MCP08). It partly addresses secrets (MCP01), tool poisoning (MCP03), supply chain "
        "(MCP04), contextual prompt injection (MCP06) and over-sharing (MCP10). Shadow servers (MCP09) "
        "are out of scope " + claim("047") + "."))
    st.append(PageBreak())

    # 5 comparison
    st.append(P("5. How it compares with existing MCP database servers", h1))
    st.append(P(
        "Many MCP servers connect AI agents to databases. Most are built for <b>convenience</b>: give "
        "a developer's assistant quick access to a database. A smaller group is built for "
        "<b>governance</b> inside one vendor's cloud. mcp-secure-db is built as a <b>vendor-neutral "
        "security gateway</b> for agents that query business data."))
    st.append(callout(
        "Based on each product's public documentation and security reports as of December 2026 "
        "(Appendix B). \"Database\" means the product relies on database permissions for that control. "
        "\"Not documented\" means we found no such feature in the sources reviewed; it may exist. "
        "Products change quickly, so check current docs before deciding.",
        fill=AMBER_SOFT, edge=AMBER, title="Fair-comparison note"))

    YES, PART, NO, DB, ND = "Yes", "Partial", "No", "Database", "Not documented"
    tone = {YES: (TEAL_SOFT, TEAL), PART: (AMBER_SOFT, AMBER), NO: (RED_SOFT, RED), DB: (ACCENT_SOFT, ACCENT), ND: (colors.white, MUTED)}
    cols = ["Product", "Read-only enforced by", "SQL parsed and allow-listed", "Per-role tables and columns", "PII controls", "Tenant isolation", "Audit trail", "Budgets"]
    rows = [
        ["mcp-secure-db", "3 independent layers", YES, YES, "Yes (block or mask)", YES, "Yes (chained)", YES],
        ["Anthropic reference Postgres server (archived)", "Read-only transaction (bypassed)", NO, NO, NO, NO, NO, NO],
        ["Bytebase DBHub", "Keyword check, opt-in per tool", PART, NO, NO, NO, NO, "Row cap"],
        ["Postgres MCP Pro (Crystal DBA)", "Read-only transactions (restricted mode)", PART, ND, ND, ND, ND, "Time limit"],
        ["AWS Labs Postgres MCP", "Keyword denylist + DB role", NO, DB, DB, DB, ND, ND],
        ["Google MCP Toolbox for Databases", "Predefined tools + DB user", "N/A (fixed SQL)", PART, DB, PART, "OTel traces", ND],
        ["Supabase MCP", "Read-only Postgres user (option)", NO, DB, DB, "Project scoping", ND, ND],
        ["Microsoft SQL MCP Server (Data API builder)", "No raw SQL; entity permissions", "N/A (no raw SQL)", YES, PART, PART, ND, ND],
        ["Snowflake managed MCP", "Snowflake roles", "N/A (Cortex tools)", YES, "Yes (Snowflake policies)", "Yes (row policies)", "Snowflake history", ND],
    ]
    data = [[Paragraph(c, cell_h) for c in cols]]
    extra = []
    for r_i, row in enumerate(rows, start=1):
        out = []
        for c_i, v in enumerate(row):
            if c_i == 0:
                out.append(Paragraph(v, cell_b))
                continue
            key = v if v in tone else (YES if v.startswith("Yes") else None)
            out.append(Paragraph(v, S(f"m{r_i}{c_i}", parent=cell, fontSize=7.6, leading=9.6, alignment=TA_CENTER,
                                         textColor=tone[key][1] if key else INK,
                                         fontName=FONT_B if key in (YES, NO) else FONT)))
            if key:
                extra.append(("BACKGROUND", (c_i, r_i), (c_i, r_i), tone[key][0]))
        data.append(out)
    mt = Table(data, colWidths=[33 * mm, 27 * mm, 19 * mm, 18 * mm, 18 * mm, 18 * mm, 19 * mm, 18 * mm], repeatRows=1)
    mt.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("BACKGROUND", (0, 1), (-1, 1), colors.HexColor("#EAF1FF")),
        ("BOX", (0, 1), (-1, 1), 1.4, ACCENT),
        ("GRID", (0, 0), (-1, -1), 0.4, GRID),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("LEFTPADDING", (0, 0), (-1, -1), 3), ("RIGHTPADDING", (0, 0), (-1, -1), 3),
        ("TOPPADDING", (0, 0), (-1, -1), 4), ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ] + extra))
    st.append(mt)
    st.append(Spacer(1, 4))
    st.append(P("Since v1.0.0, mcp-secure-db also treats AI agents as separate identities, supports human approval for sensitive queries and enforces a minimum group size for aggregates " + claim("081", "086", "091") + ". We did not find these documented as built-in features of the other products reviewed.", small))
    st.append(P("Single sign-on is offered by most hosted products (Google, Supabase, Microsoft, Snowflake) and by mcp-secure-db; local developer tools such as DBHub and the archived reference server do not document it.", small))
    st.append(PageBreak())

    st.append(P("Product profiles", h2))
    profiles = [
        ("Anthropic reference PostgreSQL server (archived)",
         "The original example server. It wrapped queries in a read-only transaction, but Datadog "
         "Security Labs showed that a query such as <i>COMMIT; DROP SCHEMA ...</i> ends that "
         "transaction and runs with full privileges. It was deprecated in July 2025 and archived.",
         "Shows why one layer and string-level checks are not enough. mcp-secure-db parses every "
         "query and refuses stacked statements before execution " + claim("005") + "."),
        ("Bytebase DBHub",
         "A popular, lightweight multi-database server (PostgreSQL, MySQL, MariaDB, SQL Server, "
         "SQLite). Read-only mode is opt-in per tool and allows only SELECT/SHOW/DESCRIBE/EXPLAIN; "
         "max_rows caps result size. Bytebase itself notes it has no per-agent identity, masking or "
         "audit, and offers a separate governed product for that.",
         "Wider database coverage. mcp-secure-db adds roles, PII and tenant controls, budgets and an audit chain."),
        ("Postgres MCP Pro (Crystal DBA)",
         "Focused on database tuning: index advice, health checks, query plans. A restricted mode "
         "uses read-only transactions, safe SQL parsing and an execution-time limit.",
         "Excellent for DBAs. mcp-secure-db targets governed data access rather than tuning."),
        ("AWS Labs PostgreSQL MCP server",
         "For Aurora and RDS. Read-only by default, with a keyword denylist as an extra check. "
         "In 2026 AWS published a fix (version 1.1.7, bulletin 2026-101-AWS) for a denylist gap that "
         "allowed changes beyond read-only scope; AWS recommends a read-only database role.",
         "Deep AWS integration. mcp-secure-db uses allowlists on a parsed syntax tree, which do not "
         "depend on listing every dangerous keyword " + claim("018") + "."),
        ("Google MCP Toolbox for Databases",
         "Developers define tools as fixed, parameterised SQL in a configuration file, across many "
         "Google and open-source databases, with authenticated parameters and OpenTelemetry. Cloud SQL "
         "also offers a managed remote server with a read-only tool set.",
         "Very safe for fixed questions and broad coverage. mcp-secure-db also supports that style "
         "(templates-only mode " + claim("058") + ") and additionally allows validated ad-hoc SQL."),
        ("Supabase MCP",
         "Lets an assistant manage a Supabase project. Read-only mode runs queries as a read-only "
         "Postgres user; Supabase states that prompt injection remains the top concern even then, "
         "and recommends project scoping and limited feature groups.",
         "Built for developers on Supabase. mcp-secure-db is a gateway for business data with per-role and per-column rules."),
        ("Microsoft SQL MCP Server (Data API builder)",
         "Exposes database entities as create/read/update/delete tools governed by Data API "
         "builder's role-based permissions, with Entra ID and OAuth. Agents do not write raw SQL.",
         "Strong for application-style access in the Microsoft stack. mcp-secure-db targets analytical SQL with layered checks."),
        ("Snowflake managed MCP server",
         "Runs inside Snowflake. Tool access, masking policies and row access policies are governed "
         "by Snowflake roles; tools are Cortex Analyst, Cortex Search and agents. Snowflake only.",
         "The governance benchmark inside one warehouse. mcp-secure-db is vendor-neutral, and Phase 3 adds Snowflake as a backend."),
    ]
    for name, what, vs in profiles:
        st.append(KeepTogether([
            P(name, h3),
            table([[P("<b>What it is</b>", cell), P(what, cell)], [P("<b>Compared with us</b>", cell), P(vs, cell)]],
                  [32 * mm, 138 * mm], header=False, zebra=False,
                  extra=[("BACKGROUND", (0, 0), (0, -1), ROW_ALT)]),
            Spacer(1, 4),
        ]))
    st.append(CondPageBreak(170 * mm))

    # 6 better / not yet
    st.append(P("6. Where it is stronger, and where it is not yet", h1))
    st.append(P("Where mcp-secure-db is stronger", h2))
    strong = [
        ["Strength", "Why it matters"],
        ["Defence in depth", "Six independent layers; a bug in one does not open the database. Most alternatives rely on a single layer (a keyword check, a read-only transaction, or database permissions)."],
        ["Parsed-SQL allowlists, not blocklists", "Queries are parsed into a syntax tree and only known-safe tables, columns and functions pass. The two published bypasses of other servers (stacked statements; a missed function in a denylist) target exactly what allowlists avoid."],
        ["Column-level PII protection in three places", "Blocked in the query, in the engine and in the results, including through aliases, views, nested queries and expressions " + claim("020") + "."],
        ["Tenant isolation for SaaS", "Verified tenant from the login token plus PostgreSQL row-level security, enforced for every role by default " + claim("062", "067") + "."],
        ["Tamper-evident audit", "A hash-chained log that can be verified, plus export to SIEM tools. Rare among open-source MCP servers " + claim("060", "076") + "."],
        ["Agents and people kept apart", "Every query records the person and the agent acting for them; the agent never exceeds the person, unknown agents are refused, and sensitive queries can wait for a human " + claim("081", "082", "086") + "."],
        ["Use PII without exposing it", "Masking, per-tenant tokens and minimum group sizes let agents answer more questions without seeing raw personal data " + claim("090", "091") + "."],
        ["No AI in the safety path", "Checks are plain code: fast (sub-millisecond median), cheap and impossible to talk around with a prompt " + claim("003", "022") + "."],
        ["Evidence-backed honesty", "Every claim is tied to a test; a linter blocks overstated wording " + claim("037") + "."],
        ["Vendor-neutral and open source", "Runs anywhere (Docker, Kubernetes, npm), MIT licence, not tied to one cloud."],
    ]
    st.append(table(strong, [48 * mm, 122 * mm], bold_first=True))
    st.append(P("Where it is not yet as strong", h2))
    weak = [
        ["Gap", "Plan"],
        ["Two databases only (SQLite, PostgreSQL)", "Phase 3 adds Snowflake, BigQuery, Databricks, then MySQL and ClickHouse."],
        ["Young project, single maintainer", "Grow contributors; strong tests and CI reduce risk. Not yet battle-proven at large customers."],
        ["No independent security audit yet", "Recommended before production use with sensitive data."],
        ["No hosted service or admin console", "Phase 4: admin console, policy editor, approvals inbox."],
        ["Inference across allowed columns is still possible", "A minimum group size now protects aggregates; comparing two similar queries (differencing) is not yet stopped. Adding statistical noise is on the roadmap."],
        ["Injection scanning is heuristic", "It misses some phrasings (polite requests, other languages). It is one layer among several; a fuller live evaluation with Claude is pending " + claim("093") + "."],
        ["Approvals work by retry, not inside the chat", "The caller repeats the request with an approval ID; an in-chat approval prompt and a web approval page are planned."],
        ["Saturates near 225 requests/second per two replicas on a laptop", "Scale out with replicas; a re-measurement after a recent performance fix is pending."],
    ]
    st.append(table(weak, [62 * mm, 108 * mm]))
    st.append(Spacer(1, 6))
    st.append(callout(
        "Choose mcp-secure-db when you need agents to run <b>flexible, ad-hoc SQL</b> on business data "
        "<b>with</b> strict per-role, per-column and per-tenant rules and an audit trail, in a "
        "vendor-neutral way. Choose a vendor's own server when all your data lives in that one "
        "platform and its native governance is enough; choose a tuning tool when the goal is "
        "database administration.", fill=TEAL_SOFT, edge=TEAL, title="Positioning in one sentence"))
    st.append(CondPageBreak(150 * mm))

    # 7 roadmap
    st.append(P("7. Roadmap: how it gets better", h1))
    st.append(P(
        "The roadmap follows what the market now asks for: agents acting on behalf of specific people, "
        "data in warehouses, answers that are correct as well as safe, protection against injected "
        "instructions, traceability for auditors, and cost control."))
    st.append(roadmap_diagram())
    st.append(Spacer(1, 6))
    st.append(P("Phase 1: Deploy at scale (complete)", h2))
    st.extend(bullets([
        "Security fixes: PII access by policy setting, per-role views, no silent tenant bypass for admins, audit history kept on rotation " + claim("065", "066", "067", "068") + ".",
        "Custom roles, npm packaging and graceful shutdown " + claim("069", "072") + ".",
        "Shared Redis rate limits that fail closed, OpenTelemetry traces and audit export " + claim("073", "074", "075", "076") + ".",
        "Live Keycloak sign-in tests and IdP guides; load testing with published numbers " + claim("077", "078") + ".",
        "Automated releases: versioned changelog, npm package, container image, Helm chart.",
    ]))
    st.append(P("Phase 2: Features buyers ask for (complete, released as v1.0.0)", h2))
    p2 = [
        ["Milestone", "What was delivered", "Known limits"],
        ["M0  Foundations", "Caller identity resolved once per call; permissions precomputed per role and agent; records keep the plain role " + claim("080") + ".", "None; no behaviour change."],
        ["M1  User + agent identity", "Agent read from the verified token (delegation chain, then the requesting client). It gets the overlap of its own and its user's rights; unknown agents refused; separate budgets per person and per agent. Tested live with Keycloak token exchange " + claim("081", "082", "083", "085") + ".", "The agent is whoever the identity provider names; tokens without a person behind them are detected by a heuristic."],
        ["M2  Human approval", "Rules on tables, agents, roles, row counts, PII or time of day; levels: caller confirms, user re-signs in, or a second person approves. Approvals are single use and shared across replicas. Break-glass with reason, time limit, alert and audit " + claim("086", "087", "088", "089") + ".", "The weakest level can be confirmed by the agent itself; approvals work by retry, not inside the chat."],
        ["M3  Masking", "Email, last-four, redact or a stable per-tenant token, opt-in per role and agent; masked columns may only be selected " + claim("090") + ".", "Tokens reveal which rows share a value; joins on tokens are not supported."],
        ["M4  Minimum group size", "Aggregate-only roles; groups covering too few people withheld through a hidden distinct count " + claim("091") + ".", "Comparing two similar queries is not stopped; no noise yet."],
        ["M5  Injection scanning", "Seven detectors; flag, redact or block; random per-response boundary markers; a live evaluation harness for Claude and Gemini " + claim("092", "093", "094") + ".", "Heuristic; the Claude evaluation is still to run."],
    ]
    st.append(table(p2, [30 * mm, 90 * mm, 50 * mm], bold_first=True))
    st.append(CondPageBreak(60 * mm))
    st.append(P("Phase 3: Market expansion (next, about 8-12 weeks)", h2))
    st.extend(bullets([
        "<b>Warehouse support</b> behind the existing engine interface: Snowflake, BigQuery, Databricks, then MySQL and ClickHouse, using each warehouse's own masking and row policies as the last line of defence.",
        "<b>Semantic layers</b> (dbt Semantic Layer, Cube): agents ask for business metrics such as \"revenue by region\" instead of raw SQL. Safer and more accurate.",
        "<b>Curated context:</b> table descriptions, approved example queries and certified templates served to agents so their SQL is right the first time.",
        "<b>Cost estimates and budgets</b> per agent and per tenant before a query runs.",
        "<b>Carried over from Phase 2:</b> the Claude injection evaluation, an in-chat approval prompt and web approval page, and an independent security review.",
    ]))
    st.append(P("Phase 4: From open-source project to product", h2))
    st.extend(bullets([
        "<b>Admin console:</b> policy editor with a \"what would this change break?\" preview, audit explorer, approvals inbox, dashboards.",
        "<b>Policy as code:</b> optional OPA or Cedar integration, policies in git with tests, live reload with automatic rollback.",
        "<b>Audit evidence exports</b> to support AI-regulation traceability and security reviews (evidence support, not certification).",
        "<b>Split deployment:</b> policy and audit in a central control plane; the data-touching gateway runs inside the customer's network.",
    ]))
    st.append(P("Two rules we keep", h3))
    st.extend(bullets([
        "No AI model in the query-checking path. AI-based analysis may run afterwards as monitoring only.",
        "Go deep before going wide: one starting market (companies adding \"ask your data\" features on PostgreSQL), then the next database.",
    ]))
    st.append(PageBreak())

    # 8 limitations
    st.append(P("8. Limitations and non-goals", h1))
    st.append(P("We state limits as plainly as features. These are current and accepted:"))
    st.extend(bullets([
        "<b>It does not stop prompt injection itself.</b> It limits what an injected agent can do; it cannot stop an agent from reading data its role is allowed to read " + claim("046") + ".",
        "<b>Inference is still possible</b> across columns a role may legitimately query. A minimum group size protects aggregates, but comparing two queries that differ by one person, or reading a MIN/MAX value, can still reveal individuals " + claim("091") + ".",
        "<b>Injection scanning is heuristic.</b> It catches common patterns, misses some phrasings and sometimes flags harmless text " + claim("093") + ".",
        "<b>The weakest approval level is weak.</b> A <i>confirm</i> rule can be confirmed by the agent's own client; use the step-up or second-person levels where it matters " + claim("087") + ".",
        "<b>Rate limits are per process by default</b>; use the Redis store when running more than one copy " + claim("073") + ".",
        "<b>The demo dataset is small</b> and is not evidence of behaviour on large cloud warehouses " + claim("009") + ".",
        "<b>Load numbers come from one laptop.</b> Re-run them on your hardware before capacity planning " + claim("078") + ".",
        "<b>Reference implementation.</b> Tests were written alongside the code; get an independent security review before production use.",
        "<b>No compliance claim.</b> No claim of GDPR, HIPAA, SOC 2 or PCI compliance is made; that is out of scope.",
    ]))
    st.append(Spacer(1, 6))

    # 9 adoption
    st.append(P("9. Adoption guide", h1))
    st.append(P("Who it is for", h2))
    st.extend(bullets([
        "Companies adding an AI \"ask your data\" feature for their own customers, especially on PostgreSQL and multi-tenant SaaS.",
        "Internal analytics teams giving assistants read access to business data.",
        "Security reviewers who need each control, its evidence and its limits written down.",
    ]))
    st.append(P("A two-week pilot", h2))
    pilot = [
        ["Step", "What to do", "Outcome"],
        ["1. Scope", "Pick one database (or a replica) and one use case. List who may see which tables and which columns are sensitive.", "A clear first policy."],
        ["2. Policy", "Write the policy file: roles, tables, PII columns, tenant rule, limits. Optionally templates-only, agents, approval rules, masking and minimum group size.", "Validated with one command."],
        ["3. Connect", "Run with Docker or Helm; connect your identity provider (Okta, Entra ID, Auth0 or Keycloak).", "Agents sign in with real identities."],
        ["4. Try to break it", "Run the built-in security showcase and your own attack prompts.", "Refusals appear in the audit log."],
        ["5. Observe", "Send traces and audit entries to your monitoring tool; verify the audit chain.", "Evidence for your security team."],
        ["6. Decide", "Review results with stakeholders; plan production hardening and an independent review.", "Go / no-go decision."],
    ]
    st.append(table(pilot, [26 * mm, 100 * mm, 44 * mm], bold_first=True))
    st.append(CondPageBreak(40 * mm))
    st.append(P("What to prepare", h3))
    st.extend(bullets([
        "A read-only database user (or the provided least-privilege PostgreSQL roles).",
        "Your identity provider details (issuer, audience, role claim, tenant claim).",
        "A list of sensitive columns and who may see them.",
        "Optional: Redis for multiple replicas; an OpenTelemetry collector for monitoring.",
    ]))
    st.append(PageBreak())

    # appendix A glossary
    st.append(P("Appendix A. Glossary", h1))
    gl = [
        ["Term", "Meaning"],
        ["MCP (Model Context Protocol)", "An open standard that lets AI assistants call tools such as a database server."],
        ["Agent", "An AI assistant that takes actions (calls tools) on its own, often on behalf of a person."],
        ["Prompt injection", "Hidden instructions in text (a message, document or database row) that try to steer the AI."],
        ["PII", "Personally identifiable information, such as emails, phone numbers, salaries or ID numbers."],
        ["Syntax tree (AST)", "A structured breakdown of a SQL query, used to check exactly what it does instead of matching words."],
        ["Allowlist / denylist", "Allow only known-safe items, versus block known-bad items. Allowlists fail safe when something new appears."],
        ["Row-level security (RLS)", "A PostgreSQL feature that limits which rows each user or tenant can see."],
        ["Tenant", "One customer in a multi-customer (SaaS) system, whose data must stay separate."],
        ["OAuth / OIDC / SSO", "Standards for signing in with a company identity provider (Okta, Entra ID, Auth0, Keycloak)."],
        ["Token exchange (RFC 8693)", "A standard way to turn a user's sign-in token into one that also names the agent acting for them."],
        ["Hash-chained audit log", "A log where each entry includes a fingerprint of the previous one, so edits or deletions are detectable."],
        ["OpenTelemetry", "An open standard for sending traces, metrics and logs to monitoring tools."],
        ["Break-glass", "A time-limited, fully audited emergency override for administrators."],
        ["Masking / tokenization", "Returning a partly hidden value (a***@acme.com) or a stable stand-in token instead of the real value."],
        ["Minimum group size", "A rule that totals or counts must cover at least a set number of people before they are shown."],
        ["Boundary markers", "Random text placed before and after returned rows so the AI can tell data apart from instructions."],
        ["Claims ledger", "The project's public list linking every claim to its evidence (docs/CLAIMS.md)."],
    ]
    st.append(table(gl, [46 * mm, 124 * mm], bold_first=True))
    st.append(PageBreak())

    # appendix B sources
    st.append(P("Appendix B. Sources", h1))
    st.append(P("Project evidence: github.com/hamza1713/mcp-secure-db (README, docs/CLAIMS.md, docs/THREAT_MODEL.md, docs/LOAD_TESTING.md, docs/OAUTH_IDP_SETUP.md, docs/RELEASING.md). Competitor sources, as reviewed in December 2026:", small))
    srcs = [
        ("Datadog Security Labs: SQL injection in the PostgreSQL MCP server", "securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/"),
        ("Bytebase DBHub repository and docs", "github.com/bytebase/dbhub"),
        ("Bytebase: top open-source multi-database MCP servers", "bytebase.com/blog/top-open-source-multi-database-mcp-servers/"),
        ("Postgres MCP Pro (Crystal DBA)", "github.com/crystaldba/postgres-mcp"),
        ("AWS Labs PostgreSQL MCP server docs", "awslabs.github.io/mcp/servers/postgres-mcp-server"),
        ("AWS security bulletin 2026-101-AWS (CVE-2026-85787)", "aws.amazon.com/security/security-bulletins/2026-101-aws/"),
        ("Google MCP Toolbox for Databases", "github.com/googleapis/mcp-toolbox ; adk.dev/integrations/mcp-toolbox-for-databases/"),
        ("Google Cloud SQL remote MCP server", "docs.cloud.google.com/sql/docs/postgres/use-cloudsql-mcp"),
        ("Supabase MCP docs and \"Defense in depth for MCP servers\"", "supabase.com/docs/guides/ai-tools/mcp ; supabase.com/blog/defense-in-depth-mcp"),
        ("Simon Willison: Supabase MCP and the lethal trifecta", "simonwillison.net/2025/Jul/6/supabase-mcp-lethal-trifecta/"),
        ("Microsoft SQL MCP Server / Data API builder", "learn.microsoft.com/azure/data-api-builder/mcp/overview ; devblogs.microsoft.com/azure-sql/introducing-sql-mcp-server"),
        ("Snowflake-managed MCP server", "docs.snowflake.com/en/user-guide/snowflake-cortex/cortex-agents-mcp"),
        ("OWASP MCP Top 10", "owasp.org/www-project-mcp-top-10/"),
    ]
    st.append(table([["Source", "Link"]] + [[a, P(b, S("lnk", parent=cell, fontSize=7.6, textColor=ACCENT))] for a, b in srcs],
                    [68 * mm, 102 * mm]))
    st.append(Spacer(1, 8))
    st.append(P(
        "Third-party product details are summarised from the sources above and may have changed since. "
        "This report makes no compliance or certification claims. Prepared by Hamza Ali; "
        "generated by scripts/build-stakeholder-report.py.", tiny))

    doc.multiBuild(st)
    print(f"wrote {OUT_FILE}")


if __name__ == "__main__":
    build()
