"""Streamlit dashboard over the run history. Run with: streamlit run ui/app.py"""

import re

import altair as alt
import pandas as pd
import streamlit as st

from cyberloop import storage
from cyberloop.config import Settings

EXPERIMENTS = {"per_attack": "1: only defenses for the attack", "shared": "2: all 9 defenses"}
SCENARIOS = {
    "sql_injection": "SQL injection",
    "brute_force": "Brute force",
    "ddos": "DDoS",
    "phishing": "Phishing",
}
MODES = {"single_pass": "Single pass", "closed_loop": "Closed loop"}
MODE_COLORS = alt.Scale(domain=list(MODES.values()), range=["#7DB3EC", "#0B5FBF"])
RATE_COLORS = alt.Scale(domain=[0, 1], range=["#EAF1F9", "#0B5FBF"])
INK = "#1B2733"
AXIS = {"labelColor": INK, "labelFontSize": 13, "title": None, "domain": False, "ticks": False, "grid": False}


def model_size(name: str) -> float:
    """Billions of parameters from the model tag, e.g. 0.8 for qwen3.5:0.8b. Other names go last."""
    size = re.search(r":([\d.]+)b", name)
    return float(size[1]) if size else float("inf")


st.set_page_config(page_title="Cyberloop results", layout="wide")
st.markdown("<style>.block-container{padding:2.5rem 3rem}</style>", unsafe_allow_html=True)

settings = Settings()
conn = storage.connect(settings.history_db)
runs = storage.list_runs(conn, limit=1000)

if not runs:
    st.info("No runs yet. Populate the history with: python scripts/run_experiments.py")
    st.stop()

df = pd.DataFrame(runs)
df["batch"] = df["batch"].fillna("no batch")  # runs started through the API
df["Model"] = df["model"].str.replace("-q4_K_M", "", regex=False)
df["Attack"] = df["intended_attack_type"].map(SCENARIOS).fillna("Other")
df["Mode"] = df["mode"].map(MODES)

with st.sidebar:
    st.header("Filters")
    # Runs with different whitelists are different experiments, so they are never averaged together.
    whitelist = st.radio("Experiment", list(EXPERIMENTS), format_func=EXPERIMENTS.get)
    # The same goes for batches: one at a time, newest first (the runs are ordered from the newest).
    batches = df.loc[df["whitelist"] == whitelist, "batch"].unique()
    batch = st.selectbox("Batch", sorted(batches, key=lambda name: name == "no batch"))
    chosen = df[(df["whitelist"] == whitelist) & (df["batch"] == batch)]
    model_order = sorted(chosen["Model"].unique(), key=model_size)
    models = st.pills("Models", model_order, selection_mode="multi", default=model_order)
    attack_order = [name for name in [*SCENARIOS.values(), "Other"] if name in set(chosen["Attack"])]
    attacks = st.pills("Attacks", attack_order, selection_mode="multi", default=attack_order)

view = chosen[chosen["Model"].isin(models) & chosen["Attack"].isin(attacks)]
completed = view["status"] == "completed"

st.title("Does re-testing the defense help?")
st.caption(
    f"Experiment {EXPERIMENTS[whitelist]} · batch {batch} · {len(view)} runs. "
    "Single pass deploys one defense and stops. "
    "Closed loop repeats the attack and adds defenses until it is blocked (limit: 3)."
)

if view.empty:
    st.info("No runs match the filters.")
    st.stop()

# Misclassified and failed runs stay in the denominator but never count as protected.
rate = view.groupby("Mode")["protected_effective"].agg(["sum", "count", "mean"])
cards = st.columns(4)
for card, mode in zip(cards, MODES.values()):
    with card.container(border=True):
        if mode in rate.index:
            st.metric(f"{mode}: protected", f"{rate.loc[mode, 'mean']:.0%}")
            st.caption(f"{rate.loc[mode, 'sum']} of {rate.loc[mode, 'count']} runs")
        else:
            st.metric(f"{mode}: protected", "-")
            st.caption("no runs")
with cards[2].container(border=True):
    if len(rate) == len(MODES):
        gain = 100 * (rate.loc["Closed loop", "mean"] - rate.loc["Single pass", "mean"])
        st.metric("Gain from re-testing", f"{gain:+.0f} p.p.")
    else:
        st.metric("Gain from re-testing", "-")
    st.caption("closed loop minus single pass")
with cards[3].container(border=True):
    failed, misclassified = int((~completed).sum()), int(view["misclassified"].sum())
    st.metric("Problem runs", failed + misclassified)
    st.caption(f"{failed} failed, {misclassified} misclassified")

left, right = st.columns([2, 3])

with left.container(border=True):
    st.subheader("Protected runs by model")
    by_model = (
        view.groupby(["Model", "Mode"])["protected_effective"]
        .agg(Protected="mean", Runs="count")
        .reset_index()
    )
    # Two-line labels, so that all model names also fit in a narrow window.
    model_axis = alt.Axis(labelAngle=0, labelOverlap=False, labelExpr="split(datum.label, ':')", **AXIS)
    base = alt.Chart(by_model).encode(
        x=alt.X("Model:N", sort=model_order, axis=model_axis),
        xOffset=alt.XOffset("Mode:N", sort=list(MODES.values())),
        y=alt.Y("Protected:Q", scale=alt.Scale(domain=[0, 1.08]), axis=None),
        tooltip=["Model", "Mode", alt.Tooltip("Protected:Q", format=".0%"), "Runs"],
    )
    legend = alt.Legend(orient="top", title=None, labelFontSize=13, labelColor=INK)
    bars = base.mark_bar(cornerRadiusEnd=4, stroke="white", strokeWidth=2).encode(
        color=alt.Color("Mode:N", scale=MODE_COLORS, legend=legend)
    )
    labels = base.mark_text(dy=-9, fontSize=14, fontWeight=600, color=INK).encode(
        text=alt.Text("Protected:Q", format=".0%")
    )
    st.altair_chart((bars + labels).properties(height=324).configure_view(stroke=None), width="stretch")

with right.container(border=True):
    st.subheader("Protected runs by model and attack")
    cells = (
        view.groupby(["Model", "Attack", "Mode"])["protected_effective"]
        .agg(Protected="mean", Won="sum", Runs="count")
        .reset_index()
    )
    cells["Label"] = cells["Won"].astype(str) + "/" + cells["Runs"].astype(str)
    attack_axis = alt.Axis(
        labelAngle=0, labelAlign="center", labelOverlap=False, labelExpr="split(datum.label, ' ')",
        **{**AXIS, "labelFontSize": 12},
    )
    # The first column is wider: only its chart shows the model names.
    for column, mode in zip(st.columns([1.32, 1]), MODES.values()):
        title = alt.Title(mode, anchor="middle", color=INK, fontSize=14)
        base = alt.Chart(cells[cells["Mode"] == mode], title=title).encode(
            x=alt.X("Attack:N", sort=attack_order, axis=attack_axis),
            y=alt.Y("Model:N", sort=model_order, axis=alt.Axis(**AXIS) if mode == "Single pass" else None),
            tooltip=["Model", "Attack", alt.Tooltip("Protected:Q", format=".0%"), "Label"],
        )
        tiles = base.mark_rect(cornerRadius=4, stroke="white", strokeWidth=3).encode(
            color=alt.Color("Protected:Q", scale=RATE_COLORS, legend=None)
        )
        labels = base.mark_text(fontSize=15, fontWeight=600).encode(
            text="Label:N",
            color=alt.condition("datum.Protected > 0.5", alt.value("white"), alt.value(INK)),
        )
        column.altair_chart((tiles + labels).properties(height=318).configure_view(stroke=None), width="stretch")

if "Phishing" in attacks:
    st.caption("Phishing needs two defenses at once, so a single pass can never block it.")

with st.container(border=True):
    st.subheader("Runs")
    # A failed run is stored with zeros instead of measurements, so its success rates stay empty.
    table = pd.DataFrame({
        "Run": view["id"],
        "Model": view["Model"],
        "Attack": view["Attack"],
        "Mode": view["Mode"],
        "Protected": view["protected_effective"].map({True: "yes", False: "no"}),
        "Defenses, in order": view["defenses_applied"],
        "Attack before": 100 * view["initial_success_rate"].where(completed),
        "Attack after": 100 * view["final_success_rate"].where(completed),
        "Time": view["duration_s"],
        "Problem": view["misclassified"].map({True: "attack type misclassified", False: ""})
        .where(completed, view["error"]),
    })
    st.dataframe(
        table,
        width="stretch",
        hide_index=True,
        height=360,
        column_config={
            "Attack before": st.column_config.NumberColumn(
                format="%.0f%%", help="Successful attempts before any defense"
            ),
            "Attack after": st.column_config.NumberColumn(
                format="%.0f%%", help="Successful attempts in the last test"
            ),
            "Time": st.column_config.NumberColumn(format="%.0f s"),
            "Problem": st.column_config.TextColumn(width="medium"),
        },
    )
