"""Streamlit dashboard over the run history. Run with: streamlit run ui/app.py"""

import pandas as pd
import streamlit as st

from cyberloop import storage
from cyberloop.config import Settings

st.set_page_config(page_title="Cyberloop dashboard", layout="wide")
st.title("Closed-loop attack testing - run history")

settings = Settings()
conn = storage.connect(settings.history_db)
runs = storage.list_runs(conn, limit=1000)

if not runs:
    st.info("No runs yet. Populate the history with: python scripts/run_experiments.py")
    st.stop()

df = pd.DataFrame(runs)
df["batch"] = df["batch"].fillna("no batch")  # runs started through the API

with st.sidebar:
    st.header("Filters")
    models = st.multiselect("Model", sorted(df["model"].unique()), default=list(df["model"].unique()))
    scenarios = st.multiselect("Scenario", sorted(df["intended_attack_type"].dropna().unique()),
                               default=list(df["intended_attack_type"].dropna().unique()))
    # Runs with different whitelists are different experiments, so they are never averaged together.
    whitelist = st.radio("Defense whitelist", ["per_attack", "shared"])
    # The same goes for batches: one at a time, newest first (the runs are ordered from the newest).
    batches = df.loc[df["whitelist"] == whitelist, "batch"].unique()
    batch = st.selectbox("Batch", sorted(batches, key=lambda name: name == "no batch"))

view = df[df["model"].isin(models) & df["intended_attack_type"].isin(scenarios)
          & (df["whitelist"] == whitelist) & (df["batch"] == batch)]
completed = view["status"] == "completed"

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Runs", len(view))
c2.metric("Completed", int(completed.sum()))
c3.metric("Failed", int((~completed).sum()))
c4.metric("Misclassified", int(view["misclassified"].sum()))
c5.metric("Protected", f"{view['protected_effective'].mean():.0%}" if len(view) else "-")

st.subheader("Single-pass vs closed-loop (misclassified and failed runs do not count as protected)")
if len(view):
    # A failed run is stored with zeros instead of measurements, so the averages leave it out.
    comparison = (
        view.assign(
            failed=~completed,
            iterations=view["iterations"].where(completed),
            final_success_rate=view["final_success_rate"].where(completed),
        )
        .groupby(["model", "intended_attack_type", "mode"])
        .agg(
            runs=("id", "count"),
            failed=("failed", "sum"),
            protected_rate=("protected_effective", "mean"),
            misclassified=("misclassified", "sum"),
            avg_iterations=("iterations", "mean"),
            avg_final_success=("final_success_rate", "mean"),
        )
        .reset_index()
        .rename(columns={"intended_attack_type": "attack_type"})
    )
    st.dataframe(comparison, use_container_width=True, hide_index=True)

    comparison["case"] = comparison["model"] + " / " + comparison["attack_type"]
    protected = comparison.pivot_table(
        index="case", columns="mode", values="protected_rate"
    ).fillna(0)
    st.subheader("Protected rate by mode")
    st.bar_chart(protected, stack=False)

st.subheader("Recent runs")
st.dataframe(
    view[["id", "created_at", "model", "seed", "intended_attack_type", "attack_type", "mode",
          "status", "misclassified", "protected_effective", "iterations", "final_success_rate",
          "defenses_applied", "duration_s", "error"]],
    use_container_width=True,
    hide_index=True,
)
