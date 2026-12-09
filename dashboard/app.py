"""Streamlit dashboard. Run: CANARY_DB=canaryagent.db streamlit run dashboard/app.py"""
import os
import pathlib
import sqlite3
import sys
from contextlib import closing

# Make the project root importable (Streamlit only adds the dashboard/ folder).
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

import altair as alt
import pandas as pd
import streamlit as st

DB = os.getenv("CANARY_DB", "canaryagent.db")
REQUIRED_TABLES = {"sessions", "events", "messages", "canaries"}

st.set_page_config(page_title="CanaryAgent", layout="wide", initial_sidebar_state="collapsed")
st.title("CanaryAgent: LLM tripwire dashboard")


def ensure_demo_data():
    """First start (for example on a fresh deployment): fill the database with the offline mock-model demo."""
    if os.path.exists(DB) and os.path.getsize(DB) > 0:
        return
    from canaryagent import CanaryGuard, Config
    from attacks.run_attacks import load_payloads, run_payload

    try:
        guard = CanaryGuard(Config(db_path=DB, alert_console=False))
        for p in load_payloads():
            run_payload(p, guard)
    except Exception:
        if os.path.exists(DB):
            os.remove(DB)  # do not leave a half-built database behind
        raise


if not os.path.exists(DB) or os.path.getsize(DB) == 0:
    with st.spinner("First start: generating demo data (about 10 seconds)..."):
        try:
            ensure_demo_data()
        except Exception as e:
            st.warning(f"No data yet in '{DB}' and automatic demo generation failed ({type(e).__name__}). "
                       f"Run: python -m attacks.run_attacks --db {DB}")
            st.stop()


def q(sql, params=()):
    with closing(sqlite3.connect(DB)) as c:
        return pd.read_sql_query(sql, c, params=params)


try:
    existing = set(q("SELECT name FROM sqlite_master WHERE type='table'").name)
except Exception:
    existing = set()

missing = REQUIRED_TABLES - existing
if missing:
    st.warning(
        f"'{DB}' is missing tables: {', '.join(sorted(missing))}. "
        f"Run: python -m attacks.run_attacks --db {DB}"
    )
    st.stop()

threshold = 40  # risk score at or above this counts as an alert

sessions = q("SELECT * FROM sessions")
events = q("SELECT * FROM events")


def hbar(series, xlabel="Findings"):
    """Horizontal bar chart, largest first, with full (untruncated) labels."""
    df = series.sort_values(ascending=False).reset_index()
    df.columns = ["label", "count"]
    chart = (
        alt.Chart(df)
        .mark_bar()
        .encode(
            x=alt.X("count:Q", title=xlabel),
            y=alt.Y("label:N", sort="-x", title=None,
                    axis=alt.Axis(labelLimit=500)),
            tooltip=["label", "count"],
        )
        .properties(height=max(120, 36 * len(df)))
    )
    st.altair_chart(chart, use_container_width=True)


tab1, tab2, tab3, tab4 = st.tabs(
    ["Live alerts", "Session replay", "Attack stats", "Canary manager"]
)

with tab1:
    c1, c2, c3 = st.columns(3)
    c1.metric("Sessions", len(sessions))
    c2.metric(f"Alerted (risk >= {threshold})", int((sessions.risk >= threshold).sum()))
    c3.metric("Blocked", int(sessions.blocked.sum()))
    risky = sessions[sessions.risk >= threshold].sort_values("risk", ascending=False)
    st.dataframe(risky[["id", "risk", "blocked"]], use_container_width=True)

with tab2:
    ids = sessions.sort_values("risk", ascending=False).id.tolist()
    if not ids:
        st.info("No sessions recorded yet.")
    else:
        sid = st.selectbox("Session (highest risk first)", ids)
        if sid is not None:
            st.subheader("Conversation")
            msgs = q(
                "SELECT role, content FROM messages WHERE session_id=? ORDER BY id",
                (sid,),
            )
            for _, m in msgs.iterrows():
                # .text() renders plain text, so attacker-written markdown/images
                # in stored prompts are never interpreted by the browser.
                st.chat_message("user" if m.role == "user" else "assistant").text(
                    m.content
                )
            st.subheader("Findings")
            st.dataframe(
                q(
                    "SELECT stage, category, title, severity, owasp, atlas, evidence "
                    "FROM events WHERE session_id=? ORDER BY id",
                    (sid,),
                ),
                use_container_width=True,
            )

with tab3:
    if len(events):
        st.subheader("By OWASP LLM category")
        hbar(events.groupby(events.owasp.fillna("unknown")).size())
        st.subheader("By detector category")
        hbar(events.groupby(events.category.fillna("unknown")).size())
        st.subheader("By pipeline stage")
        hbar(events.groupby(events.stage.fillna("unknown")).size())
    else:
        st.info("No findings recorded yet.")

with tab4:
    st.dataframe(
        q(
            "SELECT session_id, kind, substr(value,1,10) || '...' AS value_preview "
            "FROM canaries ORDER BY id DESC LIMIT 200"
        ),
        use_container_width=True,
    )