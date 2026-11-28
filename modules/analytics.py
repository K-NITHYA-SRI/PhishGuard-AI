
from collections import Counter
from datetime import datetime

import pandas as pd
import streamlit as st


def build_analytics(history):
    """
    Build analytics from saved investigation records.
    """

    if not history:
        return {
            "total": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "average_score": 0,
            "high_risk_percentage": 0,
            "total_urls": 0,
            "senders": [],
            "risk_distribution": [],
            "activity": []
        }

    df = pd.DataFrame(history)

    # Normalize risk levels
    df["risk_level"] = (
        df["risk_level"]
        .fillna("Unknown")
        .astype(str)
        .str.capitalize()
    )

    # Convert risk scores to numeric values
    df["risk_score"] = pd.to_numeric(
        df["risk_score"],
        errors="coerce"
    ).fillna(0)

    # Convert URL counts to numeric values
    df["urls_count"] = pd.to_numeric(
        df["urls_count"],
        errors="coerce"
    ).fillna(0)

    total = len(df)

    high = int((df["risk_level"] == "High").sum())
    medium = int((df["risk_level"] == "Medium").sum())
    low = int((df["risk_level"] == "Low").sum())

    average_score = float(df["risk_score"].mean())

    high_risk_percentage = (
        (high / total) * 100 if total else 0
    )

    total_urls = int(df["urls_count"].sum())

    # Most frequently investigated senders
    sender_counts = (
        df["sender"]
        .fillna("Unknown")
        .value_counts()
        .head(5)
    )

    senders = [
        {
            "sender": str(sender),
            "count": int(count)
        }
        for sender, count in sender_counts.items()
    ]

    # Risk distribution
    risk_distribution = [
        {"risk_level": "High", "count": high},
        {"risk_level": "Medium", "count": medium},
        {"risk_level": "Low", "count": low}
    ]

    # Investigation activity over time
    df["created_at"] = pd.to_datetime(
        df["created_at"],
        errors="coerce"
    )

    valid_dates = df.dropna(subset=["created_at"])

    if not valid_dates.empty:

        daily = (
            valid_dates
            .assign(
                date=valid_dates["created_at"].dt.date
            )
            .groupby("date")
            .size()
            .reset_index(name="investigations")
        )

        activity = [
            {
                "date": str(row["date"]),
                "investigations": int(row["investigations"])
            }
            for _, row in daily.iterrows()
        ]

    else:
        activity = []

    return {
        "total": total,
        "high": high,
        "medium": medium,
        "low": low,
        "average_score": round(average_score, 2),
        "high_risk_percentage": round(
            high_risk_percentage, 2
        ),
        "total_urls": total_urls,
        "senders": senders,
        "risk_distribution": risk_distribution,
        "activity": activity
    }


def display_analytics(history):

    st.markdown("# 📈 Threat Intelligence Analytics")

    st.caption(
        "Insights generated from your locally saved investigations."
    )

    analytics = build_analytics(history)

    if analytics["total"] == 0:
        st.info(
            "No investigation data available yet. "
            "Run an investigation to populate your analytics."
        )
        return

    # ======================================
    # OVERVIEW METRICS
    # ======================================

    st.markdown("## Investigation Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric(
        "Total Investigations",
        analytics["total"]
    )

    c2.metric(
        "Average Risk Score",
        f'{analytics["average_score"]}/100'
    )

    c3.metric(
        "High-Risk Cases",
        analytics["high"]
    )

    c4.metric(
        "URLs Investigated",
        analytics["total_urls"]
    )

    st.markdown("---")

    # ======================================
    # RISK DISTRIBUTION
    # ======================================

    st.markdown("## ⚠️ Risk Distribution")

    risk_df = pd.DataFrame(
        analytics["risk_distribution"]
    )

    risk_df = risk_df[
        risk_df["count"] > 0
    ]

    if not risk_df.empty:

        st.bar_chart(
            risk_df.set_index("risk_level")
        )

    else:
        st.info("No risk classifications available.")

    st.markdown(
        f'**High-risk investigation percentage:** '
        f'{analytics["high_risk_percentage"]}%'
    )

    st.markdown("---")

    # ======================================
    # INVESTIGATION ACTIVITY
    # ======================================

    st.markdown("## 📅 Investigation Activity")

    activity_df = pd.DataFrame(
        analytics["activity"]
    )

    if not activity_df.empty:

        activity_df["date"] = pd.to_datetime(
            activity_df["date"]
        )

        activity_df = activity_df.set_index("date")

        st.line_chart(
            activity_df["investigations"]
        )

    else:
        st.info(
            "Investigation date information is unavailable."
        )

    st.markdown("---")

    # ======================================
    # SENDER ANALYSIS
    # ======================================

    st.markdown("## 📧 Frequently Investigated Senders")

    sender_df = pd.DataFrame(
        analytics["senders"]
    )

    if not sender_df.empty:

        sender_df.columns = [
            "Sender",
            "Investigation Count"
        ]

        st.dataframe(
            sender_df,
            use_container_width=True,
            hide_index=True
        )

    else:
        st.info("No sender information available.")

    st.markdown("---")

    # ======================================
    # RISK SUMMARY
    # ======================================

    st.markdown("## 🧾 Risk Summary")

    summary = pd.DataFrame([
        {
            "Risk Level": "High",
            "Investigations": analytics["high"]
        },
        {
            "Risk Level": "Medium",
            "Investigations": analytics["medium"]
        },
        {
            "Risk Level": "Low",
            "Investigations": analytics["low"]
        }
    ])

    st.dataframe(
        summary,
        use_container_width=True,
        hide_index=True
    )

    st.caption(
        "Analytics are based only on saved investigation records. "
        "They describe your investigation history, not the overall "
        "prevalence of phishing attacks."
    )
