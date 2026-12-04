
import streamlit as st
import joblib
import re
import csv
import io
import pandas as pd
from pathlib import Path

# Load trained models
BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"

model = joblib.load(MODEL_DIR / "spam_model.pkl")
tfidf = joblib.load(MODEL_DIR / "tfidf_vectorizer.pkl")


# Clean SMS text
def clean_text(text):
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", "", text)
    text = re.sub(r"[^a-zA-Z\s]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# Explain suspicious words
def explain_message(message):
    keywords = [
        "free", "winner", "won", "prize",
        "claim", "urgent", "congratulations",
        "cash", "reward", "offer", "click",
        "loan", "verify", "otp", "bank"
    ]

    return [
        word for word in keywords
        if re.search(
            r"\b" + re.escape(word) + r"\b",
            message.lower()
        )
    ]


# Detect links
def detect_links(message):
    return re.findall(
        r"https?://\S+|www\.\S+",
        message,
        re.IGNORECASE
    )


# Detect scam category
def detect_category(message):
    msg = message.lower()

    if any(word in msg for word in [
        "otp", "bank", "account blocked",
        "credit card", "debit card"
    ]):
        return "🏦 Banking / OTP Scam"

    elif any(word in msg for word in [
        "won", "winner", "lottery", "prize", "reward"
    ]):
        return "🎁 Lottery / Prize Message"

    elif any(word in msg for word in [
        "job offer", "work from home",
        "hiring", "vacancy", "salary"
    ]):
        return "💼 Possible Fake Job Offer"

    elif any(word in msg for word in [
        "http://", "https://", "www."
    ]):
        return "🔗 Link-Containing Message"

    elif any(word in msg for word in [
        "discount", "sale", "offer", "free"
    ]):
        return "🛍️ Promotional Message"

    else:
        return "⚠️ Other / Unclassified Message"


# Page settings
st.set_page_config(
    page_title="SmartSMS",
    page_icon="📩",
    layout="centered"
)


# Analytics initialization
if "total" not in st.session_state:
    st.session_state.total = 0

if "spam" not in st.session_state:
    st.session_state.spam = 0

if "ham" not in st.session_state:
    st.session_state.ham = 0


# Website design
st.title("📩 SmartSMS")
st.subheader("AI-Powered SMS Security System")

st.write(
    "Check suspicious messages using Machine Learning."
)

message = st.text_area(
    "Enter your SMS message:",
    height=150
)


# Analyze message
if st.button("Analyze Message"):

    if message.strip():

        cleaned = clean_text(message)
        features = tfidf.transform([cleaned])
        prediction = model.predict(features)[0]

        # Update analytics
        st.session_state.total += 1

        if prediction == 1:
            st.session_state.spam += 1
        else:
            st.session_state.ham += 1

        st.divider()

        # Prediction result
        if prediction == 1:
            st.error("🚨 SPAM MESSAGE DETECTED")
            st.write(
                "This message may contain suspicious content."
            )
        else:
            st.success("✅ NORMAL MESSAGE")
            st.write(
                "No spam detected by the model."
            )

        # Explanation
        st.subheader("🔍 Message Explanation")

        reasons = explain_message(message)

        if reasons:
            st.write("Suspicious words found:")
            st.write(", ".join(reasons))
        else:
            st.write(
                "No words from our basic suspicious-word list were found."
            )

        # Link security
        st.subheader("🔗 Link Security Check")

        links = detect_links(message)

        if links:
            st.warning(
                "This message contains links. Be careful before opening them."
            )

            for link in links:
                st.code(link)
        else:
            st.success("No links detected.")

        # Scam category
        st.subheader("📂 Message Category")

        category = detect_category(message)

        st.info(category)

    else:
        st.warning("Please enter a message.")


# Analytics dashboard
st.divider()
st.header("📊 Analytics Dashboard")

col1, col2 = st.columns(2)

with col1:
    st.metric("Total Messages", st.session_state.total)
    st.metric("Spam Detected", st.session_state.spam)

with col2:
    st.metric("Normal Messages", st.session_state.ham)


spam_rate = (
    st.session_state.spam / st.session_state.total * 100
    if st.session_state.total > 0 else 0
)

st.metric("Spam Percentage", f"{spam_rate:.2f}%")


st.divider()

# BULK SMS SCANNER
st.divider()
st.header("📂 Bulk SMS Scanner")

st.write(
    "Upload a CSV file containing SMS messages "
    "to scan multiple messages together."
)

uploaded_file = st.file_uploader(
    "Upload SMS CSV file",
    type=["csv"],
    key="bulk_sms_file"
)

if uploaded_file is not None:

    try:
        bulk_df = pd.read_csv(uploaded_file)

        if "message" not in bulk_df.columns:
            st.error(
                "CSV must contain a column named 'message'."
            )

        elif bulk_df.empty:
            st.warning("The uploaded CSV is empty.")

        else:
            bulk_df["message"] = (
                bulk_df["message"].fillna("").astype(str)
            )

            bulk_df["Prediction"] = [
                "SPAM" if p == 1 else "NORMAL"
                for p in model.predict(
                    tfidf.transform(
                        bulk_df["message"].apply(clean_text)
                    )
                )
            ]

            spam_count = (
                bulk_df["Prediction"] == "SPAM"
            ).sum()

            normal_count = (
                bulk_df["Prediction"] == "NORMAL"
            ).sum()

            st.success("Bulk scanning completed!")

            col1, col2 = st.columns(2)

            col1.metric("Spam Messages", int(spam_count))
            col2.metric("Normal Messages", int(normal_count))

            st.subheader("📊 Scan Results")
            st.dataframe(bulk_df, use_container_width=True)

            csv_data = bulk_df.to_csv(index=False)

            st.download_button(
                label="⬇️ Download Scan Report",
                data=csv_data,
                file_name="SmartSMS_Bulk_Report.csv",
                mime="text/csv"
            )

    except Exception as e:
        st.error(f"Unable to process CSV: {e}")

st.caption("SmartSMS | Data Science Project")

