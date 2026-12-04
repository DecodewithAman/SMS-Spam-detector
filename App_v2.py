
import streamlit as st
from deep_translator import GoogleTranslator
import joblib
import re
import csv
import io
import pandas as pd
from pathlib import Path
import zipfile
import urllib.request

# ==========================================
# LOAD TRAINED MODEL
# ==========================================

BASE_DIR = Path(__file__).parent
MODEL_DIR = BASE_DIR / "models"

model = joblib.load(MODEL_DIR / "spam_model.pkl")
tfidf = joblib.load(MODEL_DIR / "tfidf_vectorizer.pkl")


# ==========================================
# TEXT CLEANING
# ==========================================

def clean_text(text):
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", "", text)
    text = re.sub(r"[^a-zA-Z\s]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()


# ==========================================
# EXPLAIN SUSPICIOUS WORDS
# ==========================================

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


# ==========================================
# DETECT LINKS
# ==========================================

def detect_links(message):
    return re.findall(
        r"https?://\S+|www\.\S+",
        message,
        re.IGNORECASE
    )


# ==========================================
# DETECT SCAM CATEGORY
# ==========================================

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


# ==========================================
# SCAM RISK SCORE
# ==========================================

def calculate_risk_score(message, prediction):
    msg = message.lower()
    score = 0

    suspicious_words = [
        "otp", "urgent", "verify", "click",
        "account blocked", "password",
        "bank", "winner", "prize",
        "limited time", "claim now"
    ]

    for word in suspicious_words:
        if word in msg:
            score += 10

    if detect_links(message):
        score += 20

    if prediction == 1:
        score += 30

    score = min(score, 100)

    if score >= 70:
        level = "High Risk"
    elif score >= 40:
        level = "Medium Risk"
    elif score >= 20:
        level = "Low Risk"
    else:
        level = "Very Low Risk"

    return score, level


def generate_safety_advice(message, category, risk_score):
    msg = message.lower()

    reasons = []
    advice = []

    if "otp" in msg:
        reasons.append("The message asks for your OTP.")
        advice.append("Never share your OTP with anyone.")

    if "password" in msg:
        reasons.append("The message asks for your password.")
        advice.append("Never share your password through SMS.")

    if detect_links(message):
        reasons.append("The message contains a link.")
        advice.append("Avoid clicking unknown links.")

    if any(word in msg for word in [
        "urgent", "immediately", "limited time",
        "account blocked", "verify"
    ]):
        reasons.append("The message creates urgency or pressure.")
        advice.append("Do not rush. Verify the message independently.")

    if any(word in msg for word in [
        "winner", "prize", "lottery", "claim now"
    ]):
        reasons.append("The message may contain a fake prize offer.")
        advice.append("Do not pay money to claim an unexpected prize.")

    if any(word in msg for word in [
        "bank", "credit card", "account"
    ]):
        reasons.append("The message mentions banking or account details.")
        advice.append("Contact your bank using its official number.")

    if not reasons:
        reasons.append("No obvious suspicious signs were detected.")
        advice.append("Stay alert and verify unexpected messages.")

    if risk_score >= 70:
        status = "High Risk"
        advice.append("Do not respond. Block and report the message if suspicious.")
    elif risk_score >= 40:
        status = "Medium Risk"
        advice.append("Verify the sender before taking action.")
    else:
        status = "Low Risk"
        advice.append("Continue using normal safety precautions.")

    return status, reasons, advice


    # Detect suspicious signs
    if "otp" in msg:
        reasons.append("The message asks for your OTP.")
        advice.append("Never share your OTP with anyone.")

    if "password" in msg:
        reasons.append("The message asks for your password.")
        advice.append("Never share your password through SMS.")

    if detect_links(message):
        reasons.append("The message contains a link.")
        advice.append("Avoid clicking unknown or suspicious links.")

    if any(word in msg for word in [
        "urgent", "immediately", "limited time",
        "account blocked", "verify"
    ]):
        reasons.append("The message creates urgency or pressure.")
        advice.append("Do not rush. Verify the message independently.")

    if any(word in msg for word in [
        "winner", "prize", "lottery", "claim now"
    ]):
        reasons.append("The message may contain a fake prize offer.")
        advice.append("Do not pay money to claim an unexpected prize.")

    if any(word in msg for word in ["bank", "credit card", "account"]):
        reasons.append("The message mentions banking or account details.")
        advice.append("Contact your bank using its official website or number.")

    # General risk assessment
    if not reasons:
        reasons.append("No obvious suspicious signs were detected.")
        advice.append("Stay alert and verify unexpected messages.")

    if risk_score >= 70:
        status = "High Risk"
        advice.append("Do not respond to this message. Block and report it if suspicious.")
    elif risk_score >= 40:
        status = "Medium Risk"
        advice.append("Verify the sender before taking any action.")
    else:
        status = "Low Risk"
        advice.append("Continue using normal safety precautions.")

    return status, reasons, advice


    msg = message.lower()
    score = 0

    suspicious_words = [
        "otp", "urgent", "verify", "click",
        "account blocked", "password",
        "bank", "winner", "prize",
        "limited time", "claim now"
    ]

    for word in suspicious_words:
        if word in msg:
            score += 10

    if detect_links(message):
        score += 20

    if prediction == 1:
        score += 30

    score = min(score, 100)

    if score >= 70:
        level = "High Risk"
    elif score >= 40:
        level = "Medium Risk"
    elif score >= 20:
        level = "Low Risk"
    else:
        level = "Very Low Risk"

    return score, level


# ==========================================
# PAGE SETTINGS
# ==========================================

st.set_page_config(
    page_title="SmartSMS",
    page_icon="📩",
    layout="centered"
)


# ==========================================
# ANALYTICS INITIALIZATION
# ==========================================

if "total" not in st.session_state:
    st.session_state.total = 0

if "spam" not in st.session_state:
    st.session_state.spam = 0

if "ham" not in st.session_state:
    st.session_state.ham = 0


# ==========================================
# WEBSITE DESIGN
# ==========================================

st.title("📩 SmartSMS")
st.subheader("AI-Powered SMS Security System")

st.write(
    "Check suspicious messages using Machine Learning."
)

message = st.text_area(
    "Enter your SMS message:",
    height=150
)


# ==========================================
# MULTILINGUAL SUPPORT
# ==========================================

language = st.selectbox(
    "🌍 Select SMS Language",
    ["English", "Hindi", "Marathi"]
)

translation_consent = True

if language != "English":

    translation_consent = st.checkbox(
        "I agree to send this message to Google Translate "
        "for translation. I will not enter OTPs or sensitive information."
    )


# ==========================================
# ANALYZE MESSAGE
# ==========================================

if st.button("Analyze Message"):

    if not message.strip():

        st.warning("Please enter a message.")

    elif language != "English" and not translation_consent:

        st.warning("Please give consent before translating.")

    else:

        # Translate Hindi and Marathi messages

        analysis_message = message

        try:

            if language == "Hindi":

                analysis_message = GoogleTranslator(
                    source="hi",
                    target="en"
                ).translate(message)

            elif language == "Marathi":

                analysis_message = GoogleTranslator(
                    source="mr",
                    target="en"
                ).translate(message)

        except Exception:

            st.error(
                "Translation failed. Check your internet connection "
                "and try again."
            )

            st.stop()

        # Display translation

        if language != "English":

            st.info("English Translation:")

            st.write(analysis_message)

        # Machine Learning Prediction

        cleaned = clean_text(analysis_message)

        features = tfidf.transform([cleaned])

        prediction = model.predict(features)[0]

        # Calculate Risk Score

        risk_score, risk_level = calculate_risk_score(
            analysis_message,
            prediction
        )

        # ======================================
        # SCAM RISK SCORE DISPLAY
        # ======================================

        st.divider()

        st.subheader("🛡️ Scam Risk Score")

        st.metric(
            "Risk Score",
            f"{risk_score}%"
        )

        st.progress(risk_score / 100)

        st.write("Risk Level:", risk_level)

        if risk_score >= 70:

            st.error("🚨 High Risk! Be very careful.")

        elif risk_score >= 40:

            st.warning(
                "⚠️ Medium Risk! Check this message carefully."
            )

        elif risk_score >= 20:

            st.info("🔎 Low Risk. Stay alert.")

        else:

            st.success("✅ Very Low Risk.")

        # ======================================
        # PREDICTION RESULT
        # ======================================

        st.divider()

        st.subheader("🤖 ML Prediction")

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

        # ======================================
        # UPDATE ANALYTICS
        # ======================================

        st.session_state.total += 1

        if prediction == 1:

            st.session_state.spam += 1

        else:

            st.session_state.ham += 1

        # ======================================
        # MESSAGE EXPLANATION
        # ======================================

        st.subheader("🔍 Message Explanation")

        reasons = explain_message(analysis_message)

        if reasons:

            st.write("Suspicious words found:")

            st.write(", ".join(reasons))

        else:

            st.write(
                "No words from our basic suspicious-word list were found."
            )

        # ======================================
        # LINK SECURITY CHECK
        # ======================================

        st.subheader("🔗 Link Security Check")

        links = detect_links(message)

        if links:

            st.warning(
                "This message contains links. "
                "Be careful before opening them."
            )

            for link in links:

                st.code(link)

        else:

            st.success("No links detected.")

        # ======================================
        # SCAM CATEGORY
        # ======================================

        st.subheader("📂 Message Category")

        category = detect_category(analysis_message)
        
advisor_status, advisor_reasons, advisor_advice = generate_safety_advice(
    analysis_message,
    category,
    risk_score
)

st.divider()
st.subheader("🛡️ AI Safety Advisor")

st.write(f"Risk Assessment: **{advisor_status}**")

st.markdown("**Why is this message suspicious?**")
for reason in advisor_reasons:
    st.write("⚠️ " + reason)

st.markdown("**What should you do?**")
for tip in advisor_advice:
    st.write("✅ " + tip)


        st.info(category)


# ==========================================
# ANALYTICS DASHBOARD
# ==========================================

st.divider()

st.header("📊 Analytics Dashboard")

col1, col2 = st.columns(2)

with col1:

    st.metric(
        "Total Messages",
        st.session_state.total
    )

    st.metric(
        "Spam Detected",
        st.session_state.spam
    )

with col2:

    st.metric(
        "Normal Messages",
        st.session_state.ham
    )


spam_rate = (
    st.session_state.spam / st.session_state.total * 100
    if st.session_state.total > 0 else 0
)

st.metric(
    "Spam Percentage",
    f"{spam_rate:.2f}%"
)


# ==========================================
# BULK SMS SCANNER
# ==========================================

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

            col1.metric(
                "Spam Messages",
                int(spam_count)
            )

            col2.metric(
                "Normal Messages",
                int(normal_count)
            )

            st.subheader("📊 Scan Results")

            st.dataframe(
                bulk_df,
                use_container_width=True
            )

            csv_data = bulk_df.to_csv(index=False)

            st.download_button(
                label="⬇️ Download Scan Report",
                data=csv_data,
                file_name="SmartSMS_Bulk_Report.csv",
                mime="text/csv"
            )

    except Exception as e:

        st.error(f"Unable to process CSV: {e}")


# ==========================================
# MACHINE LEARNING MODEL COMPARISON
# ==========================================

st.divider()

st.header("🤖 ML Model Comparison")

st.write(
    "Compare three machine learning algorithms "
    "using the SMS Spam Collection dataset."
)


@st.cache_data(show_spinner=False)
def load_sms_dataset():

    url = (
        "https://archive.ics.uci.edu/static/"
        "public/228/sms+spam+collection.zip"
    )

    with urllib.request.urlopen(url, timeout=60) as response:

        zip_data = response.read()

    with zipfile.ZipFile(io.BytesIO(zip_data)) as archive:

        filename = next(
            name for name in archive.namelist()
            if name.endswith("SMSSpamCollection")
        )

        dataset = archive.read(filename)

    df = pd.read_csv(
        io.BytesIO(dataset),
        sep="\t",
        header=None,
        names=["label", "message"],
        encoding="latin-1"
    )

    return df


@st.cache_data(show_spinner=False)
def compare_models(df):

    from sklearn.model_selection import train_test_split
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.naive_bayes import MultinomialNB
    from sklearn.linear_model import LogisticRegression
    from sklearn.svm import LinearSVC

    from sklearn.metrics import (
        accuracy_score,
        precision_score,
        recall_score,
        f1_score
    )

    X_train, X_test, y_train, y_test = train_test_split(
        df["message"],
        df["label"],
        test_size=0.2,
        random_state=42,
        stratify=df["label"]
    )

    vectorizer = TfidfVectorizer(max_features=5000)

    X_train_tfidf = vectorizer.fit_transform(X_train)

    X_test_tfidf = vectorizer.transform(X_test)

    models = {
        "Naive Bayes": MultinomialNB(),
        "Logistic Regression": LogisticRegression(max_iter=1000),
        "Linear SVM": LinearSVC()
    }

    results = []

    for name, model in models.items():

        model.fit(X_train_tfidf, y_train)

        predictions = model.predict(X_test_tfidf)

        results.append({

            "Model": name,

            "Accuracy": round(
                accuracy_score(y_test, predictions) * 100, 2
            ),

            "Precision": round(
                precision_score(
                    y_test,
                    predictions,
                    pos_label="spam",
                    zero_division=0
                ) * 100, 2
            ),

            "Recall": round(
                recall_score(
                    y_test,
                    predictions,
                    pos_label="spam",
                    zero_division=0
                ) * 100, 2
            ),

            "F1-score": round(
                f1_score(
                    y_test,
                    predictions,
                    pos_label="spam",
                    zero_division=0
                ) * 100, 2
            )

        })

    return pd.DataFrame(results)


if st.button("🚀 Compare ML Models"):

    try:

        with st.spinner(
            "Downloading dataset and training models..."
        ):

            comparison_data = load_sms_dataset()

            results = compare_models(comparison_data)

        st.success("Model comparison completed!")

        st.subheader("📊 Model Performance")

        st.dataframe(
            results,
            use_container_width=True,
            hide_index=True
        )

        st.subheader("📈 Performance Chart")

        st.bar_chart(
            results.set_index("Model")[
                ["Accuracy", "Precision", "Recall", "F1-score"]
            ]
        )

        best_model = results.loc[
            results["F1-score"].idxmax()
        ]

        st.success(
            f"Best model by spam F1-score: "
            f"{best_model['Model']}"
        )

        st.caption(
            "Dataset: UCI SMS Spam Collection. "
            "All models use the same stratified train/test split."
        )

    except Exception as e:

        st.error(f"Model comparison failed: {e}")


# ==========================================
# FOOTER
# ==========================================

st.caption("SmartSMS | Data Science Project")
