
import streamlit as st
import joblib
import re

# Load saved model
model = joblib.load("models/spam_model.pkl")
tfidf = joblib.load("models/tfidf_vectorizer.pkl")

# Clean SMS
def clean_text(text):
    text = text.lower()
    text = re.sub(r"http\S+|www\S+", "", text)
    text = re.sub(r"[^a-zA-Z\s]", "", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip()

# Website design
st.set_page_config(page_title="SMS Spam Detector", page_icon="📩")

st.title("📩 SMS Spam Detector")
st.write("Enter any SMS message to check whether it is Spam or Normal.")

message = st.text_area("Enter your SMS here:")

if st.button("Check Message"):
    if message.strip():
        cleaned = clean_text(message)
        features = tfidf.transform([cleaned])
        prediction = model.predict(features)[0]

        if prediction == 1:
            st.error("🚨 This is a SPAM message!")
        else:
            st.success("✅ This is a NORMAL (HAM) message!")
    else:
        st.warning("Please enter a message first.")
