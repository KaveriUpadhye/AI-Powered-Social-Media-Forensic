
import pandas as pd

# Load the email dataset
df = pd.read_csv("ml/dataset/meajor_cleaned_preprocessed.csv")

# Display dataset information
print("Original dataset shape:", df.shape)
print("Dataset loaded successfully!")


# Handle missing email content
df['subject'] = df['subject'].fillna('')
df['body'] = df['body'].fillna('')
print("Missing subjects:", df['subject'].isna().sum())
print("Missing bodies:", df['body'].isna().sum())


# Combine subject and body
df['email_text'] = df['subject'] + ' ' + df['body']
print("Email text created successfully!")
print(df[['email_text', 'label']].head(2))


# Remove duplicate emails
df = df.drop_duplicates(subset=['email_text'])
print("Dataset shape after removing duplicates:", df.shape)

# Remove emails with missing labels
df = df.dropna(subset=['label'])
print("Missing labels after cleaning:", df['label'].isna().sum())
print("Final dataset shape:", df.shape)


# Separate input and output
X = df['email_text']
print("Missing labels:", df['label'].isna().sum())
y = df['label']
print("Input data shape:", X.shape)
print("Output data shape:", y.shape)


from sklearn.model_selection import train_test_split
# Split dataset into training and testing
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    random_state=42,
    stratify=y
)
print("Training emails:", len(X_train))
print("Testing emails:", len(X_test))


from sklearn.feature_extraction.text import TfidfVectorizer
# Create TF-IDF vectorizer
tfidf = TfidfVectorizer(max_features=10000)
# Learn from training emails and convert them into numbers
X_train_tfidf = tfidf.fit_transform(X_train)
# Convert testing emails using the same learned vocabulary
X_test_tfidf = tfidf.transform(X_test)
print("Training TF-IDF shape:", X_train_tfidf.shape)
print("Testing TF-IDF shape:", X_test_tfidf.shape)



from sklearn.linear_model import LogisticRegression
# Create the ML model
model = LogisticRegression(max_iter=1000)
# Train the model
model.fit(X_train_tfidf, y_train)
print("Model training completed successfully!")

# Predict using test emails
y_pred = model.predict(X_test_tfidf)
print("Predictions:", y_pred[:10])
print("Actual labels:", y_test.iloc[:10].tolist())

from sklearn.metrics import accuracy_score, classification_report
# Calculate accuracy
accuracy = accuracy_score(y_test, y_pred)
print("Model Accuracy:", accuracy)
# Detailed performance report
print(classification_report(y_test, y_pred))

import joblib
# Save the trained ML model
joblib.dump(model, "ml/email_model.pkl")
# Save the TF-IDF vectorizer
joblib.dump(tfidf, "ml/tfidf_vectorizer.pkl")
print("Model and vectorizer saved successfully!")

# Load saved model
loaded_model = joblib.load("ml/email_model.pkl")
# Load saved vectorizer
loaded_tfidf = joblib.load("ml/tfidf_vectorizer.pkl")
print("Saved model loaded successfully!")
print("Saved vectorizer loaded successfully!")