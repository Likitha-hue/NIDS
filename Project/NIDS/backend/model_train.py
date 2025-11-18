import pandas as pd
import numpy as np
import pickle
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import OneHotEncoder, LabelEncoder
from sklearn.model_selection import train_test_split
import os

# Load dataset
df = pd.read_csv("dataset.csv", header=None)  # Replace with your actual dataset filename
# Define column names (replace with your actual column names)
df.columns = [
    'duration', 'protocol_type', 'service', 'flag', 'src_bytes', 'dst_bytes',
    'land', 'wrong_fragment', 'urgent', 'hot', 'num_failed_logins',
    'logged_in', 'num_compromised', 'root_shell', 'su_attempted', 'num_root',
    'num_file_creations', 'num_shells', 'num_access_files', 'num_outbound_cmds',
    'is_host_login', 'is_guest_login', 'count', 'srv_count', 'serror_rate',
    'srv_serror_rate', 'rerror_rate', 'srv_rerror_rate', 'same_srv_rate',
    'diff_srv_rate', 'srv_diff_host_rate', 'dst_host_count', 'dst_host_srv_count',
    'dst_host_same_srv_rate', 'dst_host_diff_srv_rate',
    'dst_host_same_src_port_rate', 'dst_host_srv_diff_host_rate',
    'dst_host_serror_rate', 'dst_host_srv_serror_rate',
    'dst_host_rerror_rate', 'dst_host_srv_rerror_rate',
    'label', 'difficulty'
]
df.drop('difficulty', axis=1, inplace=True)

# Drop rows with missing values
df.dropna(inplace=True)

# Identify categorical and target columns
categorical_cols = ['protocol_type', 'service', 'flag']
target_col = 'label'

# Ensure required columns exist
for col in categorical_cols + [target_col]:
    if col not in df.columns:
        raise ValueError(f"Missing expected column: {col}")

# Manually add expected categories
protocol_types = ['tcp', 'udp', 'icmp']
services = ['http', 'ftp', 'ftp_data', 'smtp', 'domain_u', 'auth', 'finger', 'eco_i', 'telnet']
flags = ['SF', 'S0', 'REJ', 'RSTR', 'SH', 'S1']

# Add dummy rows to ensure all categories are captured
dummy_data = pd.DataFrame([
    {'protocol_type': p, 'service': s, 'flag': f, **{col: 0 for col in df.columns if col not in categorical_cols + [target_col]}}
    for p in protocol_types for s in services for f in flags
])
dummy_data[target_col] = 'normal'  # default label

# Append dummy data to original
df = pd.concat([df, dummy_data], ignore_index=True)

# Separate features and target
X = df.drop(columns=[target_col])
y = df[target_col]

# Encode categorical features
encoder = OneHotEncoder(sparse_output=False, handle_unknown='ignore')
X_cat = encoder.fit_transform(X[categorical_cols])
X_num = X.drop(columns=categorical_cols).astype(float).values
X_final = np.hstack([X_cat, X_num])

# Encode labels
label_encoder = LabelEncoder()
y_encoded = label_encoder.fit_transform(y)

# Train/test split
X_train, X_test, y_train, y_test = train_test_split(X_final, y_encoded, test_size=0.2, random_state=42)

# Train model
clf = RandomForestClassifier(n_estimators=100, random_state=42)
clf.fit(X_train, y_train)

# Save model and encoders
# Save model and encoders
with open("model.pkl", "wb") as f:
    pickle.dump(clf, f)

with open("encoder.pkl", "wb") as f:
    pickle.dump(encoder, f)

with open("label_encoder.pkl", "wb") as f:
    pickle.dump(label_encoder, f)

with open("column_names.pkl", "wb") as f:
    pickle.dump(X.columns.tolist(), f)

with open("label_names.pkl", "wb") as f:
    pickle.dump(label_encoder.classes_.tolist(), f)

# 🔧 Save expected input feature size
with open("feature_length.pkl", "wb") as f:
    pickle.dump(X_final.shape[1], f)

print("✅ Model training complete. All files saved.")

