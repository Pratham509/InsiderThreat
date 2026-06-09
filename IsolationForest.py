import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import warnings

# Suppress warnings
warnings.filterwarnings('ignore')

def perform_eda(df):
    """Generates and saves visual EDA reports using numeric features."""
    print("[→] Generating Exploratory Data Analysis (EDA) reports...")
    
    # 1. Basic Stats
    print("\n--- Summary Statistics ---")
    numeric_cols = df.select_dtypes(include=[np.number])
    print(numeric_cols.describe())
    
    # 2. Correlation Matrix
    if not numeric_cols.empty:
        print("[→] Saving correlation_matrix.png...")
        plt.figure(figsize=(14, 10))
        corr = numeric_cols.corr()
        sns.heatmap(corr, annot=True, cmap='coolwarm', fmt=".2f", linewidths=0.5)
        plt.title('Feature Correlation Matrix')
        plt.tight_layout()
        plt.savefig('correlation_matrix.png')
        plt.close()
    
    # 3. Feature Distributions (Plot up to 4 continuous numeric features)
    features_to_plot = [f for f in numeric_cols.columns if f != 'isolation_forest_score'][:4]
    
    if len(features_to_plot) > 0:
        print("[→] Saving feature_distributions.png...")
        num_features = len(features_to_plot)
        rows = 2 if num_features > 2 else 1
        cols = 2 if num_features >= 2 else 1
        
        fig, axes = plt.subplots(rows, cols, figsize=(14, 10 if rows > 1 else 5))
        fig.suptitle('Distributions of Continuous Features', fontsize=16)
        
        # Flatten axes array for easy iteration if multi-dimensional
        if num_features > 1:
            axes_flat = axes.flatten()
        else:
            axes_flat = [axes]
            
        for i, feature in enumerate(features_to_plot):
            sns.histplot(data=df, x=feature, kde=True, ax=axes_flat[i], color='skyblue')
            axes_flat[i].set_title(f'Distribution of {feature}')
            
        plt.tight_layout()
        plt.savefig('feature_distributions.png')
        plt.close()
    else:
        print("[-] No numeric columns available for distribution plots.")

def train_isolation_forest(df, features_to_drop=None):
    """
    Trains the Isolation Forest model and generates normalized anomaly scores (0-100).
    
    Args:
        df: pandas DataFrame containing the dataset
        features_to_drop: list of columns (e.g. ID columns) to exclude from training
    """
    print("\n[→] Training Isolation Forest Model...")
    
    if features_to_drop is None:
        features_to_drop = []
        
    # Drop identifier columns and select only numeric features for training
    training_cols = [c for c in df.columns if c not in features_to_drop]
    X_train = df[training_cols].select_dtypes(include=[np.number])
    
    if X_train.empty:
        raise ValueError("No numeric features available for training Isolation Forest.")
        
    print(f"[→] Selected features for training: {list(X_train.columns)}")
    print("[→] Normalizing features to give equal weightage...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    
    contamination = 'auto'
    print(f"[→] Using contamination rate: {contamination}")
    
    # Initialize and fit Isolation Forest
    iso_forest = IsolationForest(n_estimators=100, contamination=contamination, random_state=42)
    iso_forest.fit(X_train_scaled)
    
    # Generate raw decision scores (negative = anomaly, positive = normal)
    raw_scores = iso_forest.decision_function(X_train_scaled)
    
    # Invert the scores so larger = more anomalous
    inverted_scores = -raw_scores
    
    # Min-max scaling to 0-100 anomaly scores
    min_val = np.min(inverted_scores)
    max_val = np.max(inverted_scores)
    
    if max_val > min_val:
        normalized_scores = ((inverted_scores - min_val) / (max_val - min_val)) * 100
    else:
        normalized_scores = np.zeros_like(inverted_scores)
        
    df['isolation_forest_score'] = np.round(normalized_scores, 2)
    
    print("[✓] Model trained and 0-100 scores generated!")
    return df

def evaluate_model(df, id_column=None):
    """Compares the model's scores and prints the top anomalies."""
    print("\n" + "="*80)
    print("MODEL EVALUATION & TOP ANOMALIES".center(80))
    print("="*80)
    
    if 'isolation_forest_score' not in df.columns:
        print("[✗] No anomaly scores found in the dataframe.")
        return
        
    # Sort by the most anomalous
    df_sorted = df.sort_values(by='isolation_forest_score', ascending=False)
    
    print(f"\nTop 5 Most Anomalous Samples Detected by Model:")
    top_5 = df_sorted.head(5)
    for index, row in top_5.iterrows():
        sample_id = row.get(id_column, index) if id_column else index
        score = row['isolation_forest_score']
        print(f"  • Sample ID: {sample_id} | Score: {score}/100")

if __name__ == "__main__":
    import sys
    
    print("="*80)
    print("Isolation Forest ML Pipeline")
    print("="*80)
    
    if len(sys.argv) < 2:
        print("Usage: python IsolationForest.py <path_to_csv_dataset> [id_column]")
        print("Example: python IsolationForest.py data/useractivity.csv userId")
        sys.exit(1)
        
    dataset_path = sys.argv[1]
    id_col = sys.argv[2] if len(sys.argv) > 2 else None
    
    try:
        # 1. Load Data
        print(f"[→] Loading dataset from: {dataset_path}")
        df = pd.read_csv(dataset_path)
        print(f"[✓] Successfully loaded {len(df)} rows.")
        
        # 2. EDA
        perform_eda(df)
        
        # 3. Train Model
        # Exclude ID column from training features
        features_to_drop = [id_col] if id_col else []
        df = train_isolation_forest(df, features_to_drop=features_to_drop)
        
        # 4. Evaluate
        evaluate_model(df, id_column=id_col)
        
        # 5. Save output
        output_csv = "scored_dataset.csv"
        df.to_csv(output_csv, index=False)
        print(f"\n[✓] Full scored dataset saved to {output_csv}")
        
    except Exception as e:
        print(f"\n[✗] ERROR: {e}")
        
    print("\n" + "="*80)
    print("Pipeline Complete!")
    print("="*80)
