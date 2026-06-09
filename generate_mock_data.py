import os
import pandas as pd
import random
import uuid

def generate_mock_dataset(output_path="data/useractivity.csv", num_rows=100):
    """Generates a synthetic user activity CSV dataset for the Isolation Forest pipeline."""
    # Ensure directory exists
    dir_name = os.path.dirname(output_path)
    if dir_name:
        os.makedirs(dir_name, exist_ok=True)
    
    data = []
    # Add a specific test user first to ensure dynamic test match
    test_user_id = "3ca2dfa1-2b31-4e39-b0bf-1234567890ab"
    
    # Generate records
    for i in range(num_rows):
        if i == 0:
            user_id = test_user_id
        else:
            user_id = str(uuid.uuid4())
            
        # Standard normal behavior
        file_reads = random.randint(5, 50)
        usb_inserts = random.choices([0, 1, 2], weights=[0.85, 0.12, 0.03])[0]
        unauthorized_paths = random.choices([0, 1], weights=[0.97, 0.03])[0]
        large_files = random.randint(0, 3)
        
        # Format session duration as H:MM:SS
        hours = random.randint(0, 8)
        minutes = random.randint(0, 59)
        seconds = random.randint(0, 59)
        duration_str = f"{hours}:{minutes:02d}:{seconds:02d}"
        
        # Inject occasional anomalies for ML training to catch
        if random.random() < 0.05:
            # Volumetric anomalous behavior (high activity)
            file_reads = random.randint(200, 1000)
            usb_inserts = random.randint(5, 15)
            unauthorized_paths = random.randint(3, 10)
            large_files = random.randint(10, 40)
            duration_str = f"{random.randint(12, 24)}:{minutes:02d}:{seconds:02d}"
            
        data.append({
            "userId": user_id,
            "sessionDuration": duration_str,
            "fileAccesses": file_reads,
            "usbInsertions": usb_inserts,
            "unauthorizedAccesses": unauthorized_paths,
            "largeFileAccesses": large_files,
            "anomalousActivity": "No"
        })
        
    df = pd.DataFrame(data)
    df.to_csv(output_path, index=False)
    print(f"[✓] Generated mock dataset at: {output_path}")

if __name__ == "__main__":
    generate_mock_dataset()
