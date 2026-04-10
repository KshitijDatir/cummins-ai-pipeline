"""
export_issues.py
----------------
Utility script to fetch all issue records from the MongoDB tracker database
and export them to a JSON file for analysis or dashboard seeding.
"""

import os
import json
from datetime import datetime
from bson import json_util
from pymongo import MongoClient
from dotenv import load_dotenv

# Load configuration
load_dotenv()

TRACKER_DB_URI  = os.getenv("TRACKER_DB_URI", os.getenv("LOG_DB_URI", ""))
TRACKER_DB_NAME = os.getenv("TRACKER_DB_NAME", "aiops_tracker")
TRACKER_COLL    = os.getenv("TRACKER_COLLECTION", "issues")
EXPORT_FILENAME = "issues_export.json"

def export_to_json():
    if not TRACKER_DB_URI:
        print("❌ Error: TRACKER_DB_URI not found in .env file.")
        return

    try:
        print(f"📡 Connecting to MongoDB: {TRACKER_DB_NAME}.{TRACKER_COLL}...")
        client = MongoClient(TRACKER_DB_URI, serverSelectionTimeoutMS=5000)
        db = client[TRACKER_DB_NAME]
        collection = db[TRACKER_COLL]

        # Fetch all records
        print("🔍 Fetching all issue records...")
        cursor = collection.find({})
        issues = list(cursor)

        if not issues:
            print("📭 No issues found in the database.")
            return

        print(f"✅ Found {len(issues)} issues.")

        # Serialize to JSON (using bson.json_util to handle datetime objects)
        print(f"📂 Exporting to {EXPORT_FILENAME}...")
        with open(EXPORT_FILENAME, "w", encoding="utf-8") as f:
            # We use json_util.dumps to handle MongoDB specific types like ISODate
            # then reload and dump with standard json for 'clean' formatting if desired
            # or just leave as is for maximum compatibility.
            json_data = json_util.dumps(issues, indent=4)
            f.write(json_data)

        print(f"🎉 Export complete! File saved as {EXPORT_FILENAME}")

    except Exception as e:
        print(f"❌ An error occurred: {e}")

if __name__ == "__main__":
    export_to_json()
