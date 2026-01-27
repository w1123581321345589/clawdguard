import json
import re
from pathlib import Path
from datetime import datetime, timezone
from typing import Optional, Dict, List

SUBSCRIBERS_FILE = Path.home() / ".clawdguard_subscribers.json"

def is_valid_email(email: str) -> bool:
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return bool(re.match(pattern, email.strip()))

def save_email(email: str, source: str = "cli", scan_summary: Optional[Dict] = None) -> bool:
    email = email.strip().lower()
    
    subscribers = []
    if SUBSCRIBERS_FILE.exists():
        try:
            subscribers = json.loads(SUBSCRIBERS_FILE.read_text())
        except:
            subscribers = []
    
    if any(s.get("email") == email for s in subscribers):
        return False
    
    subscribers.append({
        "email": email,
        "subscribed_at": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "scan_summary": scan_summary
    })
    
    SUBSCRIBERS_FILE.write_text(json.dumps(subscribers, indent=2))
    return True

def get_all_subscribers() -> List[Dict]:
    if not SUBSCRIBERS_FILE.exists():
        return []
    try:
        return json.loads(SUBSCRIBERS_FILE.read_text())
    except:
        return []
