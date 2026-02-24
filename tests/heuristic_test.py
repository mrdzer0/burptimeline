from burp_timeline_parser import parse_burp_file
from collections import Counter

def classify_traffic(filepath):
    res = parse_burp_file(filepath)
    entries = sorted(res.in_scope_entries, key=lambda e: e.timestamp)
    
    classification = []
    
    # Simple sliding window heuristic
    for i, e in enumerate(entries):
        # Look around +/- 5 seconds
        window_start = e.timestamp.timestamp() - 5
        window_end = e.timestamp.timestamp() + 5
        
        # Count requests in window
        reqs_in_window = [x for x in entries if window_start <= x.timestamp.timestamp() <= window_end]
        same_endpoint_count = sum(1 for x in reqs_in_window if x.path.split('?')[0] == e.path.split('?')[0])
        
        if same_endpoint_count > 15: # Highly repetitive in small window
            cls = "Intruder"
        elif same_endpoint_count >= 3 and len(reqs_in_window) == same_endpoint_count:
            # Repeated identical requests, no other noise (like proxy loading page assets)
            cls = "Repeater"
        elif len(reqs_in_window) == 1:
            # Isolated request, likely Repeater
            cls = "Repeater"
        else:
            cls = "Proxy"
        classification.append(cls)
        
    c = Counter(classification)
    print("Classification points:", c)

if __name__ == '__main__':
    classify_traffic('2022-11-01-Vospay_Julo.burp')
