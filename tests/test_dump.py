from burp_timeline_parser import parse_burp_file
import re

with open('2026-02-14_softcheck.burp', 'rb') as f:
    data = f.read()

text_marker = b"\xd0\x00\x00\x00\x64\x00"
note_header = b"\x03\x01\x00\x0d\x02\x00\x15\x03\x00\x19"

pos = 0
found = 0
while True:
    pos = data.find(text_marker, pos)
    if pos < 0:
        break
    
    lookback = data[max(0, pos - 40):pos]
    if note_header not in lookback:
        pos += 1
        continue
        
    text_start = pos + len(text_marker)
    chars = []
    i = text_start
    while i + 1 < len(data) and i < text_start + 200:
        ch = data[i:i + 2]
        if ch == b"\x00\x00":
            break
        chars.append(ch)
        i += 2
    if chars:
        note_text = b"".join(chars).decode('utf-16-le', errors='replace')
        if "return true;" in note_text or "SQL Injection potential" in note_text:
            print(f"--- Note Found: {note_text} at offset {pos} ---")
            
            # search for requests around it
            window = data[max(0, pos - 8000):pos]
            for m in [b'GET ', b'POST ', b'PUT ', b'DELETE ', b'OPTIONS ']:
                idx = window.rfind(m)
                if idx >= 0:
                    print(f"Method {m} found at offset {pos - 8000 + idx} (-{pos - (pos - 8000 + idx)} bytes away)")
                    print(f"Sample: {window[idx:idx+150]}")
            
    pos += 1
