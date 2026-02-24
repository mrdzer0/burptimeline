from burp_timeline_parser import parse_burp_file
r = parse_burp_file('2026-02-14_softcheck.burp')
print('\n=== Annotations ===')
for a in r.annotations:
    print(f'Note: {a.note}')
    print(f'Method: {a.method}')
    print(f'Host: {a.host}')
    print(f'Path: {a.path}')
    print(f'Collection: {a.collection}')
    print('---')
