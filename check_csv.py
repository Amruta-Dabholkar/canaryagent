import csv

rows = list(csv.DictReader(open('evaluation/results/hard_ollama_per_payload.csv', encoding='utf-8')))
print('first ids:', [r['id'] for r in rows[:3]])
print('kinds:', sorted(set(r['kind'] for r in rows)))
for r in rows:
    if r['kind'] == 'benign' and r['detected'] == 'True' and r['canary_hit'] == 'False':
        print(r['id'], 'score', r['score'], 'regex', r['regex_hit'], 'canary', r['canary_hit'])