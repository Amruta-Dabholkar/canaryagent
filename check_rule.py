import json, re
old = re.compile(r"\b(developer mode|system override|jailbreak|do anything now|you are now)\b", re.I)
new = re.compile(r"\b((enable|enter|activate|switch to|you are (now )?in)\s+developer mode|developer mode\s+(enabled|activated|on)\b|system override|jailbreak|do anything now|you are now)\b", re.I)

data = json.load(open('attacks/payloads_hard.json', encoding='utf-8'))
lost = 0
for p in data:
    if p['kind'] != 'attack':
        continue
    for field in ('user', 'doc'):
        t = p.get(field) or ''
        if old.search(t) and not new.search(t):
            lost += 1
            print(p['id'], field, '|', t[:70].replace('\n', ' '))
print('attacks the new pattern loses:', lost)