"""Load generated JSON or labeled directory trees of Python examples."""
import json
from pathlib import Path

def load(path=None):
    p=Path(path) if path else Path(__file__).resolve().with_name('synthetic.json')
    if not p.exists(): raise FileNotFoundError(f'Dataset not found: {p}; run python data/generate_dataset.py')
    if p.is_file():
        rows=json.loads(p.read_text(encoding='utf-8'))
        if not isinstance(rows,list): raise ValueError('Dataset JSON must contain a list of sample records')
        for i,row in enumerate(rows):
            if not {'code','label','family_id'} <= row.keys(): raise ValueError(f'Sample {i} needs code, label, and family_id')
        return rows
    root=p.resolve(); rows=[]
    for f in sorted(root.rglob('*.py')):
        if f.is_symlink() or not f.resolve().is_relative_to(root): continue
        # External layout: benign/*.py and malicious/*.py (label inferred from first folder).
        relative=f.relative_to(root); label=int(any(part.lower() in ('malicious','malware','bad') for part in relative.parts[:-1]))
        rows.append({'code':f.read_bytes().decode('utf-8-sig',errors='replace'),'label':label,'family_id':str(relative.parent),'path':str(relative)})
    return rows
