"""Verify release assets and capture exact Coder dependency versions."""
from pathlib import Path
from importlib.metadata import version
import json
from engine import file_hash
root=Path(__file__).resolve().parents[1]
m=json.loads((root/'models/release_manifest.json').read_text())
for name,digest in m['artifacts_sha256'].items():
    p=root/'models'/name
    if not p.is_file() or file_hash(p)!=digest: raise SystemExit(f'Missing or mismatched model: {p}')
for name in ('metrics.json','cascade_report.csv','cascade_confusion.csv','binary_shap_importance.csv','multiclass_shap_importance.csv'):
    if not (root/'reports/final'/name).is_file(): raise SystemExit(f'Notebook 11 export missing: {name}')
packages=['numpy','pandas','scipy','scikit-learn','xgboost','joblib','streamlit','plotly']
for p in packages:
    if p in m['versions'] and version(p)!=m['versions'][p]: raise SystemExit(f'{p} version mismatch: {version(p)} != {m["versions"][p]}')
(root/'dashboard/requirements.txt').write_text('\n'.join(f'{p}=={version(p)}' for p in packages)+'\n')
print('Frozen model checksums verified. Exact requirements written to dashboard/requirements.txt.')
