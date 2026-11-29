"""Frozen SentinelFlow inference; never load user-supplied model artifacts."""
from pathlib import Path
import hashlib, json
import numpy as np
import pandas as pd
import joblib
import xgboost as xgb

MAX_ROWS = 5000
MAX_BYTES = 10 * 1024 * 1024

def validate_frame(frame, manifest):
    features = manifest['feature_columns']; cats = set(manifest['categorical_columns'])
    if not 1 <= len(frame) <= MAX_ROWS:
        raise ValueError(f'Provide 1–{MAX_ROWS:,} rows.')
    if frame.columns.duplicated().any():
        raise ValueError('Duplicate column names are not supported.')
    missing = [f for f in features if f not in frame]
    if missing:
        raise ValueError('Missing required columns: ' + ', '.join(missing))
    out = frame.loc[:, features].copy().reset_index(drop=True)
    for c in features:
        if c in cats:
            if out[c].isna().any(): raise ValueError(f'Missing category in {c}.')
            out[c] = out[c].astype(str).str.strip()
            if out[c].str.len().eq(0).any() or out[c].str.len().gt(128).any():
                raise ValueError(f'Empty or excessively long category in {c}.')
        else:
            s = pd.to_numeric(out[c], errors='coerce')
            if not np.isfinite(s.to_numpy(dtype=float)).all():
                raise ValueError(f'Non-numeric, missing or infinite values in {c}.')
            out[c] = s.astype(float)
    return out

def file_hash(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()

class Engine:
    def __init__(self, root):
        folder = Path(root) / 'models'
        self.manifest = json.loads((folder/'release_manifest.json').read_text())
        self.threshold = float(self.manifest['decision_threshold'])
        self.classes = np.asarray(self.manifest['attack_classes'])
        loaded = []
        for k in ('binary_model','multiclass_model','label_encoder'):
            name = self.manifest[k]
            if Path(name).name != name: raise ValueError('Unexpected artifact path')
            p = folder / name
            if file_hash(p) != self.manifest['artifacts_sha256'][name]:
                raise ValueError(f'Artifact checksum mismatch: {name}')
            loaded.append(joblib.load(p))
        self.binary, self.multi, self.encoder = loaded
        assert list(self.binary.classes_) == [0,1]
        assert list(self.multi.classes_) == list(range(len(self.classes)))
        assert list(self.encoder.classes_) == list(self.classes)
        assert list(self.binary.feature_names_in_) == self.manifest['feature_columns'] == list(self.multi.feature_names_in_)
        # Limit per-request CPU contention; does not change frozen tree weights.
        for model in (self.binary,self.multi):
            model.named_steps['classifier'].get_booster().set_param({'nthread': 2})
    def predict(self, raw):
        frame = validate_frame(raw, self.manifest)
        score = self.binary.predict_proba(frame)[:,1]
        alert = score >= self.threshold
        out = pd.DataFrame({'flow':np.arange(1,len(frame)+1),'binary_score':score,'alert':alert,'prediction':'Normal'})
        for i in range(1,4):
            out[f'hypothesis_{i}'] = ''
            out[f'family_score_{i}'] = np.nan
        if alert.any():
            p = self.multi.predict_proba(frame.loc[alert])
            order = np.argsort(-p,axis=1)[:,:3]
            out.loc[alert,'prediction'] = self.classes[order[:,0]]
            for j in range(3):
                out.loc[alert,f'hypothesis_{j+1}'] = self.classes[order[:,j]]
                out.loc[alert,f'family_score_{j+1}'] = p[np.arange(len(p)),order[:,j]]
        return frame,out
    def explain(self, frame, family=None):
        """Exact native TreeSHAP; one flow, signed raw-margin contributions."""
        if len(frame)!=1: raise ValueError('Select exactly one flow.')
        model = self.binary if family is None else self.multi
        cls = 0 if family is None else list(self.classes).index(family)
        pre=model.named_steps['preprocessor']; booster=model.named_steps['classifier'].get_booster()
        dm=xgb.DMatrix(pre.transform(frame))
        c=booster.predict(dm,pred_contribs=True,strict_shape=True)[0,cls]
        margin=float(booster.predict(dm,output_margin=True,strict_shape=True)[0,cls])
        values=dict.fromkeys(self.manifest['feature_columns'],0.0)
        for name,v in zip(pre.get_feature_names_out(),c[:-1]):
            bare=name.split('__',1)[-1]
            key=bare if bare in values else next(k for k in self.manifest['categorical_columns'] if bare.startswith(k+'_'))
            values[key]+=float(v)
        np.testing.assert_allclose(sum(values.values())+c[-1],margin,rtol=1e-4,atol=2e-4)
        return pd.Series(values,name='contribution'),float(c[-1]),margin
