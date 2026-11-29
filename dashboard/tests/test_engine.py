import json, sys
from pathlib import Path
import numpy as np
import pandas as pd
import pytest
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from engine import Engine, validate_frame, MAX_ROWS
ROOT=Path(__file__).resolve().parents[2]
M={'feature_columns':['duration','proto'],'categorical_columns':['proto']}
def test_schema():
    x=validate_frame(pd.DataFrame({'duration':['1.25'],'proto':['tcp'],'label':[1]}),M)
    assert list(x)==M['feature_columns'] and x.duration.iloc[0]==1.25
@pytest.mark.parametrize('bad',[None,'garbage',float('inf')])
def test_invalid_number(bad):
    with pytest.raises(ValueError): validate_frame(pd.DataFrame({'duration':[bad],'proto':['tcp']}),M)
def test_missing_column():
    with pytest.raises(ValueError): validate_frame(pd.DataFrame({'duration':[1]}),M)
def test_max_rows():
    with pytest.raises(ValueError): validate_frame(pd.DataFrame({'duration':[1]*(MAX_ROWS+1),'proto':['tcp']*(MAX_ROWS+1)}),M)
def test_release_replay():
    if not (ROOT/'models/release_manifest.json').exists(): pytest.skip('Requires exported Coder models')
    engine=Engine(ROOT)
    if not (ROOT/'reports/final/replay_sample.csv').exists():
        pytest.skip('Benchmark replay is local only')
    replay=pd.read_csv(ROOT/'reports/final/replay_sample.csv').head(100)
    frame, result=engine.predict(replay)
    np.testing.assert_allclose(result.binary_score,replay.binary_score,rtol=1e-6,atol=1e-7)
    assert result.prediction.tolist()==replay.cascade_prediction.tolist()
    assert (result.alert==(result.binary_score>=engine.threshold)).all()
    engine.explain(frame.iloc[[0]])
    ix=result.index[result.alert]
    if len(ix):
        i=ix[0]; engine.explain(frame.iloc[[i]],result.loc[i,'prediction'])


def test_public_demo():
    engine = Engine(ROOT)
    raw = pd.read_csv(ROOT/'reports/final/demo_sample.csv')
    frame, result = engine.predict(raw)
    assert len(result) == len(raw)
    engine.explain(frame.iloc[[0]])
