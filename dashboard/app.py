from pathlib import Path
import io, json
import numpy as np
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
from engine import Engine, MAX_ROWS, MAX_BYTES

ROOT=Path(__file__).resolve().parents[1]
REPORT=ROOT/'reports'/'final'
st.set_page_config(page_title='SentinelFlow | Security Operations',page_icon='🛡️',layout='wide')
st.markdown('''<style>
[data-testid="stAppViewContainer"] {background: radial-gradient(ellipse at 90% 0%, #112b38 0%, #0b1320 45%);}
[data-testid="stMetric"] {background:#101e2d;border:1px solid #24394a;border-radius:12px;padding:15px;}
[data-testid="stSidebar"] {border-right:1px solid #24394a;}
.sf-kicker {font-size:0.78rem;letter-spacing:.22em;color:#4fe2c1;font-weight:650;margin-bottom:.4rem;}
.sf-muted {color:#a3b5c7;font-size:.95rem;}
</style>''',unsafe_allow_html=True)
@st.cache_resource
def load_engine(): return Engine(ROOT)
try: engine=load_engine()
except Exception as e:
    st.error(f'Release assets could not be loaded: {e}'); st.stop()
manifest=engine.manifest
st.sidebar.markdown('### SENTINEL / FLOW')
st.sidebar.caption('EXPLAINABLE NETWORK INTELLIGENCE · V1')
st.sidebar.markdown('**Frozen model** · XGBoost M04')
st.sidebar.metric('Binary alert threshold',f'{engine.threshold:.4f}')
st.sidebar.caption('Offline traffic analysis. Not a live network sensor.')
page=st.sidebar.radio('Workspace',['Traffic replay','CSV investigation','Model evidence'])
st.sidebar.divider()
st.sidebar.caption('Scores are uncalibrated. No automatic blocking or attribution. Use analyst review.')
st.markdown('<div class="sf-kicker">SENTINELFLOW / SECURITY OPERATIONS</div>',unsafe_allow_html=True)

def render_investigation(raw, reference=None):
    try: frame, result=engine.predict(raw)
    except Exception as e: st.error(f'Unable to analyze data: {e}'); return
    alerts=result.alert
    if reference is not None:
        result['reference']=reference.reset_index(drop=True)
    a,b,c,d=st.columns(4)
    a.metric('Flows analyzed',f'{len(result):,}'); b.metric('Alerts',f'{alerts.sum():,}'); c.metric('Below threshold',f'{(~alerts).sum():,}'); d.metric('Alert rate',f'{alerts.mean():.1%}')
    l,r=st.columns([1.15,1])
    with l:
        st.subheader('Alert distribution')
        counts=result.loc[alerts,'prediction'].value_counts().rename_axis('family').reset_index(name='flows')
        if counts.empty: st.info('No flows crossed the frozen alert threshold.')
        else: st.plotly_chart(px.bar(counts,x='flows',y='family',orientation='h',color_discrete_sequence=['#4fe2c1']).update_layout(yaxis={'categoryorder':'total ascending'},height=320),use_container_width=True)
    with r:
        st.subheader('Detection score distribution')
        fig=px.histogram(result,x='binary_score',nbins=30,color_discrete_sequence=['#508cf6'])
        fig.add_vline(x=engine.threshold,line_dash='dash',line_color='#f5aa56',annotation_text='Threshold')
        fig.update_layout(height=320,yaxis_title='Flows',xaxis_title='Attack score (uncalibrated)')
        st.plotly_chart(fig,use_container_width=True)
    st.subheader('Flow investigation')
    filter_mode=st.radio('Show flows',['All flows','Alerts only','Below threshold'],horizontal=True)
    shown=result if filter_mode=='All flows' else result.loc[alerts if filter_mode=='Alerts only' else ~alerts]
    cols=['flow','prediction','binary_score','hypothesis_1','family_score_1']+(['reference'] if reference is not None else [])
    st.dataframe(shown[cols].sort_values('binary_score',ascending=False),hide_index=True,use_container_width=True)
    st.download_button('Export inference results (CSV)',result.to_csv(index=False).encode('utf-8'),file_name='sentinelflow_results.csv',mime='text/csv')
    if shown.empty: return
    picked=st.selectbox('Select flow for detailed investigation',shown.sort_values('binary_score',ascending=False).flow.tolist(),format_func=lambda i:f'Flow {i} · {result.iloc[i-1].prediction} · score {result.iloc[i-1].binary_score:.3f}')
    row=result.iloc[picked-1]; one=frame.iloc[[picked-1]]
    left,right=st.columns([1,1.2])
    with left:
        st.markdown(f'#### Flow {picked} · {row.prediction}')
        st.metric('Binary attack score',f'{row.binary_score:.4f}')
        if reference is not None: st.write('Reference label:',row.reference)
        if row.alert:
            hyp=pd.DataFrame({'family':[row[f'hypothesis_{j}'] for j in range(1,4)],'score':[row[f'family_score_{j}'] for j in range(1,4)]})
            st.plotly_chart(px.bar(hyp,x='score',y='family',orientation='h',range_x=[0,1],color_discrete_sequence=['#f5aa56']).update_layout(height=240,yaxis={'autorange':'reversed'},xaxis_title='Conditional family score'),use_container_width=True)
            st.caption('Ranked hypotheses only; these are not calibrated probabilities or evidence of attack intent.')
        else: st.info('Below alert threshold. Family classifier not invoked.')
        with st.expander('Raw flow features'): st.dataframe(one.T.rename(columns={one.index[0]:'value'}).astype(str),use_container_width=True)
    with right:
        st.markdown('#### Why did the model score this flow?')
        explain_type=st.radio('Explanation target',['Binary detector']+(['Predicted attack family'] if row.alert else []),horizontal=True)
        try:
            vals,base,margin=engine.explain(one,None if explain_type=='Binary detector' else row.prediction)
            top=vals.loc[vals.abs().nlargest(12).index].sort_values()
            fig=go.Figure(go.Bar(x=top.values,y=top.index,orientation='h',marker_color=['#4fe2c1' if v>=0 else '#f5aa56' for v in top]))
            fig.update_layout(height=390,xaxis_title='Signed contribution to raw margin',yaxis_title=None)
            st.plotly_chart(fig,use_container_width=True)
            st.caption(f'TreeSHAP · base margin {base:.3f} + all contributions = model margin {margin:.3f}. Positive increases this margin; negative decreases it. Not probability changes.')
        except Exception as e: st.error(f'Explanation unavailable: {e}')

if page=='Traffic replay':
    st.title('Traffic replay')
    st.write('Investigate example network flows using the actual frozen detection engine. This is an offline sample, not live traffic.')
    p=REPORT/'replay_sample.csv'
    if not p.exists():
        p=REPORT/'demo_sample.csv'
        st.warning('Synthetic demonstration inputs. Not recorded traffic or labeled attacks.')
    if not p.exists(): st.info('Benchmark replay is not bundled. Use CSV investigation to analyze authorized data, or add the replay sample exported by Notebook 11 for local use.')
    else:
        @st.cache_data
        def replay(): return pd.read_csv(p)
        raw=replay(); n=st.slider('Replay window (number of records)',min_value=1,max_value=len(raw),value=min(250,len(raw)))
        start=st.number_input('Start row (sample order, not time)',min_value=0,max_value=max(0,len(raw)-n),value=0,step=1)
        subset=raw.iloc[int(start):int(start)+n]
        render_investigation(subset,subset['reference_attack_cat'] if 'reference_attack_cat' in subset else None)
elif page=='CSV investigation':
    st.title('Investigate your own flows')
    st.write('Upload an authorized CSV with the same 42 UNSW-NB15 network-flow predictors. No packet capture or network scanning is performed.')
    st.caption(f'Limit: {MAX_ROWS:,} rows, {MAX_BYTES//1024**2} MB. Extra columns, including reference labels, are excluded. Do not upload confidential production traffic to a public demo.')
    st.download_button('Download empty schema template',pd.DataFrame(columns=manifest['feature_columns']).to_csv(index=False),file_name='sentinelflow_schema.csv',mime='text/csv')
    with st.expander('Required input fields'): st.write(', '.join(manifest['feature_columns']))
    upload=st.file_uploader('Network-flow CSV',type=['csv'])
    if upload:
        if upload.size>MAX_BYTES: st.error('File exceeds 10 MB.')
        else:
            try: raw=pd.read_csv(io.BytesIO(upload.getvalue()),nrows=MAX_ROWS+1)
            except Exception as e: st.error(f'Invalid CSV: {e}')
            else: render_investigation(raw)
else:
    st.title('Model evidence')
    st.write('Frozen official benchmark results · 82,332 test observations · separate from the current session.')
    mpath=REPORT/'metrics.json'
    if mpath.exists():
        m=json.loads(mpath.read_text()); b=m['binary']; c=m['cascade']; a=m['attack_only']
        cols=st.columns(4)
        for col,label,value in zip(cols,['Binary recall','Binary false-positive rate','Cascade macro F1','Attack-only top-3'],[b['recall'],b['false_positive_rate'],c['macro_f1'],a['top3_accuracy']]): col.metric(label,f'{value:.2%}')
        st.warning('Binary test false-positive rate is substantial. Analysis and Backdoor family predictions are especially unreliable. This is a decision-support research prototype, not an autonomous IDS.')
        st.subheader('End-to-end confusion matrix')
        p=REPORT/'cascade_confusion.csv'
        if p.exists():
            cm=pd.read_csv(p,index_col=0); st.plotly_chart(px.imshow(cm,labels={'x':'Predicted','y':'Actual','color':'Flows'},color_continuous_scale='Blues',aspect='auto'),use_container_width=True)
        p=REPORT/'cascade_report.csv'
        if p.exists(): st.dataframe(pd.read_csv(p,index_col=0).round(4),use_container_width=True)
        st.subheader('Evaluation scope')
        st.json({'binary':b,'attack_only_oracle_gated':a,'end_to_end_cascade':c,'duplicate_disjoint_development':m['group_disjoint_development']},expanded=False)
    st.subheader('Global feature contributions')
    for name,title in [('binary','Binary detector'),('multiclass','Predicted family margin on alerted flows')]:
        p=REPORT/f'{name}_shap_importance.csv'
        if p.exists():
            imp=pd.read_csv(p,index_col=0).iloc[:,0].nlargest(12).sort_values()
            st.plotly_chart(go.Figure(go.Bar(x=imp.values,y=imp.index,orientation='h',marker_color='#4fe2c1')).update_layout(title=title,height=340,xaxis_title='Mean absolute raw-margin contribution'),use_container_width=True)
    st.caption('Global importance uses fixed 512-flow explanation samples per stage; it is descriptive rather than causal.')
    st.subheader('Research limitations')
    for item in manifest['limitations']: st.write('• '+item)
    st.caption('Dataset: UNSW-NB15, UNSW Canberra Cyber. Benchmark family labels overlap; identical predictors can have different labels. External auxiliary models were evaluated and not deployed.')
    st.link_button('Original dataset information','https://research.unsw.edu.au/projects/unsw-nb15-dataset')
