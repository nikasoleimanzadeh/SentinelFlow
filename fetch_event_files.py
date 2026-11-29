"""Retrieve metadata from public mirrors in Coder; never fabricate missing data."""
from pathlib import Path
from urllib.request import Request, urlopen
import hashlib, csv, io, json
ROOT=Path(__file__).resolve().parent
DEST=ROOT/'Data'/'External'; DEST.mkdir(parents=True,exist_ok=True)
SOURCES={
 'UNSW-NB15_LIST_EVENTS.csv': [
 'https://media.githubusercontent.com/media/jamshaid120/UNSW_NB15-Complete-dataset/main/UNSW-NB15_LIST_EVENTS.csv',
 'https://www.unsw.adfa.edu.au/unsw-canberra-cyber/cybersecurity/ADFA-NB15-Datasets/UNSW-NB15_LIST_EVENTS.csv'],
 'NUSW-NB15_GT.csv': [
 'https://raw.githubusercontent.com/dmonde13/zeek-network-traffic-classification/main/NUSW-NB15_GT.csv',
 'https://raw.githubusercontent.com/saraha018/Zeek_Analysis-CS4990_Project/main/NUSW-NB15_GT.csv',
 'https://www.unsw.adfa.edu.au/unsw-canberra-cyber/cybersecurity/ADFA-NB15-Datasets/NUSW-NB15_GT.csv']}
EVENT_SHA='5b40f8128e2c87e691157c76debde04c328b0eb66bab97f1e7e17625f84497f2'
GT_REFERENCE_SHA='6d27542cb6457db599e0a78274ac141fec0296531f00ac5569551a276c5ab1a8'
manifest={}
def check(name,raw):
    if len(raw)<100 or raw.lstrip().startswith((b'<',b'version https://git-lfs',b'PK')): raise ValueError('not a CSV')
    sha=hashlib.sha256(raw).hexdigest()
    if 'LIST_EVENTS' in name and sha!=EVENT_SHA: raise ValueError('event file differs from known mirror SHA256')
    reader=csv.reader(io.StringIO(raw.decode('latin1')))
    header=next(reader); row=next(reader)
    if len(header)<3 or len(row)<3: raise ValueError('invalid CSV structure')
    if '_GT' in name and sha!=GT_REFERENCE_SHA: raise ValueError('GT differs from published reference SHA256; obtain official copy manually')
    return sha
for name,urls in SOURCES.items():
    target=DEST/name
    alternate=DEST/'UNSW-NB15_GT.csv' if '_GT' in name else target
    existing=next((p for p in (target,alternate) if p.exists()),None)
    if existing:
        print('Already present:',existing,'(manual copy; inspect notebook schema)'); continue
    for url in urls:
        try:
            with urlopen(Request(url,headers={'User-Agent':'SentinelFlow academic research'}),timeout=25) as r: raw=r.read(80_000_001)
            if len(raw)>80_000_000: raise ValueError('unexpected size')
            sha=check(name,raw)
            target.write_bytes(raw); manifest[name]={'url':url,'sha256':sha,'bytes':len(raw)}
            print('Saved',target); break
        except Exception as e: print('Unavailable:',url,type(e).__name__,str(e)[:150])
    else: print('MANUAL DOWNLOAD REQUIRED:',name)
if manifest:
    path=DEST/'event_sources.json'; prior=json.loads(path.read_text()) if path.exists() else {}; prior.update(manifest); path.write_text(json.dumps(prior,indent=2))
print('Official source: https://research.unsw.edu.au/projects/unsw-nb15-dataset')
