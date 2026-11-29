# SentinelFlow 09 — Expert fusion

Extract into `/workspace/SentinelFlow`. The archive contains code, not the two raw CSV files: attempts to download those files from the assistant environment failed (network blocked / Git LFS pointer). No placeholder datasets are included.

1. Run `python fetch_event_files.py` in the project root. This tries public mirrors and verifies known hashes; availability is not guaranteed. If missing, open the official UNSW dataset page https://research.unsw.edu.au/projects/unsw-nb15-dataset, follow the download folder link, and upload only `NUSW-NB15_GT.csv` (or `UNSW-NB15_GT.csv`) and `UNSW-NB15_LIST_EVENTS.csv` to `Data/External/`. Preserve original files.
2. For actual independent external experts, obtain NF-ToN-IoT-v2 from https://staff.itee.uq.edu.au/marius/NIDS_datasets/ (NetFlow V2 tab), extract the CSV as `Data/External/NF-ToN-IoT-v2.csv`. This large dataset is not bundled. If absent, notebook executes local control only, not cross-domain transfer.
3. Open `09_Cross_Domain_Expert_Fusion.ipynb` and run all cells. Existing packages numpy, pandas, scikit-learn, xgboost are sufficient. Requires original training CSV at project root. No test set is read and no model is overwritten/exported. Notebook syntax checked, not trained here (training and external data absent).

### Provenance
- Official UNSW source above. Moustafa & Slay (2015), UNSW-NB15: a comprehensive data set for network intrusion detection systems; Moustafa & Slay (2016), The evaluation of Network Anomaly Detection Systems: Statistical analysis of the UNSW-NB15 data set and the comparison with the KDD99 data set.
- Event mirror LFS metadata: https://github.com/jamshaid120/UNSW_NB15-Complete-dataset/blob/main/UNSW-NB15_LIST_EVENTS.csv (4639 bytes; SHA256 in retrieval script).
- Ground truth reference hash: https://github.com/t-kolev/local-llm-ids-triage (published reproducibility checksum; mirror candidates not confirmed usable). Official data is preferred.
- External source: Sarhan, Layeghy & Portmann (2022), Towards a Standard Feature Set for Network Intrusion Detection System Datasets, https://doi.org/10.1007/s11036-021-01843-0.
- Academic research use; check original data terms before public redistribution or commercial use.

The event files are metadata, not training feature tables. The reduced benchmark lacks verified join keys. They are not used as predictors or joined by row index. External experts use five approximate shared observables; domain shift and differing labels remain limitations. Local experts and base-only fusion are controls. Group-disjoint confirmation is still needed.
