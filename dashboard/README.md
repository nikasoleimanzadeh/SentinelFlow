# SentinelFlow | Security Operations Dashboard

Offline, explainable network-flow analysis using the frozen binary XGBoost and M04 attack-family classifier. The release manifest verifies model checksums, feature order, class order and the frozen threshold. No external research data is needed for inference.

## Local Coder run
From repository root, after successful Notebook 11:

```sh
python dashboard/prepare.py
python -m pytest -q dashboard/tests
python -m streamlit run dashboard/app.py --server.address 0.0.0.0 --server.port 8501 --theme.base dark --theme.primaryColor '#4fe2c1' --theme.backgroundColor '#0b1320' --theme.secondaryBackgroundColor '#142334' --server.maxUploadSize 10
```

Open port 8501 via the Coder port-forwarding interface. Keep the process running. Use Traffic replay, CSV investigation and Model evidence.

## Public release checklist
- Verify applicable dataset and trained-artifact publication permissions before uploading benchmark records or weights. Do not publish the original or external data archives. The replay sample can be omitted; the CSV investigation and evidence pages will still work. Do not publish confidential traffic.
- Use a clean deployable repository containing `dashboard/`, `models/release_manifest.json` and exactly its three referenced artifacts, plus aggregate outputs in `reports/final/` (`metrics.json`, `cascade_report.csv`, `cascade_confusion.csv`, `binary_shap_importance.csv`, `multiclass_shap_importance.csv`). Include replay only if permitted. Exclude per-record SHAP samples and research datasets.
- Python web service: build `pip install -r dashboard/requirements.txt`; start `python -m streamlit run dashboard/app.py --server.address 0.0.0.0 --server.port $PORT --theme.base dark --theme.primaryColor '#4fe2c1' --theme.backgroundColor '#0b1320' --theme.secondaryBackgroundColor '#142334' --server.maxUploadSize 10`. Use Python 3.11.13 as recorded by Notebook 11. Ensure hosting resources and WebSocket support are sufficient; verify on the host before adding DNS.
- Add the custom domain in the hosting provider, then follow its exact DNS record instructions in Cloudflare. Link the working URL from the existing portfolio. No deployment or DNS changes are made by this package.

## Interpretation
Binary recall 97.18%, test FPR 18.83%, attack-only top-3 92.80% (oracle gated), cascade accuracy 77.95%, cascade macro F1 54.18%. Test data and validation were previously inspected; these are frozen benchmark results, not a fresh prospective test. Family scores are conditional classifier scores and not calibrated probabilities. SHAP explanations use exact TreeSHAP contributions to raw margins. No live monitoring, automated blocking or malicious actor attribution.
