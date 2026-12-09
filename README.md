# ScamShield AI

ScamShield AI is a self-contained web application for checking suspicious SMS/text messages and website URLs without relying on external APIs or fetching live webpages.

![ScamShield AI phishing URL detection interface](scamshield-url-check.png)

## Architecture and Design Decisions

1. Dual independent classifiers
   - Message classifier: Multinomial Naive Bayes with TF-IDF n-grams, trained on 5,158 deduplicated messages from the UCI SMS Spam Collection.
   - URL classifier: Histogram-based Gradient Boosting trained on 235,370 deduplicated records from the UCI PhiUSIIL Phishing URL Dataset using 18 URL-only lexical features.
2. Offline-safe inference
   - Webpage and DOM features from PhiUSIIL are excluded so the application never makes network requests to potentially malicious links or depends on third-party lookup services.
3. Hybrid URL calibration
   - Alongside the gradient boosting probability, the URL analyzer checks structural red flags (missing HTTPS, raw IP hostnames, excessive subdomains, obfuscated characters, query parameters, disposable TLDs, and credential-lure keywords).
   - Because legitimate homepages in the training corpus overwhelmingly use `https://www.<domain>`, clean `https://` links with zero structural red flags are also evaluated against their canonical `https://www.<registered_domain>` form to avoid false positives on apex or clean subdomains.

## Held-Out Test Set Metrics

| Model | Dataset | Accuracy | Precision | Recall | F1-Score | ROC-AUC |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| MultinomialNB (TF-IDF) | UCI SMS Spam (N = 5,158) | 98.26% | 100.00% | 85.94% | 0.9244 | 0.9861 |
| HistGradientBoosting (18 Lexical Features) | UCI PhiUSIIL URLs (N = 235,370) | 99.64% | 99.82% | 99.34% | 0.9958 | 0.9983 |

### Interpreting On-Screen Scores vs. Test Metrics

The percentage shown in the app ("Signal strength") is computed per input as `max(p, 1 - p) * 100`. It indicates how far a single prediction sits from the 50/50 decision boundary, not the probability that the prediction is correct or the model's held-out benchmark accuracy above.

## Known Limitations

- Nigerian bank transaction alerts: Roughly 94% of spam messages in the international UCI SMS training data contain digits. As a result, legitimate bank debit or credit alerts containing account numbers and currency amounts can resemble spam patterns and trigger false positives.
- Lexical-only URL scope: Inspecting URL strings without visiting the destination page means a newly registered lookalike domain with clean phrasing can still appear benign.

## Repository Structure

```text
scamshield-ai/
├── models/
│   ├── scamshield_sms_model.joblib
│   ├── scamshield_url_model.joblib
│   └── scamshield_metadata.json
├── streamlit_app/
│   ├── app.py
│   ├── url_features.py
│   └── requirements.txt
└── README.md
