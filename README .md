# SMS & WhatsApp Phishing Detector v3 (text + link analysis), Nigeria-focused

A learning project that scores SMS/WhatsApp messages for phishing ("smishing"), with a focus on
Nigerian-style scams (BVN, PIN, OTP, fake fees, fake scholarship/admission offers).
**v3 adds a link-analysis module**: links inside a message are scored separately and combined
with the message-text score. Links are only read as text; they are **never opened**.

- v1 (TF-IDF baseline): [FILL IN: link to your v1 repo]
- v2 (sentence embeddings + Nigerian examples): https://github.com/Bidex1233/my-v.2-phishing-detector-with-Nigeria-s-datas

## How it works
1. **Text model (from v2):** sentence embeddings (`all-mpnet-base-v2`) + logistic regression, with extra weight on Nigerian-context examples.
2. **Link model (new in v3):** a random forest on features of the link's *address only*: brand names used by a non-official domain, misspelled brands (typosquats), risky endings, shorteners, raw IP addresses, extra sub-domains, login-style words, and whether the domain is in the Tranco top 50,000 sites.
3. **Combination:** a "noisy-OR": `final = 1 - (1 - text_risk) * (1 - 0.6 * worst_link_risk)`. Either signal can raise the risk and neither can lower it. **The 0.6 weight was chosen by hand**, not learned, because no dataset of messages paired with their links was available.
4. **Output:** Likely scam (>= 0.50), Suspicious (0.30 to 0.50), Looks normal, plus plain-English reasons for each link.

## Results (read the caveats)
| Part | Test | Result |
|---|---|---|
| v1 text model | Nigerian messages | about 53% |
| v2 text model | locked test set (never used for tuning) | 91.2% |
| v2 text model | external set of 30 Nigerian-style messages | 29 of 30 |
| v3 link model | general web URLs, validation set, [FILL IN: your Step 5 number for Model A] | [FILL IN] |
| v3 link model | **fresh set of 40 hand-written links** (20 normal, 20 phishing) | **95%** (38/40), 0 false alarms, 2 missed |

**Caveats, stated plainly**
- The 40-link test is tiny (one link is 2.5 points) and I wrote the links myself, after seeing earlier weak spots, so real-world accuracy is likely lower.
- Two earlier hand-written sets (80 and 40 links) were used while improving the model, so they are **not** reported as test scores.
- The link model is trained on general web data that has few Nigerian examples. It missed two Nigerian government-style scam links (`nin-registration-portal.com.ng/pay`, `federal-government-grant-ng.org/register`). **Next version:** collect Nigerian-context link data.
- The model reads only the address. It cannot check how new a domain is or what the page contains.
- Dataset bias: general URL data had style differences between phishing and normal links (for example trailing slashes), so links are normalised and only address-level features are used. Domains were split by group so the same site never appears in both training and testing.

## Repo contents
- `app.py`: Streamlit app
- `url_module.py`: link finder, link features, explanations, score combining
- `url_model_v3.joblib`: trained link model
- `phishing_detector_v2_1.joblib`: trained text model (from v2)
- `popular_domains.txt`: Tranco top 50,000 domains
- `requirements.txt`
- `phishing_detector_v3_urls.ipynb`: the notebook used to build and test the link model

## Run it
```
pip install -r requirements.txt
streamlit run app.py
```

## Credits
- Text data: Mendeley SMS phishing dataset (CC BY 4.0) [FILL IN: citation as in your v2 README]
- Link data: `ealvaradob/phishing-dataset` on Hugging Face (not re-uploaded here)
- Popular domains: Tranco list. Le Pochat et al., "Tranco: A Research-Oriented Top Sites Ranking Hardened Against Manipulation", NDSS 2019. https://tranco-list.eu

## Disclaimer
Educational project. It can be wrong. Never share your PIN, OTP, BVN or password.
