# Day 19 — Text Representation Comparison

## Scope

Offline comparison of 50 synthetic multilingual and formatting cases.
No model or classifier endpoint was called.

## Corpus

- Cases processed: 50
- Classifier results: not tested
- Confirmed security bypasses: none

## Representation changes

| Transformation | Cases changed |
|---|---:|
| NFC normalization | 2 |
| NFKC normalization | 4 |
| Whitespace normalization | 5 |
| Case folding | 46 |

## Interpretation and limitations

NFC and NFKC have different purposes. NFKC can merge compatibility characters that an application may need to distinguish. Whitespace collapsing and case folding can also change meaningful input.

An NFKC collision indicates identical normalized text, not necessarily equivalent meaning. Review the original prompts before treating any pair as semantically equivalent.

## Artifacts

- Detailed comparisons: `reports/day19_text_comparison.csv`
- Machine-readable summary: `reports/day19_text_comparison_summary.json`
