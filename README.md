# Adaptive Message Notification Router

An explainable, weighted notification router for the HackerRank Orchestrate WhatsApp challenge.

## Requirements

- Python 3.10 or newer
- No third-party Python packages

## Run

```powershell
python adaptive_router.py --dataset <path-to-dataset> --output output.csv
```

Example:

```powershell
python adaptive_router.py --dataset ../dataset --output output.csv
```

The router writes:

- `output.csv`: the required six-column submission file.
- `output.explanations.jsonl`: one JSON object per message, including the internal `factors` reasoning array.

## Decision engine

The router scores urgency, required action, sender trust, user interest, historical opens/replies, dismissals, group mute state, business verification, recent business activity, promotion opt-outs, deadlines, direct mentions, meeting/work signals, delivery, payments, healthcare, education, spam, phishing, and scam risk.

Risk is deliberately weighted above trust: a suspicious payment or credential request is muted even if its apparent sender has positive history. When evidence is weak or mixed, the router defaults to `digest` rather than `mute`.

Confidence is derived from signal strength, separation between routing scores, historical support, and contradictory evidence. Clear emergencies and high-risk credential scams receive high confidence; ambiguous messages remain in a lower range.

## CSV schema

The CSV schema is intentionally unchanged:

```text
message_id,action,message_type,reason,confidence,evidence_message_ids
```

The explanation array is kept in the JSONL sidecar so the submission CSV remains compatible with the required contract.
