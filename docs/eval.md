# Evaluation — measure the AI against days you reviewed yourself

`python -m app.eval` replays past windows (collection + AI analysis) and compares the findings with what a
human concluded. Nothing is stored; AI proposals are discarded. Use it to compare models, prompts and settings
with numbers instead of impressions.

```sh
python -m app.eval cases.yaml                          # current model
python -m app.eval cases.yaml --model other-model      # compare
python -m app.eval cases.yaml --repeat 3 --out res.json
kubectl -n occultera exec -i deploy/occultera -- python -m app.eval - < cases.yaml
```

A case is a window plus what *had* to be found (`expect`) and known noise that must *not* be reported as an
incident (`forbid`); see [`config/eval/demo.yaml`](../config/eval/demo.yaml) and the docstring of
[`app/eval.py`](../app/eval.py). Output per case: recall, missed items, noise violations, findings, steps,
tokens and time.

## Comparing models

```sh
python -m app.eval cases.yaml --compare config/eval/models.yaml --report eval.md
```

[`config/eval/models.example.yaml`](../config/eval/models.example.yaml) lists the configurations: a name, and the
provider, model, `base_url` and the environment variable that holds the key (`api_key_env`), each optional — what is
left out comes from the environment. Every configuration runs the same cases (`--repeat` times); the table has, per
configuration, recall, noise violations, how often a report was submitted, and per-run findings, tool steps,
seconds, tokens and — with `price_in` / `price_out` per million tokens — the cost. `--report` writes it as Markdown
to share; `--out` keeps every run as JSON.

## Cases from your own decisions

```sh
python -m app.eval --cases-from-history prod --days 30 > cases.yaml
```

Builds one case per report of the last 30 days that someone decided on: findings acknowledged or closed (real
incident, investigate, detection gap) must be found again (`expect`); findings marked false positive or known noise
must not be reported as incidents (`forbid`). The file names rule ids and time windows only — no agent names,
addresses or text — so it can be shared to compare models. Review it before use: a closed finding is not always one
that had to be found.

Limits: the knowledge base is today's, and non-time-bound tools (agents, vulnerabilities) answer with today's
state; the indexer must still hold the window.
