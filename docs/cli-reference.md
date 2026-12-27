# CLI reference

| Command | Purpose |
|---|---|
| `inspect FILE` | Report on a JSON payload. Fails only with `--fail-on` |
| `validate FILE` | The same, with exit code 1 for a violation. The mode is `strict` unless you set `--mode` |
| `lint PATH...` | Search DAG files for risky XCom usage. The files are parsed, never executed |
| `audit` | Audit XCom metadata with `--snapshot FILE` or `--base-url URL` |
| `rules`, `policies` | List rules and presets |
| `doctor` | Versions, Airflow's XCom backend, active policy |

`FILE` can be `-` for standard input. UTF-8, UTF-16 and UTF-32 are recognized.

## Options for `inspect` and `validate`

| Option | Meaning |
|---|---|
| `--max-bytes`, `--warning-bytes` | Sizes such as `48KiB` |
| `--max-depth`, `--max-items` | Limits for nesting and collections |
| `--max-input-bytes` | Largest accepted input, `64MiB` by default |
| `--mode` | `observe`, `warn` or `strict` |
| `--policy` | Preset |
| `--config` | TOML file. Without it, `XCOMGUARD_CONFIG` or `xcomguard.toml` in the current folder |
| `--serializer` | `auto`, `json` or `airflow` |
| `--detect-secrets`, `--no-detect-secrets` | Search for suspicious field names (on by default) |
| `--disable-rule ID` | Can be repeated |
| `--fail-on` | `info`, `warning`, `error` or a rule ID |
| `--breakdown`, `--top N` | Largest fields |

For all commands: `--format text|json|markdown`, `--output FILE`, `--no-color`, `--verbose`. The
`NO_COLOR` environment variable is respected.

## Options for `audit`

`--dag-id`, `--run-id`, `--task-id`, `--max-entries`, `--max-entries-per-task`, and the general
policy options. Credentials come only from the environment: `XCOMGUARD_AIRFLOW_TOKEN`, or
`XCOMGUARD_AIRFLOW_USERNAME` and `XCOMGUARD_AIRFLOW_PASSWORD`.

## Linter

`--fail-on warning|error|never` (default `error`). To accept a line, add the comment
`# xcomguard: ignore`.

```yaml
# .pre-commit-config.yaml
- repo: local
  hooks:
    - id: xcomguard
      name: xcomguard lint
      entry: xcomguard lint
      language: python
      additional_dependencies: [wisen-airflowxcomguard]
      files: ^dags/.*\.py$
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No blocking violation |
| 1 | Policy violation |
| 2 | Invalid arguments or configuration |
| 3 | Invalid input |
| 4 | Connection or authentication failure during an audit |
| 5 | Unexpected error |
