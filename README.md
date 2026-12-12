# minder-local-remediate

A working prototype of **local remediation for [Minder](https://github.com/mindersec/minder)**,
built while applying for the LFX Mentorship project
[Minder: Local Remediation](https://mentorship.linuxfoundation.org/programs/7a780a36-f292-40bf-92e7-a029f14e8e4f) (Winter 2027).

Today Minder remediates inside the server, with the server's credentials. This tool takes a
Minder **rule type**, an **entity** and its **evaluation result**, and produces the fix
**outside the server**, with **your own credentials**:

- it **previews** exactly what would change (an HTTP request, or a diff) without touching anything;
- with `--apply`, after confirmation, it sends the request with your GitHub token, or commits the
  change to a branch of your local checkout;
- with `--open-pr`, it pushes that branch with your own git credentials and opens the pull request.

It reads the **real rule type and profile files** from
[minder-rules-and-profiles](https://github.com/mindersec/minder-rules-and-profiles), using
Minder's own API types, and renders templates the way the server does.

## Demo (1 minute)

![Clone, build, test, preview a REST fix, preview and apply a pull request fix, and remediate a whole profile](docs/demo.gif)

Every command and output in the demo is real, recorded on a fresh clone. Full-quality videos:
[1-minute overview (MP4)](docs/demo-1min.mp4) ·
[3-minute setup walkthrough from scratch (MP4)](docs/demo-setup-3min.mp4).

## Quick start

```sh
make build

# One rule on one entity: preview a REST remediation
./bin/minder-remediate rule \
  --rule-type testdata/rule-types/secret_scanning.yaml \
  --entity testdata/repo.yaml

# A pull_request remediation, with the rule's def taken from a profile, against a checkout
./bin/minder-remediate rule \
  --rule-type testdata/rule-types/dependabot_configured.yaml \
  --entity testdata/repo.yaml \
  --profile testdata/profile.yaml \
  --repo-dir ~/src/my-repo

# A whole profile: remediate every rule whose evaluation failed
make demo
```

Example output (`make demo`, shortened):

```text
== secret_scanning on example-org/example-repo
REST remediation
  PATCH /repos/example-org/example-repo
  body:
  { "security_and_analysis": { "secret_scanning": { "status": "enabled" } } }

equivalent command:
  curl -X PATCH -H "Authorization: Bearer $GITHUB_TOKEN" ... https://api.github.com/repos/example-org/example-repo

== dependabot-gomod (dependabot_configured) on example-org/example-repo
Pull request remediation
  title: Add Dependabot configuration for gomod
--- /dev/null
+++ b/.github/dependabot.yml
@@ -0,0 +1,8 @@
+version: 2
+updates:
+  - package-ecosystem: "gomod"
...

== output_driven_rest on example-org/example-repo
   evaluation status is "success": nothing to remediate
```

To execute instead of preview, add `--apply` (it asks for confirmation; `--yes` skips the
prompt). The token comes from `MINDER_REMEDIATE_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` or
`gh auth token`, and is only looked up when something is executed.

### Inputs

| Flag | What it is |
|---|---|
| `--rule-type` | A Minder rule type (YAML), e.g. from minder-rules-and-profiles |
| `--entity` | The repository: the same YAML `mindev ruletype test --entity` takes (`owner`, `name`, ...) |
| `--profile`, `--rule-name` | Take the rule's `def` and `params` from a profile |
| `--def k=v`, `--param k=v` | Set or override individual values |
| `--eval-result` | `status` and `output` of the evaluation. Only `failure` is remediated, as in the server |
| `--repo-dir` | Local checkout, needed for `pull_request` remediations |

`profile` mode takes `--eval-results`, a list of `{rule_type, rule_name, status, output}`.

## Design

The core idea is to **split rendering from execution**, which is also the first step the project
describes for `internal/engine/actions/remediate/` in Minder:

```text
rule type + entity + eval result ──Render──▶ Plan ──Preview──▶ request / diff  (no side effects)
                                               └──Execute──▶ API call / commit / PR  (user's credentials)
```

| Package | Responsibility |
|---|---|
| `pkg/remediate` | `Render` → `Plan` (`RESTPlan`, `PullRequestPlan`), `Preview`, `Execute` / `Apply` / `OpenPullRequest` |
| `pkg/input` | Loading rule types, profiles, entities and evaluation results |
| `internal/cli` | The `rule` and `profile` commands (Cobra) |

Behaviour kept identical to the Minder server, so a rule type behaves the same in both places:

- the template data (`.Entity`, `.Profile`, `.Params`, `.EvalResultOutput`), `missingkey=error`,
  the `asMap` / `mapGet` / `toJson` helpers and the size limits;
- REST: the method defaults to `PATCH`, and a method that renders empty means "nothing to fix"
  (as in [mindersec/minder#7440](https://github.com/mindersec/minder/pull/7440));
- pull_request: `minder.content` with `replace`, templated paths and contents, and modes `100644` / `100755`.

Where local execution needs to be stricter than the server:

- **Safety of the user's checkout.** Paths are checked to stay inside the repository and out of
  `.git`, and no symlink on the path is followed (see
  [mindersec/minder#7362](https://github.com/mindersec/minder/pull/7362)). `--apply` refuses
  to run on a working tree with uncommitted changes, works on a new branch, and switches back afterwards.
- **Fail in the preview, not at the API.** A REST body that is not valid JSON is an error at render time
  (the bug fixed in [minder-rules-and-profiles#470](https://github.com/mindersec/minder-rules-and-profiles/pull/470)
  would have shown up here before any request was sent).
- **Idempotent.** Files that already match are dropped from the plan; if nothing is left, the rule is skipped.
- **Tokens are never printed.** The preview's curl command reads `$GITHUB_TOKEN` when it runs.

### Open questions this prototype takes a first position on

| Question from the project | Prototype's answer | Still to decide with mentors |
|---|---|---|
| One rule or a whole profile? | Both: `rule` and `profile` commands | How results are fetched from a Minder server |
| Interactive CLI or local web server? | CLI with preview by default and a confirmation prompt | Whether a local web UI is worth it |
| How much code to share with the server? | Same templates and semantics; reimplemented here because Minder's remediators live in `internal/` | Splitting `remediate/` so the server and this tool share one implementation |
| Which features first? | `rest` and `pull_request` (`minder.content`) | `gh_branch_protection`, `issue`, `minder.actions.replace_tags_with_sha`, `minder.yq.evaluate`, GitLab |

### Not done yet

- Evaluating rules locally: the evaluation result is an input. The next step is to take it from
  `minder profile status` / `minder history` or from `mindev ruletype test`.
- `gh_branch_protection`, `issue` and the other pull request methods report "not supported locally yet".
- Only repository entities, and GitHub as the API for opening pull requests.

## Tests

```sh
make test     # go test -race ./...
make cover
```

The tests use the real `secret_scanning` and `dependabot_configured` rule types, temporary git
repositories (including a bare remote for the push), and `httptest` servers in place of the GitHub
API. They cover template semantics, the empty-method skip, invalid bodies, path traversal and
symlinks, dirty working trees, modes, idempotency, the confirmation prompt, and the full
`rule` / `profile` command flows. Nothing in the test suite talks to the network.

## License

Apache License 2.0. The rule types in `testdata/rule-types` come from
[mindersec/minder-rules-and-profiles](https://github.com/mindersec/minder-rules-and-profiles)
(Apache 2.0); see `testdata/rule-types/README.md`.
