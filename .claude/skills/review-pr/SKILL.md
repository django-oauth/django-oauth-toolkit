---
name: review-pr
description: Review a django-oauth-toolkit pull request and produce a findings report with severity, origin (introduced / pre-existing / out-of-scope) and context for each issue, plus an architectural second opinion. Use when a maintainer asks for a review of a contributor's PR, a branch or a diff. Reports findings only; makes no blocking or approval calls.
---

# Review a PR

Produce a list of what is wrong, how bad, and where it came from. The maintainer decides what to ask of the contributor. Follow the "When reviewing" rules in `AGENTS.md`.

## Steps
1. Get the PR: description, linked issue, base ref, diff, existing review threads. Work out what the change sets out to do; that defines scope.
2. Check out the head locally so findings can be traced and reproduced.
3. Run one `reviewer` on the diff. Only for a change too large for one pass (a new grant type or endpoint, many files), run several `reviewer` agents in parallel, each given a distinct focus (for example one per endpoint, or spec conformance separately).
   The `reviewer` also returns architecture observations on the design. Give it the numbers of any open pull requests you already know touch the same code.
4. For each `pre-existing` or `out-of-scope` finding or architecture observation, search the repository's open issues and open pull requests (by symbol, endpoint, error text and RFC section; two or three phrasings) and record the matching number and title, or `untracked`.
5. Compare each finding and architecture observation with the existing review threads and comments on the PR. Keep one that was already raised and mark it: link the thread and say whether it is unresolved, or resolved but still present in the head. For an observation, also say when the contributor has already explained the design choice, and link the explanation. Leave out only those whose thread is resolved and whose problem is gone from the head.
6. Write the report below and give it to the maintainer.

## Report

```
## Review of #<n>: <title>

<One or two sentences: what the change does. No verdict.>

### Introduced by this change
| # | Severity | Finding | Location |
...
#### 1. <title>  ·  <severity>  ·  <confirmed | likely | uncertain>
<Context: what happens, what triggers it, why it matters, RFC section or project rule.>
Already raised: <thread link> · <unresolved | resolved, still present>   (only when it applies)

### Pre-existing (not caused by this change)
... same shape, plus:
Evidence: <present on base at path:line>
Tracking: #<n> <title>  |  untracked

### Out of scope (beyond what this change sets out to do)
... same shape, plus Tracking.

### Architecture: second opinion
<The reviewer's overall read of the design, in two or three sentences. An opinion, not a verdict.>
| # | Origin | Constraint | Observation | Location |
...
#### A1. <title>  ·  <introduced | pre-existing | out-of-scope>  ·  <forced | avoidable | trade-off>
<Context: what the design does and its concrete cost. What forces it, if anything.>
Alternatives: <other shapes and what each costs>  |  none found
Already raised: <thread link> · <unresolved | resolved, still present | explained by the contributor>   (only when it applies)
Tracking: #<n> <title>  |  untracked   (pre-existing and out-of-scope only)

### Untracked: candidates for new issues
- <finding title> (<severity>)
```

Order each section by severity; order the architecture section with `introduced` first. Keep an empty section with "None found" so it is clear it was checked.

## Rules
- No "blocking", "must fix", "nit", "optional", "LGTM" or approve / request-changes recommendation. Severity and origin are the only classifications.
- Describe problems; never include patches, suggestion blocks or rewritten code. The contributor does the work.
- Never present a `pre-existing` or `out-of-scope` finding as something the contributor got wrong. They go in their own sections, always.
- Architecture observations are smells, not defects. They stay in their own section, carry an origin and a constraint instead of a severity, and may name alternative designs (in prose, never as code). Only an `introduced` observation is something the change did; one that is `forced` by OAuthLib or Django is still shown, with the constraint named, so the maintainer can see the cost being accepted. When an observation is also a defect (it breaks something), the `reviewer` finding carries it; cross-reference, do not duplicate.
- Do not repeat an already-raised finding as if it were new: the "Already raised" line tells the maintainer it needs no second comment, only a decision.
- Carry the reviewer's confidence through: say when a finding is `likely` or `uncertain` and was not reproduced. Don't pad the report: a low-severity finding needs to be a real issue, not a preference.
- A suspected undisclosed vulnerability stays out of the PR and out of public issues. Tell the maintainer privately and point to `.github/SECURITY.md`.
- Do not post to the PR or open issues unless the maintainer asks. When asked to post, submit one review containing the report; when asked to open issues, use the `file-review-findings` skill.
