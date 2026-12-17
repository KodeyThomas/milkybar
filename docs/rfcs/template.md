# RFC template

Copy the skeleton below into `design/<topic>.md`, add the matching entry to `design/rfcs.json`, and open a pull request. Delete the guidance lines and keep the headings that apply.

## Skeleton

```markdown
# RFC title

Status: draft. Owner thread: MILK-XX. Linear: KOD-XX. PR: #XX. Date: YYYY-MM-DD.

## Summary

One or two paragraphs. State the change, who it affects and what is not included.

## Motivation

What is wrong or missing today. Cite code, examples, measurements or issue
numbers. Say whether this is a bug in the current implementation or a new
capability.

## Guide-level explanation

Explain the feature as a user would meet it. Include syntax, commands and a
small complete example where applicable. Define any new verdict words or
status values.

## Reference-level specification

Normative rules, grammar, types, outcomes and limits. State what happens on
malformed input, resource exhaustion and unsupported cases. Name any
compatibility or versioning consequences.

## Soundness and verdict impact

What a `HOLDS`, `ATTACK`, `UNKNOWN` or model-relative result means after this
change. List assumptions, obligations and anything that stays unchecked.
A design that cannot state this should stay a draft.

## Alternatives and drawbacks

What else was considered, why it was rejected, and what gets harder or more
expensive. Include performance evidence when speed is part of the case.

## Open questions

Unresolved choices that need an owner or review decision. Each question says
who decides and what the options are.

## Verification plan

Tests, differential runs, vectors, conformance tiers, review gates and
implementation slices. Name what would show the change is wrong.

## Supersession

If this replaces an earlier RFC, name it and list which sections are replaced.
```

## Metadata checklist

The manifest entry in `design/rfcs.json` uses these fields:

- `file`: path under `design/`, for example `design/my-change.md`
- `number`: next unused integer
- `title`: full title shown on the RFC page
- `short_title`: shorter label for the sidebar
- `status`: `draft`, `accepted`, `merged` or `superseded`
- `owner_thread`: crew thread code, or `initial build` for pre-crew documents
- `linear_issue`: Linear issue key under the Milkybar project, or `null`
- `pr`: pull request number, or `null`
- `date`: `YYYY-MM-DD`
- `superseded_by`: optional path to the replacing design document

Run `node docs/scripts/gen-rfcs.mjs` from the repository root to preview the generated page locally, and `scripts/check-docs.sh` to check the manifest covers every `design/*.md` file.
