# 04 · Deliver the first mixed program

[Plan](README.md) / [Migration order](09-migration.md)

**Owner** — frontend, compiler and CLI. **Start after** — [grammar](03-grammar.md). Name resolution is P5. The executable example also requires [types](07-types.md), [basic effects](05-effects.md) and [direct lowering for this subset](09c-lowering.md).

## The first user story

A user writes a validation rule once and calls it from a participant and a unit test. Editing the rule changes both outcomes. The following proposed fixture deliberately uses just booleans, a single message and one local call.

```text
fn accepted(enabled: bool) -> bool {
    return enabled;
}

protocol Approval {
    role Client {}
    role Server {}

    step submit {
        Client { let enabled = true; }
        Client -> Server: enabled;
        Server { let ok = accepted(enabled); }
    }

    verify Server { assert ok; }
}

test "enabled requests pass" {
    assert(accepted(true));
}
```

## Deliver in two parts

1. **One file.** Resolve the function in the root module. Both call sites must point to the same function definition ID. Compile the function body through the ordinary implementation checker. Bind role-local variables in their own scopes. Execute the root test and run the selected protocol independently.
2. **Two files.** Move the function to `rules.mb`, mark it `pub` and add `import "rules.mb" as rules;`. Use `rules::accepted` at both sites. Reuse [canonical paths, import cycles and visibility rules](../../crates/milkybar-lang/src/module.rs). Retain the existing rule that only root tests run.

## Review checklist

- [ ] The unchanged program checks, builds, passes its test and completes the session.
- [ ] Changing the body to `return false;` fails the test and the server assertion. The two diagnostics identify the distinct call sites.
- [ ] Changing the argument type to `u8` reports type errors in both callers. Removing `pub` reports the private symbol in the imported version.
- [ ] An imported test never runs implicitly. A diamond import loads the shared module once, as in the [module tests](../../crates/milkybar-lang/tests/modules.rs).
- [ ] A role cannot access another role's local by referencing its name. The message is the source of the server's binding.
- [ ] An unavailable analysis returns an explicit unsupported or unresolved outcome. Successful execution does not authorize a stronger verdict.

Keep this as a checked example in CI once the necessary syntax ships. Defer structured messages, generics, multiple protocol roots and event handlers to subsequent changes.
