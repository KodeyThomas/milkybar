| Item | Meaning |
|---|---|
| `Header`, `Header::session`, `Header::sequence`, `Header::sender` | What a message claims: its session, its number from 0 on, and the index of its sender. A claim proves nothing. |
| `Envelope<T>`, `Envelope::header`, `Envelope::body` | A header with a payload, to `send` and to receive |
| `Refusal` | The first thing that is wrong with a header, in this order |
| `Refusal::OtherSession` | It names another session |
| `Refusal::OtherMember` | It names another sender |
| `Refusal::Repeat` | Its number is at most the last one |
| `Refusal::Skipped` | Its number leaves a gap |

| Function | Result | Errors | Accepts a secret as |
|---|---|---|---|
| `check(header, session, sender, last)` | The number of the message, if the header names this session and sender and its number follows `last`. `None` expects 0. | `OtherSession`, `OtherMember`, `Repeat`, `Skipped` | — |
| `add_header(statement, header)` | The transcript `statement` with three more parts: the session, the number and the sender | None | `statement`, `header` |

```milkybar
import "std/protocol/envelope.mb" as envelope;
import "std/protocol/transcript.mb" as transcript;

const SESSION: [u8; 32] = [7; 32];

fn header(sequence: u64) -> envelope::Header {
    return envelope::Header { session: SESSION, sequence: sequence, sender: 2 };
}

test "Header, Header::session, Header::sequence, Header::sender, Envelope, Envelope::header, Envelope::body" {
    let claimed = envelope::Header { session: SESSION, sequence: 0, sender: 2 };
    let ballot: envelope::Envelope<u64> = envelope::Envelope { header: claimed, body: 5 };
    assert ballot.header == header(0) && ballot.body == 5;
}

test "check" {
    assert envelope::check(header(0), SESSION, 2, Option::None) == Result::Ok(0);
    assert envelope::check(header(1), SESSION, 2, Option::Some(0)) == Result::Ok(1);
}

test "Refusal, Refusal::OtherSession, Refusal::OtherMember, Refusal::Repeat, Refusal::Skipped" {
    let other = envelope::Refusal::OtherSession;
    assert envelope::check(header(0), [8; 32], 2, Option::None) == Result::Err(other);
    let member = envelope::Refusal::OtherMember;
    assert envelope::check(header(0), SESSION, 3, Option::None) == Result::Err(member);
    let repeat = envelope::Refusal::Repeat;
    assert envelope::check(header(0), SESSION, 2, Option::Some(0)) == Result::Err(repeat);
    let skipped = envelope::Refusal::Skipped;
    assert envelope::check(header(2), SESSION, 2, Option::Some(0)) == Result::Err(skipped);
}

test "add_header" {
    let start = transcript::begin(b"vote");
    let session = transcript::add_array(start, SESSION);
    let number = transcript::add_integer(session, 1u64);
    assert envelope::add_header(start, header(1)) == transcript::add_integer(number, 2u64);
}
```
