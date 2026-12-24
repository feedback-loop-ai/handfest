# HF-209 research · What the suite is made of

[Plan](plan.md) · [Specification](spec.md)

## Decision

**A new example of `handfest-pep` with a data table, two stateless adapters and a runner.** It is the smallest home that can hold all three gates, publish fixtures that another language can read, and add no public interface. The library already gives every decision, so the work is a synthetic server and the checks on it.

Inside it:

* **Adapters are pure functions.** An adapter that never receives the server cannot reach a message or decide. The `Adapter` trait with `parse` and `frame` over the closed types, `frame` writing replies and pushes by their `Channel`, is the one seam, so a third adapter is one file and one `Client`.
* **The runner is in the example,** so that `cargo run` shows the table on both adapters and the tests include the same code.
* **The oracle writes wire forms itself.** Comparing bytes needs no decoder that could forgive an added member.
* **Notices are the core's,** not the wait gate's: the gate reports an ending at once, and the server chooses when to speak, by a measure that a clock set back cannot hasten.
* **Fixture keys are random and dropped.** Signatures stay checkable from the public keys, and nobody can sign more with a published key. A new fixture means a new set and a new version, which the specification asks for anyway.

## Alternatives

| Choice | Alternative | Why not | What would be better about it |
| --- | --- | --- | --- |
| A new example | **The simpler one:** add cases to the tests of `resource_server`, `list_server` and `wait_server` | Three definitions and three servers: no one profile, no shared identity rule, no pushes, no table that a server in another language could read, no mapping. It fails FR-001, FR-005 and FR-017 | Almost no code |
| A new example | Extend `resource_server` | It serves `mailbox.read.v1`, and changing its definition would change a published digest. Its adapters are part of HF-203's proof | One server fewer |
| A new example | A crate or a library module for conformance | A public interface that no server uses | A Rust server could call the runner |
| Own adapters | `handfest-mcp` and `handfest-http` | They refuse profiled grants and have no projection, list of rows or wait. Teaching them is a product change | Real framing and connections |
| In memory | Loopback sockets on a free port | Connections and buffering decide nothing and add parsing code and timing to every test | Shows delay that a transport adds |
| A table | Rust tests alone | Another server could not read them | Types instead of templates |
| Exact expected bytes | Decode each reply and compare values | A lenient decoder hides an added member | Less code in the oracle |
| Twin cases for paired worlds | One case with expectations for each world | Conditions inside the format that every reader must implement | Less repetition |
| A damaged signature presented by the runner | Publish one envelope that does not verify, excepted by name in the loader and the publication test | Each check that says all published signatures verify would carry an exception, which could hide a second bad one | The bad envelope would be a file and not a rule |
| Hidden values stated by session and case in the table | Limit the marker search to the paired cases | US2 asks the search of every case | Nothing to state for the other cases |
| Hidden values stated in the table | Let the runner work them out from the grants | A second reading of the grants in the oracle, which could be wrong as the server is | Less to write |
| Parts of a fixture message share no value | Put each code into its subject and body, as real mail does | The search could not tell a permitted text from a leaked code | Shows on the fixture that a headers or body grant discloses such a code |
| Random fixture keys | Fixed seeds in the source, as the other examples have | A published key invites reuse, which the specification rejects for publication | Byte-for-byte regeneration |
| A clock that reads below its registration reading counts as zero for a notice | The wait gate's measure, under which such a clock is over every bound | It sends the notice at the tick after the clock is set back, before the lifetime has passed, which FR-015 forbids | One measure in gate and server |
| The same | The monotonic clock alone | A monotonic clock can stand still while the host is suspended, so a notice could wait long after the gate ended the registration | A set wall clock never moves a notice |
| A test cancels inside `send` and reads `use_may_be_running` | Only hold the pushes until every registration was offered the event | A push written just after its own use gives the same bytes, so the rule that nothing is queued would rest on reading the source | No method for the canceller |
| Silence on a ledger failure in a delivery | Send the fixed fault | It tells the subscriber that a matching message arrived | The caller learns of a broken server at once |
| No REST query | Query parameters with percent-decoding | A second decoding step beside the identity rule | Looks like common REST lists |
| Folders fixed | Folders made on demand | A list of a mistyped folder would look empty and be charged | No folder set to publish |
| Notices kept apart from the registration bound | Count a pending notice against the caller's bound | It would remove the specification's stated limit on freed places, which is a specification change | Less memory, and one channel closed. A later change that the operator may want |

Sources are the files named in the [plan](plan.md#current-behavior-existing-files). No network was used.
